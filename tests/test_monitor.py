from __future__ import annotations

import json
import os
import time
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import azure.functions as func
from nacl.signing import SigningKey

from discord_bot import handle_application_command, verify_discord_signature
from function_app import interactions
from monitor import (
    changes_embed,
    changes_report,
    collect_changes,
    contract_alert_config,
    contract_alert_content,
    contract_alert_embed,
    extract_contract_addresses,
    is_public_address,
    new_contract_addresses,
    normalize_url,
    normalized_body_sha256,
    normalized_dns_record,
    normalized_headers,
    was_healthy,
)
from multidict import CIMultiDict

from service import (
    align_contract_baseline,
    is_due,
    is_routing_only_change,
    resolve_contract_alert,
    stabilize_dns_failures,
    stabilize_dns_observation,
)
from storage import StoredSubscription


class FakeStore:
    def __init__(self) -> None:
        self.items: dict[tuple[str, str], StoredSubscription] = {}

    async def create(self, subscription):
        key = (subscription["channel_id"], subscription["url"])
        if key in self.items:
            return False
        self.items[key] = StoredSubscription("blob", subscription, "etag")
        return True

    async def get(self, channel_id, url):
        return self.items.get((channel_id, url))

    async def list_channel(self, channel_id):
        return [item for (channel, _), item in self.items.items() if channel == channel_id]

    async def list_all(self):
        return list(self.items.values())

    async def delete(self, stored):
        for key, value in list(self.items.items()):
            if value == stored:
                del self.items[key]
                return True
        return False

    async def save(self, stored, data):
        for key, value in list(self.items.items()):
            if value == stored:
                self.items[key] = StoredSubscription(
                    stored.blob_name, data, stored.etag
                )
                return True
        return False


def command_payload(name, options=None, user_id="7", permissions="0"):
    return {
        "type": 2,
        "channel_id": "123",
        "guild_id": "456",
        "member": {"user": {"id": user_id}, "permissions": permissions},
        "data": {"name": name, "options": options or []},
    }


class UrlTests(unittest.TestCase):
    def test_normalizes_url_and_drops_fragment(self):
        self.assertEqual(normalize_url("Example.COM/a#section"), "https://example.com/a")

    def test_rejects_whitespace(self):
        with self.assertRaises(ValueError):
            normalize_url("https://example.com/a b")

    def test_rejects_credentials(self):
        with self.assertRaises(ValueError):
            normalize_url("https://user:password@example.com")

    def test_public_address_filter(self):
        self.assertTrue(is_public_address("1.1.1.1"))
        self.assertFalse(is_public_address("127.0.0.1"))
        self.assertFalse(is_public_address("169.254.169.254"))
        self.assertFalse(is_public_address("10.0.0.1"))


class ChangeTests(unittest.TestCase):
    def test_volatile_header_value_is_removed_before_body_hashing(self):
        first_id = "pdx1::abc-100-111111"
        second_id = "pdx1::xyz-200-222222"
        first_body = f"DEPLOYMENT_NOT_FOUND\n\n{first_id}".encode()
        second_body = f"DEPLOYMENT_NOT_FOUND\n\n{second_id}".encode()
        first_headers = CIMultiDict({"X-Vercel-Id": first_id})
        second_headers = CIMultiDict({"X-Vercel-Id": second_id})
        self.assertEqual(
            normalized_body_sha256(first_body, first_headers),
            normalized_body_sha256(second_body, second_headers),
        )

    def test_meaningful_body_change_still_changes_hash(self):
        request_id = "pdx1::abc-100-111111"
        headers = CIMultiDict({"X-Vercel-Id": request_id})
        before = f"DEPLOYMENT_NOT_FOUND\n\n{request_id}".encode()
        after = f"A different error\n\n{request_id}".encode()
        self.assertNotEqual(
            normalized_body_sha256(before, headers),
            normalized_body_sha256(after, headers),
        )

    def test_vercel_deployment_id_is_removed_before_body_hashing(self):
        before = (
            b'<html data-dpl-id="dpl_OLD123"><script '
            b'src="/app.js?dpl=dpl_OLD123"></script></html>'
        )
        after = (
            b'<html data-dpl-id="dpl_NEW456"><script '
            b'src="/app.js?dpl=dpl_NEW456"></script></html>'
        )
        self.assertEqual(
            normalized_body_sha256(before, CIMultiDict()),
            normalized_body_sha256(after, CIMultiDict()),
        )

    def test_content_change_survives_vercel_deployment_normalization(self):
        before = b'<main>Coming soon</main>?dpl=dpl_OLD123'
        after = b'<main>Now live</main>?dpl=dpl_NEW456'
        self.assertNotEqual(
            normalized_body_sha256(before, CIMultiDict()),
            normalized_body_sha256(after, CIMultiDict()),
        )

    def _cloudflare_error_page(self, ray, timestamp, message="Invalid SSL certificate"):
        return (
            f"<html><header><div>{message} Error 526</div>"
            f'<div class="mt-3">{timestamp} UTC</div></header>'
            f'<span class="cf-footer-item">Cloudflare Ray ID: '
            f'<strong class="font-semibold">{ray}</strong></span></html>'
        ).encode()

    def test_cloudflare_error_page_ray_and_timestamp_are_normalized(self):
        # cf-ray is sent as "<ray>-<datacenter>" but the page prints only "<ray>",
        # so the bare prefix has to be substituted as well as the full value.
        first = self._cloudflare_error_page("8a1b2c3d4e5f6071", "2026-08-22 19:56:58")
        second = self._cloudflare_error_page("9b2c3d4e5f607182", "2026-08-22 19:57:00")
        first_headers = CIMultiDict({"CF-Ray": "8a1b2c3d4e5f6071-XYZ", "Server": "cloudflare"})
        second_headers = CIMultiDict({"CF-Ray": "9b2c3d4e5f607182-XYZ", "Server": "cloudflare"})
        self.assertNotEqual(first, second)
        self.assertEqual(
            normalized_body_sha256(first, first_headers),
            normalized_body_sha256(second, second_headers),
        )

    def test_real_change_on_a_cloudflare_error_page_still_alerts(self):
        before = self._cloudflare_error_page(
            "8a1b2c3d4e5f6071", "2026-08-22 19:56:58", "Invalid SSL certificate"
        )
        after = self._cloudflare_error_page(
            "9b2c3d4e5f607182", "2026-08-22 19:57:00", "Web server is down"
        )
        before_headers = CIMultiDict({"CF-Ray": "8a1b2c3d4e5f6071-XYZ", "Server": "cloudflare"})
        after_headers = CIMultiDict({"CF-Ray": "9b2c3d4e5f607182-XYZ", "Server": "cloudflare"})
        self.assertNotEqual(
            normalized_body_sha256(before, before_headers),
            normalized_body_sha256(after, after_headers),
        )

    def test_timestamp_normalization_is_scoped_to_cloudflare_interstitials(self):
        # An ordinary page's visible timestamp is content and must still alert.
        before = b"<p>Last updated 2026-08-22 19:56:58 UTC</p>"
        after = b"<p>Last updated 2026-08-22 20:30:00 UTC</p>"
        self.assertNotEqual(
            normalized_body_sha256(before, CIMultiDict()),
            normalized_body_sha256(after, CIMultiDict()),
        )

    def test_csp_nonce_is_removed_from_headers_and_body(self):
        first_nonce = "mo9fTgg/17xqvB7MvCOuVQ=="
        second_nonce = "NHTls96Nawyotcs76xhcAA=="
        first_headers = CIMultiDict(
            {
                "Content-Security-Policy-Report-Only": (
                    f"default-src 'self'; script-src 'nonce-{first_nonce}' https:"
                )
            }
        )
        second_headers = CIMultiDict(
            {
                "Content-Security-Policy-Report-Only": (
                    f"default-src 'self'; script-src 'nonce-{second_nonce}' https:"
                )
            }
        )
        first_body = f'<script nonce="{first_nonce}">app()</script>'.encode()
        second_body = f'<script nonce="{second_nonce}">app()</script>'.encode()
        self.assertEqual(normalized_headers(first_headers), normalized_headers(second_headers))
        self.assertEqual(
            normalized_body_sha256(first_body, first_headers),
            normalized_body_sha256(second_body, second_headers),
        )

    def test_meaningful_csp_policy_change_is_retained(self):
        nonce = "mo9fTgg/17xqvB7MvCOuVQ=="
        before = CIMultiDict(
            {"Content-Security-Policy": f"default-src 'self'; script-src 'nonce-{nonce}'"}
        )
        after = CIMultiDict(
            {
                "Content-Security-Policy": (
                    f"default-src 'self'; script-src 'nonce-{nonce}' https://cdn.example"
                )
            }
        )
        self.assertNotEqual(normalized_headers(before), normalized_headers(after))

    def test_opaque_ech_config_is_removed_from_https_dns_records(self):
        before = (
            '1 . alpn="h3,h2" ipv4hint="1.1.1.1" '
            'ech="AEX+old-value" ipv6hint="2606:4700::1"'
        )
        after = (
            '1 . alpn="h3,h2" ipv4hint="1.1.1.1" '
            'ech="AEX+new-value" ipv6hint="2606:4700::1"'
        )
        self.assertEqual(
            normalized_dns_record("HTTPS", before),
            normalized_dns_record("HTTPS", after),
        )

    def test_meaningful_https_dns_parameters_are_retained(self):
        before = '1 . alpn="h3,h2" ipv4hint="1.1.1.1" ech="AEX+same"'
        after = '1 . alpn="h3,h2" ipv4hint="2.2.2.2" ech="AEX+same"'
        self.assertNotEqual(
            normalized_dns_record("HTTPS", before),
            normalized_dns_record("HTTPS", after),
        )

    def test_nested_changes(self):
        before = {"http": {"status": 200}, "dns": {"A": ["1.2.3.4"]}}
        after = {"http": {"status": 503}, "dns": {"A": ["5.6.7.8"]}}
        changes = collect_changes(before, after)
        self.assertEqual(
            [path for path, _, _ in changes],
            [("dns", "A"), ("http", "status")],
        )

    def test_outage_embed(self):
        before = {"http": {"reachable": True, "status": 200}, "tls": {"valid": True}}
        after = {
            "http": {"reachable": False, "error": "TimeoutError"},
            "tls": {"valid": True},
        }
        embed = changes_embed(
            "https://example.com/", before, after, collect_changes(before, after)
        )
        self.assertEqual(embed["title"], "Website availability alert")
        self.assertEqual(embed["color"], 0xE74C3C)
        self.assertFalse(was_healthy(after))

    def test_complete_change_report(self):
        changes = [
            (("http", "status"), 200, 503),
            (("dns", "A"), ["1.2.3.4"], ["5.6.7.8"]),
        ]
        report = json.loads(changes_report("https://example.com", changes))
        self.assertEqual(report["change_count"], 2)
        self.assertEqual(report["changes"][1]["path"], "dns.A")

    def test_dns_failure_and_recovery_have_clear_titles(self):
        before = {"dns": {"CNAME": []}}
        degraded = {
            "dns": {"CNAME": {"error": "lookup failed for 3 consecutive checks"}}
        }
        degraded_embed = changes_embed(
            "https://example.com/",
            before,
            degraded,
            collect_changes(before, degraded),
        )
        recovered_embed = changes_embed(
            "https://example.com/",
            degraded,
            before,
            collect_changes(degraded, before),
        )
        self.assertEqual(degraded_embed["title"], "DNS monitoring degraded")
        self.assertEqual(recovered_embed["title"], "DNS monitoring recovered")


class ScheduleTests(unittest.TestCase):
    def test_due_uses_subscription_interval(self):
        now = datetime.now(timezone.utc)
        subscription = {
            "interval_minutes": 5,
            "last_checked_at": (now - timedelta(minutes=4)).isoformat(),
        }
        self.assertFalse(is_due(subscription, now))
        subscription["last_checked_at"] = (now - timedelta(minutes=5)).isoformat()
        self.assertTrue(is_due(subscription, now))

    def test_dns_edge_change_requires_three_identical_observations(self):
        subscription = {
            "observation": {"dns": {"A": ["1.1.1.1"], "AAAA": [], "HTTPS": [], "SVCB": []}}
        }
        candidate = {"dns": {"A": ["2.2.2.2"], "AAAA": [], "HTTPS": [], "SVCB": []}}
        first = stabilize_dns_observation(subscription, candidate, 3)
        second = stabilize_dns_observation(subscription, candidate, 3)
        third = stabilize_dns_observation(subscription, candidate, 3)
        self.assertEqual(first["dns"]["A"], ["1.1.1.1"])
        self.assertEqual(second["dns"]["A"], ["1.1.1.1"])
        self.assertEqual(third["dns"]["A"], ["2.2.2.2"])
        self.assertNotIn("pending_dns_edge", subscription)

    def test_rotating_dns_candidate_restarts_confirmation(self):
        subscription = {
            "observation": {"dns": {"A": ["1.1.1.1"], "AAAA": [], "HTTPS": [], "SVCB": []}}
        }
        stabilize_dns_observation(
            subscription,
            {"dns": {"A": ["2.2.2.2"], "AAAA": [], "HTTPS": [], "SVCB": []}},
            3,
        )
        result = stabilize_dns_observation(
            subscription,
            {"dns": {"A": ["3.3.3.3"], "AAAA": [], "HTTPS": [], "SVCB": []}},
            3,
        )
        self.assertEqual(result["dns"]["A"], ["1.1.1.1"])
        self.assertEqual(subscription["pending_dns_edge"]["count"], 1)

    def test_transient_dns_failure_requires_three_checks(self):
        subscription = {"observation": {"dns": {"MX": ["10 mail.example.com."]}}}
        failure = {"dns": {"MX": {"error": "LifetimeTimeout"}}}
        first = stabilize_dns_failures(subscription, failure, 3)
        second = stabilize_dns_failures(subscription, failure, 3)
        third = stabilize_dns_failures(subscription, failure, 3)
        self.assertEqual(first["dns"]["MX"], ["10 mail.example.com."])
        self.assertEqual(second["dns"]["MX"], ["10 mail.example.com."])
        self.assertEqual(
            third["dns"]["MX"],
            {"error": "lookup failed for 3 consecutive checks"},
        )
        self.assertEqual(subscription["pending_dns_failures"]["MX"]["count"], 3)

    def test_dns_success_resets_persisted_failure_streak(self):
        subscription = {
            "observation": {"dns": {"SVCB": []}},
            "pending_dns_failures": {
                "SVCB": {"count": 2, "first_seen_at": "2026-01-01T00:00:00+00:00"}
            },
        }
        result = stabilize_dns_failures(subscription, {"dns": {"SVCB": []}}, 3)
        self.assertEqual(result["dns"]["SVCB"], [])
        self.assertNotIn("pending_dns_failures", subscription)

    def test_confirmed_dns_failure_is_not_delayed_by_edge_confirmation(self):
        subscription = {
            "observation": {
                "dns": {"A": ["1.1.1.1"], "AAAA": [], "HTTPS": [], "SVCB": []}
            }
        }
        failure = {
            "dns": {
                "A": {"error": "LifetimeTimeout"},
                "AAAA": [],
                "HTTPS": [],
                "SVCB": [],
            }
        }
        stabilize_dns_failures(subscription, failure, 3)
        stabilize_dns_failures(subscription, failure, 3)
        confirmed = stabilize_dns_failures(subscription, failure, 3)
        comparison = stabilize_dns_observation(subscription, confirmed, 3)
        self.assertEqual(
            comparison["dns"]["A"],
            {"error": "lookup failed for 3 consecutive checks"},
        )

    def test_pure_address_pool_change_is_routing_only(self):
        changes = [
            (("dns", "A"), ["1.1.1.1"], ["2.2.2.2"]),
            (("dns", "AAAA"), [], ["2606:4700::1"]),
        ]
        self.assertTrue(is_routing_only_change(changes))

    def test_address_change_with_site_change_is_not_routing_only(self):
        changes = [
            (("dns", "A"), ["1.1.1.1"], ["2.2.2.2"]),
            (("http", "status"), 200, 503),
        ]
        self.assertFalse(is_routing_only_change(changes))

    def test_dns_address_failure_is_not_routing_only(self):
        changes = [
            (
                ("dns", "A"),
                ["1.1.1.1"],
                {"error": "lookup failed for 3 consecutive checks"},
            )
        ]
        self.assertFalse(is_routing_only_change(changes))

    def test_raw_dns_error_is_not_reused_as_transient_baseline(self):
        subscription = {
            "observation": {"dns": {"DNSKEY": {"error": "NoNameservers"}}}
        }
        current = {"dns": {"DNSKEY": {"error": "LifetimeTimeout"}}}
        stabilized = stabilize_dns_failures(subscription, current, 3)
        self.assertEqual(stabilized["dns"]["DNSKEY"], [])


EXAMPLE_FOOTER = (
    '<a href="https://explorer.example/address/'
    '0x1234567890aBcDeF1234567890AbCdEf12345678">0x12345…45678</a>'
    '<a href="https://other-explorer.example/address/'
    '0xAbCdEf1234567891aBcDeF1234567891AbCdEf12">0xAbCdE…dEf12</a>'
    '<script>{"href":"https://explorer.example/address/'
    '0x1234567890aBcDeF1234567890AbCdEf12345678"}</script>'
)


class ContractDetectionTests(unittest.TestCase):
    def test_evm_addresses_are_found_and_deduplicated(self):
        addresses = extract_contract_addresses(EXAMPLE_FOOTER)
        self.assertEqual(
            addresses,
            [
                "0x1234567890aBcDeF1234567890AbCdEf12345678",
                "0xAbCdEf1234567891aBcDeF1234567891AbCdEf12",
            ],
        )

    def test_explorer_links_are_recovered_for_the_alert(self):
        from monitor import contract_address_links

        addresses = extract_contract_addresses(EXAMPLE_FOOTER)
        links = contract_address_links(EXAMPLE_FOOTER, addresses)
        self.assertIn(
            "other-explorer.example",
            links["0xAbCdEf1234567891aBcDeF1234567891AbCdEf12"],
        )

    def test_transaction_hash_is_not_mistaken_for_an_address(self):
        self.assertEqual(extract_contract_addresses("0x" + "a" * 64), [])

    def test_burn_and_placeholder_addresses_are_ignored(self):
        text = f"0x{'0' * 40} 0x000000000000000000000000000000000000dEaD"
        self.assertEqual(extract_contract_addresses(text), [])

    def test_evm_address_tail_is_not_read_as_a_solana_address(self):
        # "xAbCdEf1234567891aBcDeF1234567891AbCdEf12" is valid base58 text sitting
        # inside a hex address; it must not surface as a second address.
        addresses = extract_contract_addresses(
            "0xAbCdEf1234567891aBcDeF1234567891AbCdEf12"
        )
        self.assertEqual(addresses, ["0xAbCdEf1234567891aBcDeF1234567891AbCdEf12"])

    def test_solana_address_is_detected_and_short_base58_is_rejected(self):
        mint = "J1D7moTAR38LRAvhfeWqVe4Nqy9vvMnuMpxD7BfeGC94"
        self.assertEqual(extract_contract_addresses(f"CA: {mint}"), [mint])
        # 32 base58 characters that decode to far fewer than 32 bytes.
        self.assertEqual(extract_contract_addresses("2" * 32), [])

    def test_well_known_solana_programs_are_ignored(self):
        text = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA So11111111111111111111111111111111111111112"
        self.assertEqual(extract_contract_addresses(text), [])

    def test_new_addresses_ignore_checksum_casing(self):
        seen = ["0xabcdef1234567891abcdef1234567891abcdef12"]
        detected = ["0xAbCdEf1234567891aBcDeF1234567891AbCdEf12"]
        self.assertEqual(new_contract_addresses(seen, detected), [])
        self.assertEqual(
            new_contract_addresses(seen, ["0x" + "b" * 40]), ["0x" + "b" * 40]
        )

    def test_alert_content_pings_and_offers_a_copyable_block(self):
        address = "0x1234567890aBcDeF1234567890AbCdEf12345678"
        content = contract_alert_content("https://other-drops.example/", [address], "everyone")
        self.assertTrue(content.startswith("@everyone "))
        self.assertIn("other-drops.example", content)
        self.assertIn(f"```\n{address}\n```", content)

    def test_alert_content_can_omit_the_ping(self):
        content = contract_alert_content("https://drops.example", ["0x" + "a" * 40], "none")
        self.assertNotIn("@everyone", content)
        self.assertNotIn("@here", content)

    def test_alert_embed_links_the_explorer(self):
        address = "0x" + "a" * 40
        embed = contract_alert_embed(
            "https://drops.example", [address], {address: "https://explorer.example/address/x"}
        )
        self.assertEqual(embed["title"], "New contract address detected")
        self.assertIn(f"`{address}`", embed["fields"][0]["value"])
        self.assertIn("explorer.example", embed["fields"][0]["value"])


class ContractConfigTests(unittest.TestCase):
    def test_default_host_list_enables_the_two_configured_sites(self):
        with patch.dict(
            os.environ, {"CONTRACT_ALERT_DEFAULT_HOSTS": "drops.example,other-drops.example"}
        ):
            self.assertTrue(contract_alert_config({"url": "https://drops.example"})["enabled"])
            self.assertTrue(
                contract_alert_config({"url": "https://www.other-drops.example/"})["enabled"]
            )
            self.assertFalse(
                contract_alert_config({"url": "https://shop.example/"})["enabled"]
            )

    def test_explicit_setting_overrides_the_default_list(self):
        with patch.dict(os.environ, {"CONTRACT_ALERT_DEFAULT_HOSTS": "drops.example"}):
            off = contract_alert_config(
                {"url": "https://drops.example", "contract_alerts": {"enabled": False}}
            )
            self.assertFalse(off["enabled"])
            on = contract_alert_config(
                {
                    "url": "https://example.com",
                    "contract_alerts": {"enabled": True, "mention": "here"},
                }
            )
            self.assertTrue(on["enabled"])
            self.assertEqual(on["mention"], "here")


class ContractAlertFlowTests(unittest.TestCase):
    def _observation(self, addresses, reachable=True):
        return {"http": {"reachable": reachable, "contract_addresses": list(addresses)}}

    def test_addresses_already_on_the_page_become_the_baseline(self):
        subscription = {}
        existing = ["0x" + "a" * 40, "0x" + "b" * 40]
        first = resolve_contract_alert(subscription, self._observation(existing), True)
        self.assertEqual(first, [])
        self.assertEqual(len(subscription["contract_addresses_seen"]), 2)

        # A genuinely new address on a later check does alert.
        second = resolve_contract_alert(
            subscription, self._observation(existing + ["0x" + "c" * 40]), True
        )
        self.assertEqual(second, ["0x" + "c" * 40])

    def test_an_outage_does_not_re_announce_known_addresses(self):
        subscription = {}
        existing = ["0x" + "a" * 40]
        resolve_contract_alert(subscription, self._observation(existing), True)
        unreachable = resolve_contract_alert(
            subscription, {"http": {"reachable": False}}, True
        )
        self.assertEqual(unreachable, [])
        recovered = resolve_contract_alert(subscription, self._observation(existing), True)
        self.assertEqual(recovered, [])

    def test_toggling_detection_is_not_reported_as_a_website_change(self):
        previous = {"http": {"reachable": True, "status": 200}}
        enabled = {
            "http": {"reachable": True, "status": 200, "contract_addresses": ["0xabc"]}
        }
        aligned = align_contract_baseline(previous, enabled)
        self.assertEqual(collect_changes(aligned, enabled), [])
        # And turning it back off drops the field from both sides.
        self.assertEqual(collect_changes(align_contract_baseline(enabled, previous), previous), [])

    def test_disabling_clears_state_so_re_enabling_rebaselines(self):
        subscription = {}
        resolve_contract_alert(subscription, self._observation(["0x" + "a" * 40]), True)
        self.assertEqual(resolve_contract_alert(subscription, {}, False), [])
        self.assertNotIn("contract_addresses_seen", subscription)
        self.assertNotIn("contract_alerts_active", subscription)
        again = resolve_contract_alert(
            subscription, self._observation(["0x" + "a" * 40]), True
        )
        self.assertEqual(again, [])


class SignatureTests(unittest.TestCase):
    def test_valid_signature_and_replay_window(self):
        signing_key = SigningKey.generate()
        timestamp = str(int(time.time()))
        body = b'{"type":1}'
        signature = signing_key.sign(timestamp.encode() + body).signature.hex()
        public_key = signing_key.verify_key.encode().hex()
        self.assertTrue(verify_discord_signature(public_key, signature, timestamp, body))
        self.assertFalse(
            verify_discord_signature(public_key, signature, str(int(timestamp) - 600), body)
        )


class InteractionEndpointTests(unittest.IsolatedAsyncioTestCase):
    async def test_signed_ping_reaches_function_endpoint(self):
        signing_key = SigningKey.generate()
        timestamp = str(int(time.time()))
        body = b'{"type":1}'
        signature = signing_key.sign(timestamp.encode() + body).signature.hex()
        request = func.HttpRequest(
            method="POST",
            url="https://monitor.example/api/interactions",
            headers={
                "X-Signature-Ed25519": signature,
                "X-Signature-Timestamp": timestamp,
            },
            params={},
            route_params={},
            body=body,
        )
        with patch.dict(
            os.environ,
            {"DISCORD_PUBLIC_KEY": signing_key.verify_key.encode().hex()},
        ):
            response = await interactions(request)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(json.loads(response.get_body()), {"type": 1})

    async def test_unsigned_request_is_rejected(self):
        request = func.HttpRequest(
            method="POST",
            url="https://monitor.example/api/interactions",
            headers={},
            params={},
            route_params={},
            body=b'{"type":1}',
        )
        response = await interactions(request)
        self.assertEqual(response.status_code, 401)


class CommandTests(unittest.IsolatedAsyncioTestCase):
    async def test_watch_status_and_unwatch_lifecycle(self):
        store = FakeStore()
        watch = command_payload(
            "website_watch",
            [
                {"name": "url", "value": "example.com"},
                {"name": "interval", "value": 5},
            ],
        )
        response = await handle_application_command(watch, store)
        self.assertIn("Watching https://example.com", response["data"]["content"])
        self.assertNotIn("flags", response["data"])

        duplicate = await handle_application_command(watch, store)
        self.assertIn("already watching", duplicate["data"]["content"])

        other_channel_watch = command_payload(
            "website_watch", [{"name": "url", "value": "example.org"}]
        )
        other_channel_watch["channel_id"] = "999"
        await handle_application_command(other_channel_watch, store)

        status = await handle_application_command(command_payload("website_watch_status"), store)
        self.assertIn("baseline pending", status["data"]["content"])
        self.assertIn("https://example.com", status["data"]["content"])
        self.assertIn("https://example.org", status["data"]["content"])
        self.assertIn("<#123>", status["data"]["content"])
        self.assertIn("<#999>", status["data"]["content"])

        unwatch = command_payload(
            "website_unwatch", [{"name": "url", "value": "https://example.com"}]
        )
        removed = await handle_application_command(unwatch, store)
        self.assertIn("Stopped watching", removed["data"]["content"])
        self.assertEqual(len(store.items), 1)

    async def test_only_creator_or_manager_can_unwatch(self):
        store = FakeStore()
        await handle_application_command(
            command_payload("website_watch", [{"name": "url", "value": "example.com"}]), store
        )
        denied = await handle_application_command(
            command_payload(
                "website_unwatch",
                [{"name": "url", "value": "example.com"}],
                user_id="8",
            ),
            store,
        )
        self.assertIn("Only the person", denied["data"]["content"])
        allowed = await handle_application_command(
            command_payload(
                "website_unwatch",
                [{"name": "url", "value": "example.com"}],
                user_id="8",
                permissions=str(1 << 4),
            ),
            store,
        )
        self.assertIn("Stopped watching", allowed["data"]["content"])

    async def test_unwatch_all_requires_manage_channels(self):
        store = FakeStore()
        await handle_application_command(
            command_payload("website_watch", [{"name": "url", "value": "example.com"}]),
            store,
        )
        denied = await handle_application_command(
            command_payload("website_unwatch_all"), store
        )
        self.assertIn("Manage Channels", denied["data"]["content"])
        removed = await handle_application_command(
            command_payload("website_unwatch_all", permissions=str(1 << 4)), store
        )
        self.assertIn("Removed 1", removed["data"]["content"])
        self.assertEqual(store.items, {})

    async def test_contract_alerts_can_be_configured_for_any_watch(self):
        store = FakeStore()
        await handle_application_command(
            command_payload("website_watch", [{"name": "url", "value": "example.com"}]),
            store,
        )
        denied = await handle_application_command(
            command_payload(
                "website_contract_alerts",
                [
                    {"name": "url", "value": "example.com"},
                    {"name": "enabled", "value": True},
                ],
            ),
            store,
        )
        self.assertIn("Manage Channels", denied["data"]["content"])

        enabled = await handle_application_command(
            command_payload(
                "website_contract_alerts",
                [
                    {"name": "url", "value": "example.com"},
                    {"name": "enabled", "value": True},
                    {"name": "mention", "value": "here"},
                ],
                permissions=str(1 << 4),
            ),
            store,
        )
        self.assertIn("now on", enabled["data"]["content"])
        self.assertIn("@here", enabled["data"]["content"])
        stored = await store.get("123", "https://example.com")
        self.assertEqual(
            stored.data["contract_alerts"], {"enabled": True, "mention": "here"}
        )

        disabled = await handle_application_command(
            command_payload(
                "website_contract_alerts",
                [
                    {"name": "url", "value": "example.com"},
                    {"name": "enabled", "value": False},
                ],
                permissions=str(1 << 4),
            ),
            store,
        )
        self.assertIn("now off", disabled["data"]["content"])

    async def test_contract_alerts_require_an_existing_watch(self):
        store = FakeStore()
        response = await handle_application_command(
            command_payload(
                "website_contract_alerts",
                [
                    {"name": "url", "value": "example.com"},
                    {"name": "enabled", "value": True},
                ],
                permissions=str(1 << 4),
            ),
            store,
        )
        self.assertIn("not watching", response["data"]["content"])

    async def test_status_shows_which_watches_have_contract_alerts(self):
        store = FakeStore()
        await handle_application_command(
            command_payload("website_watch", [{"name": "url", "value": "example.com"}]),
            store,
        )
        await handle_application_command(
            command_payload(
                "website_contract_alerts",
                [
                    {"name": "url", "value": "example.com"},
                    {"name": "enabled", "value": True},
                ],
                permissions=str(1 << 4),
            ),
            store,
        )
        status = await handle_application_command(
            command_payload("website_watch_status"), store
        )
        self.assertIn("contract alerts on (@everyone", status["data"]["content"])


if __name__ == "__main__":
    unittest.main()
