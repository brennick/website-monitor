from __future__ import annotations

import asyncio
import copy
import logging
import os
from datetime import datetime, timedelta, timezone
from typing import Any

from discord_bot import send_channel_embed, send_channel_message
from monitor import (
    SCHEMA_VERSION,
    changes_embed,
    changes_report,
    collect_changes,
    contract_alert_config,
    contract_alert_content,
    contract_alert_embed,
    contract_alert_report,
    initial_embed,
    new_contract_addresses,
    observe,
    utc_now,
)
from storage import StoredSubscription, SubscriptionStore


DNS_EDGE_RECORD_TYPES = ("A", "AAAA", "HTTPS", "SVCB")
DNS_ROUTING_RECORD_TYPES = ("A", "AAAA")


def _is_dns_error(value: Any) -> bool:
    return isinstance(value, dict) and bool(value.get("error"))


def is_routing_only_change(
    changes: list[tuple[tuple[str, ...], Any, Any]],
) -> bool:
    """Return true when a diff contains only successful A/AAAA record-set churn."""
    return bool(changes) and all(
        path in {("dns", record) for record in DNS_ROUTING_RECORD_TYPES}
        and not _is_dns_error(before)
        and not _is_dns_error(after)
        for path, before, after in changes
    )


def _parse_time(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value).astimezone(timezone.utc)
    except (TypeError, ValueError):
        return None


def is_due(subscription: dict[str, Any], now: datetime | None = None) -> bool:
    checked = _parse_time(subscription.get("last_checked_at"))
    if checked is None:
        return True
    current = now or datetime.now(timezone.utc)
    interval = max(1, int(subscription.get("interval_minutes", 1)))
    # The timer fires at the start of each minute, but the time is saved when a check
    # ends. Without rounding down, a 1-minute watch would miss every other run.
    return checked.replace(second=0, microsecond=0) + timedelta(minutes=interval) <= current


def stabilize_dns_observation(
    subscription: dict[str, Any],
    current: dict[str, Any],
    confirmations: int,
) -> dict[str, Any]:
    """Delay alerts for rotating CDN address records until an exact value persists."""
    previous = subscription.get("observation") or {}
    previous_dns = previous.get("dns", {})
    current_dns = current.get("dns", {})
    gate_records = tuple(
        record
        for record in DNS_EDGE_RECORD_TYPES
        if not _is_dns_error(previous_dns.get(record))
        and not _is_dns_error(current_dns.get(record))
    )
    baseline = {record: previous_dns.get(record) for record in gate_records}
    candidate = {record: current_dns.get(record) for record in gate_records}

    if candidate == baseline:
        subscription.pop("pending_dns_edge", None)
        return current
    if confirmations <= 1:
        subscription.pop("pending_dns_edge", None)
        return current

    pending = subscription.get("pending_dns_edge")
    if isinstance(pending, dict) and pending.get("records") == candidate:
        count = int(pending.get("count", 0)) + 1
    else:
        count = 1
    subscription["pending_dns_edge"] = {
        "records": candidate,
        "count": count,
        "first_seen_at": (
            pending.get("first_seen_at")
            if isinstance(pending, dict) and pending.get("records") == candidate
            else utc_now()
        ),
    }

    if count >= confirmations:
        subscription.pop("pending_dns_edge", None)
        return current

    stabilized = copy.deepcopy(current)
    stabilized_dns = stabilized.setdefault("dns", {})
    for record in gate_records:
        if record in previous_dns:
            stabilized_dns[record] = copy.deepcopy(previous_dns[record])
        else:
            stabilized_dns.pop(record, None)
    return stabilized


def stabilize_dns_failures(
    subscription: dict[str, Any],
    current: dict[str, Any],
    threshold: int,
) -> dict[str, Any]:
    """Suppress isolated DNS lookup errors until a record type fails repeatedly."""
    previous = subscription.get("observation") or {}
    previous_dns = previous.get("dns", {})
    stabilized = copy.deepcopy(current)
    current_dns = stabilized.get("dns", {})
    raw_pending = subscription.get("pending_dns_failures")
    pending = copy.deepcopy(raw_pending) if isinstance(raw_pending, dict) else {}

    for record_type, value in current_dns.items():
        if _is_dns_error(value):
            prior = pending.get(record_type)
            prior_count = int(prior.get("count", 0)) if isinstance(prior, dict) else 0
            count = min(prior_count + 1, threshold)
            pending[record_type] = {
                "count": count,
                "first_seen_at": (
                    prior.get("first_seen_at")
                    if isinstance(prior, dict) and prior.get("first_seen_at")
                    else utc_now()
                ),
            }
            if count < threshold:
                previous_value = previous_dns.get(record_type, [])
                current_dns[record_type] = copy.deepcopy(
                    [] if _is_dns_error(previous_value) else previous_value
                )
            else:
                current_dns[record_type] = {
                    "error": f"lookup failed for {threshold} consecutive checks"
                }
        else:
            pending.pop(record_type, None)

    if pending:
        subscription["pending_dns_failures"] = pending
    else:
        subscription.pop("pending_dns_failures", None)
    return stabilized


def align_contract_baseline(
    previous: dict[str, Any], current: dict[str, Any]
) -> dict[str, Any]:
    """Carry the detected-address field across when detection is switched on or off,
    so the toggle itself is never reported as a website change."""
    previous_http = previous.get("http")
    current_http = current.get("http")
    if not isinstance(previous_http, dict) or not isinstance(current_http, dict):
        return previous
    aligned = copy.deepcopy(previous)
    if "contract_addresses" in current_http:
        aligned["http"]["contract_addresses"] = copy.deepcopy(
            current_http["contract_addresses"]
        )
    else:
        aligned["http"].pop("contract_addresses", None)
    return aligned


def resolve_contract_alert(
    subscription: dict[str, Any],
    observation: dict[str, Any],
    enabled: bool,
) -> list[str]:
    """Update the persisted address set and return the addresses worth announcing.

    Returns nothing on the check that first activates detection, so every address
    already on a page becomes its baseline rather than an immediate server-wide ping.
    The set is persisted separately from the observation so an outage, a truncated
    body, or a temporarily missing address can never re-announce a known address.
    """
    was_active = bool(subscription.get("contract_alerts_active"))
    if not enabled:
        subscription.pop("contract_alerts_active", None)
        subscription.pop("contract_addresses_seen", None)
        return []

    subscription["contract_alerts_active"] = True
    http = observation.get("http") or {}
    if not http.get("reachable"):
        return []

    detected = [str(address) for address in http.get("contract_addresses") or []]
    seen = subscription.get("contract_addresses_seen")
    fresh = new_contract_addresses(seen, detected)
    subscription["contract_addresses_seen"] = sorted(
        {str(address).lower() for address in (seen or [])}
        | {address.lower() for address in detected}
    )
    if not was_active or seen is None:
        return []
    return fresh


async def _process_subscription(
    store: SubscriptionStore,
    stored: StoredSubscription,
    semaphore: asyncio.Semaphore,
) -> None:
    async with semaphore:
        data = dict(stored.data)
        try:
            alerts = contract_alert_config(data)
            current = await observe(data["url"], alerts["enabled"])
            http_result = current.get("http")
            # Explorer links feed the alert message only; storing them would let
            # ordinary link churn create a diff.
            links = (
                http_result.pop("contract_address_links", {}) or {}
                if isinstance(http_result, dict)
                else {}
            )
            previous = data.get("observation")
            if previous is not None and bool(
                data.get("contract_alerts_active")
            ) != alerts["enabled"]:
                previous = align_contract_baseline(previous, current)
                data["observation"] = previous
            dns_failure_threshold = max(
                1, int(os.environ.get("DNS_FAILURE_THRESHOLD", "3"))
            )
            if data.get("schema_version") != SCHEMA_VERSION:
                current = stabilize_dns_failures(
                    data,
                    current,
                    dns_failure_threshold,
                )
                data["schema_version"] = SCHEMA_VERSION
                data["observation"] = current
                data.pop("pending_dns_edge", None)
                logging.info("Migrated monitor comparison baseline: %s", stored.blob_name)
            elif previous is None:
                current = stabilize_dns_failures(
                    data,
                    current,
                    dns_failure_threshold,
                )
                await send_channel_embed(
                    data["channel_id"],
                    initial_embed(data["url"], current, int(data["interval_minutes"])),
                )
                data["observation"] = current
            else:
                comparison = stabilize_dns_failures(
                    data,
                    current,
                    dns_failure_threshold,
                )
                comparison = stabilize_dns_observation(
                    data,
                    comparison,
                    max(1, int(os.environ.get("DNS_EDGE_CONFIRMATIONS", "3"))),
                )
                changes = collect_changes(previous, comparison)
                if changes:
                    if is_routing_only_change(changes):
                        data["observation"] = comparison
                        data["last_routing_changed_at"] = utc_now()
                        logging.info(
                            "Recorded routing-only DNS change without notifying: %s",
                            stored.blob_name,
                        )
                    else:
                        await send_channel_embed(
                            data["channel_id"],
                            changes_embed(data["url"], previous, comparison, changes),
                            changes_report(data["url"], changes),
                        )
                        data["observation"] = comparison
                        data["last_changed_at"] = utc_now()

            seen_before = data.get("contract_addresses_seen")
            announce = resolve_contract_alert(data, current, alerts["enabled"])
            if announce:
                # Mark the addresses as seen only after Discord accepts the alert.
                seen_after = data["contract_addresses_seen"]
                data["contract_addresses_seen"] = seen_before
                await send_channel_message(
                    data["channel_id"],
                    [contract_alert_embed(data["url"], announce, links)],
                    change_report=contract_alert_report(data["url"], announce, links),
                    content=contract_alert_content(
                        data["url"], announce, alerts["mention"]
                    ),
                    mention=alerts["mention"],
                    report_filename="contract_addresses.json",
                )
                data["contract_addresses_seen"] = seen_after
                data["last_contract_alert_at"] = utc_now()

            data["last_checked_at"] = utc_now()
            data["last_error"] = None
        except Exception as exc:
            data["last_checked_at"] = utc_now()
            data["last_error"] = f"{type(exc).__name__}: {str(exc)[:180]}"
            logging.exception("Website monitor failed for subscription %s", stored.blob_name)
        if not await store.save(stored, data):
            logging.info("Subscription changed concurrently; skipped stale update: %s", stored.blob_name)


async def run_due_monitors() -> None:
    connection_string = os.environ["AzureWebJobsStorage"]
    container_name = os.environ.get("STATE_CONTAINER", "website-monitor")
    concurrency = max(1, int(os.environ.get("MONITOR_CONCURRENCY", "10")))
    limit = max(1, int(os.environ.get("MAX_MONITORS_PER_RUN", "200")))
    async with SubscriptionStore(connection_string, container_name) as store:
        all_subscriptions = await store.list_all()
        # Oldest first, so no watch is left out for good when there are too many.
        due = sorted(
            (item for item in all_subscriptions if is_due(item.data)),
            key=lambda item: item.data.get("last_checked_at") or "",
        )[:limit]
        semaphore = asyncio.Semaphore(concurrency)
        await asyncio.gather(
            *(_process_subscription(store, item, semaphore) for item in due),
            return_exceptions=False,
        )
        logging.info("Processed %d due website monitor(s)", len(due))
