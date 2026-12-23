from __future__ import annotations

import asyncio
import errno
import hashlib
import ipaddress
import json
import os
import re
import socket
import ssl
from datetime import datetime, timezone
from typing import Any

import aiohttp
import dns.asyncresolver
import dns.resolver
from yarl import URL


SCHEMA_VERSION = 9
DNS_RECORD_TYPES = (
    "A",
    "AAAA",
    "CNAME",
    "MX",
    "NS",
    "TXT",
    "CAA",
    "SOA",
    "SRV",
    "DS",
    "DNSKEY",
    "HTTPS",
    "SVCB",
)
VOLATILE_HEADERS = {
    "age",
    "cf-cache-status",
    "cf-ray",
    "date",
    "expires",
    "fly-request-id",
    "nel",
    "request-id",
    "report-to",
    "server-timing",
    "set-cookie",
    "traceparent",
    "tracestate",
    "x-amz-cf-id",
    "x-azure-ref",
    "x-cache",
    "x-cache-hits",
    "x-envoy-upstream-service-time",
    "x-nf-request-id",
    "x-request-id",
    "x-runtime",
    "x-served-by",
    "x-timer",
    "x-vercel-id",
}
VOLATILE_DNS_SVCPARAM = re.compile(
    r'\s+ech=(?:"(?:\\.|[^"\\])*"|[^\s]+)',
    flags=re.IGNORECASE,
)
VOLATILE_BODY_PATTERNS = (
    (re.compile(rb"dpl_[A-Za-z0-9]+"), b"<volatile:vercel-deployment-id>"),
)
# Headers whose body copy omits a trailing suffix. Cloudflare sends cf-ray as
# "<ray>-<datacenter>" but prints only "<ray>" in its error pages, so the full
# header value never matches and the bare ray ID must be substituted too.
VOLATILE_HEADER_BODY_PREFIXES = {"cf-ray"}
# Cloudflare's own error and challenge pages regenerate a visible timestamp and ray
# ID on every request. These are scoped to those interstitials only - detected by
# Cloudflare's marker - so a site's real content timestamps are never suppressed.
CLOUDFLARE_ERROR_MARKER = b"Cloudflare Ray ID"
CLOUDFLARE_ERROR_PATTERNS = (
    (
        re.compile(rb"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} UTC"),
        b"<volatile:cf-timestamp>",
    ),
    (
        re.compile(rb"(Cloudflare Ray ID:.{0,120}?>)[0-9a-fA-F]{12,32}(<)", re.S),
        rb"\1<volatile:cf-ray>\2",
    ),
)
CSP_HEADERS = {
    "content-security-policy",
    "content-security-policy-report-only",
}
CSP_NONCE_PATTERN = re.compile(r"'nonce-([^']+)'", flags=re.IGNORECASE)

# Contract-address detection. Both patterns require a non-alphanumeric boundary so a
# longer hash is never mistaken for an address.
EVM_ADDRESS_PATTERN = re.compile(r"(?<![0-9A-Za-z])0x[a-fA-F0-9]{40}(?![0-9A-Za-z])")
BASE58_ADDRESS_PATTERN = re.compile(
    r"(?<![1-9A-HJ-NP-Za-km-z])[1-9A-HJ-NP-Za-km-z]{32,44}(?![1-9A-HJ-NP-Za-km-z])"
)
BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
BASE58_INDEX = {character: index for index, character in enumerate(BASE58_ALPHABET)}
# Placeholders, burn addresses, and ubiquitous programs that are never a token drop.
IGNORED_ADDRESSES = {
    address.lower()
    for address in (
        "0x" + "0" * 40,
        "0x" + "e" * 40,
        "0x000000000000000000000000000000000000dEaD",
        "11111111111111111111111111111111",
        "ComputeBudget111111111111111111111111111111",
        "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",
        "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb",
        "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL",
        "So11111111111111111111111111111111111111112",
        "metaqbxxUerdq28cj1RbAWkYQm3ybzjb6a8bt518x1s",
    )
}
EXPLORER_URL_PATTERN = re.compile(r"https?://[^\s\"'<>\\)]+")
MAX_ALERT_ADDRESSES = 10
CONTRACT_ALERT_MENTIONS = ("everyone", "here", "none")

# Every public IPv6 address is in this block. Loopback, link-local and multicast are
# outside it, and so are most prefixes that can wrap a private IPv4 address.
IPV6_GLOBAL_UNICAST = ipaddress.ip_network("2000::/3")
# Looks public, but inside Azure it is the host's own service endpoint.
AZURE_PLATFORM_ADDRESS = ipaddress.ip_address("168.63.129.16")


def default_contract_alert_hosts() -> set[str]:
    """Hosts with contract alerts on by default, from CONTRACT_ALERT_DEFAULT_HOSTS."""
    raw = os.environ.get("CONTRACT_ALERT_DEFAULT_HOSTS", "")
    return {
        entry.strip().lower().removeprefix("www.")
        for entry in raw.split(",")
        if entry.strip()
    }


def host_matches(host: str | None, configured: set[str]) -> bool:
    if not host:
        return False
    candidate = host.lower().removeprefix("www.")
    return any(
        candidate == entry or candidate.endswith(f".{entry}") for entry in configured
    )


def contract_alert_config(subscription: dict[str, Any]) -> dict[str, Any]:
    """Resolve contract-alert settings: an explicit per-watch setting wins over the
    host default list, so a watch can always be turned off again."""
    explicit = subscription.get("contract_alerts")
    if isinstance(explicit, dict) and "enabled" in explicit:
        mention = str(explicit.get("mention", "everyone")).lower()
        return {
            "enabled": bool(explicit["enabled"]),
            "mention": mention if mention in CONTRACT_ALERT_MENTIONS else "everyone",
            "source": "configured",
        }
    try:
        host = URL(str(subscription.get("url", ""))).host
    except (TypeError, ValueError):
        host = None
    enabled = host_matches(host, default_contract_alert_hosts())
    return {
        "enabled": enabled,
        "mention": "everyone",
        "source": "default" if enabled else "off",
    }


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def normalize_url(raw_url: str) -> str:
    value = raw_url.strip()
    if not value:
        raise ValueError("URL cannot be empty")
    if "://" not in value:
        value = f"https://{value}"
    if len(value) > 1900 or any(character.isspace() for character in value):
        raise ValueError("URL is too long or contains whitespace")

    try:
        url = URL(value)
        port = url.port
    except (TypeError, ValueError) as exc:
        raise ValueError("URL is not valid") from exc

    if url.scheme not in {"http", "https"} or not url.host:
        raise ValueError("URL must use http:// or https://")
    if url.user is not None or url.password is not None:
        raise ValueError("URLs containing usernames or passwords are not supported")
    if port is not None and not 1 <= port <= 65535:
        raise ValueError("URL port is not valid")

    url = url.with_fragment(None)
    if not url.path:
        url = url.with_path("/")
    if (url.scheme == "https" and port == 443) or (url.scheme == "http" and port == 80):
        url = url.with_port(None)
    return str(url)


def is_public_address(value: str) -> bool:
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False
    if address.version == 6:
        if address.ipv4_mapped is not None:
            address = address.ipv4_mapped
        elif address not in IPV6_GLOBAL_UNICAST or address.sixtofour is not None:
            return False
    return (
        address.is_global
        and not address.is_multicast
        and address != AZURE_PLATFORM_ADDRESS
    )


def public_socket(addr_info: tuple[Any, ...]) -> socket.socket:
    """Create a socket for aiohttp, but only if it will connect to a public address.

    aiohttp calls this for every connection it opens, with the address it is about to
    use. A custom resolver cannot do this job because aiohttp skips the resolver when
    the URL already holds an address, as in http://127.0.0.1/ or http://2130706433/.
    """
    family, kind, protocol, _, address = addr_info
    if not is_public_address(address[0]):
        raise PermissionError(errno.EACCES, "target is not a public network address")
    return socket.socket(family, kind, protocol)


async def resolve_public_addresses(hostname: str, port: int) -> list[str]:
    loop = asyncio.get_running_loop()
    results = await loop.getaddrinfo(
        hostname,
        port,
        family=socket.AF_UNSPEC,
        type=socket.SOCK_STREAM,
    )
    addresses = sorted({result[4][0] for result in results})
    if not addresses:
        raise OSError("hostname did not resolve")
    if not all(is_public_address(address) for address in addresses):
        raise PermissionError("target resolves to a non-public network address")
    return addresses


def normalized_headers(headers: aiohttp.typedefs.LooseHeaders) -> dict[str, str]:
    result: dict[str, str] = {}
    for name in headers.keys():
        key = str(name).lower()
        if key in VOLATILE_HEADERS or key in result:
            continue
        values = []
        for value in headers.getall(name):
            normalized = " ".join(str(value).split())
            if key in CSP_HEADERS:
                normalized = CSP_NONCE_PATTERN.sub("'nonce-<volatile>'", normalized)
            values.append(normalized)
        result[key] = " | ".join(sorted(values))
    return dict(sorted(result.items()))


def normalized_body_sha256(body: bytes, headers: aiohttp.typedefs.LooseHeaders) -> str:
    """Hash a body after removing request-specific header values echoed into it."""
    normalized = body
    replacements: list[tuple[bytes, bytes]] = []
    for name in headers.keys():
        key = str(name).lower()
        if key in VOLATILE_HEADERS:
            marker = f"<volatile:{key}>".encode("utf-8")
            for value in headers.getall(name):
                text = str(value)
                candidates = [text]
                if key in VOLATILE_HEADER_BODY_PREFIXES and "-" in text:
                    candidates.append(text.rsplit("-", 1)[0])
                for candidate in candidates:
                    encoded = candidate.encode("utf-8")
                    if len(encoded) >= 6:
                        replacements.append((encoded, marker))
        if key in CSP_HEADERS:
            for value in headers.getall(name):
                for nonce in CSP_NONCE_PATTERN.findall(str(value)):
                    encoded = nonce.encode("utf-8")
                    if encoded:
                        replacements.append((encoded, b"<volatile:csp-nonce>"))
    for value, marker in sorted(replacements, key=lambda item: len(item[0]), reverse=True):
        normalized = normalized.replace(value, marker)
    for pattern, marker in VOLATILE_BODY_PATTERNS:
        normalized = pattern.sub(marker, normalized)
    if CLOUDFLARE_ERROR_MARKER in normalized:
        for pattern, marker in CLOUDFLARE_ERROR_PATTERNS:
            normalized = pattern.sub(marker, normalized)
    return hashlib.sha256(normalized).hexdigest()


def normalized_dns_record(record_type: str, value: str) -> str:
    """Remove opaque, routinely rotated values from HTTPS/SVCB records."""
    if record_type in {"HTTPS", "SVCB"}:
        return VOLATILE_DNS_SVCPARAM.sub("", value)
    return value


def base58_decode(value: str) -> bytes | None:
    """Decode base58 text, returning None when it contains a non-alphabet character."""
    number = 0
    for character in value:
        index = BASE58_INDEX.get(character)
        if index is None:
            return None
        number = number * 58 + index
    decoded = number.to_bytes((number.bit_length() + 7) // 8, "big")
    return b"\x00" * (len(value) - len(value.lstrip("1"))) + decoded


def extract_contract_addresses(text: str) -> list[str]:
    """Find EVM and Solana contract addresses in page text.

    EVM addresses are matched by their fixed 0x + 40 hex shape. Solana candidates must
    additionally decode to exactly 32 bytes, which is what makes a bare base58 run
    specific enough to alert on. EVM matches are removed before the base58 scan because
    the tail of a hex address is itself valid base58 text.
    """
    found: dict[str, str] = {}
    for match in EVM_ADDRESS_PATTERN.finditer(text):
        found.setdefault(match.group(0).lower(), match.group(0))
    remaining = EVM_ADDRESS_PATTERN.sub(" ", text)
    for match in BASE58_ADDRESS_PATTERN.finditer(remaining):
        candidate = match.group(0)
        decoded = base58_decode(candidate)
        if decoded is not None and len(decoded) == 32:
            found.setdefault(candidate.lower(), candidate)
    return [found[key] for key in sorted(found) if key not in IGNORED_ADDRESSES]


def contract_address_links(text: str, addresses: list[str]) -> dict[str, str]:
    """Map each address to a block-explorer URL the page itself links it to, if any."""
    links: dict[str, str] = {}
    wanted = {address.lower(): address for address in addresses}
    if not wanted:
        return links
    for match in EXPLORER_URL_PATTERN.finditer(text):
        url = match.group(0)
        lowered = url.lower()
        for key, address in wanted.items():
            if key in lowered and address not in links and len(url) <= 300:
                links[address] = url
    return links


def new_contract_addresses(seen: list[str] | None, detected: list[str]) -> list[str]:
    """Return detected addresses absent from the persisted set, compared case-insensitively."""
    known = {str(address).lower() for address in (seen or [])}
    return [address for address in detected if address.lower() not in known]


async def check_http(url: str, detect_contracts: bool = False) -> dict[str, Any]:
    timeout_seconds = float(os.environ.get("PROBE_TIMEOUT_SECONDS", "8"))
    max_body_bytes = int(os.environ.get("MAX_BODY_BYTES", str(5 * 1024 * 1024)))
    max_redirects = int(os.environ.get("MAX_REDIRECTS", "5"))
    timeout = aiohttp.ClientTimeout(total=timeout_seconds)
    connector = aiohttp.TCPConnector(socket_factory=public_socket, use_dns_cache=False)
    headers = {
        "Accept": "*/*",
        "Accept-Encoding": "gzip, deflate",
        "User-Agent": "WebsiteMonitorBot/1.0",
    }

    try:
        current_url = normalize_url(url)
        redirects: list[dict[str, Any]] = []
        async with aiohttp.ClientSession(
            timeout=timeout, headers=headers, connector=connector
        ) as session:
            for redirect_number in range(max_redirects + 1):
                async with session.get(current_url, allow_redirects=False) as response:
                    if response.status in {301, 302, 303, 307, 308} and response.headers.get(
                        "Location"
                    ):
                        if redirect_number == max_redirects:
                            raise RuntimeError("too many redirects")
                        next_url = normalize_url(
                            str(URL(current_url).join(URL(response.headers["Location"])))
                        )
                        redirects.append(
                            {
                                "status": response.status,
                                "url": current_url,
                                "location": next_url,
                            }
                        )
                        current_url = next_url
                        continue

                    body = bytearray()
                    sampled_bytes = 0
                    truncated = False
                    async for chunk in response.content.iter_chunked(64 * 1024):
                        remaining = max_body_bytes - sampled_bytes
                        if remaining <= 0:
                            truncated = True
                            break
                        sampled = chunk[:remaining]
                        body.extend(sampled)
                        sampled_bytes += len(sampled)
                        if len(sampled) < len(chunk):
                            truncated = True
                            break

                    result = {
                        "reachable": True,
                        "status": response.status,
                        "final_url": current_url,
                        "redirects": redirects,
                        "body_sha256": normalized_body_sha256(bytes(body), response.headers),
                        "body_bytes_sampled": sampled_bytes,
                        "body_truncated": truncated,
                        "headers": normalized_headers(response.headers),
                    }
                    if detect_contracts:
                        text = bytes(body).decode("utf-8", "ignore")
                        addresses = extract_contract_addresses(text)
                        result["contract_addresses"] = addresses
                        # Consumed for the alert message only; the caller strips this
                        # before storing so explorer-link churn cannot create a diff.
                        result["contract_address_links"] = contract_address_links(
                            text, addresses
                        )
                    return result
        raise RuntimeError("HTTP request did not produce a response")
    except Exception as exc:
        return {
            "reachable": False,
            "error": type(exc).__name__,
            "detail": str(exc)[:160],
        }


async def resolve_record(
    resolver: dns.asyncresolver.Resolver, hostname: str, record_type: str
) -> tuple[str, list[str] | dict[str, str]]:
    try:
        answer = await resolver.resolve(
            hostname,
            record_type,
            lifetime=float(os.environ.get("DNS_TIMEOUT_SECONDS", "4")),
            raise_on_no_answer=False,
            search=False,
        )
        records = (
            []
            if answer.rrset is None
            else sorted(
                {
                    normalized_dns_record(record_type, rdata.to_text())
                    for rdata in answer
                }
            )
        )
        return record_type, records
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
        return record_type, []
    except Exception as exc:
        return record_type, {"error": type(exc).__name__}


async def check_dns(hostname: str) -> dict[str, Any]:
    resolver = dns.asyncresolver.Resolver(configure=True)
    timeout_seconds = float(os.environ.get("DNS_TIMEOUT_SECONDS", "4"))
    resolver.timeout = timeout_seconds
    resolver.lifetime = timeout_seconds
    results = await asyncio.gather(
        *(resolve_record(resolver, hostname, record_type) for record_type in DNS_RECORD_TYPES)
    )
    return {record_type: value for record_type, value in results}


def certificate_details(ssl_object: ssl.SSLObject | None) -> dict[str, Any]:
    if ssl_object is None:
        raise RuntimeError("TLS connection did not expose a certificate")
    certificate = ssl_object.getpeercert()
    certificate_binary = ssl_object.getpeercert(binary_form=True)
    issuer = {key: value for group in certificate.get("issuer", ()) for key, value in group}
    subject = {key: value for group in certificate.get("subject", ()) for key, value in group}
    cipher = ssl_object.cipher()
    return {
        "sha256_fingerprint": hashlib.sha256(certificate_binary).hexdigest(),
        "subject": subject,
        "issuer": issuer,
        "serial_number": certificate.get("serialNumber"),
        "not_before": certificate.get("notBefore"),
        "not_after": certificate.get("notAfter"),
        "version": ssl_object.version(),
        "cipher": cipher[0] if cipher else None,
    }


async def check_tls(hostname: str, port: int = 443) -> dict[str, Any]:
    context = ssl.create_default_context()
    writer: asyncio.StreamWriter | None = None
    try:
        addresses = await resolve_public_addresses(hostname, port)
        async with asyncio.timeout(float(os.environ.get("PROBE_TIMEOUT_SECONDS", "8"))):
            for index, address in enumerate(addresses):
                try:
                    _, writer = await asyncio.open_connection(
                        address, port, ssl=context, server_hostname=hostname
                    )
                    break
                except ssl.SSLError:
                    raise
                except OSError:
                    # Often an IPv6 address on a host that only has IPv4.
                    if index == len(addresses) - 1:
                        raise
        return {"valid": True, **certificate_details(writer.get_extra_info("ssl_object"))}
    except Exception as exc:
        return {"valid": False, "error": type(exc).__name__, "detail": str(exc)[:160]}
    finally:
        if writer is not None:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass


async def observe(url: str, detect_contracts: bool = False) -> dict[str, Any]:
    normalized = normalize_url(url)
    parsed = URL(normalized)
    hostname = parsed.host
    if hostname is None:
        raise ValueError("URL has no hostname")

    tasks: dict[str, asyncio.Task[dict[str, Any]]] = {
        "http": asyncio.create_task(check_http(normalized, detect_contracts)),
        "dns": asyncio.create_task(check_dns(hostname)),
    }
    if parsed.scheme == "https":
        tasks["tls"] = asyncio.create_task(check_tls(hostname, parsed.port or 443))
    values = await asyncio.gather(*tasks.values())
    return dict(zip(tasks.keys(), values, strict=True))


def collect_changes(
    before: Any, after: Any, path: tuple[str, ...] = ()
) -> list[tuple[tuple[str, ...], Any, Any]]:
    if isinstance(before, dict) and isinstance(after, dict):
        changes: list[tuple[tuple[str, ...], Any, Any]] = []
        for key in sorted(set(before) | set(after)):
            if key not in before:
                changes.append((path + (key,), None, after[key]))
            elif key not in after:
                changes.append((path + (key,), before[key], None))
            else:
                changes.extend(collect_changes(before[key], after[key], path + (key,)))
        return changes
    if before != after:
        return [(path, before, after)]
    return []


def was_healthy(observation: dict[str, Any]) -> bool:
    http = observation.get("http", {})
    tls = observation.get("tls", {"valid": True})
    return bool(
        http.get("reachable")
        and int(http.get("status", 599)) < 400
        and tls.get("valid", False)
    )


def _short(value: Any, limit: int = 260) -> str:
    if isinstance(value, str) and len(value) == 64:
        rendered = value[:12] + "…"
    else:
        rendered = json.dumps(value, sort_keys=True, ensure_ascii=False)
    rendered = rendered.replace("`", "ˋ")
    return rendered if len(rendered) <= limit else rendered[: limit - 1] + "…"


def _change_fields(
    changes: list[tuple[tuple[str, ...], Any, Any]],
) -> list[dict[str, Any]]:
    grouped: dict[str, list[str]] = {}
    for path, before, after in changes:
        section = path[0].upper() if path else "MONITOR"
        label = ".".join(path[1:]) if len(path) > 1 else section.lower()
        grouped.setdefault(section, []).append(
            f"• **{label}**: `{_short(before)}` → `{_short(after)}`"
        )

    fields: list[dict[str, Any]] = []
    for section in ("HTTP", "DNS", "TLS", "MONITOR"):
        lines = grouped.get(section)
        if not lines:
            continue
        value = "\n".join(lines)
        if len(value) > 1024:
            value = value[:980] + "\n… additional changes omitted"
        fields.append({"name": section, "value": value, "inline": False})
    return fields[:25]


def initial_embed(url: str, observation: dict[str, Any], interval_minutes: int) -> dict[str, Any]:
    http = observation.get("http", {})
    return {
        "title": "Website watch started",
        "url": url,
        "description": f"Baseline captured for {url}",
        "color": 0x2ECC71 if was_healthy(observation) else 0xE74C3C,
        "fields": [
            {
                "name": "Current response",
                "value": f"HTTP `{http.get('status', 'unreachable')}`",
                "inline": True,
            },
            {
                "name": "Check interval",
                "value": f"Every {interval_minutes} minute(s)",
                "inline": True,
            },
            {
                "name": "Watching",
                "value": "Body bytes, stable headers, redirects, DNS records, and TLS certificate",
                "inline": False,
            },
        ],
        "timestamp": utc_now(),
        "footer": {"text": "Website Monitor • Azure Functions"},
    }


def changes_embed(
    url: str,
    before: dict[str, Any],
    after: dict[str, Any],
    changes: list[tuple[tuple[str, ...], Any, Any]],
) -> dict[str, Any]:
    before_healthy = was_healthy(before)
    after_healthy = was_healthy(after)
    dns_only = bool(changes) and all(path and path[0] == "dns" for path, _, _ in changes)
    dns_failures = any(
        isinstance(after_value, dict) and after_value.get("error")
        for path, _, after_value in changes
        if path and path[0] == "dns"
    )
    dns_recoveries = any(
        isinstance(before_value, dict) and before_value.get("error")
        for path, before_value, _ in changes
        if path and path[0] == "dns"
    )
    if dns_only and dns_failures:
        title, color = "DNS monitoring degraded", 0xE67E22
    elif dns_only and dns_recoveries:
        title, color = "DNS monitoring recovered", 0x2ECC71
    elif dns_only:
        title, color = "DNS records changed", 0xF39C12
    elif before_healthy and not after_healthy:
        title, color = "Website availability alert", 0xE74C3C
    elif not before_healthy and after_healthy:
        title, color = "Website recovered", 0x2ECC71
    else:
        title, color = "Website change detected", 0xF39C12
    return {
        "title": title,
        "url": url,
        "description": (
            f"Detected {len(changes)} change(s) for {url}. "
            "The complete observed diff is attached."
        ),
        "color": color,
        "fields": _change_fields(changes),
        "timestamp": utc_now(),
        "footer": {"text": "Website Monitor • Azure Functions"},
    }


def contract_alert_content(url: str, addresses: list[str], mention: str) -> str:
    """Build the pinging message body, with the addresses in a copy-friendly block.

    Addresses are matched against a strict hex/base58 charset, so nothing from the
    monitored page can inject Discord markup or a mention into this text.
    """
    host = URL(url).host or url
    shown = addresses[:MAX_ALERT_ADDRESSES]
    prefix = {"everyone": "@everyone ", "here": "@here "}.get(mention, "")
    label = "contract address" if len(addresses) == 1 else "contract addresses"
    lines = [
        f"{prefix}🚨 **{len(addresses)} new {label} detected on {host}**",
        "```",
        *shown,
        "```",
    ]
    if len(addresses) > len(shown):
        lines.append(f"… and {len(addresses) - len(shown)} more, listed in the attached report.")
    return "\n".join(lines)[:2000]


def contract_alert_embed(
    url: str, addresses: list[str], links: dict[str, str] | None = None
) -> dict[str, Any]:
    explorer_links = links or {}
    fields = []
    for address in addresses[:MAX_ALERT_ADDRESSES]:
        explorer = explorer_links.get(address)
        value = f"`{address}`"
        if explorer:
            value += f"\n[View on explorer]({explorer})"
        fields.append({"name": "Contract address", "value": value, "inline": False})
    return {
        "title": "New contract address detected",
        "url": url,
        "description": (
            f"{len(addresses)} address(es) appeared on {url} that this watch has not "
            "seen before. Verify before interacting with any contract."
        ),
        "color": 0xF1C40F,
        "fields": fields[:25],
        "timestamp": utc_now(),
        "footer": {"text": "Website Monitor • contract alert"},
    }


def contract_alert_report(url: str, addresses: list[str], links: dict[str, str] | None) -> bytes:
    report = {
        "url": url,
        "detected_at": utc_now(),
        "new_address_count": len(addresses),
        "addresses": [
            {"address": address, "explorer_url": (links or {}).get(address)}
            for address in addresses
        ],
    }
    return json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True).encode("utf-8")


def changes_report(
    url: str,
    changes: list[tuple[tuple[str, ...], Any, Any]],
) -> bytes:
    report = {
        "url": url,
        "detected_at": utc_now(),
        "change_count": len(changes),
        "changes": [
            {"path": ".".join(path), "before": before, "after": after}
            for path, before, after in changes
        ],
    }
    return json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True).encode("utf-8")
