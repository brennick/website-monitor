from __future__ import annotations

import asyncio
import json
import os
import time
from datetime import datetime, timezone
from typing import Any, Protocol

import aiohttp
from nacl.exceptions import BadSignatureError
from nacl.signing import VerifyKey

from monitor import (
    CONTRACT_ALERT_MENTIONS,
    SCHEMA_VERSION,
    contract_alert_config,
    normalize_url,
    utc_now,
    was_healthy,
)
from storage import StoredSubscription


EPHEMERAL = 1 << 6
MANAGE_CHANNELS = 1 << 4
ADMINISTRATOR = 1 << 3

class StoreProtocol(Protocol):
    async def create(self, subscription: dict[str, Any]) -> bool: ...

    async def get(self, channel_id: str, url: str) -> StoredSubscription | None: ...

    async def list_channel(self, channel_id: str) -> list[StoredSubscription]: ...

    async def list_all(self) -> list[StoredSubscription]: ...

    async def delete(self, stored: StoredSubscription) -> bool: ...

    async def save(self, stored: StoredSubscription, data: dict[str, Any]) -> bool: ...


def verify_discord_signature(
    public_key: str,
    signature: str | None,
    timestamp: str | None,
    body: bytes,
) -> bool:
    if not signature or not timestamp:
        return False
    try:
        request_time = int(timestamp)
        if abs(int(time.time()) - request_time) > 300:
            return False
        VerifyKey(bytes.fromhex(public_key)).verify(
            timestamp.encode("utf-8") + body,
            bytes.fromhex(signature),
        )
        return True
    except (BadSignatureError, TypeError, ValueError):
        return False


def interaction_message(content: str, *, ephemeral: bool = False) -> dict[str, Any]:
    data: dict[str, Any] = {
        "content": content[:2000],
        "allowed_mentions": {"parse": []},
    }
    if ephemeral:
        data["flags"] = EPHEMERAL
    return {"type": 4, "data": data}


def _options(payload: dict[str, Any]) -> dict[str, Any]:
    return {
        option["name"]: option.get("value")
        for option in payload.get("data", {}).get("options", [])
    }


def _user_id(payload: dict[str, Any]) -> str:
    return str(payload.get("member", {}).get("user", {}).get("id") or payload["user"]["id"])


def _can_manage_channel(payload: dict[str, Any]) -> bool:
    try:
        permissions = int(payload.get("member", {}).get("permissions", "0"))
    except (TypeError, ValueError):
        return False
    return bool(permissions & (MANAGE_CHANNELS | ADMINISTRATOR))


def _relative_time(value: str | None) -> str:
    if not value:
        return "never"
    try:
        timestamp = int(datetime.fromisoformat(value).astimezone(timezone.utc).timestamp())
        return f"<t:{timestamp}:R>"
    except (TypeError, ValueError):
        return "unknown"


def _status_line(subscription: dict[str, Any]) -> str:
    observation = subscription.get("observation")
    if observation is None:
        state = "⏳ baseline pending"
    elif was_healthy(observation):
        status = observation.get("http", {}).get("status", "OK")
        state = f"✅ HTTP {status}"
    else:
        status = observation.get("http", {}).get("status", "unreachable")
        state = f"🔴 {status}"
    error = subscription.get("last_error")
    if error:
        state += f"; last worker error: {str(error)[:80]}"
    alerts = contract_alert_config(subscription)
    if alerts["enabled"]:
        mention = alerts["mention"]
        ping = f"@{mention}" if mention in {"everyone", "here"} else "no ping"
        seen = len(subscription.get("contract_addresses_seen") or [])
        state += f" — 🪙 contract alerts on ({ping}, {seen} known)"
    return (
        f"• {state} — every {subscription['interval_minutes']}m — "
        f"channel <#{subscription['channel_id']}> — "
        f"checked {_relative_time(subscription.get('last_checked_at'))}\n"
        f"  {subscription['url']}"
    )


async def handle_application_command(
    payload: dict[str, Any], store: StoreProtocol
) -> dict[str, Any]:
    command = payload.get("data", {}).get("name")
    channel_id = str(payload.get("channel_id", ""))
    if not channel_id.isdigit():
        return interaction_message("This command must be used in a Discord channel.")

    if command == "website_watch":
        options = _options(payload)
        try:
            url = normalize_url(str(options.get("url", "")))
        except ValueError as exc:
            return interaction_message(f"I couldn't use that URL: {exc}.")
        interval = int(options.get("interval", 1))
        if interval not in {1, 5, 15, 30, 60}:
            return interaction_message("That check interval is not supported.")
        if await store.get(channel_id, url) is not None:
            return interaction_message(
                f"This channel is already watching {url}. Use `/website_unwatch` first to change its interval."
            )
        channel_limit = max(1, int(os.environ.get("MAX_WATCHES_PER_CHANNEL", "25")))
        if len(await store.list_channel(channel_id)) >= channel_limit:
            return interaction_message(
                f"This channel has reached its limit of {channel_limit} website watches."
            )
        now = utc_now()
        subscription = {
            "schema_version": SCHEMA_VERSION,
            "channel_id": channel_id,
            "guild_id": str(payload.get("guild_id", "")),
            "url": url,
            "interval_minutes": interval,
            "created_by": _user_id(payload),
            "created_at": now,
            "last_checked_at": None,
            "last_changed_at": None,
            "last_error": None,
            "observation": None,
        }
        if not await store.create(subscription):
            return interaction_message(
                f"This channel is already watching {url}. Use `/website_unwatch` first to change its interval."
            )
        return interaction_message(
            f"Watching {url} every {interval} minute(s). I'll post the baseline and all detected changes in this channel."
        )

    if command == "website_watch_status":
        subscriptions = sorted(
            await store.list_all(),
            key=lambda item: (item.data["channel_id"], item.data["url"]),
        )
        if not subscriptions:
            return interaction_message("No websites are currently configured for monitoring.")
        lines = [_status_line(item.data) for item in subscriptions]
        content = f"**All configured website watches ({len(lines)}):**\n" + "\n".join(lines)
        if len(content) > 1950:
            content = content[:1900] + "\n… additional watches omitted"
        return interaction_message(content)

    if command == "website_unwatch":
        options = _options(payload)
        url_option = options.get("url")
        try:
            url = normalize_url(str(url_option))
        except ValueError as exc:
            return interaction_message(f"I couldn't use that URL: {exc}.")
        stored = await store.get(channel_id, url)
        if stored is None:
            return interaction_message(f"This channel is not watching {url}.")
        if stored.data.get("created_by") != _user_id(payload) and not _can_manage_channel(payload):
            return interaction_message(
                "Only the person who created this watch or someone with Manage Channels can remove it."
            )
        if not await store.delete(stored):
            return interaction_message("That watch changed at the same time; please try again.")
        return interaction_message(f"Stopped watching {url} in this channel.")

    if command == "website_unwatch_all":
        if not _can_manage_channel(payload):
            return interaction_message(
                "You need the Manage Channels permission to remove every watch in this channel."
            )
        subscriptions = await store.list_channel(channel_id)
        removed = 0
        for item in subscriptions:
            if await store.delete(item):
                removed += 1
        return interaction_message(f"Removed {removed} website watch(es) from this channel.")

    if command == "website_contract_alerts":
        # Enabling this pings the whole server, so it is gated like unwatch_all.
        if not _can_manage_channel(payload):
            return interaction_message(
                "You need the Manage Channels permission to change contract alert settings."
            )
        options = _options(payload)
        try:
            url = normalize_url(str(options.get("url", "")))
        except ValueError as exc:
            return interaction_message(f"I couldn't use that URL: {exc}.")
        stored = await store.get(channel_id, url)
        if stored is None:
            return interaction_message(
                f"This channel is not watching {url}. Use `/website_watch` first."
            )
        enabled = bool(options.get("enabled", True))
        mention = str(options.get("mention", "everyone")).lower()
        if mention not in CONTRACT_ALERT_MENTIONS:
            return interaction_message("That mention setting is not supported.")

        data = dict(stored.data)
        data["contract_alerts"] = {"enabled": enabled, "mention": mention}
        if not enabled:
            # Forget known addresses so re-enabling rebaselines instead of
            # announcing every address already on the page.
            data.pop("contract_addresses_seen", None)
        if not await store.save(stored, data):
            return interaction_message("That watch changed at the same time; please try again.")
        if not enabled:
            return interaction_message(f"Contract address alerts are now off for {url}.")
        ping = f"@{mention}" if mention in {"everyone", "here"} else "no ping"
        return interaction_message(
            f"Contract address alerts are now on for {url} ({ping}). "
            "Addresses already on the page become the baseline, so only new ones alert."
        )

    return interaction_message("Unknown command.")


async def send_channel_embed(
    channel_id: str,
    embed: dict[str, Any],
    change_report: bytes | None = None,
) -> None:
    await send_channel_message(channel_id, [embed], change_report=change_report)


async def send_channel_message(
    channel_id: str,
    embeds: list[dict[str, Any]],
    change_report: bytes | None = None,
    content: str | None = None,
    mention: str = "none",
    report_filename: str = "changes.json",
) -> None:
    token = os.environ["DISCORD_BOT_TOKEN"]
    url = f"https://discord.com/api/v10/channels/{channel_id}/messages"
    # Discord's "everyone" parse type covers both @everyone and @here. Role and user
    # mentions are never allowed, so page content can never trigger a targeted ping.
    parse = ["everyone"] if mention in {"everyone", "here"} else []
    payload: dict[str, Any] = {
        "embeds": embeds[:10],
        "allowed_mentions": {"parse": parse},
    }
    if content:
        payload["content"] = content[:2000]
    if change_report is not None:
        payload["attachments"] = [{"id": 0, "filename": report_filename}]
    timeout = aiohttp.ClientTimeout(total=10)
    async with aiohttp.ClientSession(timeout=timeout) as session:
        for attempt in range(2):
            request_kwargs: dict[str, Any]
            if change_report is None:
                request_kwargs = {"json": payload}
            else:
                form = aiohttp.FormData()
                form.add_field("payload_json", json.dumps(payload), content_type="application/json")
                form.add_field(
                    "files[0]",
                    change_report,
                    filename=report_filename,
                    content_type="application/json",
                )
                request_kwargs = {"data": form}
            async with session.post(
                url,
                headers={"Authorization": f"Bot {token}"},
                **request_kwargs,
            ) as response:
                if response.status in {200, 201}:
                    return
                body = (await response.text())[:300]
                if response.status == 429 and attempt == 0:
                    try:
                        retry_after = min(float(json.loads(body).get("retry_after", 1)), 3.0)
                    except (ValueError, TypeError, json.JSONDecodeError):
                        retry_after = 1.0
                    await asyncio.sleep(retry_after)
                    continue
                raise RuntimeError(f"Discord returned HTTP {response.status}: {body}")
