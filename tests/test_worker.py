"""The worker that runs every minute, with fakes for the website, Discord and storage."""

from __future__ import annotations

import asyncio
import copy
import logging
import os
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock, patch

from monitor import SCHEMA_VERSION
from service import _process_subscription, is_due, run_due_monitors
from storage import StoredSubscription


class FakeStore:
    def __init__(self, *subscriptions):
        self.items = {f"blob-{i}": data for i, data in enumerate(subscriptions)}

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_):
        pass

    async def list_all(self):
        return [
            StoredSubscription(name, copy.deepcopy(data), "etag")
            for name, data in self.items.items()
        ]

    async def save(self, stored, data):
        self.items[stored.blob_name] = copy.deepcopy(data)
        return True


def page(body="a", status=200, addresses=()):
    return {
        "http": {
            "reachable": True,
            "status": status,
            "body_sha256": body * 64,
            "contract_addresses": list(addresses),
        },
        "dns": {},
        "tls": {"valid": True},
    }


def watch(**fields):
    return {
        "schema_version": SCHEMA_VERSION,
        "channel_id": "123",
        "url": "https://shop.example/",
        "interval_minutes": 1,
        "last_checked_at": None,
        "observation": page(),
        "contract_alerts": {"enabled": True, "mention": "none"},
        "contract_alerts_active": True,
        "contract_addresses_seen": [],
        **fields,
    }


class WorkerTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        logging.disable(logging.CRITICAL)
        self.addCleanup(logging.disable, logging.NOTSET)

    async def check(self, store, observation, discord_error=None):
        """Run one check and return the messages that Discord accepted."""
        send = AsyncMock(side_effect=discord_error)
        with (
            patch("service.observe", AsyncMock(return_value=copy.deepcopy(observation))),
            patch("discord_bot.send_channel_message", send),
            patch("service.send_channel_message", send),
        ):
            for stored in await store.list_all():
                await _process_subscription(store, stored, asyncio.Semaphore(1))
        return [] if discord_error else [call.args[1][0]["title"] for call in send.await_args_list]

    async def test_first_check_posts_a_baseline_and_an_unchanged_page_posts_nothing(self):
        store = FakeStore(watch(observation=None))
        self.assertEqual(await self.check(store, page()), ["Website watch started"])
        self.assertEqual(await self.check(store, page()), [])

    async def test_change_is_posted_again_if_discord_was_down(self):
        store = FakeStore(watch())
        error = RuntimeError("Discord returned HTTP 503")
        await self.check(store, page("b"), discord_error=error)
        self.assertIn("503", store.items["blob-0"]["last_error"])
        self.assertEqual(await self.check(store, page("b")), ["Website change detected"])
        self.assertEqual(await self.check(store, page("b")), [])

    async def test_contract_alert_is_posted_again_if_discord_was_down(self):
        address = "0x" + "a" * 40
        store = FakeStore(watch(observation=page(addresses=[address])))
        found = page(addresses=[address])
        error = RuntimeError("Discord returned HTTP 503")
        await self.check(store, found, discord_error=error)
        self.assertEqual(await self.check(store, found), ["New contract address detected"])
        self.assertEqual(await self.check(store, found), [])

    async def test_watches_over_the_limit_get_their_turn(self):
        store = FakeStore(*(watch() for _ in range(5)))
        checked = []

        async def process(_, stored, __):
            checked.append(stored.blob_name)
            # Checked long enough ago to be due again on the next run.
            store.items[stored.blob_name]["last_checked_at"] = "2026-01-01T00:00:00+00:00"

        with (
            patch("service.SubscriptionStore", lambda *_: store),
            patch("service._process_subscription", process),
            patch.dict(
                os.environ,
                {"AzureWebJobsStorage": "unused", "MAX_MONITORS_PER_RUN": "2"},
            ),
        ):
            for _ in range(3):
                await run_due_monitors()
        self.assertEqual(set(checked), set(store.items))


class IntervalTests(unittest.TestCase):
    def test_one_minute_watch_is_checked_every_minute(self):
        # The timer fires on the minute and each check takes a few seconds.
        start = datetime(2026, 1, 1, 12, 0, 0, 20_000, tzinfo=timezone.utc)
        subscription = {"interval_minutes": 1, "last_checked_at": None}
        for minute in range(5):
            now = start + timedelta(minutes=minute)
            self.assertTrue(is_due(subscription, now), f"skipped minute {minute}")
            finished = now + timedelta(seconds=4)
            subscription["last_checked_at"] = finished.isoformat(timespec="seconds")


if __name__ == "__main__":
    unittest.main()
