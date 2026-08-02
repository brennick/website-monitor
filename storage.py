from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any

from azure.core import MatchConditions
from azure.core.exceptions import (
    ResourceExistsError,
    ResourceModifiedError,
    ResourceNotFoundError,
)
from azure.storage.blob import ContentSettings
from azure.storage.blob.aio import BlobServiceClient

from monitor import normalize_url


@dataclass(frozen=True)
class StoredSubscription:
    blob_name: str
    data: dict[str, Any]
    etag: str


def url_key(url: str) -> str:
    return hashlib.sha256(normalize_url(url).encode("utf-8")).hexdigest()


def blob_name_for(channel_id: str, url: str) -> str:
    if not channel_id.isdigit():
        raise ValueError("Discord channel ID is not valid")
    return f"subscriptions/{channel_id}/{url_key(url)}.json"


class SubscriptionStore:
    def __init__(self, connection_string: str, container_name: str) -> None:
        self._service = BlobServiceClient.from_connection_string(connection_string)
        self._container = self._service.get_container_client(container_name)

    async def ensure_container(self) -> None:
        try:
            await self._container.create_container()
        except ResourceExistsError:
            pass

    async def close(self) -> None:
        await self._service.close()

    async def __aenter__(self) -> "SubscriptionStore":
        await self.ensure_container()
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.close()

    async def _load_blob(self, blob_name: str) -> StoredSubscription | None:
        blob = self._container.get_blob_client(blob_name)
        try:
            download = await blob.download_blob()
            payload = json.loads(await download.readall())
            return StoredSubscription(blob_name, payload, str(download.properties.etag))
        except ResourceNotFoundError:
            return None

    async def get(self, channel_id: str, url: str) -> StoredSubscription | None:
        return await self._load_blob(blob_name_for(channel_id, url))

    async def create(self, subscription: dict[str, Any]) -> bool:
        blob_name = blob_name_for(subscription["channel_id"], subscription["url"])
        blob = self._container.get_blob_client(blob_name)
        try:
            await blob.upload_blob(
                json.dumps(subscription, sort_keys=True, separators=(",", ":")),
                overwrite=False,
                content_settings=ContentSettings(content_type="application/json"),
            )
            return True
        except ResourceExistsError:
            return False

    async def save(self, stored: StoredSubscription, data: dict[str, Any]) -> bool:
        blob = self._container.get_blob_client(stored.blob_name)
        try:
            await blob.upload_blob(
                json.dumps(data, sort_keys=True, separators=(",", ":")),
                overwrite=True,
                etag=stored.etag,
                match_condition=MatchConditions.IfNotModified,
                content_settings=ContentSettings(content_type="application/json"),
            )
            return True
        except (ResourceModifiedError, ResourceNotFoundError):
            return False

    async def delete(self, stored: StoredSubscription) -> bool:
        blob = self._container.get_blob_client(stored.blob_name)
        try:
            await blob.delete_blob(
                etag=stored.etag,
                match_condition=MatchConditions.IfNotModified,
            )
            return True
        except (ResourceModifiedError, ResourceNotFoundError):
            return False

    async def list_channel(self, channel_id: str) -> list[StoredSubscription]:
        if not channel_id.isdigit():
            return []
        return await self._list_prefix(f"subscriptions/{channel_id}/")

    async def list_all(self) -> list[StoredSubscription]:
        return await self._list_prefix("subscriptions/")

    async def _list_prefix(self, prefix: str) -> list[StoredSubscription]:
        subscriptions: list[StoredSubscription] = []
        async for item in self._container.list_blobs(name_starts_with=prefix):
            stored = await self._load_blob(item.name)
            if stored is not None:
                subscriptions.append(stored)
        return subscriptions
