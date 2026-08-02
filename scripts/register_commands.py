#!/usr/bin/env python3
from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path


sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from command_manifest import COMMANDS  # noqa: E402


def main() -> None:
    application_id = os.environ.get("DISCORD_APPLICATION_ID")
    bot_token = os.environ.get("DISCORD_BOT_TOKEN")
    if not application_id or not bot_token:
        raise SystemExit("Set DISCORD_APPLICATION_ID and DISCORD_BOT_TOKEN first.")
    guild_id = os.environ.get("DISCORD_GUILD_ID")
    if guild_id:
        endpoint = (
            f"https://discord.com/api/v10/applications/{application_id}"
            f"/guilds/{guild_id}/commands"
        )
        scope = f"test guild {guild_id}"
    else:
        endpoint = f"https://discord.com/api/v10/applications/{application_id}/commands"
        scope = "all installed servers"

    request = urllib.request.Request(
        endpoint,
        data=json.dumps(COMMANDS).encode("utf-8"),
        headers={
            "Authorization": f"Bot {bot_token}",
            "Content-Type": "application/json",
            "User-Agent": "WebsiteMonitorBot/1.0",
        },
        method="PUT",
    )
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            registered = json.load(response)
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")[:500]
        raise SystemExit(f"Discord command registration failed ({exc.code}): {detail}") from exc

    names = ", ".join(command["name"] for command in registered)
    print(f"Registered {names} for {scope}.")


if __name__ == "__main__":
    main()
