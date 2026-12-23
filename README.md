<div align="center">
  <img src="docs/logo.svg" width="96" alt="Logo: a page with one line highlighted">
  <h1>website-monitor</h1>
  <p>A Discord bot that watches websites and posts what changed.</p>
  <img src="docs/alert.png" width="600" alt="A message titled Website change detected. It lists 11 changes for shop.example, each with the old and new value: the page size and hash, three headers, a CNAME record, and the certificate's issuer, dates, serial number and fingerprint. A changes.json file is attached.">
  <p><sub>Preview drawn from a message the bot produced for a made-up site. It is not a Discord screenshot.</sub></p>
</div>

Give it a URL in a Discord channel and it checks the site every 1 to 60 minutes. When the page, its DNS records or its TLS certificate change, it posts the old and new values and attaches the full list as `changes.json`.

A lot of the code is there to avoid false alarms. Many sites send something different on every request, like a request ID, a script nonce or another CDN address, even when nothing has changed. The bot removes those values or waits for them to settle, so an alert is worth reading.

It runs on Azure Functions and keeps its data in Blob Storage, so there is no server to look after.

## Commands

| Command | What it does |
| --- | --- |
| `/website_watch url [interval]` | Watch a site in this channel, every 1, 5, 15, 30 or 60 minutes |
| `/website_watch_status` | List every watch and its latest state |
| `/website_unwatch url` | Stop a watch. For its creator or anyone with Manage Channels |
| `/website_unwatch_all` | Stop every watch in this channel. Needs Manage Channels |
| `/website_contract_alerts url enabled [mention]` | Optional, for crypto sites: [announce new contract addresses](docs/contract-alerts.md). Needs Manage Channels |

## Quick start

You can run one check without Discord or Azure. You need Python 3.12, or 3.11 if you change the first line below. Clone this repo, then from its folder:

```sh
python3.12 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
python -c "import asyncio, json, monitor; print(json.dumps(asyncio.run(monitor.observe('https://example.com')), indent=2))"
```

This prints everything the bot would compare for that site.

To run the bot you need a Discord application and an Azure subscription. Put the application's ID, public key and bot token in `.env`, then:

```sh
az login
./deploy.sh
```

The script creates the Azure resources, uploads the code and registers the commands. [docs/deploy.md](docs/deploy.md) has the full steps, the settings and how to run it locally.

## How it works

- **Commands** arrive at an HTTP function, which checks Discord's signature before it does anything else. Each watch is one JSON blob.
- **A timer** runs every minute and checks the watches that are due, ten at a time.
- **Each check** makes an HTTP request, looks up 13 types of DNS record and reads the certificate, then compares the result with the last one. [docs/checks.md](docs/checks.md) lists what is compared and what is ignored.
- **The stored result moves forward only after Discord accepts the message.** If Discord is down, the change is posted by the next check that still sees it.
- **Writes use the blob's ETag**, so a command and the timer can't overwrite each other.

## Private networks

People choose which URLs this server fetches, so it must not become a way into its own network. The address is checked at the moment a socket is created, for every connection and every redirect. Anything that is not a public address is refused, including the cloud metadata address and Azure's own platform address.

I first did this check in a DNS resolver, which was not enough. aiohttp skips the resolver when the URL already holds an address, so `http://127.0.0.1/` and `http://2130706433/` got through. [tests/test_network.py](tests/test_network.py) covers these.

## Limits

- Page content is compared by hash. An alert shows the old and new hash and size, not which words changed.
- JavaScript does not run, and only the first 5 MiB of a page is read.
- One failed request counts as an outage. There is no retry before the alert.
- Anyone who can use slash commands can add a watch, and `/website_watch_status` lists watches from every server the bot is in. Install it only where that is fine, or limit the commands in Discord's server settings.
- `https://example.com` and `https://example.com/` count as different watches.
- One run checks at most 200 watches. With more than that, those that have waited longest go first.

## Development

```sh
python -m unittest discover -s tests
```

The tests need no accounts and no internet access.

MIT license. Not affiliated with Discord or Microsoft.
