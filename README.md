# Discord website monitor

An Azure Functions app that lets people start website monitors from any channel in any Discord server where the app is installed.

## Commands

- `/website_watch url [interval]` creates a watch in the current channel. Intervals are 1, 5, 15, 30, or 60 minutes.
- `/website_watch_status` shows every configured watch, its Discord channel, and its latest state regardless of where the command is run.
- `/website_unwatch url` removes a watch. The creator or a member with **Manage Channels** can remove it.
- `/website_unwatch_all` removes all watches in the channel and requires **Manage Channels**.
- `/website_contract_alerts url enabled [mention]` turns contract-address alerts on or off for one watch and requires **Manage Channels**.

The bot captures a baseline, then posts an embed whenever any observed value changes. Each change alert includes a `changes.json` attachment containing the complete before/after diff of every observed field:

- HTTP reachability, status, redirects, stable response headers, and a SHA-256 hash of the response body
- A, AAAA, CNAME, MX, NS, TXT, CAA, SOA, SRV, DS, DNSKEY, HTTPS, and SVCB records
- TLS validity, certificate identity/fingerprint/dates, negotiated protocol, and cipher

Volatile request headers such as `Date`, cache request IDs, and `Set-Cookie` are excluded to prevent alerts on every check. JavaScript is not rendered; the bot watches the HTTP response returned to its user agent. It hashes at most 5 MiB of the decompressed response by default, adjustable with `MAX_BODY_BYTES`.

If a volatile response header value is echoed into the response body (for example, a Vercel request ID on an error page), that value is replaced before hashing. Vercel `dpl_…` deployment IDs embedded in otherwise static HTML are also normalized, so an identical redeploy does not look like a content change. Per-response Content Security Policy nonces are normalized in both CSP headers and HTML while the rest of the security policy remains monitored. Cloudflare's own error and challenge interstitials (`526`, `521`, `1020`, and similar) regenerate a visible Ray ID and a UTC timestamp on every request. Both are normalized, but only on pages carrying Cloudflare's `Cloudflare Ray ID` marker, so an ordinary page's visible timestamp is still treated as content. Note that Cloudflare sends `cf-ray` as `<ray>-<datacenter>` while printing only `<ray>` in the page, so the bare prefix is substituted alongside the full header value. The underlying HTTP status of an interstitial is unaffected and still alerts, so a site going down or recovering is always reported. Opaque `ech` configuration in DNS `HTTPS` and `SVCB` records is ignored because providers rotate it independently of website behavior. Other CDN edge-record changes (`A`, `AAAA`, `HTTPS`, and `SVCB`) must return the same new value for three consecutive checks before generating an alert. This suppresses request noise and DNS load-balancing rotation while still reporting persistent routing changes.

An isolated DNS resolver failure is also ignored and the last observation for that record type is retained. A DNS degradation is reported only after the record type fails three consecutive checks; a later successful lookup reports recovery. The per-watch failure streak is persisted in Azure Storage and can be configured with `DNS_FAILURE_THRESHOLD`.

Pure `A`/`AAAA` address-pool changes are recorded silently because CDN and load-balancer addresses routinely rotate without changing the website. If an address change accompanies an HTTP, TLS, CNAME, or other DNS configuration change, it remains part of the reported diff. Direct availability, content, certificate, and stable DNS configuration changes still generate notifications.

## Contract address alerts

For crypto and NFT sites, a watch can additionally announce contract addresses that appear on the page. When a watch has this enabled and an address shows up that the watch has never seen, the bot posts a separate message that pings the channel and puts the address in a fenced code block for one-tap copying, alongside an embed linking any block explorer the page itself points the address at.

Two kinds of address are recognized:

- **EVM** — `0x` followed by 40 hex characters. A longer hash such as a transaction ID is rejected by the surrounding boundary check.
- **Solana** — base58 text that decodes to exactly 32 bytes, which is what makes a bare base58 run specific enough to alert on. EVM matches are removed before this scan because the tail of a hex address is itself valid base58 text.

Burn addresses, the zero address, the native-token sentinel, and ubiquitous Solana programs (System, SPL Token, Token-2022, Associated Token, Wrapped SOL, Metaplex) are ignored. Addresses are compared case-insensitively, so a site re-rendering an address with different EIP-55 checksum casing does not ping.

Alerts are strictly for addresses that are *new to that watch*. The first check after detection is switched on records everything already on the page as the baseline and stays silent, and the known-address set is persisted separately from the observation so an outage, a truncated body, or an address that momentarily disappears can never re-announce something already reported. Only the validated address text is placed in the message, so nothing from a monitored page can inject Discord markup, and only `@everyone`/`@here` are ever permitted as mentions — never a role or user ping.

`CONTRACT_ALERT_DEFAULT_HOSTS` is a comma-separated host list that has this on by default; it is empty unless you set it. Subdomains and a leading `www.` match. `/website_contract_alerts` sets an explicit per-watch value that overrides the default list in either direction, so any site can be configured later and a defaulted host can still be turned off. Use its `mention` option to pick `@everyone`, `@here`, or no ping at all. Turning alerts off clears the known-address set, so switching them back on rebaselines instead of announcing every address already on the page.

## Architecture

The public `/api/interactions` HTTP function validates Discord's Ed25519 signature before handling a command. Each channel-and-URL subscription is a separate private JSON blob, so commands and the timer can update different subscriptions concurrently. A one-minute timer checks every due subscription with bounded concurrency. It only advances the stored baseline after Discord accepts the notification, so a temporary Discord failure does not lose a change.

Every HTTP connection, including each redirect, is refused unless the address it is about to use is public, whether that address came from DNS or was written in the URL. TLS connections are pinned to a validated public address. This is required because accepting arbitrary URLs without those checks would turn the bot into an internal-network/metadata probe.

## 1. Create the Discord application

In the [Discord Developer Portal](https://discord.com/developers/applications):

1. Create an application and add a bot.
2. From **General Information**, copy the **Application ID** and **Public Key**.
3. From **Bot**, reset and copy the bot token.
4. In **Installation**, enable the `applications.commands` and `bot` scopes for Guild Install. Give the bot **View Channels**, **Send Messages**, **Embed Links**, and **Attach Files** permissions.

Do not commit the bot token or put it in tracked source files. `local.settings.json` is ignored and can hold it during local development.

## 2. Deploy to Azure

Install the Azure CLI, sign in with `az login`, and export the three Discord values:

```bash
export DISCORD_APPLICATION_ID='...'
export DISCORD_PUBLIC_KEY='...'
export DISCORD_BOT_TOKEN='...'
./deploy.sh
```

The script creates a Standard LRS storage account and a Python 3.11 Azure Functions Flex Consumption app, deploys the code, and registers the global commands. It prints the interaction endpoint, which looks like:

```text
https://website-monitor-xxxxxxxx.azurewebsites.net/api/interactions
```

Paste that URL into **General Information → Interactions Endpoint URL** in the Discord Developer Portal. Discord will send a signed `PING`, which the function answers automatically. Then install the app using the installation link from the portal.

The deploy script defaults to one always-ready HTTP instance because Discord requires a prompt interaction response. That reduces cold-start risk but has an Azure cost. Set `ALWAYS_READY_HTTP=0` before deploying if occasional cold-start command failures are acceptable.

For quick command testing in only one server, set `DISCORD_GUILD_ID` before running `deploy.sh`. Omit it to register global commands for every installed server.

Optional deployment variables are `AZURE_REGION`, `RESOURCE_GROUP`, `STORAGE_ACCOUNT`, `FUNCTION_APP`, `ALWAYS_READY_HTTP`, `PROBE_TIMEOUT_SECONDS`, `DNS_TIMEOUT_SECONDS`, `DNS_FAILURE_THRESHOLD`, `DNS_EDGE_CONFIRMATIONS`, `MAX_BODY_BYTES`, `MONITOR_CONCURRENCY`, `MAX_MONITORS_PER_RUN`, `MAX_WATCHES_PER_CHANNEL` (25 by default), and `CONTRACT_ALERT_DEFAULT_HOSTS`.

Because contract alerts ping everyone, the bot also needs the **Mention Everyone** permission in any channel where a watch has them enabled.

## Local development

Python 3.11 and Azurite are recommended.

```bash
python3.11 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp local.settings.example.json local.settings.json
func start
```

Run the unit tests with:

```bash
python -m unittest discover -s tests -v
```

Discord must reach a public HTTPS URL for local interaction testing, so use a tunnel and temporarily set that tunnel's `/api/interactions` URL in the developer portal.
