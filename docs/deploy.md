# Deploy

You need a Discord account, an Azure subscription, the [Azure CLI](https://learn.microsoft.com/cli/azure/install-azure-cli) and Python 3.

## 1. Create the Discord application

In the [Discord Developer Portal](https://discord.com/developers/applications):

1. Create an application.
2. From **General Information**, copy the application ID and the public key.
3. From **Bot**, reset and copy the bot token.
4. In **Installation**, add the `applications.commands` and `bot` scopes for Guild Install. Give the bot View Channels, Send Messages, Embed Links and Attach Files.

## 2. Deploy to Azure

```sh
cp -n .env.example .env
```

Fill in the three Discord values, then:

```sh
az login
./deploy.sh
```

The script creates a storage account and a Python 3.11 function app on the Flex Consumption plan, uploads the code and registers the commands. Run it again to deploy a new version.

At the end it prints a URL that ends in `/api/interactions`. Paste it into **General Information → Interactions Endpoint URL** in the Discord portal. Discord tests it right away. Then install the app in your server with the link from **Installation**.

By default one instance is always running for commands, because Discord gives up after three seconds and a cold start can take longer. This costs money. Set `ALWAYS_READY_HTTP=0` before the first deploy to do without it.

## Settings

Set these in `.env` or in your shell. If a value is in both, `.env` wins.

| Name | Default | |
| --- | --- | --- |
| `DISCORD_GUILD_ID` | | Register the commands in one server instead of all |
| `AZURE_REGION` | `westus2` | |
| `RESOURCE_GROUP` | `website-monitor-rg` | |
| `STORAGE_ACCOUNT`, `FUNCTION_APP` | | Names are made from your subscription ID if you leave these out |
| `ALWAYS_READY_HTTP` | `1` | Instances kept running for commands |
| `PROBE_TIMEOUT_SECONDS` | `8` | Time limit for the HTTP request, and for the TLS connection |
| `DNS_TIMEOUT_SECONDS` | `4` | Time limit for each DNS lookup |
| `DNS_FAILURE_THRESHOLD` | `3` | Failed lookups in a row before an alert |
| `DNS_EDGE_CONFIRMATIONS` | `3` | Equal answers in a row before an address change counts |
| `MAX_BODY_BYTES` | `5242880` | How much of a page is read |
| `MONITOR_CONCURRENCY` | `10` | Checks that run at the same time |
| `MAX_MONITORS_PER_RUN` | `200` | Checks in one run of the timer |
| `MAX_WATCHES_PER_CHANNEL` | `25` | |
| `CONTRACT_ALERT_DEFAULT_HOSTS` | | See [contract-alerts.md](contract-alerts.md) |

## Run it locally

You need the [Azure Functions Core Tools](https://learn.microsoft.com/azure/azure-functions/functions-run-local) and Node.js. Set up the virtual environment from the README first.

```sh
cp local.settings.example.json local.settings.json
```

Fill in the three Discord values, start the storage emulator in one terminal and the app in another:

```sh
npx azurite --silent --inMemoryPersistence
```

```sh
. .venv/bin/activate
func start
```

Discord can only reach a public HTTPS address, so to use commands you need a tunnel to port 7071. Use a separate Discord application for this. If you point your real one at the tunnel, the deployed bot stops getting commands.
