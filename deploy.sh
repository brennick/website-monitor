#!/usr/bin/env bash
set -euo pipefail

# Settings can be exported in the shell or kept in .env, which git ignores.
if [[ -f .env ]]; then
  set -a
  # shellcheck source=/dev/null
  source ./.env
  set +a
fi

: "${DISCORD_APPLICATION_ID:?Set DISCORD_APPLICATION_ID from the Discord developer portal}"
: "${DISCORD_PUBLIC_KEY:?Set DISCORD_PUBLIC_KEY from the Discord developer portal}"
: "${DISCORD_BOT_TOKEN:?Set DISCORD_BOT_TOKEN from the Discord developer portal}"

AZURE_REGION="${AZURE_REGION:-westus2}"
RESOURCE_GROUP="${RESOURCE_GROUP:-website-monitor-rg}"
ALWAYS_READY_HTTP="${ALWAYS_READY_HTTP:-1}"
SUBSCRIPTION_ID="$(az account show --query id --output tsv)"
SUFFIX="$(printf '%s' "${SUBSCRIPTION_ID}:${RESOURCE_GROUP}" | shasum -a 256 | cut -c1-8)"
STORAGE_ACCOUNT="${STORAGE_ACCOUNT:-webmon${SUFFIX}}"
FUNCTION_APP="${FUNCTION_APP:-website-monitor-${SUFFIX}}"
PACKAGE_DIR="$(mktemp -d "${TMPDIR:-/tmp}/website-monitor.XXXXXX")"
PACKAGE="${PACKAGE_DIR}/function.zip"

cleanup() {
  rm -f "${PACKAGE}"
  rmdir "${PACKAGE_DIR}" 2>/dev/null || true
}
trap cleanup EXIT

az group create \
  --name "${RESOURCE_GROUP}" \
  --location "${AZURE_REGION}" \
  --output none

if ! az storage account show --resource-group "${RESOURCE_GROUP}" --name "${STORAGE_ACCOUNT}" --output none 2>/dev/null; then
  az storage account create \
    --resource-group "${RESOURCE_GROUP}" \
    --name "${STORAGE_ACCOUNT}" \
    --location "${AZURE_REGION}" \
    --sku Standard_LRS \
    --kind StorageV2 \
    --min-tls-version TLS1_2 \
    --allow-blob-public-access false \
    --output none
fi

az storage container create \
  --account-name "${STORAGE_ACCOUNT}" \
  --name website-monitor \
  --auth-mode key \
  --output none

if ! az functionapp show --resource-group "${RESOURCE_GROUP}" --name "${FUNCTION_APP}" --output none 2>/dev/null; then
  create_args=(
    --resource-group "${RESOURCE_GROUP}"
    --name "${FUNCTION_APP}"
    --storage-account "${STORAGE_ACCOUNT}"
    --flexconsumption-location "${AZURE_REGION}"
    --runtime python
    --runtime-version 3.11
    --functions-version 4
    --instance-memory 2048
    --https-only true
  )
  if [[ "${ALWAYS_READY_HTTP}" -gt 0 ]]; then
    create_args+=(--always-ready-instances "http=${ALWAYS_READY_HTTP}")
  fi
  az functionapp create "${create_args[@]}" --output none
fi

# Flex Consumption uses the deployment request's remoteBuild parameter and rejects
# the two legacy Kudu/Oryx app settings. Delete them as well as omitting them so a
# retry can repair an app left behind by an older version of this script.
az functionapp config appsettings delete \
  --resource-group "${RESOURCE_GROUP}" \
  --name "${FUNCTION_APP}" \
  --setting-names SCM_DO_BUILD_DURING_DEPLOYMENT ENABLE_ORYX_BUILD \
  --output none

az functionapp config appsettings set \
  --resource-group "${RESOURCE_GROUP}" \
  --name "${FUNCTION_APP}" \
  --settings \
    "DISCORD_APPLICATION_ID=${DISCORD_APPLICATION_ID}" \
    "DISCORD_PUBLIC_KEY=${DISCORD_PUBLIC_KEY}" \
    "DISCORD_BOT_TOKEN=${DISCORD_BOT_TOKEN}" \
    "MONITOR_SCHEDULE=0 * * * * *" \
    "STATE_CONTAINER=website-monitor" \
    "PROBE_TIMEOUT_SECONDS=${PROBE_TIMEOUT_SECONDS:-8}" \
    "DNS_TIMEOUT_SECONDS=${DNS_TIMEOUT_SECONDS:-4}" \
    "DNS_FAILURE_THRESHOLD=${DNS_FAILURE_THRESHOLD:-3}" \
    "DNS_EDGE_CONFIRMATIONS=${DNS_EDGE_CONFIRMATIONS:-3}" \
    "MAX_BODY_BYTES=${MAX_BODY_BYTES:-5242880}" \
    "MONITOR_CONCURRENCY=${MONITOR_CONCURRENCY:-10}" \
    "MAX_MONITORS_PER_RUN=${MAX_MONITORS_PER_RUN:-200}" \
    "MAX_WATCHES_PER_CHANNEL=${MAX_WATCHES_PER_CHANNEL:-25}" \
    "CONTRACT_ALERT_DEFAULT_HOSTS=${CONTRACT_ALERT_DEFAULT_HOSTS:-}" \
    "AzureWebJobsFeatureFlags=EnableWorkerIndexing" \
  --output none

zip -q "${PACKAGE}" \
  function_app.py monitor.py storage.py discord_bot.py service.py command_manifest.py \
  requirements.txt host.json

az functionapp deployment source config-zip \
  --resource-group "${RESOURCE_GROUP}" \
  --name "${FUNCTION_APP}" \
  --src "${PACKAGE}" \
  --build-remote true \
  --timeout 600 \
  --output none

python3 scripts/register_commands.py

printf 'Function app: %s\n' "${FUNCTION_APP}"
printf 'Resource group: %s\n' "${RESOURCE_GROUP}"
printf 'Storage account: %s\n' "${STORAGE_ACCOUNT}"
printf 'Discord Interactions Endpoint URL: https://%s.azurewebsites.net/api/interactions\n' "${FUNCTION_APP}"
