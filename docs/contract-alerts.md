# Contract address alerts

This is optional and off by default. It is for crypto sites that publish a contract address on their page, where people want to know as soon as it appears.

With it on, the bot posts a separate message when an address shows up that this watch has not seen before. The address is in a code block so it is easy to copy. If the page links to a URL that contains the address, such as a block explorer, that link is included. It comes from the page, so check it before you follow it.

```text
/website_contract_alerts url:https://shop.example enabled:True mention:none
```

`mention` can be `@everyone`, `@here` or no ping, and is `@everyone` if you leave it out. The bot needs the Mention Everyone permission for the first two. It never pings a role or a person.

## What counts as an address

- **EVM**: `0x` followed by exactly 40 hex characters. Longer values such as transaction hashes don't match.
- **Solana**: base58 text that decodes to exactly 32 bytes.

Burn addresses, the zero address and common Solana programs are ignored. Upper and lower case are treated as the same.

## When it alerts

- The first check after you turn it on stores the addresses already on the page and posts nothing.
- Known addresses are stored apart from the rest of the check. An outage, or an address that disappears and comes back, does not cause a second alert.
- An address counts as known only after Discord accepts the alert.
- Turning alerts off forgets the known addresses.

## On by default for some sites

Set `CONTRACT_ALERT_DEFAULT_HOSTS` to a list of hosts separated by commas. Watches on those hosts and their subdomains have alerts on, with `@everyone`, unless someone sets them with the command. It is empty by default.
