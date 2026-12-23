# What a check compares

Each check records the values below and compares them with the last stored ones. Any difference is posted, apart from the exceptions listed here.

| Part | Recorded |
| --- | --- |
| HTTP | Whether the site answered, status, final URL, redirects, headers, body size, SHA-256 of the body |
| DNS | A, AAAA, CNAME, MX, NS, TXT, CAA, SOA, SRV, DS, DNSKEY, HTTPS and SVCB records |
| TLS | Whether the certificate is valid, subject, issuer, serial number, dates, fingerprint, protocol version and cipher |

The body is read after decompression, up to `MAX_BODY_BYTES`.

## Ignored in the response

These differ on every request without the site changing.

- **Headers** such as `Date`, `Age`, `Set-Cookie`, request IDs and cache status. The full list is `VOLATILE_HEADERS` in `monitor.py`.
- **Copies of those headers in the page.** Vercel, for example, prints the request ID on its error pages.
- **Content Security Policy nonces**, in the header and in the page. The rest of the policy is still compared.
- **Vercel deployment IDs** (`dpl_…`), so deploying the same site again is not a change.
- **The Ray ID and time on Cloudflare's error pages.** Only pages with the text `Cloudflare Ray ID` are treated this way. A time on any other page is content.

Cloudflare sends `cf-ray` as `<ray>-<datacenter>` but prints only `<ray>` on the page, so both forms are removed. The status code is always compared, so an outage behind Cloudflare is still reported.

## DNS

DNS answers change more often than sites do, so they are handled more carefully.

- **Address records.** A new value for A, AAAA, HTTPS or SVCB must be the same for three checks in a row before it counts (`DNS_EDGE_CONFIRMATIONS`).
- **Address changes alone are not posted.** If only A or AAAA changed, the new value is stored without a message, because CDNs move addresses all the time. If something else changed too, the addresses are part of the alert.
- **Failed lookups.** One failure keeps the previous value. After three in a row for the same record type (`DNS_FAILURE_THRESHOLD`) the bot reports that DNS monitoring is degraded, and later that it recovered.
- **Encrypted Client Hello keys** (`ech`) in HTTPS and SVCB records are ignored because providers rotate them.

## Private addresses

HTTP and TLS connections are refused unless they go to a public address. DNS records are looked up for any name, so an internal name that the app's DNS server knows would still show its records.

## Changing the checks

If you change what is recorded, raise `SCHEMA_VERSION` in `monitor.py`. Existing watches then store a new baseline on their next check without posting an alert.
