---
name: remmap-rpki-check
description: Validate BGP route origins against RPKI ROAs (RFC 6811), live for public prefix/origin pairs over HTTPS or offline from ROA JSON/CSV exports, announcement JSON and MRT dumps, with text, JSON or SARIF output.
license: MIT
---

# remmap-rpki-check

Use this skill to check whether the origin AS of a BGP route is authorized by RPKI, or to audit a set of routes against a ROA export before or after a routing change.

## Install

```bash
pip install remmap-rpki-check
```

## When to use

- Investigating a suspected route hijack or origin leak: check the prefix and origin AS.
- Reviewing a BGP table or MRT dump from a route collector against a current ROA export.
- Checking ROA hygiene: maxLength values, AS 0 ROAs, private or reserved ASNs.
- Adding a routing-security gate to CI with SARIF output.

## Commands

```bash
remmap-rpki-check check 193.0.0.0/21 AS3333 --format json
remmap-rpki-check audit announcements.json --roas roas.json --fail-on error
remmap-rpki-check audit updates.gz --roas rpki.json --format sarif --output rpki.sarif
remmap-rpki-check list-rules
```

## MCP

Run `remmap-rpki-check mcp-server` over stdio. Tools:

- `check_origin` (`prefix`, `origin`, optional `resolver`, `format`): live check. Only public prefixes are accepted.
- `audit_routes` (`roas`, optional `announcements`, `format`): offline audit of JSON or CSV text.
- `list_rules`: rule catalog.

## Reading results

- `valid`: a covering ROA authorizes this origin AS for this prefix length.
- `invalid` (RPKI001, error): covering ROAs exist but none authorizes the route. Check for a hijack, a missing or too-short maxLength, or an AS 0 ROA.
- `unknown` (RPKI002, warning): no ROA covers the prefix. The origin is neither confirmed nor rejected; the prefix holder may not have created ROAs.
- Warnings RPKI003 and RPKI006 flag reserved/private ASNs and non-global prefixes in the data.

Only check public prefixes and only audit files the user provided or is authorized to inspect. `audit` never sends data anywhere.
