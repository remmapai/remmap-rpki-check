# remmap-rpki-check

[![CI](https://github.com/remmapai/remmap-rpki-check/actions/workflows/ci.yml/badge.svg)](https://github.com/remmapai/remmap-rpki-check/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![RemMap](https://img.shields.io/badge/RemMap-remmap.com%2Ftools-0b7285.svg)](https://remmap.com/tools)

**BGP route-origin validation against RPKI ROAs, as a zero-dependency CLI, GitHub Action and stdio MCP server.**

Route origin validation (RFC 6811) decides whether the autonomous system originating a BGP prefix is authorized by a Route Origin Authorization (ROA). `remmap-rpki-check` runs that check the same way on a laptop, in CI, or inside an AI agent:

- **`check <prefix> <origin>`**: validates one public prefix/origin pair live through a public HTTPS RPKI validation service (RIPEstat by default).
- **`audit <file>...`**: validates announcements offline against a ROA export, with no network calls. Reads ROA JSON (including rpki-client and validator JSON exports), ROA CSV (VRP exports), announcement JSON or CSV, and MRT dumps (RFC 6396: TABLE_DUMP_V2 RIB, TABLE_DUMP and BGP4MP UPDATE records, plain or gzip/bzip2 compressed).
- **`mcp-server`**: stdio JSON-RPC 2.0 MCP server exposing `check_origin`, `audit_routes` and `list_rules` for AI agents.
- **`list-rules`**: prints the rule catalog.

Each announcement is reported as **valid**, **invalid** (origin AS mismatch, max length exceeded, or covered only by an AS 0 ROA) or **unknown** (RFC 6811 "NotFound": no ROA covers the prefix). Output is available as text, JSON or SARIF 2.1.0 for GitHub code scanning. The tool uses only the Python standard library and sends no telemetry.

**More from RemMap:** [RemMap tools](https://remmap.com/tools) · [Agent skills](https://remmap.com/skills)

## Install

```bash
pip install remmap-rpki-check
```

Or from source:

```bash
pip install git+https://github.com/remmapai/remmap-rpki-check@v0.1.0
```

Requires Python 3.10 or newer.

## Quickstart

```bash
# Live validation of a public prefix and origin AS
remmap-rpki-check check 193.0.0.0/21 AS3333

# Offline audit of announcements against a ROA export; exit 2 on invalid origins
remmap-rpki-check audit examples/announcements.json --roas examples/roas.json --fail-on error

# A single file that contains both "roas" and "announcements"
remmap-rpki-check audit routes-and-roas.json --format json

# Audit an MRT BGP update or RIB dump from a route collector
remmap-rpki-check audit updates.20261224.0000.gz --roas rpki.json --format sarif --output rpki.sarif

# Rule catalog
remmap-rpki-check list-rules
```

Example output:

```text
$ remmap-rpki-check audit examples/announcements.json --roas examples/roas.json
remmap-rpki-check 0.1.0 (audit): roas=3, announcements=5, valid=3, invalid=1, unknown=1, error=1, warning=1, info=0
  valid    192.0.2.0/24 AS64496 (authorized)
  valid    198.51.100.0/23 AS64497 (authorized)
  invalid  198.51.100.0/25 AS64497 (max length exceeded)
  valid    2001:db8:1::/48 AS64498 (authorized)
  unknown  203.0.113.0/24 AS64499 (no covering roa)
...
```

## Validation rules (RFC 6811)

A ROA *covers* a route when the ROA prefix length is shorter than or equal to the route prefix length and the route prefix is within the ROA prefix.

- **valid**: at least one covering ROA has the same origin AS and the route prefix length is less than or equal to the ROA `maxLength`.
- **invalid**: at least one ROA covers the route, but none of them authorizes it.
- **unknown**: no ROA covers the route.

Additional handling:

- A ROA with AS 0 (RFC 7607) authorizes no origin, so routes covered only by AS 0 ROAs are invalid.
- An announcement whose origin is AS 0 is never valid.
- A ROA without `maxLength` uses its prefix length as `maxLength`. A ROA whose `maxLength` is outside the valid range is reported (RPKI004) and ignored.
- Prefixes with host bits set are normalized and reported as informational (RPKI008).
- In MRT data the origin is the last AS of the final AS_SEQUENCE in AS_PATH. An AS_PATH ending in an AS_SET has no single origin and is reported as unknown (RPKI007). An empty AS_PATH means the route was originated by the peer AS.

## Rules

| Rule | Severity | Meaning |
|---|---|---|
| RPKI000 | error | Input could not be read or parsed, or a live target or service was refused |
| RPKI001 | error | Invalid route origin |
| RPKI002 | warning | Unknown route origin (no covering ROA) |
| RPKI003 | warning | Reserved or private-use ASN (AS 0, AS_TRANS 23456, 65535, 4294967295, RFC 6996 private ranges) |
| RPKI004 | warning | ROA maxLength outside the valid range |
| RPKI005 | warning | Unparsable ROA or announcement entry skipped |
| RPKI006 | warning | Private, loopback or special-use prefix |
| RPKI007 | warning | Ambiguous origin AS (AS_SET or empty AS_PATH) |
| RPKI008 | info | Prefix had host bits set |
| RPKI009 | error | Live lookup failed |

Documentation prefixes and documentation ASNs (RFC 5737, RFC 3849, RFC 5398) are accepted as normal test data.

## Safety guards for live checks

`check` only looks up public prefixes. It refuses private (RFC 1918), shared address space, loopback, link-local, unique local, multicast and other special-use prefixes, and local names such as `localhost`, `.local` and `.ts.net`, before any network call. A custom `--resolver` must be an HTTPS URL on a public host: plain HTTP, credentials in the URL, local or private hosts, and hosts that resolve to non-public addresses are refused, and redirects are checked the same way. `audit` never makes network calls.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Completed; no finding reached the `--fail-on` threshold |
| 1 | Usage or input error, rejected target, or failed live lookup |
| 2 | At least one finding at or above `--fail-on` (`error`, `warning`; `none` never returns 2) |

## GitHub Action

```yaml
- uses: remmapai/remmap-rpki-check@v0.1.0
  with:
    mode: audit
    path: announcements.json
    roas: roas.json
    fail-on: error
    sarif-file: rpki.sarif
```

Live mode:

```yaml
- uses: remmapai/remmap-rpki-check@v0.1.0
  with:
    mode: check
    prefix: 193.0.0.0/21
    origin: "3333"
    fail-on: error
```

Outputs: `exit-code`, `findings`, `valid`, `invalid`, `unknown` and `sarif-file`.

## MCP server

```json
{
  "mcpServers": {
    "remmap-rpki-check": {
      "command": "remmap-rpki-check",
      "args": ["mcp-server"]
    }
  }
}
```

| Tool | Input | Result |
|---|---|---|
| `check_origin` | `prefix`, `origin`, optional `resolver`, `format` | Live validation of one public prefix/origin pair. |
| `audit_routes` | `roas` (JSON or CSV text), optional `announcements` (JSON or CSV text), `format` | Offline validation. |
| `list_rules` | none | Rule catalog with severities and guidance. |

All tools are annotated `readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`. `audit_routes` and `list_rules` never access the network; `check_origin` only queries public HTTPS validation services.

See [SKILL.md](SKILL.md) for agent usage guidance.

## Limitations

- Route origin validation only. The tool does not validate AS paths, ASPA or BGPsec signatures.
- Live results reflect the validation service's current view of the global RPKI.
- Offline results are only as current as the ROA export and BGP data you supply.
- Findings are guidance; review them before changing routing policy.

## Development

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
```

## License

MIT © 2026 RemMap.
