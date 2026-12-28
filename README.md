# Dune

Self-hosted vulnerability intelligence. Dune collects CVEs and the signals around them (known
exploitation, public exploits, EPSS, vendor advisories, affected packages, malicious packages) from public
sources into one SQLite database, ranks them with an explainable 0–100 score, and tells you on Slack,
Microsoft Teams or a signed webhook when something that matters to you changes.
It is a single program with no other service to run, for Linux, macOS and Windows.

![Overview with sample data](docs/overview-night.png)

## Try it

Download the program for your system from **Releases**, or build it with Go 1.27 or later:

```
go build ./cmd/dune
./dune demo
```

`demo` needs no key and makes no network requests. It shows about 280 real, public CVE records as they
stood on 21 December 2026, with an invented inventory and alerts. Open http://127.0.0.1:8080 and sign in
with the user and password it prints.

| Day mode | CVE page |
|---|---|
| ![Day mode](docs/overview.png) | ![A CVE with its score and signals](docs/cve.png) |

## What it does

- **High risk, not just high CVSS.** A CVE is high risk when CISA KEV or another trusted source reports
  exploitation, when EPSS is at least 50%, or when a CVSS of 9.0 or more meets a public exploit. An admin
  can also mark one by hand, with a reason.
- **A score you can check.** Every CVE page shows how its points add up: exploitation 40, likelihood 25,
  severity 25, automatable 5, no fix 5.
- **Alerts on changes.** Added to KEV, reported exploited, public exploit, EPSS jump, new score, patch
  available. Instant, daily or weekly; filtered by vendor, product, package, keyword, score or inventory.
- **Your inventory.** Import an SBOM, a lockfile or a list, and get only the CVEs that touch it.
- **Supply chain.** Malicious packages from the OpenSSF list, matched against the same inventory.
- **Early warnings.** Vendor PSIRT and CERT notices, often before NVD.

## Your data

Dune has no telemetry and uses no AI service. It downloads public data and matches your inventory on your
own machine; the inventory is never sent anywhere. Outbound traffic is the source downloads listed under
[Sources](#sources), which carry no information about you beyond your IP address and, if you set one, the
NVD API key, plus the messages to the webhooks you configure. Those contain CVE or package
details and the alert name, so a message from an inventory alert shows that you use the product it is about.

## Set up

```
export DUNE_DB=/var/lib/dune/dune.db
./dune user add admin --admin      # prints a one-time password
./dune backfill --days 90          # optional: load history first; can take a long time
./dune serve                       # http://127.0.0.1:8080
```

An [NVD API key](https://nvd.nist.gov/developers/request-an-api-key) in `NVD_API_KEY` is free and makes
NVD much faster. The database grows to several hundred megabytes and more with history.

Every page needs a sign-in. Accounts are made by an admin; passwords need 15 characters and are checked
against a list of common ones. Dune serves plain HTTP: to reach it from other machines, put a reverse
proxy with TLS in front, set `DUNE_BASE_URL` to the `https://` address (this makes the cookies `Secure`)
and `DUNE_CLIENT_IP_HEADER` to the header your proxy sets, so sign-in limits apply per client.

The programs are not signed. Compare a download with `SHA256SUMS` in the release. macOS refuses it until you
run `chmod +x dune-mac && xattr -d com.apple.quarantine dune-mac` (`dune-mac-intel` on an Intel Mac); on
Windows choose More info → Run anyway.

## Commands

| Command | What it does |
|---|---|
| `serve` | Web UI, source scheduler and notifier |
| `demo` | Web UI with sample data: collects and sends nothing, deletes its data on exit |
| `collect [--days N] [--sources a,b]` | Run sources once |
| `backfill [--days N] [--sources a,b]` | Run sources once, loading history |
| `osv-backfill [--ecosystems a,b]` | Load OSV ecosystems in bulk |
| `csaf-refetch [--providers a,b] [--resume] [--limit N]` | Re-read stored CSAF advisories |
| `rescore [--chunk N]` | Recompute every CVE's score |
| `retitle` | Recompute CVE titles from descriptions |
| `user add NAME [--admin] \| reset \| disable \| enable \| delete NAME \| list` | Manage accounts |
| `version` | Print the version |

## Configuration

Settings are environment variables. Names that start with `VULNFEED_`, the project's former name, still
work when the `DUNE_` one is not set.

| Variable | Default | Meaning |
|---|---|---|
| `DUNE_DB` | `dune.db` | SQLite database path |
| `DUNE_LISTEN` | `127.0.0.1:8080` | Listen address |
| `DUNE_BASE_URL` | `http://` + listen | Public URL; `https://` turns on `Secure` cookies |
| `DUNE_TIMEZONE` | `UTC` | IANA zone of the pages, day boundaries, date filters and digests (08:00), e.g. `Europe/Istanbul`; the database and webhook payloads stay in UTC |
| `DUNE_CLIENT_IP_HEADER` | — | Trusted proxy header for the client IP (rate limits) |
| `DUNE_SOURCES_DISABLED` | — | Comma-separated source names to skip |
| `DUNE_READ_CONNS` | `8` | Size of the read-only connection pool the pages use |
| `DUNE_NVD_LOOKUP_LIMIT` | `500` with an API key, else `100` | NVD lookups per run for CVEs first seen elsewhere |
| `DUNE_NVD_INTERVAL` | `2h` | Time between NVD runs, `5m` to `24h`. NVD asks clients to wait two hours; new CVEs also arrive through `cveorg` every five minutes |
| `NVD_API_KEY` | — | NVD API key; also enables `nvdhistory` |
| `DUNE_NVD_URL`, `DUNE_KEV_URL`, `DUNE_EPSS_URL`, `DUNE_POC_URL` | upstream | Override source endpoints (tests, mirrors) |
| `DUNE_POC_DIR` | — | Read the PoC archive from a local checkout |

## Roles

Alerts and the software inventory are shared. Admins manage them together;
other users see them, with the notification log, but cannot change or test
them (webhook URLs are masked). When the admin who holds them is demoted,
disabled or deleted, they pass to another admin.

## Inventory and alert matching

Admins keep a software inventory at `/inventory`: import CycloneDX or
SPDX JSON, lockfiles (package-lock.json, yarn.lock, packages.lock.json,
requirements.txt, Pipfile.lock, poetry.lock, go.mod, Cargo.lock,
composer.lock, Gemfile.lock) or a CSV/text list, up to 20,000 items.
Re-importing under the same name replaces that import. An alert with "Only my
inventory" sends only CVEs that touch an item:

- packages match by ecosystem and name; when the version is known and every
  OSV range can be compared, versions outside all ranges are left out;
- products match by leading words, so "Exchange" matches `exchange_server`
  but "server" does not; an item with a vendor also needs that vendor.

Product filters on alerts use the same leading-word rule; package filters
(`npm:tar`) stay exact. "Check last 30 days" on the inventory page shows what
would have matched.

"Exclude" on an alert drops CVEs whose title contains one of the terms as
whole words (`HID:` skips "HID: wacom ..." but not "intel-hid: ..."). A CVE
without a CVSS score waits up to 14 days when the alert asks for a minimum.
`/notifications` lists what every alert sent, failed to send or is holding.

Generic webhooks carry `X-Dune-Timestamp` and `X-Dune-Signature: sha256=…`, the HMAC-SHA256 of
`<timestamp>.<body>` with the secret shown when the alert is saved. Reject timestamps older than five minutes.

## Data retention

The server removes expired working data once a day: per-run change records
after 7 days and EPSS history after 45 days (the newest score of each CVE
stays). CVEs, events, alerts and deliveries are kept.

## Sources

Every source is read from its publisher, with conditional requests. Dune stores facts, identifiers and
links; it never stores exploit code. **You run the collection, so check that each publisher's terms suit your
use**; `DUNE_SOURCES_DISABLED` turns a source off.

| Name | What | Terms |
|---|---|---|
| `kev` | CISA Known Exploited Vulnerabilities | U.S. government work |
| `nvd`, `nvdhistory` | Descriptions, CVSS, CWE, CPE; change history (needs a key) | U.S. government work. This product uses the NVD API but is not endorsed or certified by the NVD |
| `cveorg` | CVE List V5 and CISA Vulnrichment (SSVC) | CVE Terms of Use; CC0 |
| `epss`, `epsshistory` | FIRST EPSS scores | Free to use, cite FIRST.org |
| `osv`, `malware` | Affected packages, GitHub advisories; OpenSSF Malicious Packages | CC-BY 4.0 for most records; Apache 2.0 |
| `csaf` | Vendor CSAF/VEX: Microsoft, Red Hat, SUSE, Ubuntu, Siemens, CISA ICS, NCSC-NL, CERT-Bund | Publisher terms; links and status only |
| `psirt` | Palo Alto Networks, Fortinet and Cisco advisories | Publisher terms; titles, links and status only |
| `euvd` | ENISA EU Vulnerability Database | ENISA, with attribution |
| `circl` | ENISA and CIRCL known-exploited catalogs | ENISA, with attribution; CC0 |
| `p0itw` | Project Zero "0day In the Wild" | Facts and link only |
| `poc` | Index of public PoC repositories on GitHub | Links only; the code is unverified and may be malicious |
| `exploitdb`, `metasploit`, `nuclei` | Public exploits, modules and templates | Links only |
| `advisoryfeeds` | JVN, CERT/CC, CERT-FR, MS-ISAC, Full Disclosure | Titles and links only |

## Build

`./build.sh` runs vet and the tests, then writes the programs for Windows, macOS and Linux (x64 and arm64)
to `dist/`. Pushing a tag such as `v1.0.0` that matches `version` in `cmd/dune/main.go` publishes them as a
release.

`./run.sh` builds and serves on http://127.0.0.1:8099 with the database in `~/.local/share/dune/`. Schema
changes are numbered SQL files in `internal/db/migrations/`, applied when the database opens: back it up
before running a build that adds one.

## Layout

```
cmd/dune        entry point and subcommands
internal/source/*   one package per source; source.Run records each run
internal/collect    runs sources, turns changes into events
internal/store      queries for the UI; internal/score, internal/risk scoring
internal/notify     matches events to alerts and delivers them
internal/web        HTTP handlers, templates, static assets
internal/netguard   refuses webhook targets on private/internal addresses
internal/db         open, pragmas, migrations
```

## Security

See [SECURITY.md](SECURITY.md). Never post a webhook URL, a database or your inventory in an issue.

## Licence

[Apache License 2.0](LICENSE). Third-party components are listed in
[THIRD_PARTY_NOTICES.txt](THIRD_PARTY_NOTICES.txt), the origin of the sample data in [NOTICE](NOTICE).

Dune is an independent project. It is not affiliated with or endorsed by any of the sources or vendors named
here, or by the owners of the *Dune* books and films.
