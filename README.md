# SaaSift

![CI](https://github.com/bananeadin-code/SaaSift/actions/workflows/ci.yml/badge.svg)
![Release](https://img.shields.io/github/v/release/bananeadin-code/SaaSift)
![Go](https://img.shields.io/badge/go-%3E%3D1.24-00ADD8)
![License](https://img.shields.io/badge/license-Apache--2.0-blue)

SaaSift is a content discovery and reconnaissance tool built for SaaS products and modern web applications.

Traditional directory brute-forcers assume that a server answers `404` when a path does not exist. Modern applications rarely behave that way. A React single-page app served through CloudFront and S3 returns its `index.html` with a `200` for every route, S3 returns `403` for files that are simply missing, and web application firewalls return their own `403` pages for anything that looks sensitive. The outcome is usually hundreds of results that mean nothing.

SaaSift learns how each target responds when something does not exist and keeps only what is real. In a test against a production React application hosted on S3 and CloudFront, a scan that produced around 210 results with a classic approach was reduced to the 4 that actually mattered.

The full story of that audit, and of how each finding shaped the tool, is in the [case study](docs/case-study.md).

## Demo

![SaaSift scanning OWASP Juice Shop](docs/demo.gif)

The recording above runs SaaSift against [OWASP Juice Shop](https://owasp.org/www-project-juice-shop/), an intentionally vulnerable application built as an Angular single-page app. Without calibration, the scan reports 120 results, including 10 of high severity, and every one of those is the application shell answering for paths that do not exist. With calibration, discovery and JavaScript analysis enabled, SaaSift reports the publicly browsable `/ftp` directory, the exposed Prometheus metrics, and error pages that disclose stack traces with internal paths, while the frontend analysis extracts API endpoints that answer without authentication.

You can reproduce it with Docker:

```bash
docker run --rm -d -p 3000:3000 bkimminich/juice-shop
saasift -u http://localhost:3000
```

The full story of auditing two production applications is in the [case study](docs/case-study.md).

## What it does

Before and during a scan, SaaSift calibrates itself against the target. It requests random paths for every shape it encounters, taking into account the directory, the file extension and whether the file is hidden, and records the fingerprint of the "not found" response. Any result that matches that fingerprint is discarded, even when the page contains dynamic content. It also discards responses whose content type does not match what was requested, such as an HTML page returned for a `.zip` file, and it recognizes block pages from AWS CloudFront and WAF, Cloudflare, Akamai, Imperva, Sucuri and ModSecurity so they are labeled instead of being mistaken for protected files.

SaaSift does not rely only on a wordlist. It reads `robots.txt` and `sitemap.xml` to learn the structure the site declares about itself, and it analyzes the frontend: it finds the real JavaScript bundles referenced by the main page, including their hashed names and any inline scripts, checks whether their source maps are publicly available, and extracts the API endpoints and related hosts mentioned in the code. Those endpoints are added to the scan automatically.

Every response that survives filtering is inspected for exposed credentials such as AWS keys, private keys, database connection strings and tokens from Stripe, GitHub, Slack or SendGrid. Secrets are always masked, and SaaSift never prints or stores a full credential. Each finding receives a severity from `info` to `critical`, based on what the path exposes and on any secrets found inside it.

When explicitly enabled, SaaSift can also review cloud storage referenced by the application. It detects S3 and Google Cloud Storage buckets that allow public listing, buckets that no longer exist but are still referenced and could be taken over, and Firebase Realtime Databases with public read rules. These checks are read-only and intentionally minimal.

The tool is designed to be respectful of the systems it scans. It supports rate limiting and retries with exponential backoff, and when a server answers `429 Too Many Requests` it slows down on its own using an adaptive approach similar to the one TCP uses to avoid congestion. It ships as a single static binary with a built-in wordlist focused on SaaS applications and has no dependencies beyond the Go standard library.

## Installation

Prebuilt binaries for Linux, macOS and Windows, on both amd64 and arm64, are published on the [Releases](https://github.com/bananeadin-code/SaaSift/releases) page together with a `checksums.txt` file. After downloading, you can verify the archive with:

```bash
sha256sum --check --ignore-missing checksums.txt
```

If you have Go 1.24 or newer installed, you can also build it from source:

```bash
go install github.com/bananeadin-code/saasift/cmd/saasift@latest
```

## Usage

The simplest scan uses the built-in wordlist together with discovery and frontend analysis. Setting a request rate is recommended for production systems:

```bash
saasift -u https://staging.example.com -rate 10
```

You can provide your own wordlist and save the results to a file in JSON, CSV or SARIF format:

```bash
saasift -u https://staging.example.com -w common.txt -o results.json
```

To understand what calibration filtered out and why, add `-v`:

```bash
saasift -u https://staging.example.com -v
```

When the frontend talks to a separate API, SaaSift suggests scanning it. The `-api` flag tests every endpoint found in the JavaScript against the API's base URL, including its path prefix if it has one:

```bash
saasift -u https://app.example.com -api https://api.example.com/v1
```

To review only your own storage buckets, pass them with `-bucket` and an empty wordlist:

```bash
saasift -u https://example.com -bucket my-bucket -discover=false -js=false -w - < /dev/null
```

SaaSift also works well alongside an intercepting proxy, for example when testing an authenticated area through Burp Suite:

```bash
saasift -u https://staging.example.com -proxy http://127.0.0.1:8080 -k -H "Cookie: session=..."
```

A typical run looks like this:

```
Discovered 6 paths in robots.txt, 1 directories in sitemaps (from 494 URLs)
Analyzed main page (1 inline scripts) and 2 external scripts: 1 findings, 125 paths found
[200] /assets/index-abc123.js.map                287B   9W   1L  application/json  (sourcemap)  CRITICAL
      · Exposes 3 original source files (with full original code)
      └─ [critical] AWS Access Key ID: AKIA************MPLE
[200] /.env                                      129B   4W   4L  text/plain  CRITICAL
      └─ [critical] Database URL with password: post************/app
[403] /.aws/credentials                          166B  13W   1L  text/html  [blocked by AWS CloudFront/WAF]
[200] /robots.txt                                293B  34W  12L  text/plain
Done: 333 requests | 4 found | 329 filtered | 0 errors | 41s (8.1 req/s)
Findings: 2 critical
```

Results are written to standard output, while progress, the final summary and errors go to standard error. This keeps redirected output and pipes clean, so a command such as `saasift -u https://example.com > findings.txt` produces a file that contains only findings.

## Options

| Flag | Description |
|---|---|
| `-u` | Target URL (required) |
| `-w` | Wordlist path, or `-` to read from standard input. Defaults to the built-in SaaS wordlist |
| `-t` | Number of concurrent workers (default 10) |
| `-rate` | Maximum requests per second (unlimited by default) |
| `-timeout` | Timeout per request (default `10s`) |
| `-retries` | Retries on network errors (default 2) |
| `-H` | Custom header in the form `Name: value`. Can be repeated |
| `-a` | User-Agent header |
| `-proxy` | Proxy URL, for example `http://127.0.0.1:8080` |
| `-k` | Skip TLS certificate verification |
| `-calibrate` | Automatic calibration, enabled by default. Use `-calibrate=false` to disable it |
| `-discover` | Discovery from `robots.txt` and `sitemap.xml`, enabled by default |
| `-js` | Frontend JavaScript analysis, enabled by default |
| `-cloud` | Review cloud storage referenced by the application. Disabled by default |
| `-bucket` | Also review this bucket, given as `name`, `s3://name` or `gs://name`. Can be repeated |
| `-fc`, `-fs`, `-fw` | Hide results by status code, size or word count, as comma-separated values. `-fc` defaults to `404` |
| `-v` | Also show filtered results and the reason they were filtered |
| `-o` | Save results to a `.json`, `.csv` or `.sarif` file |
| `-api` | Also scan the API endpoints found in the JavaScript against this base URL |
| `-fail-on` | Exit with code 2 when a finding has this severity or higher |
| `-no-color` | Disable colored output. The `NO_COLOR` environment variable is also respected |
| `-version` | Print the version and exit |

## Exit codes

SaaSift uses exit codes that can be interpreted directly by CI pipelines.

| Code | Meaning |
|---|---|
| `0` | The scan finished and nothing reached the `-fail-on` threshold |
| `1` | Usage or configuration error |
| `2` | At least one finding reached the `-fail-on` threshold |
| `130` | The scan was interrupted with Ctrl+C |

## GitHub Action

SaaSift can run as part of a GitHub Actions workflow. The action downloads the published binary, verifies it against the release checksums, runs the scan and uploads the results to the repository's code scanning dashboard. The following example scans a staging environment every Monday and can also be started manually:

```yaml
name: SaaSift
on:
  workflow_dispatch:
  schedule:
    - cron: "0 6 * * 1"

permissions:
  contents: read
  security-events: write

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: bananeadin-code/SaaSift@v0.1.0
        with:
          url: https://staging.example.com
          fail-on: high
          args: -rate 10 -t 5
```

Findings appear under the repository's Security tab, in the Code scanning section. Code scanning is free for public repositories. Private repositories require GitHub Advanced Security; without it, set `upload-sarif: "false"` and the findings will remain available in the job log. Keep in mind that workflow logs in public repositories are public as well, so real production systems are best scanned from a private repository.

## How it works

SaaSift starts by building a list of paths from the wordlist, the structure declared in `robots.txt` and `sitemap.xml`, and the endpoints found in the frontend code. A pool of concurrent workers requests each path while respecting the configured rate limit and the adaptive backoff, retrying when the network fails.

Each response is reduced to a fingerprint made of its status code, size, word count, line count and content type. That fingerprint is compared with the calibrated "not found" response for the path's shape, and responses with a mismatched content type are discarded. What remains is analyzed for severity, exposed secrets and WAF block pages, then written to the console and to any requested output file. Finally, the exit code reflects whether any finding reached the `-fail-on` threshold.

The code is organized into small packages under `internal/`. The `scanner` package contains the worker pool, calibration, backoff and WAF detection. `discovery` reads `robots.txt` and sitemaps, `jsrecon` analyzes the frontend, `secrets` detects and masks credentials, and `cloud` performs the storage checks. `findings` defines severities and the rules for sensitive paths, `output` handles the console, JSON, CSV and SARIF formats, and `filter` and `wordlists` provide manual filters and the built-in wordlist. The command-line interface lives in `cmd/saasift`.

## Development

The project relies only on the Go standard library. To run the static checks and the full test suite, including the race detector:

```bash
go vet ./... && go test -race ./...
```

Every push runs the same checks in continuous integration, along with `govulncheck`. Releases are built automatically by GoReleaser when a version tag such as `v0.1.0` is pushed.

## Responsible use

SaaSift is intended for assets you own or for targets you have written authorization to test. Please use rate limiting when scanning production systems and enable cloud storage checks only for resources you are authorized to review. You are responsible for how you use this tool.

## License

SaaSift is released under the [Apache 2.0 License](LICENSE).