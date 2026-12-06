# Vulman

<p align="center"> ❤️ Made with love by <b>Human, Codex, Claude</b> in Tokyo.</p>

**Vulnerability management for your projects.** A Go desktop app with encrypted local storage, a bundled WebView interface, and English/Japanese support.

## Download

<!-- vulman-downloads-start -->
<!-- vulman-downloads-version: v2.0.0 -->
Download **v2.0.0**, extract the archive, and launch Vulman. No Go installation or compilation is required.

| Platform | Download | Start |
| --- | --- | --- |
| macOS | [Universal ZIP — Apple Silicon + Intel](https://github.com/retail-ai-inc/vulman/releases/download/v2.0.0/Vulman-v2.0.0-macos-universal.zip) | Drag `Vulman.app` into Applications and open it. |
| Windows | [x64](https://github.com/retail-ai-inc/vulman/releases/download/v2.0.0/Vulman-v2.0.0-windows-amd64.zip) · [ARM64](https://github.com/retail-ai-inc/vulman/releases/download/v2.0.0/Vulman-v2.0.0-windows-arm64.zip) | Open `Vulman.exe`. |
| Linux | [x64](https://github.com/retail-ai-inc/vulman/releases/download/v2.0.0/Vulman-v2.0.0-linux-amd64.tar.gz) · [ARM64](https://github.com/retail-ai-inc/vulman/releases/download/v2.0.0/Vulman-v2.0.0-linux-arm64.tar.gz) | Run `./vulman` from the extracted folder. |

Requires macOS 13+, WebView2 Runtime on Windows, or GTK4 and WebKitGTK 6.0 on Linux. See the [release notes](https://github.com/retail-ai-inc/vulman/releases/tag/v2.0.0) for first-launch guidance and [SHA-256 checksums](https://github.com/retail-ai-inc/vulman/releases/download/v2.0.0/SHA256SUMS) to verify your download.
<!-- vulman-downloads-end -->

## Build from source

Requires **Go 1.27.3+** and the [Wails platform dependencies](https://v3.wails.io/getting-started/installation/). No npm build is needed. From the repository root:

```sh
make build
```

This creates `dist/vulman` (`.exe` on Windows). Use `go run -tags production ./cmd/vulman` to run from source, or `make release-macos` for `dist/Vulman.app` on macOS.

To try a sample in a separate workspace:

```sh
go run -tags production ./cmd/vulman --data-dir ./data --sample
```

`--data-dir` opens or creates a workspace; `--sample` adds an example inventory only when empty. Findings come from real sources when assessed.

## First assessment

1. Under **Stack & Code**, select **Add project** and register components with exact versions.
2. Add a matching **CPE 2.3** identifier for NVD, or a canonical package name and ecosystem for OSV. Enable OSV in **Configuration** if needed.
3. Optionally add repositories and configure their [scanner profiles](#per-repository-scanner-profiles).
4. Select **Match VDBs & Scan Code**, then open findings for evidence and remediation.
5. After applying a fix, update the registered version/CPE and reassess.

Add more components from **Tech stack → + Add component**.

### Match by tech stack

Use the searchable selector for components, repositories, or both. **Everything** refreshes the full project; selected-item assessments preserve other results.

### Assess by severity

Choose **All severities** for a complete assessment. Focused severity runs preserve other levels and do not refresh full-project status.

### Filter findings by tech stack

Filter by component, repository, severity, project, or match type. Results show **100 findings per page**; display filters never change saved findings.

### Live assessment workflow

The workflow panel shows progress; **Show more** reveals steps, scanner jobs, and logs. Use **Pause**, **Resume**, or **Stop**; select a failed step's **!** for its reason. History stays in **Activity**.

Assessments wait for required database updates. **Use available data** skips vulnerability APIs and scanners and may be incomplete. Stopping or interrupting a run preserves saved findings.

## Sources and matching

| Source | Default | Purpose |
| --- | --- | --- |
| NIST NVD | Enabled | Discover advisories by CPE or name; includes published CVSS data. |
| CVE Program | Enabled | Enrich discovered CVE IDs with original records and references. |
| OSV.dev | Disabled | Match canonical packages and versions by ecosystem. |

Keep NVD or OSV enabled. Local databases serve supported matches; APIs and the encrypted cache handle fallback, validation, and custom HTTPS endpoints. NVD API keys improve request throughput; rate limits and errors appear in the workflow.

Match labels explain the evidence:

- **Package version**: matched a registered package/version.
- **CPE match**: matched the registered CPE; check deployment conditions.
- **Needs review**: name-based candidate; the installed version is not verified as affected.
- **Code scanner**: reported by a built-in or configured scanner.

Missing severity stays **Unrated**. **Published CVSS assessments** shows supplied scores, vectors, sources, and dates separately from Vulman priority. Older records may need refreshed data; provenance is never inferred.

Failed or partial assessments retain previous findings. A complete assessment covers only the registered inventory and enabled tools.

## API response cache and assessment modes

| Mode | Behavior |
| --- | --- |
| **Normal assessment** | Use local databases and fresh cached responses; query APIs as needed. |
| **Reassess from local data** | No vulnerability API requests or code scans; missing or stale data can leave gaps. |
| **Force refresh** | Query upstream APIs while respecting rate limits. |

Manage the encrypted cache in **Configuration → Advanced settings → API response cache**. Defaults: **6 hours**, **10,000 entries**, **512 MiB**. Clearing it keeps projects, findings, credentials, and downloaded databases. Database updates run independently of assessment mode.

## Local vulnerability databases

Manage downloads and schedules in **Configuration**. **Daily** updates run while Vulman is open. Interrupted imports resume; replacements activate atomically after validation, keeping the previous catalogue available. **Rebuild catalogue** starts a replacement.

Overview warns when active vulnerability data is over **7 days old**. File paths are under **Configuration → File & Databases**; **More info** provides setup details.

### Local CVE catalogue

**Update CVE database** imports [official CVE releases](https://github.com/CVEProject/cvelistV5#releases). Updates enrich discovered CVE IDs; choose manual, hourly, or daily.

### Local NVD database and CPE dictionary

**Update NVD database** imports [NVD feeds](https://nvd.nist.gov/vuln/data-feeds) and the CPE dictionary. Choose manual, every two hours, or daily. Name-only matches still need review.

### Local OSV database

Enable **OSV.dev**, select ecosystems, **Save configuration**, then **Update OSV database**. Only selected [ecosystem exports](https://google.github.io/osv.dev/data/) are downloaded; choose manual, hourly, or daily. External scanners use their own advisory services.

### Project risk context

Set **Project criticality** and **Environment** in Add/Edit project. Finding details show context, dated exposure evidence, and **Priority-3 preview**. Confirm affected-service associations under **Linked exposure**; unavailable or stale evidence stays unknown. Previews leave published CVSS/EPSS and default ordering unchanged.

### Local EPSS database

Download [FIRST's daily scores](https://www.first.org/epss/data) in **Configuration → Local EPSS database**. Choose daily or manual updates. Finding details show probability, percentile, date, and model; scores older than two days are marked stale. EPSS lookups stay local and do not change severity or priority.

## GCP infrastructure log analysis

1. Open **Infrastructure → Add GCP project**, enter its GCP project ID, and choose a **1, 3, 7, or 30-day** lookback.
2. Under **Cloud connection**, choose **Service account JSON** or **OAUTH client secret JSON**. Follow the setup pop-up, then **Check permissions & APIs**.
3. **Save project**, then select **Analyze logs**. Saving alone never starts analysis.

Credentials are encrypted per project. Google sign-in opens the browser; builds without bundled OAuth configuration ask for your client JSON. Vulman uses only the project's configured credentials and never grants roles or enables APIs. Required permissions and Console links are available in **More info**.

| Feature | What it checks |
| --- | --- |
| Audit and IAM rules | Possible secrets, risky configuration changes, privilege escalation, and repeated authentication/access failures. |
| Kubernetes audit rules | Risky RBAC changes, pod-exec activity, and selected runtime attack signals from structured requests. |
| Network rules | Possible port scans, public exposure, plaintext HTTP, potential C2 beaconing, and traffic-volume anomalies. |
| Current configuration | Recheck retained firewall and project IAM findings with **Verify current configuration**. |
| Deployment images | Match observed immutable digests with existing Artifact Analysis vulnerability findings; no image pulls or scan requests. |

Configure rule switches, thresholds, time windows, and log sources in **Edit GCP project**. The **Rule catalog** explains evidence, severity rationale, and remediation; category filters separate finding types. Findings are review signals, not proof of compromise or effective reachability.

### Network map

Open **Network map → Refresh map** to discover resources and their observed, configured, or inferred links. Use **Resources → Load balancing** to find load-balancer components. Select a resource or link for details, or **Focus & neighbors** to narrow the view.

Compact tool buttons open **Coverage**, **Changes**, **Security findings**, and **Path exploration** below the canvas. Changes compare the latest two publications; “not observed” does not mean deleted. Paths show associations, not verified routes or attack paths. Discovery needs Cloud Asset Inventory API access and `cloudasset.assets.listResource`.

### Public exposure and network logging

Under **Public exposure → Discover public IPs**, inspect reserved addresses, VM external IPs, and forwarding-rule addresses. **Scan TCP ports** is optional: select discovered in-use IPs, configure ports and limits, and confirm authorization. It sends connect-and-close probes without application payloads; an open port alone is not a vulnerability.

**Edit GCP project → Network logging → Check status** shows VPC Flow Logs, Firewall Rules Logging, and TCP connection logging settings and availability. Results persist across restarts; setup pop-ups explain activation. Passive log rules do not send probes or change GCP settings.

### Coverage and recovery

Missing permissions, disabled logs, sampling, unsupported records, and processing limits leave coverage gaps. Missing image scan metadata remains unverified. Log silence does not resolve previous findings.

Time budgets pause new assessments; **Resume** continues the same window. Adjust limits in **Edit GCP project → Advanced settings**. Encrypted findings, counters, replay markers, and checkpoints commit atomically and support restart recovery. Raw logs, secrets, manifests, image contents, and full API responses are discarded; logs are never sent to AI providers.

## Scheduling

Choose **Manual only**, **Hourly**, **Daily**, or **Weekly** per project. **Keep Vulman running** for automatic assessments; overdue runs start after restart and never overlap for the same project.

Full-project normal/forced assessments advance the schedule; local-data reassessments do not. The latest 30 runs are retained per project.

## Public and AI remediation

Public remediation guidance needs no API key. For AI advice, configure an OpenAI or Claude key and model in **Configuration**, then select a provider and **Propose a fix** in finding details.

AI receives only the finding and advisory metadata, excluding repository source code. API charges may apply. Review and apply changes yourself; Vulman does not modify repositories.

## Optional repository scanners

Scan HTTPS GitHub repositories or local folders. External tools must be on `PATH`; Git is required for GitHub scans. The built-in PHP lockfile scanner needs no PHP/Composer runtime.

### Per-repository scanner profiles

Enable tools in **Configuration → Code scanners**, then configure each location under **Add/Edit project → Code scanning**. Enable **Run configured code scanners**, save, and select **Scan code**.

GitHub profiles support **Custom selection** or **Disabled**; local folders also support **Automatic** detection. Only globally enabled tools run.

| Tool | Requires |
| --- | --- |
| PHP lockfile (local OSV) | `composer.lock`; OSV.dev enabled with [Packagist data](#local-osv-database). |
| govulncheck | `go.mod` and a Go toolchain. |
| npm audit | `package.json` and an npm lockfile. |
| composer audit | PHP/Composer, `composer.json`, and `composer.lock`. |
| pip-audit | Supported Python lockfiles or pinned `requirements.txt`. |
| Trivy | Supported dependency manifests. |
| Snyk | Snyk CLI and token. |

**Lockfile options** enables temporary npm/Composer lockfile generation. Originals are preserved and scripts/plugins disabled; resolved versions may differ from deployment.

Private GitHub repositories need a PAT in **Configuration → API credentials** with repository **Contents → Read-only** access. Failed/skipped jobs retain previous findings; saved results merge duplicate reports. Temporary clones are cleaned after scans or on the next launch after a force quit.

### Set up Snyk

1. Install the [Snyk CLI](https://docs.snyk.io/developer-tools/snyk-cli/install-the-snyk-cli) on `PATH` (macOS: `brew install snyk/tap/snyk`).
2. Save your [Snyk token](https://docs.snyk.io/developer-tools/snyk-cli/authenticate-to-use-the-cli) in **Configuration → API credentials** and enable **Snyk** under **Code scanners**.
3. Select Snyk in the repository profile, save, and **Scan code**.

`SNYK_TOKEN` overrides the saved token. External tools use their own services; scan repositories you trust.

### Run code scanners on their own

**Desktop:** Select **Scan code** to refresh scanner findings only.

**CLI:** Included in release downloads, or build with `make build-scan`. Results are JSON on stdout:

```sh
./dist/vulman-scan --scanners govulncheck,trivy --dir /path/to/project
./dist/vulman-scan --scanners npm --repo https://github.com/your-org/project.git
./dist/vulman-scan --scanners composer-lock --dir /path/to/php-project --data-dir /path/to/Vulman
./dist/vulman-scan --help
```

Use `GITHUB_TOKEN` for private repositories and `SNYK_TOKEN` for Snyk. `composer-lock` needs the local OSV Packagist database; close the desktop app first. Without `--dir`/`--repo`, the CLI scans the current folder.

Exit codes: **0** clean, **1** findings, **2** error/incomplete.

## Local storage and credentials

Local [bbolt](https://github.com/etcd-io/bbolt) databases use AES-256-GCM encryption:

| File | Contents |
| --- | --- |
| `vulman.db` | Stack & Code projects, findings, history, settings, and credentials. |
| `vulman-cve.db`, `vulman-nvd.db`, `vulman-osv.db`, `vulman-epss.db` | Downloaded vulnerability data, CPE dictionary, and EPSS scores. |
| `vulman-infra.db` | Infrastructure projects, credentials, findings, inventories, maps, and recovery state. |
| `vulman.key` | Encryption key. |

Paths are in **Configuration → File & Databases**. **Back up databases and key together while Vulman is stopped. Losing the key makes the data unreadable.** Encryption does not protect against access through your OS account or possession of both files and key.

Blank credential fields keep saved values; **Remove stored key** applies on save. Environment overrides: `NVD_API_KEY`, `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `SNYK_TOKEN`, `GITHUB_TOKEN`.

## Desktop security

The bundled interface uses the Wails bridge; remote integrations use outbound connections. Google sign-in uses a temporary local callback. Repository and advisory links open in the system browser.

## Existing workspaces

Workspaces upgrade automatically with atomic, interruption-safe migrations. Returning to an incompatible older build requires a matching database/key backup.

Switch folders through **Configuration → Use this folder**; it loads that workspace and stops active assessments. **Use default** resets the choice; `--data-dir` overrides it for one launch. Close other Vulman processes using the same database.

Default locations: macOS `~/Library/Application Support/Vulman`; Windows `%AppData%\Vulman`; Linux `$XDG_CONFIG_HOME/Vulman` or `~/.config/Vulman`.

## Development and builds

| Command | Purpose |
| --- | --- |
| `make test` | Go tests with the race detector. |
| `make test-ui` | UI behavior tests. |
| `make test-tooling` | Release and OAuth configuration tests. |
| `make check` | Go static checks (`go vet`). |
| `make build` | Desktop executable in `dist/`. |
| `make benchmark` / `make benchmark-ui` | Storage and UI benchmarks. |

UI and tooling tests are grouped by module in `tests/`; Go tests stay beside their packages. UI tests/benchmarks require Node.js; no npm dependencies. Live GCP tests are opt-in; setup variables are documented in the [integration tests](internal/infrastructure/live_gcp_test.go).

### UI translations

Copy `cmd/vulman/locales/en.json` to a language-tag filename such as `pt-BR.json`. Set `name`/optional `locale`, translate `messages` and `error_<code>` entries, and preserve keys/placeholders. Rebuild to include it; missing translations fall back to English.

### Google sign-in for release maintainers

Register a Google OAuth [Desktop app client](https://developers.google.com/identity/protocols/oauth2/native-app), configure its consent screen, and complete required verification. Import its JSON before building:

```sh
python3 scripts/configure_google_oauth.py --file /absolute/path/to/desktop-client.json
make release-macos
```

For Actions builds, set **`VULMAN_GOOGLE_OAUTH_CLIENT_JSON`** as a repository secret. No client is supplied by default; user credentials remain encrypted per project.

### Automatic GitHub releases

Pull requests and pushes to `main` run release-tooling/UI tests, Go static/race checks, and packaging checks for every platform, without publishing releases or updating download links. Set **Release checks** as a required check in your branch rules to enforce them before merging.

Update the UI version in `cmd/vulman/ui/index.html`, update `CFBundleShortVersionString` and increment `CFBundleVersion` in `packaging/macos/Info.plist`. Commit and push, then push a matching tag:

```sh
git tag -a v2.0.1 -m "Vulman v2.0.1"
git push origin v2.0.1
```

Actions publishes all platform binaries and `SHA256SUMS`, then verifies published digests and download URLs before opening a README update PR. Merge that PR to activate the links; version bumps do not change them. Enable **Allow GitHub Actions to create and approve pull requests** in **Settings → Actions → General**. The workflow uses `GITHUB_TOKEN` and does not auto-merge.

For recovery, open **Actions → Release → Run workflow** on the default branch, enter an existing tag, and choose **release** to rebuild/publish or **readme** to verify existing downloads and retry only the README PR. Recovery preserves the tag's source commit; source-code fixes require a new tag. Failed uploads retain their draft, and published assets are never overwritten.

### Platform packaging

Outputs go to `dist/`. `make release` builds Linux/Windows and, on a Mac, macOS.

| Command | Output |
| --- | --- |
| `make release-macos` | Universal app/scanner; requires Xcode Command Line Tools. Ad-hoc signed ([signing guide](https://v3.wails.io/guides/build/macos/)). |
| `make release-windows` | x64/ARM64 app/scanner with icons. |
| `make release-linux` | x64/ARM64 app/scanner, desktop entry, and icon. |

Linux menu integration needs the executable on `PATH` and the desktop entry/icon installed for your user. Icon changes require regenerating Windows resources with the [SVG renderer](packaging/macos/render-icon.swift) and [resource generator](packaging/windows/main.go).

## Project layout

```text
cmd/vulman/              Desktop launcher, workspace bridge, UI and locales
cmd/vulman-scan/         Standalone scanner CLI
internal/model/         Project inventory and findings
internal/store/         Encrypted workspace storage and migrations
internal/*db/           Local vulnerability databases
internal/sources/       Advisory clients and normalization
internal/engine/        Assessments and scheduling
internal/scanner/       Repository scanners
internal/infrastructure/ Cloud integrations, log rules, exposure and network maps
internal/remediation/   Public and optional AI guidance
```

## Primary references

- [NVD vulnerability API](https://nvd.nist.gov/developers/vulnerabilities)
- [CVE Services documentation](https://cveawg.mitre.org/api-docs/), [official CVE JSON distribution](https://github.com/CVEProject/cvelistV5)
- [OSV query API](https://google.github.io/osv.dev/post-v1-query/)
- [OpenAI Responses API](https://developers.openai.com/api/reference/resources/responses/methods/create)
- [Claude Messages API](https://platform.claude.com/docs/en/api/messages/create)
- [Composer audit](https://getcomposer.org/doc/03-cli.md#audit), [npm audit](https://docs.npmjs.com/cli/v8/commands/npm-audit/), [Snyk test](https://docs.snyk.io/developer-tools/snyk-cli/commands/test)

## Give a Star! ⭐

If you like or are using this project, please give it a **star**. Thanks!
