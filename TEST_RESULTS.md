# Verification record

Checked on 8 December 2026. This record describes the independent publishing copy; Desktop originals were inspected read-only.

## Existing tests and functional checks

20 backend tests; 3 frontend tests. Frontend production build and frontend lint passed. A real HTTP scan of the supplied loopback fixture completed with five potential findings, and its dashboard was captured.

## Checks not established

The two existing Playwright browser tests were attempted but could not launch headless Chrome within the execution sandbox. They are blocked, not passed. A separate supported browser session verified login and the actual scan dashboard. Full automated browser workflows and Nmap execution were not established by this pass.

## Database consistency check

The supplied Alembic upgrades completed, and the local fixture scan ran. However, `alembic check` exited 255 and reported foreign-key additions when comparing the migrated SQLite schema with ORM metadata. Migration/model consistency is an unresolved source issue; no migration or application file was changed.

## Secrets and privacy review

The local backend .env contained a signing secret and was excluded. Account/target databases, previous reports and temporary exports were excluded. Generate a fresh signing secret for the publishing copy.

Gitleaks scans were supplemented by credential-named literal checks, notebook/source inspection, large-file review and a separate scan of BroFarmAi history. Pattern scanning cannot prove the absence of every secret or private record. No credential was tested against a provider.

## JavaScript dependency audit

`npm audit` reported the following affected installed packages from the existing lockfile. The table includes transitive and development dependencies; a registry match does not establish reachability in this application. No lockfile or application source was changed.

| Package | Severity | Direct dependency |
| --- | --- | --- |
| `cross-spawn` | critical | no |
| `minimatch` | high | no |
| `ws` | high | no |

<details>
<summary>Registry advisory references</summary>

- [ws: Memory exhaustion DoS via unbounded automatic pong responses](https://github.com/advisories/GHSA-37g9-w4hg-h9qr)
- [minimatch: minimatch.escape() output matches more or less than the literal input](https://github.com/advisories/GHSA-c859-jr93-m5j4)
- [minimatch: Quadratic compile time for long wildcard patterns (regression in 11.0.0 `mergeRows`)](https://github.com/advisories/GHSA-cf2h-pxjq-68xw)
- [cross-spawn: Command injection on Windows when spawning batch files](https://github.com/advisories/GHSA-ghv9-86vm-4v8m)
- [minimatch: Global pattern cache retains large expansions, enabling memory exhaustion](https://github.com/advisories/GHSA-hqmv-qgp3-jx75)
- [cross-spawn: Argument injection on Windows via backslashes before a double quote](https://github.com/advisories/GHSA-m6qr-m48x-3xhh)
- [cross-spawn: Command injection on Windows when the command is not a plain program name or path](https://github.com/advisories/GHSA-w3gc-668g-rf8f)

</details>

## Python dependency audit

`pip-audit` matched known advisories for these installed runtime packages. Versions were resolved from the unchanged requirements; this is not a reachability assessment.

| Package | Installed version | Distinct reported IDs |
| --- | --- | --- |
| `cryptography` | `46.0.7` | 4 |

The audit also flagged environment packaging tools (`pip`, `setuptools`), which are outside application source and are reported separately from runtime packages.

## Source preservation

Application source, dependency manifests, model artifacts and notebook bytes are preserved. Changes are limited to README/documentation, custom SVG assets, genuine screenshots, .gitignore and an example environment file. Generated caches/dependencies are excluded. Existing source issues are documented rather than silently repaired. No new license was added.
