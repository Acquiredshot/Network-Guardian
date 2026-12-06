# Security Mitigations & Fixes — Health Check 2026-12

This document records every fix, security mitigation and dependency change made
during the December 2026 full health check (branch `chore/health-check-2026-12`).

## 1. Security mitigations

| # | Severity | Area | Issue | Mitigation |
|---|----------|------|-------|------------|
| S1 | **Critical** | `soap_probe.py`, `soap_probe2.py` | A real router admin password and router serial number were hardcoded in a public repository. | Values removed. Scripts now read `NG_ROUTER_URL`, `NG_ROUTER_USER`, `NG_ROUTER_PASSWORD`, `NG_ROUTER_SERIAL` from the environment and exit if no password is set. **Action required:** the old password remains in git history — rotate the router admin password. Rewriting history would require a force-push and was intentionally not done. |
| S2 | **High** | Dashboard `/api/event-fabric/intake`, `/api/security-graph/summary` | Completely unauthenticated: any host that could reach the dashboard port could inject forged security events into the Event Fabric and Security Graph. | New `Dashboard._event_fabric_authorized()` gate. If `NG_EVENT_FABRIC_TOKEN` is set, callers must send it in `X-Event-Fabric-Token` or `Authorization: Bearer <token>` (constant-time compare). If unset, only loopback clients are accepted (default same-host adapters keep working). MASK/PakShield adapter scripts send the token automatically when the env var is set. |
| S3 | Medium | Dashboard graph summary | Response leaked the SQLite `db_path` and raw exception text. | Both removed; generic `Internal error` message, details only in server logs. |
| S4 | Medium | Dashboard login redirect | `Location: /login?next=<path>` echoed the raw request path (CR header injection / scheme-relative open redirect). | New `_safe_next()` strips control characters and refuses `//host`, absolute and backslash targets. |
| S5 | **High** | `SafeWebBrowsingAgent` SSRF guard | Redirects were followed automatically without re-checking the target, so a public page could bounce the agent to `127.0.0.1`, `169.254.169.254`, etc. Guard also missed `0.0.0.0`/`::`, IPv4-mapped IPv6 (`::ffff:127.0.0.1`), 6to4, multicast, reserved ranges, `.localhost`/`.internal` names, and trailing-dot / bracketed hosts. | Redirects are now followed manually (max 5) and every hop passes the SSRF guard; refused hops produce an `ssrf_redirect` signal. Guard rewritten (`_ip_is_non_public`) to cover all the above. List-only mode (`fetch_content=False`) no longer performs DNS lookups. Response streams are closed after reading. |
| S6 | Medium | `fetch_patches.py` | Sent dashboard admin credentials with TLS verification disabled (`verify=False`). | Verification on by default. `NG_TLS_CA_BUNDLE` for self-signed dashboards; `NG_INSECURE_TLS=1` explicit opt-out. |
| S7 | Low | Repository hygiene | `dashboard.log`, `dashboard_stderr.log`, `test_results.txt` were committed and exposed local Windows usernames/paths and login-attempt logs. | Untracked and added to `.gitignore` (with `*.log`). |
| S9 | Medium | `ng-probe` / `ng-sentinel` `--password` | The operator password was passed on the command line, so every local user could read it in the process list (`ps`, `/proc/<pid>/cmdline`). The `run_local_probe.py` / `run_persistent_probe.py` launchers also passed the literal string `"<password>"` as the password. | New shared options (`add_credential_args` / `resolve_credentials` in `agent/probe.py`, used by both tools): `NG_PROBE_PASSWORD` (+ `NG_PROBE_USERNAME`) env vars, `--password-stdin`, `--password-file PATH` (warns if group/other readable), or the interactive `getpass` prompt. Precedence: stdin > file > env > deprecated flag. `--password` / `-p` still works but prints a deprecation warning and is blanked in the in-process `sys.argv`. Launchers no longer pass any password (credentials are inherited from the environment / cached token). **Note:** a password typed with the deprecated flag is still visible to other users for the life of the process on Linux — the scrub only protects in-process views, so migrate to the new options. |
| S10 | Low | Dashboard `POST /api/wifi/scan` | CSRF-exempt (no `X-Requested-With` check) unlike every other state-changing POST; relied only on `SameSite=Strict`. | Exemption removed: the header is now required (403 otherwise). Session auth (401) and POST-only (405) unchanged. The dashboard-generating `_rebuild_all.py` template now sends the header. |
| S8 | Info | `cli/hud.py` | SHA-1 used for radar placement flagged by linters. | Marked `usedforsecurity=False` (non-cryptographic use). |
| S11 | Medium | Operator-supplied `urlopen` targets | `urllib.request.urlopen` accepts `file:`, `ftp:`, `data:` and custom schemes, so a mis-set base URL could read local files. | New `network_guardian.utils.http.require_http_url` / `require_http_request` allow only `http` and `https` (rejects empty, missing host, and `//host`). Wired in front of every `urlopen` / `opener.open` in the probe, cloaking, wolfpak client, covert comms, email scanner, defensive scanner, `start_all.py`, `flood_watchdog.py`, `scan_endpoints.py`, `probe_router.py`, and `NSEP/tools/verify.py`. |

## 2. Bug fixes

| # | Area | Bug | Fix |
|---|------|-----|-----|
| B1 | Dashboard `/api/wifi/scan` | Async handler was dispatched through the synchronous route table; it returned an un-awaited coroutine and the connection was silently dropped — the endpoint never worked (GET or POST). | Dispatched with `await` in `_handle_client`; only POST accepted (GET → 405). |
| B2 | `jarvis/jarvis_ear.py` | f-string with backslash escapes / reused quotes is a **SyntaxError on Python 3.11**, while the project declares `requires-python >=3.11`. | Rewritten; verified to compile on 3.11. |
| B3 | `jarvis_gui.py` | Voice-init error handler's `lambda` referenced `exc` after the `except` block cleared it → `NameError` instead of showing the error. | Message bound before scheduling the callback. |
| B4 | `fix_dashboard.py` | One-off patch script that did not parse (SyntaxError), hardcoded another developer's `C:\Users\CodyC\...` path, and would overwrite `dashboard.py` if run. | Removed. |
| B5 | `tests/test_web_browsing_agent.py` | 4 tests depended on the host DNS resolver and failed on networks that return private/benchmark (198.18.0.0/15) answers. | Autouse hermetic-DNS fixture. |

### 2b. Lint / code-quality cleanup (`ruff`)

Ruff 0.17 with the project's previous (implicit, ever-growing default) rules reported **1,395** findings
on `ruff check .`; with the explicit ruleset now committed in `pyproject.toml`
(`E9, F, E711-E714, E721, E722, E731, B, S`) the same tree reported **2,256** (1,498 of them
`assert` in tests). After this pass: **0** (`ruff check .` → "All checks passed!", including `NSEP/`).
`tests/test_lint_clean.py` runs ruff in the test suite so it stays clean.

| Category | Count (before) | Resolution |
|----------|---------------|------------|
| F401 unused imports | 265 | Removed (autofix). Verified no other module imports the removed names; `__init__.py` re-exports are intentional → per-file ignore. |
| F541 / E401 | 57 / 8 | Autofixed. |
| F841 unused variables | 34 | Renamed to `_name` or dropped unused `as e` (keeps the call and any side effects). |
| F811 / F601 | 7 / 1 | Duplicate imports removed; duplicate `"firewall scan"` key in `jarvis_core.py` removed (the later value, which already won, is kept). |
| S110 / S112 `except: pass` / `continue` | 48 | Now `logger.debug("Ignored non-fatal error in <fn>()", exc_info=True)` (+ same `continue`). Behavior unchanged; visible with `--verbose`. |
| E722 bare `except` | 2 | `except (TypeError, ValueError)` for a `float()` parse; `except OSError` around `proc.kill()`. |
| B905 / B007 / B904 | 20 / 16 / 3 | `zip(strict=False)` (explicit, same behavior), unused loop vars → `_i`, `raise … from None`. |
| S608 SQL string building | 10 | Reviewed: only fixed column/table fragments and whitelisted ORDER BY are interpolated; all values are bound parameters → `# noqa: S608`. |
| S105 / S108 / S103 / S602 / S501 | 8 | Reviewed false positives or intentional (enum names like `REVOKE_TOKEN`, malware-watch paths `/tmp/`, `chmod 755` on a generated shell script, `chcp` needs `shell=True`, router self-signed cert in a lab probe) → line-level `# noqa` with the rule id. |
| Tests: S101, E712, B007 | ~1,500 | Per-file ignore for `tests/**` (pytest asserts, `== True` style). |

**Rules intentionally ignored project-wide** (documented in `pyproject.toml`): `S603`/`S607` (subprocess with fixed argument lists for system utilities, never `shell=True` with user input), `S310` (`urlopen` on operator-supplied base-station URLs), `S104` (the literal `0.0.0.0` in blocklists/comparisons; default bind is `127.0.0.1`), `S311` (`random` used for jitter / decoys / synthetic data only).
**Skipped as risky/out of scope:** style-only rules (E701/E702 multi-statement lines, E402 import order, E741 names — not enabled) and stylistic refactors; no code was reformatted.

## 3. Tests

* Main suite: **719 passed / 4 failed → 797 passed / 0 failed** (new tests:
  `tests/test_web_browsing_agent.py::TestSsrfGuardHardening`,
  `tests/test_health_check_2026_12.py`, `tests/test_probe_credentials.py`,
  `tests/test_dashboard_wifi_csrf.py`, `tests/test_lint_clean.py`).
* NSEP suite: **88 passed**.
* `pip-audit`: 1 vulnerable package before (pytest 8.4.2, PYSEC-2026-1845) → **0 known vulnerabilities**.

## 4. Dependency changes

| Package | Old constraint (installed) | New constraint (locked) | Notes |
|---------|---------------------------|-------------------------|-------|
| psutil | `>=5.9,<7` (6.1.1) | `>=7.0,<8` (7.2.2) | Full suite passes. |
| watchdog | `>=4.0,<7` (6.0.0) | `>=6.0,<8` (7.1.1) | Full suite passes. |
| reportlab | `>=4.0,<5` (4.5.1) | `>=4.0,<6` (5.1.3) | Full suite incl. PDF reporter tests passes. |
| pytest (dev) | `>=7.0,<9` (8.4.2) | `>=9.0.3,<10` (9.2.0) | Fixes PYSEC-2026-1845. |
| pytest-asyncio (dev) | `>=0.23,<1` (0.26.0) | `>=1.0,<2` (1.5.0) | `asyncio_mode = "auto"` unchanged. |
| `requirements.lock` | pip-compile, Python 3.14, stale | regenerated with `uv pip compile --generate-hashes --python-version 3.11` | Matches `.python-version` (3.11); sha256 hashes kept. Regenerated again when `aiohttp` was added. |
| aiohttp | (undeclared) | `>=3.11,<4` (3.14.5) | Required by `wolf_pak_security.event_fabric.intake_server`. |
| pip-audit (dev) | (ad-hoc) | `>=2.7,<3` | Now a dev extra so CI can run it. |

All other runtime dependencies (requests 2.34.2, lxml 6.2.1, rich 15.0.0,
psycopg 3.3.9, beautifulsoup4 4.15.0, pyyaml 6.0.4, langchain-core/langgraph 1.x)
were already at the latest version allowed by — and equal to — current releases.

### Held back
* ~~`setuptools` `<76`~~ — lifted. CI pip-audit flagged setuptools 79.0.1
  (PYSEC-2026-3447 / GHSA-xmj3-9gf7-h52w, fixed in 84.1.0). Pin is now
  `>=84.1,<86`.
* `PyQt5` (optional desktop UI) left as-is; PyQt6 is a breaking API migration.
* NSEP service requirements use unpinned/lower-bound specs and resolve to
  current releases; left unchanged (its 88 tests pass on current versions).

## 5. Environment variables

| Variable | Used by | Purpose |
|----------|---------|---------|
| `NG_ROUTER_URL` | `soap_probe.py`, `soap_probe2.py` | Router base URL (default `https://192.168.1.1`). |
| `NG_ROUTER_USER` | same | Router username (default `admin`). |
| `NG_ROUTER_PASSWORD` | same | Router password. **Required** — the scripts exit if it is unset. |
| `NG_ROUTER_SERIAL` | `soap_probe2.py` | Router serial number for the recovery-flow probe. |
| `NG_EVENT_FABRIC_TOKEN` | Dashboard intake / graph summary; MASK/PakShield adapters | Shared secret. When set, callers must send it (`X-Event-Fabric-Token` or `Authorization: Bearer`). When unset, only loopback clients are accepted. **Breaking change** if MASK or PakShield run on another host: set this on both sides or events are rejected. |
| `NG_TLS_CA_BUNDLE` | `fetch_patches.py` | Path to a CA/cert file for a self-signed dashboard. |
| `NG_INSECURE_TLS` | `fetch_patches.py` | Set to `1` to disable TLS verification (not recommended). Verification is on by default. |
| `NG_PROBE_PASSWORD` | `ng-probe`, `ng-sentinel` | Operator password (preferred over `--password`). |
| `NG_PROBE_USERNAME` | same | Operator username (preferred over `--username`). |
| `NG_BASE` | `ng-probe` | Base-station URL (preferred over `--base`). |
| `NG_KEY` | `ng-probe` | Fleet / API key (preferred over `--key`). |
| `NG_BOOTSTRAP_ADMIN_PASSWORD` | Dashboard first-run | Deterministic admin password; otherwise a random one is generated. |
| `JWT_SECRET` | SaaS mode | Enables the multi-tenant control plane. |
| `NSEP_DASHBOARD_URL` / `NETWORK_GUARDIAN_DASHBOARD_URL` | Dashboards | Reciprocal "switch platform" links. |
| `CI` | GitHub Actions | Set to `true` in CI. |

## 6. Remaining recommendations
1. **Rotate the router admin password immediately** (S1). The old password was committed to this **public** repository and is still in git history. Removing it from history would need a force-push and was intentionally not done. Coordinate any history rewrite (`git filter-repo` / BFG) with every clone.
2. Set `NG_EVENT_FABRIC_TOKEN` on the dashboard and any remote MASK/PakShield adapters (breaking change if they are not on the same machine).
3. Replace any remaining operator use of the deprecated `ng-probe --password` flag with `NG_PROBE_PASSWORD` / `--password-file` / `--password-stdin`. In-repo launchers and service units no longer pass `--password`.
4. PyQt5 (optional desktop UI) and a move to PyQt6 remain out of scope.
