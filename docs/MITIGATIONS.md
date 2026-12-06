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
| S8 | Info | `cli/hud.py` | SHA-1 used for radar placement flagged by linters. | Marked `usedforsecurity=False` (non-cryptographic use). |

## 2. Bug fixes

| # | Area | Bug | Fix |
|---|------|-----|-----|
| B1 | Dashboard `/api/wifi/scan` | Async handler was dispatched through the synchronous route table; it returned an un-awaited coroutine and the connection was silently dropped — the endpoint never worked (GET or POST). | Dispatched with `await` in `_handle_client`; only POST accepted (GET → 405). |
| B2 | `jarvis/jarvis_ear.py` | f-string with backslash escapes / reused quotes is a **SyntaxError on Python 3.11**, while the project declares `requires-python >=3.11`. | Rewritten; verified to compile on 3.11. |
| B3 | `jarvis_gui.py` | Voice-init error handler's `lambda` referenced `exc` after the `except` block cleared it → `NameError` instead of showing the error. | Message bound before scheduling the callback. |
| B4 | `fix_dashboard.py` | One-off patch script that did not parse (SyntaxError), hardcoded another developer's `C:\Users\CodyC\...` path, and would overwrite `dashboard.py` if run. | Removed. |
| B5 | `tests/test_web_browsing_agent.py` | 4 tests depended on the host DNS resolver and failed on networks that return private/benchmark (198.18.0.0/15) answers. | Autouse hermetic-DNS fixture. |

## 3. Tests

* Main suite: **719 passed / 4 failed → 755 passed / 0 failed** (36 new tests:
  `tests/test_web_browsing_agent.py::TestSsrfGuardHardening`,
  `tests/test_health_check_2026_12.py`).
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
| `requirements.lock` | pip-compile, Python 3.14, stale | regenerated with `uv pip compile --generate-hashes --python-version 3.11` | Matches `.python-version` (3.11); sha256 hashes kept. |

All other runtime dependencies (requests 2.34.2, lxml 6.2.1, rich 15.0.0,
psycopg 3.3.9, beautifulsoup4 4.15.0, pyyaml 6.0.4, langchain-core/langgraph 1.x)
were already at the latest version allowed by — and equal to — current releases.

### Held back
* `setuptools` build requirement stays `<76`: changing the build backend pin is
  out of scope for a health pass and not needed for any fix.
* `PyQt5` (optional desktop UI) left as-is; PyQt6 is a breaking API migration.
* NSEP service requirements use unpinned/lower-bound specs and resolve to
  current releases; left unchanged (its 88 tests pass on current versions).

## 5. Remaining recommendations
1. **Rotate the router admin password** (S1) and consider a history rewrite (BFG / `git filter-repo`) coordinated with all clones.
2. Set `NG_EVENT_FABRIC_TOKEN` on the dashboard and any remote MASK/PakShield adapters.
3. `ng-probe --password` exposes the password in the process list; prefer an env var / prompt.
4. ~500 ruff findings remain (mostly unused imports, broad `except: pass`); worth a dedicated lint pass with CI enforcement.
5. `/api/wifi/scan` is CSRF-exempt (relies on `SameSite=Strict` session cookies); consider requiring `X-Requested-With`.
