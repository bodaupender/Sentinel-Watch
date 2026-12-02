# P8-08 frontend evidence

Raw browser evidence for `PHASE_8_P8_08_FRONTEND_VERIFICATION_REPORT.md`.

## What is here

| Path | Contents |
|---|---|
| `route-matrix.json` / `.csv` | one row per (route, scenario): verdict, retry control, table rows, `#root` children, observed DOM text, evidence file and capture time |
| `summary.json` | verdict counts, routes that crash, routes where a failure renders as an empty state |
| `runs/<stamp>-<head>/runtime.json` | ports, temp DB path, git head, seeded ids, notes |
| `runs/<stamp>-<head>/seed.json` | every seeding HTTP call and the row ids it produced |
| `runs/<stamp>-<head>/proxy.log` | every proxied request: timestamp, mode, method, path, status |
| `runs/<stamp>-<head>/mode-history.json` | every mode switch with a timestamp |
| `runs/<stamp>-<head>/browser/*.json` | one record per page observation (`POST /__evidence`) |
| `runs/<stamp>-<head>/console/*.txt` | captured console exceptions for the crashing pages |
| `runs/<stamp>-<head>/screenshots/*.png` | best-effort captures (partly under-painted when the window was occluded) |
| `runs/<stamp>-<head>/logs/*.log` | harness and Vite output |
| `runs/20261129T031011Z-…-failed-bootstrap/` | retained failed seed attempt, kept for audit |

`runs/20261129T031121Z-e3cce92` holds the success/empty baseline; `runs/20261130T005106Z-e3cce92`
holds the failure/auth/recovery sweep. Twelve dashboard records from a stuck iframe attempt and the
`c-http500-*` records taken during a crash cascade are preserved but **not** used as evidence;
`route-matrix.json` only references the records that were reviewed.

## How it was produced

```bash
# 1. isolated stack: temp SQLite, backend :8121, proxy :8120, evidence run dir
python scripts/phase8_p8_08_frontend_verify.py serve

# 2. frontend pointed at the proxy (the harness writes vite.p8-08.config.mjs)
cd frontend
P8_08_FRONTEND_DIR="$(pwd -W)" P8_08_API_TARGET="http://127.0.0.1:8120" \
P8_08_FRONTEND_PORT=3000 ./node_modules/.bin/vite \
  --config ../docs/phase8/p8-08-frontend-evidence/runs/<run>/vite.p8-08.config.mjs

# 3. switch fault modes (live | empty | http500 | unavailable | unauthorized | forbidden | auth_expired)
python scripts/phase8_p8_08_frontend_verify.py mode http500
curl -s http://127.0.0.1:8120/__state

# 4. reload each route in the browser and record the DOM; records are posted to /__evidence

# 5. rebuild the matrix
python scripts/phase8_p8_08_analyze_evidence.py
```

To continue in an existing run without reseeding:

```bash
P8_08_RUN_DIR=docs/phase8/p8-08-frontend-evidence/runs/<run> \
P8_08_DB=<database path from that run's runtime.json> \
P8_08_NO_SEED=1 python scripts/phase8_p8_08_frontend_verify.py serve
```

## Reading a record

Each `browser/*.json` record contains `routeId`, `route`, `scenario`, `urlPath`, `heading`,
`roleAlerts`, `retryLabel`/`retryButtons`, `tableRows`, `text` (visible page text), and
`rootChildren`. `rootChildren === 0` means React unmounted the whole app — a crash, not an empty
state.

A page that shows an empty table with no `role="alert"`, no retry control and unchanged empty copy
is recorded as a swallowed failure, not as a pass. That judgement is made in
`scripts/phase8_p8_08_analyze_evidence.py` (`MANUAL` table) and written into `review_note`.

## Caveats

* These are local dev-server observations. They are not a production build, not a Cloudflare
  deployment, and not PostgreSQL.
* Cookies are HttpOnly and the access token lives in memory, so each observed page was loaded with
  a full page load; that is also how recovery after a crash was possible.
* Screenshots in the second run were taken while the desktop window was occluded; trust the DOM
  text and `proxy.log` when they disagree with an image.
