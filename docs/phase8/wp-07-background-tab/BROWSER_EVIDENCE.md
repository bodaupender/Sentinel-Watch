# WP-07 — Browser evidence

**Status: NOT PRODUCED for the paused state. Foreground states rely on the existing P8-08 browser
evidence plus the new executable page tests.**

## Why the paused state is not browser-captured

A paused query requires TanStack's `focusManager` to report an unfocused document (or
`onlineManager` to report offline). The available browser automation drives a **focused** tab in
this environment: there is no tool to blur the document, throttle the network to offline, or
dispatch a `visibilitychange` that TanStack would accept as a real focus change. Faking it from
page script would only re-test a mock, not the integration.

Instead, the paused state is driven through TanStack's own `focusManager.setFocused(false)` and
`onlineManager.setOnline(false)` in `frontend/src/pages/__tests__/wp07-background-tab.test.tsx`.
Those are the exact signals the library subscribes to in a browser, so the resulting query state
and the render branches exercised are the production ones.

## Foreground states in this package

`npx vitest run` renders every corrected page in jsdom with the real components: success, valid
empty, HTTP 500, 401, 403, recovery. Those assertions are executable evidence for the DOM the
browser would show; they are not screenshots.

The prior real-browser evidence for the same pages (success / empty / HTTP 500 / network-down /
401 / 403) is in `docs/phase8/p8-08-frontend-evidence/` and predates WP-07's paused-state change;
it remains valid for the foreground layouts, which WP-07 did not alter.

## How to reproduce in a real browser (operator, optional)

```bash
# 1. isolated stack (temp SQLite, fault proxy on :8120, backend on :8121)
backend/.venv/Scripts/python.exe scripts/phase8_p8_08_frontend_verify.py serve

# 2. in another shell, run the Vite dev server with the generated config the harness prints
cd frontend
P8_08_FRONTEND_DIR="$(pwd)" P8_08_API_TARGET=http://127.0.0.1:8120 \
  npx vite --config <run_dir>/vite.p8-08.config.mjs

# 3. sign in with the credentials printed by the harness, then switch fault modes
backend/.venv/Scripts/python.exe scripts/phase8_p8_08_frontend_verify.py mode empty
backend/.venv/Scripts/python.exe scripts/phase8_p8_08_frontend_verify.py mode http500
backend/.venv/Scripts/python.exe scripts/phase8_p8_08_frontend_verify.py mode live

# 4. for the paused state: leave the tab, stop the backend, return to the tab
#    (Retry paused) — the page must show "Waiting to retry", not an empty table.
```

This was not run in this work package: it starts a backend, a proxy and a dev server, and its
paused scenario still depends on a human leaving and returning to the tab.
