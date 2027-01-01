# Cloudflare Free-Plan Private Operational Path Rule

**Date:** 1 January 2027
**Status:** Prepared only. Not applied. Cloudflare configuration needs separate approval.

## Plan constraint

Cloudflare's custom rules availability table lists regex support as **No** for Free and Pro plans. The earlier proposed `matches` expression is not valid on the Free plan. Use plain string operators and the supported `url_decode` function instead.

## Compatible custom rule

Create one custom rule on the `sentinelwatch.us.ci` zone, with action **Block**:

```text
(
  lower(http.host) in {"api.sentinelwatch.us.ci" "api-test.sentinelwatch.us.ci"}
  and (
    lower(url_decode(http.request.uri.path, "r")) eq "/ready"
    or lower(url_decode(http.request.uri.path, "r")) eq "/health/detailed"
    or lower(url_decode(http.request.uri.path, "r")) eq "/metrics"
    or lower(url_decode(http.request.uri.path, "r")) wildcard "*/ready/*"
    or lower(url_decode(http.request.uri.path, "r")) wildcard "*/health/detailed/*"
    or lower(url_decode(http.request.uri.path, "r")) wildcard "*/metrics/*"
  )
)
```

Notes:

- `url_decode(..., "r")` decodes `%2F` and double-encoded `%252F` recursively.
- `lower` and `wildcard` cover case and prefix/trailing-slash variants.
- `in` and `eq` and `wildcard` are available on the Free plan; no `matches` regex is used.
- The host condition limits the rule to both API hostnames and avoids blocking unrelated dashboard paths.
- After applying, test both hostnames with plain, trailing-slash, `%2F`, double-encoded, mixed-case and leading-slash variants. Confirm 403 for every variant.

## Backend defense in depth (already deployed)

`PrivateOperationalPathMiddleware` in `backend/src/sentinelwatch_backend/main.py` rejects `/ready`,
`/health/detailed` and `/metrics` variants for public hostnames after decoding, case folding,
backslash conversion and path normalization. It returns 404 JSON with `Cache-Control: no-store`
and no redirect. Plain loopback probes to `127.0.0.1:8001` remain allowed for local monitoring.

Live result on 1 January 2027: encoded paths return 404 on both API hostnames even before the
Cloudflare rule is applied.
