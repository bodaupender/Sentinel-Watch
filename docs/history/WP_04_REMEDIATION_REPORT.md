# WP-04 — ORGANIZATION AND SESSION STATE HYGIENE (SW-006)

**Authorization:** APPROVED — WP-04 only
**Date:** 2026-11-30
**Branch / HEAD:** `main` @ `e3cce92d24a7aa4550ffd175d6da959f349b3816` (unchanged, nothing committed)

| Finding | Severity | Status |
|---|---|---|
| **SW-006** stale `selectedOrganizationId` survives re-login and causes unrecoverable 403s | MEDIUM | **FIXED AND VERIFIED** |

---

## 1. Root cause

Three independent gaps produced the same symptom:

1. **Store initialisation.** `selectedOrganizationId` was read once from
   `localStorage['sentinelwatch-organization']` when the module loaded and was only cleared by an
   explicit `logout()`. `login()` never touched it, and the failure paths of `refreshAccessToken()`
   and `checkAuth()` reset `user`/`accessToken`/`isAuthenticated` but left the organization id in
   place. A session that ended by expiry (not by pressing Sign out) therefore handed the next
   identity the previous user's tenant.
2. **Header reconciliation was too late and did not recover the page.** `Header` replaced an invalid
   selection with the first organization, but only after `/api/v1/organizations` resolved, and it
   did not refetch the queries that had already failed with the stale header. Those pages sat on
   "Access denied", which the shared error state deliberately shows **without** a Retry button, so
   there was no in-app way back. When the user had no organizations at all, the effect did nothing
   and the stale id stayed forever.
3. **No identity check.** The organization was never validated against the authenticated user's
   memberships before being used or persisted.

**Backend contract (unchanged, verified):** `get_current_organization` joins
`OrganizationMembership` on `current_user.id`; a header naming a foreign tenant matches zero rows
and raises **403 "No active organization membership for this request"**. Server-side isolation was
never the defect — the client kept sending a tenant the user could not access and had no recovery.

---

## 2. Files changed

| File | Change |
|---|---|
| `frontend/src/hooks/useAuthStore.ts` | resolve tenant at login from the user's memberships; clear tenant state whenever a session ends (refresh/checkAuth failure); small `persistOrganizationSelection` / `endSession` helpers |
| `frontend/src/components/layout/Header.tsx` | reconcile only after the organizations request settles; clear when there is no authorized organization; invalidate non-organization queries when the selection is corrected so 403 pages refetch |
| `frontend/src/hooks/__tests__/org-session.test.ts` | **new** — 6 store lifecycle tests |
| `frontend/src/components/layout/Header.test.tsx` | **new** — 3 reconciliation tests |
| `frontend/src/pages/__tests__/api-states.test.tsx` | +1 test: 403 does not storm the API |

No backend, migration, configuration or other page was modified. WP-01 boundary and WP-02 Services
behaviour are untouched and still covered by their tests.

---

## 3. Implementation

### 3.1 Login resolves the tenant before the app renders authenticated pages

```ts
const organizationId = await resolveOrganizationForSession(access_token, get().selectedOrganizationId)
set({ user, accessToken, isAuthenticated: true, isLoading: false, selectedOrganizationId: organizationId })
persistOrganizationSelection(organizationId)
```

`resolveOrganizationForSession` fetches `/api/v1/organizations` with the new access token and:

* keeps the previous selection **only if the new user is a member of it**;
* otherwise uses the first authorized organization;
* if there are none — or the lookup fails — returns `null`, and removes the persisted id.

This closes the window in which authenticated pages could fire with a foreign header, and avoids
the 400 "Select an organization using X-Organization-ID" that a null selection would otherwise cause
for multi-organization users.

### 3.2 Every session end clears tenant state

`endSession(set)` sets `user`, `accessToken`, `isAuthenticated` and `selectedOrganizationId` to
null/empty and removes the storage key. It is used by `refreshAccessToken()` and `checkAuth()`
failure paths; `logout()` already behaved this way and now shares the persistence helper.

### 3.3 Header safety net

```ts
if (organizationsQuery.isLoading) return
if (!selectionIsValid && firstOrganization) {
  setSelectedOrganizationId(firstOrganization.id)
  void queryClient.invalidateQueries({ predicate: q => q.queryKey[0] !== 'organizations' })
} else if (!firstOrganization && selectedOrganizationId) {
  setSelectedOrganizationId(null)
}
```

Runs only when the server disagrees with the stored value, so a valid selection is preserved and no
extra refetch happens on ordinary navigation.

**No infinite retry was added.** The invalidation runs once per reconciliation; no 403 is retried in
a loop, and the shared 403 state still shows no Retry button (a 403 from role restrictions must not
be auto-retried).

---

## 4. Security implications

* **No authorization was weakened.** The backend still derives the tenant exclusively from a
  verified membership; the client now stops sending a tenant the user cannot access.
* **No cross-tenant exposure path was created.** A foreign id now never leaves the browser after
  login, and if it is somehow present the backend answers 403 (verified below).
* The organization header was never a trust boundary; this change only aligns client state with the
  server's decision.
* Clearing on session end also removes a small information leak (the next user on a shared
  workstation could see which tenant the previous user belonged to).

---

## 5. State lifecycle — before / after

| Event | Before | After |
|---|---|---|
| Login as user A | stored id kept from whoever used the browser last | selection validated against A's memberships; foreign id replaced |
| Select organization B | persisted | persisted |
| Navigate between pages | preserved | preserved (no reconciliation, no refetch) |
| Session expires (`checkAuth` / refresh fails) | user cleared, org id kept | user **and** org id cleared |
| Sign out | cleared | cleared |
| Login as user B | A's org id still sent → 403 storm, no recovery | A's org id never sent; B's first authorized org used |
| Membership revoked while running | stale id kept; pages stuck on "Access denied" | `/organizations` refresh clears id or selects another; failed queries refetch |
| User has no organizations | stale id kept forever | selection cleared; pages show the server's 403/empty state honestly |
| Page reload | stale id restored until Header effect ran | same restore, but effect now also refetches the failed queries |

---

## 6. Tests and results

| Command | Result |
|---|---|
| `npx vitest run src/hooks/__tests__/org-session.test.ts src/components/layout/Header.test.tsx` | **PASS** — 9/9 |
| `npx vitest run` | **PASS** — 11 files, **111 tests** (101 after WP-03 + 9 new + 1 403-storm test) |
| `npx tsc --noEmit` | **PASS** — `TSC_EXIT=0` |
| `npm run build` | **PASS** — `BUILD_EXIT=0`, `✓ built in 14.50s` |
| `npm run lint` | not run — no ESLint configuration exists (unchanged from WP-02/WP-03) |

Coverage of the required scenarios:

| # | Scenario | Test |
|---|---|---|
| 1-4 | Login A, select A org, logout, login B → A's org not reused | `org-session > does not reuse user A organization for user B` |
| 5-6 | Login again as A with a still-valid selection | `keeps a still-authorized selection when the same user logs in again` |
| 7 | Membership revoked (org no longer in list) | `Header > replaces a stale selection …` |
| 8 | Persisted id invalid | `replaces a persisted organization the user is not a member of` |
| 9 | 401 / session end | `clears the selection when the refresh token is rejected`, `does not keep tenant state after a failed checkAuth`, plus the existing page 401 test |
| 10 | 403 rendering | existing `api-states` 403 tests |
| 11 | Switching between authorized organizations | Header select sets + invalidates; store keeps a valid selection (no multi-org account available for a browser run — see §8) |
| 12 | No request storm | `api-states > does not storm the API with an invalid organization (403)` — ≤2 calls, count stable over 250 ms |
| 13 | Refresh / restart | `replaces a persisted organization…` (localStorage seed) + browser reload check |
| 14 | Session expiry and re-login | store tests above |
| 15 | WP-01/WP-02 regressions | full suite green |
| — | No cross-tenant visibility during transitions | backend 403 verified (below) + store tests asserting the id is replaced before authentication completes |

---

## 7. Browser verification (real app, seeded backend)

| Check | Result |
|---|---|
| Load `/agents` as `soc.p808` | 200 path: "Enrolled Agents (1)" renders, header present |
| Write a foreign organization id (`00000000-0000-4000-8000-000000000001`, a real organization the user is **not** a member of) into `localStorage['sentinelwatch-organization']`, reload | After load, storage was automatically rewritten to the user's authorized organization (`5bf2d90b-…`). Before the fix the id stayed and every request 403'd |
| Backend authorization with that stale header | `GET /api/v1/agents` with `X-Organization-ID: 00000000-…-0001` → **403** `{"detail":"No active organization membership for this request"}` |
| Same request with the member organization | **200** |
| Same request with no organization header | **200** (single-membership user resolves to their own organization) |
| Page content after reload | `role="status"` "Waiting to retry" — the headless browser document is `hidden`, so TanStack pauses the refetch (documented limitation, same as P8-09; not a 403 storm and not an error) |

The 403 evidence is direct proof that a stale id cannot expose another tenant's data, and that the
client now stops producing it.

---

## 8. Remaining limitations

1. **Multi-organization browser switch not exercised end-to-end** — the seeded database has one
   organization per user, so switching between two authorized organizations is covered by unit
   tests only. The selector UI and invalidation path are tested; a two-membership account would be
   needed for a full browser run.
2. **Session-expiry → re-login in the browser** was covered by store tests, not by letting the
   refresh cookie expire in the harness.
3. **`/organizations` failure** leaves the selection null (safe) and the header shows no selector;
   the user sees the server's honest 403/empty state until the next successful load.
4. **403 is still not auto-retried globally** by design: a 403 may be a genuine role restriction and
   retrying it automatically would loop. Recovery is triggered only when the tenant itself changes.
5. The tenant is persisted in `localStorage` (not a secret) and can be read by another local user of
   the same browser profile; clearing on session end limits this to the active session.
6. No backend test was added or needed: the backend contract was verified with live requests and its
   existing isolation tests remain unchanged.

---

## 9. Scope confirmation

WP-05…WP-10 untouched (no counter, compression, CSP or observability change). No backend, agent,
migration or configuration edit. No commit, push, deploy or submission; no `git reset`, `clean`,
`checkout` or `restore`. WP-01 error boundary and WP-02 Services hook fix remain intact and their
tests pass.

---

## 10. Git preservation

| Snapshot | Entries | Breakdown |
|---|---|---|
| Before WP-04 | 163 | 71 modified, 91 untracked, 1 deleted |
| After WP-04 (incl. this report) | 167 | 72 modified, 94 untracked, 1 deleted |

Additions: `Header.tsx` became modified (+1 M); `Header.test.tsx` and `hooks/__tests__/` are new
untracked paths (+2 ??); this report (+1 ??). `useAuthStore.ts` was already modified before WP-04.
No other tracked file changed.

**Classification:** SW-006 **FIXED AND VERIFIED** for identity separation, invalid-selection
recovery and 403 behaviour; multi-organization switching verified in tests but not in a live
two-membership browser session.

STOP — WP-04 complete; WP-05 not started.
