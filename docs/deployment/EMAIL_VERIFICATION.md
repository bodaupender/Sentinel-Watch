# Email verification and safe rollout

## Local installation

On a new private installation, leave public registration disabled. Follow the first-owner steps in the [README](../../README.md). Existing accounts keep access. The migration leaves their verification time empty. They can confirm their address from Settings → Profile using their password and a code. A changed address requires both proofs. An unverified email is unsuitable as a trusted recovery channel.

The first-owner CLI and private administrator provisioning create unverified accounts. Only use private provisioning where every organization administrator is trusted to create global logins. Enabling public sign-up disables administrator-created logins. Manage membership separately by verified user ID. Account roles and roles within the selected organization can differ.

## One registration policy for local and hosted dashboards

Both dashboards should use the same backend for shared accounts. Keep the local Vite API base empty for its trusted HTTPS proxy. Set the hosted build's `VITE_API_URL` to the HTTPS API origin. Allow the exact dashboard origins in the backend CORS configuration. Never put Brevo credentials in the frontend.

1. Keep `SW_BACKEND_AUTH__SELF_REGISTRATION_ENABLED=false` initially. Set `SW_BACKEND_AUTH__REGISTRATION_ADMIN_ID` to the existing installation administrator's user ID from their authenticated `GET /api/v1/auth/me` response. The user must have the admin account role and be an owner or admin in the selected organization. Organization ownership alone cannot alter global policy.
2. Set `SW_BACKEND_AUTH__REGISTRATION_POLICY_DIR` to an existing, dedicated absolute directory outside the repository. Limit write access to the service account and trusted operators. All workers must use the same persistent directory. Configuring either control makes registration start paused without a matching marker. With both controls omitted, the environment flag alone selects registration when Brevo is configured. Use dashboard mode for a shared server.
3. Review pending security mail before enabling the worker. Apply the mail settings below and restart the existing backend through its normal supervisor. Verify delivery to a mailbox you control. Set the master flag to true, restart and sign in again. In **Settings → Administration → Account registration**, choose **Open registration** and confirm. The service writes a marker bound to the configured administrator. Pausing removes it. Opening or pausing takes effect on subsequent requests across both dashboards.
4. Read `GET /api/v1/auth/register/status` for the public value `closed`, `unavailable` or `open`. This checks configuration only. A successful inbox test is still needed. The protected `GET` and `PUT /api/v1/auth/registration/settings` endpoints use the designated administrator. PUT accepts a boolean field named `enabled`.
5. To close registration, choose **Pause registration**. If the dashboard is inaccessible, disable the server flag and restart the backend. Keep the administrator and directory settings configured. They prevent public workspace owners from provisioning global accounts during a pause. The flag overrides a saved open marker, so clear the selection before re-enabling the flag. Existing logins and membership invitations are separate.

A successful signup creates a verified analyst who owns a new, empty organization. The server rejects duplicate usernames and email addresses case-insensitively, validates passphrases and records the creation in the new organization's audit log. The installation audit log records policy changes and rejected registration requests without the submitted password or code.

## Hosted installation

1. Back up PostgreSQL and verify the restore procedure. Check the existing identities and administrators, especially any previously created with a third party's address. Review any environment overrides on an existing service. The Blueprint defaults to closed sign-up.
2. In staging, configure these backend process variables. Use a restricted Brevo API key and a verified sender domain. Do not enable Brevo IP protection bypass; authorize the deployment's outbound IP instead. Keep the key out of the dashboard, Git, logs, browser variables and screenshots.

   | Variable | Purpose |
   | --- | --- |
   | `SW_BACKEND_NOTIFICATIONS__ENABLED` | Enable notifications |
   | `SW_BACKEND_NOTIFICATIONS__WORKER_ENABLED` | Enable the backend outbox worker |
   | `SW_BACKEND_NOTIFICATIONS__EMAIL_ENABLED` | Set to `true` to enable the centralized email outbox |
   | `SW_BACKEND_NOTIFICATIONS__PROVIDER` | `brevo` (production) or `mock` (tests only) |
   | `SW_BACKEND_NOTIFICATIONS__BREVO_API_KEY` | Private Brevo API credential |
   | `SW_BACKEND_NOTIFICATIONS__BREVO_SENDER_EMAIL` | Authorized sender address |
   | `SW_BACKEND_NOTIFICATIONS__FRONTEND_URL` | Public dashboard URL used in email links |
   | `SW_BACKEND_AUTH__SELF_REGISTRATION_ENABLED` | Set to `true` only for verified public registration |

3. Check database readiness and compare the installed revision with the repository's migration head. The registration switch adds no schema changes. Keep the JWT signing key stable across workers. Deploy the matching backend and dashboard together. A previous frontend cannot supply verification codes or the new account recovery pages.
4. Test delivery to a mailbox you control. In Settings verify an existing address first. Then enable sign-up in staging and use a new test address. Confirm delivery, successful registration and login, rejection of a used or expired code, resend throttling and access limited to the new organization. Confirm an existing user can still log in. Repeat on the deployed build before opening registration to reviewers. Use a separate demo organization containing sanitized data.
5. Monitor delivery failures and throttling. Confirm that the server sees distinct client IPs through the trusted proxy. Restrict forwarding trust to the proxy. Set provider spending limits. If delivery fails, close public registration and review provider status without copying secrets. Keep the schema for rollback. Downgrading the migration deletes proof records and verification timestamps.

## Notification email (Brevo)

All mail uses one path: the centralized notification outbox (`SW_BACKEND_NOTIFICATIONS__*`) and the Brevo REST adapter (`https://api.brevo.com/v3/smtp/email`). This includes registration and profile email-confirmation codes, forgot password, password reset, email verification/resend, invitations, membership and account-security notices, SOC notifications and reports. Local tests use the mock provider; no automated test sends real email. The legacy Resend integration and its configuration variables were removed because they had no remaining consumers.

Keep these rules before enabling public registration or recovery email:

- Set `SW_BACKEND_NOTIFICATIONS__EMAIL_ENABLED=true` only after the restricted
  Brevo API key, verified sender and `SW_BACKEND_NOTIFICATIONS__FRONTEND_URL`
  are set in the target environment.
- Verification codes use the same outbox, idempotency, retry classification,
  delivery tracking and audit logging as other security mail. The code is not
  stored in outbox payload metadata, and the rendered body is scrubbed after a
  terminal delivery result. One-time codes still expire after 15 minutes.
- Keep `SW_BACKEND_NOTIFICATIONS__ALERT_EMAIL_DELIVERY_ENABLED=false` until
  detection quality and suppression are validated. The organization policy
  must also allow alert email; both gates are required.
- Forgot-password and verification responses stay generic to avoid account
  enumeration. Reset, verification and invitation tokens are single-use,
  stored as keyed digests, and expire according to the notification settings.
- Delivery webhook: `POST /api/v1/notifications/webhooks/brevo` with the shared
  secret header or query parameter. Do not enable Brevo IP protection bypass;
  authorize the deployment's outbound IPs instead.

## API behavior

POST `/api/v1/auth/register/code` with only the email. Enter the newest code in the registration form, which submits `verification_code` with the account details to POST `/api/v1/auth/register`. No account is created until proof succeeds. For profile confirmation, use POST `/api/v1/auth/me/email/code` and PATCH `/api/v1/auth/me` with email, verification_code and current_password.

Codes expire after 15 minutes. The challenge table stores only keyed digests. Pending outbox bodies contain the code until terminal processing. A successfully queued replacement invalidates the previous code. A failed queue write rolls back the replacement. Delivery requests have a 60-second cooldown for each purpose and recipient. Shared fixed-hour limits are 4 per normalized address, 12 per client IP and 100 overall. Submission limits are 10 per address and 20 per IP per ten-minute window. Network failures after queueing consume delivery quota. The normal API limits also apply. HTTP 403 indicates closed sign-up or insufficient permissions, 429 signals throttling, and 503 signals unavailable delivery. Email verification proves mailbox access only.

## Testing and credentials

From the backend directory run `python -m pytest -q`. From the frontend directory run `npm run typecheck`, `npm run lint`, `npm run test:run` and `npm run build`. From the root run `python scripts/check_secrets.py`. Scan Git history separately before publication. Never commit runtime databases, agent identities, email codes, real enrollment tokens or unredacted telemetry. Rotate any exposed active credential at its issuer. File removal does not remove earlier copies.

The Phase 8 loopback scripts use a disposable test inbox for synthetic addresses. For interactive P8-08 testing, supply a unique disposable `SW_P808_PASSWORD` in the test process environment before starting. The password is omitted from runtime evidence. Phase 7 asks for a test address, password and delivered code. Use it only with an isolated mail-enabled test backend.
