# Security Policy

## Supported Versions

SentinelWatch is under active development and is currently released as an Alpha
(Development Status :: 3 - Alpha in the package metadata). Security fixes are applied
to the latest published release line only.

| Version | Supported |
|---------|-----------|
| latest `main` / latest release tag | ✅ Yes |
| older releases | ❌ No |

## Reporting a Vulnerability

Please report security vulnerabilities privately to the maintainers via
[GitHub security advisories](https://github.com/bodaupender/Sentinel-Watch/security/advisories/new)
("Report a vulnerability" on the **Security** tab of this repository). Do not open a
public GitHub issue for anything security-related.

Include as much of the following as possible:

- The type of issue (e.g., authentication bypass, injection, insecure deserialization).
- The affected component (agent, backend, dashboard, deployment configuration).
- Step-by-step instructions or a proof of concept to reproduce the issue.
- The potential impact, including how an attacker might exploit it.
- Suggested remediation, if you have one.

We aim to acknowledge reports within a few days and to keep reporters informed about
the remediation timeline. Please avoid public disclosure until a fix has been released.

## Scope

In scope:

- The backend REST API, authentication/JWT handling, and agent-facing API.
- The Windows agent (telemetry collection, transport security, credential handling).
- Dashboard security headers, authentication flows, and tenant isolation.
- Deployment guidance in `docs/deployment/`.

Out of scope:

- Vulnerabilities in unsupported or older releases.
- Issues requiring already-compromised host credentials or physical access with user
  interaction.
- Denial-of-service issues that require unrealistic resource exhaustion.

## Implemented Security Controls

See [docs/security/ENTERPRISE_SECURITY_CONTROLS.md](docs/security/ENTERPRISE_SECURITY_CONTROLS.md) for the implemented controls, configuration options, deployment prerequisites and known limitations (including that end-to-end mTLS requires deployment provisioning and that agent tamper detection is not prevention). Executed verification results are recorded in [deliverables/ENTERPRISE_SECURITY_IMPLEMENTATION_REPORT_2026-12-23.md](deliverables/ENTERPRISE_SECURITY_IMPLEMENTATION_REPORT_2026-12-23.md) and [deliverables/FINAL_INTEGRATION_VERIFICATION_REPORT_2026-12-23.md](deliverables/FINAL_INTEGRATION_VERIFICATION_REPORT_2026-12-23.md).

## Security Expectations for Deployments

- Set a strong, randomly generated `SW_BACKEND_AUTH__JWT_SECRET` in every real
  deployment; the placeholder default is rejected in production mode.
- Keep `SW_BACKEND_SERVER__DEBUG=false` in staging and production (debug mode is for
  local development only).
- Serve the backend over HTTPS with valid certificates; agent-to-backend traffic should
  use TLS. End-to-end mTLS is not operational until certificates are issued, enrolled,
  rotated and verified by a trusted reverse proxy or TLS server listed in
  `tls.trusted_proxy_ips` (when the proxy header is used).
- Set `config_integrity.signing_public_key` and `config_integrity.require_signature: true`
  on agents in production so unsigned server configuration is rejected.
- Never commit real credentials. Use the placeholders in `.env.example` /
  `backend/config/backend.yaml.example` and replace them per deployment.
- Report suspected credential exposure immediately; rotate the affected secrets.
