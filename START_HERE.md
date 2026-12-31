# SentinelWatch classroom toolkit

Extract to a short path such as C:\SW on a separate Windows test system. Read docs/deployment/INSTALLATION_GUIDE.md before starting. Use Python 3.12, current Node LTS and a new local database. Keep the agent stopped until the server is ready. Review the scripts first.

1. From the root run .\install.ps1 -SkipStart in PowerShell. Keep local settings private. Configure a fresh database and apply the documented setup only there.
2. From backend run .\.venv\Scripts\python.exe -m sentinelwatch_backend.cli create-owner only on a new database. Start the application following the installation guide. Keep loopback development separate from HTTPS agent deployment.
3. For a service endpoint use scripts\install-agent.ps1 -Action Preflight in an elevated shell. Follow the Windows guide for a trusted HTTPS endpoint and a one-use protected token file. Never enroll an existing identity a second time or run both console and service agents.
4. Check health and readiness before enrollment. Sign in to the matching organization. Inspect Endpoints, Processes, Process Explorer, Services, Windows Events, Alerts and Reports.
5. Use a disposable test environment for tests. From frontend use npm ci, npm run test:run -- --maxWorkers=1 and npm run build. Use isolated Python environments with the development extras in each pyproject.toml. Run python -m pytest tests from each component. PostgreSQL tests require a separate marked disposable database. Never reuse application credentials.

The two binary wire fixtures under docs/phase8 are regression inputs. No live configuration or recorded endpoint database is required. A clean-machine install has not been verified. Preserve the original enrollment, queues and security baselines on any existing endpoint.
