# DBA Sentinel — Database Administration System

A full stack mini project for database health monitoring, role based access, audit history, and backup verification.

## Stack
- FastAPI, SQLAlchemy, PostgreSQL 16
- React and Vite dashboard
- JWT login with admin, operator, and viewer roles
- `pg_dump` backups with SHA-256 verification

## Run
1. Install Docker Desktop.
2. Copy `.env.example` to `.env` and set strong `POSTGRES_PASSWORD`, `SECRET_KEY`, and `ADMIN_PASSWORD` values.
3. Run `docker compose up --build` from this folder.
4. Open http://localhost:5173. API docs: http://localhost:8000/docs.

The first boot creates the administrator from `ADMIN_PASSWORD`. For the demo only, the fallback is `Admin123!`. Tables initialize automatically.

### Local demo without Docker
If Docker is unavailable, open PowerShell in this folder and run `./run-local.ps1`. Open http://127.0.0.1:8000. The bundled local configuration uses SQLite and supports login, roles, audit logs, local snapshots, and integrity checks. PostgreSQL metrics thresholds and `pg_dump` snapshots work in Docker/PostgreSQL mode.


To use the React dashboard with the local API, keep the API running, then from `frontend` run `npm ci` and `npm run dev -- --host 127.0.0.1`; open http://127.0.0.1:5173. Node.js 22 or newer is required.

## Features
- Dashboard metrics from PostgreSQL: connections, transactions, and cache hit ratio.
- Live dashboard measurements are stored in `metric_samples` and shown over the last 24 hours. PostgreSQL reports server connection counts, database size, and cache hit ratio; SQLite reports app connection-pool checkouts, file size, and integrity status. Metrics SQLite does not expose are shown as unavailable.
- In PostgreSQL mode, background checks run every 60 seconds and create deduplicated alerts for high connection counts and low cache hit ratios; operators can also run a check from the dashboard. SQLite mode runs an integrity check.
- Role checks: admins manage accounts and audit records; operators can run and verify backups and resolve alerts; viewers can inspect dashboards and alerts.
- SQL snapshots created with `pg_dump`, including SHA-256 checksums, download, and verification.
- Isolated restore jobs: PostgreSQL backups restore into a newly created database; SQLite backups restore to a separate database file. The active database is left untouched.
- Admins can change roles, enable or disable accounts, and reset user passwords. The last active admin and your own admin access are protected.
- Persistent alerts and administrative audit events.
- Swagger API reference.

## API routes
| Method | Route | Access | Purpose |
|---|---|---|---|
| POST | `/api/auth/token` | Public | Sign in and obtain JWT |
| GET | `/api/dashboard` | Signed in | Dashboard summary |
| GET | `/api/metrics` | Signed in | PostgreSQL operational metrics |
| GET | `/api/metrics/history` | Signed in | Stored database measurements from the last 24 hours |
| POST | `/api/monitor/run` | Admin/operator | Run threshold checks immediately |
| GET | `/api/alerts` | Signed in | Recent alerts |
| POST | `/api/alerts/{id}/resolve` | Admin/operator | Resolve alert |
| GET/POST | `/api/backups` | Signed in / admin/operator | List or create backup |
| POST | `/api/backups/{id}/verify` | Admin/operator | Verify backup checksum |
| GET | `/api/backups/{id}/download` | Admin/operator | Download a snapshot |
| POST | `/api/backups/{id}/restore` | Admin/operator | Restore to an isolated target |
| GET | `/api/restore-jobs` | Admin/operator | Review recovery jobs |
| GET/POST | `/api/users` | Admin | List/create accounts |
| PATCH | `/api/users/{id}` | Admin | Change role/status or reset password |
| GET | `/api/audit` | Admin | Review audit events |

This is an academic local demo. For production use, add schema migrations, secret management, rate limiting, alert delivery, and isolated backup storage. Remediation actions are operator-reviewed to avoid changing databases automatically.
