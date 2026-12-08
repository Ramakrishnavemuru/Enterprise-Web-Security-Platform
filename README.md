![Enterprise Web Security Platform — scoped assessments and reviewable findings](docs/assets/banner.svg)

# Enterprise Web Security Platform

A local assessment workspace that connects authorized targets, bounded security checks, evidence review and PDF reporting.

**FastAPI / SQLAlchemy / Alembic / SQLite** · **React / TypeScript / Recharts**

## Assessment lifecycle

**01 — Authorize.** Register a project and explicit loopback host, port and path scope.

**02 — Assess.** Run HTTP configuration checks, OpenAPI inventory, two-account authorization checks and selected harmless probes. Nmap service discovery is optional.

**03 — Review.** Inspect evidence, classify potential findings, compare scans and generate an assessment PDF.

![Actual local assessment dashboard](docs/assets/application.jpg)

*Actual completed scan against the supplied loopback fixture; five potential findings, with no private targets or reports. The supplied application retains its original Sentinel UI branding.*

```mermaid
flowchart TD
  UI[React assessment workspace] --> API[FastAPI with JWT and ownership checks]
  API --> DB[(SQLite projects, jobs, findings and audit trail)]
  DB --> Worker[Background scan worker]
  Worker --> Scope[Scope validation and request limits]
  Scope --> Lab[Authorized loopback fixture]
  Worker --> Findings[Potential findings and evidence]
  Findings --> Review[Analyst classification and scan comparison]
  Review --> Report[ReportLab PDF]
```

HTTP requests pin validated loopback addresses, disable redirects and apply response, request, rate and concurrency bounds. Scanner signals begin as **Potential / Unverified**. SQL error text and reflected markers need manual confirmation; neither proves exploitation.

## Start an assessment workspace

Use **Python 3.11**, **Node 22.12+** and npm. SQLite needs no separate server. Start in the repository root:

```bash
cd backend
python3.11 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
cp .env.example .env
.venv/bin/python -c 'import secrets; print(secrets.token_urlsafe(48))'
```

Place the generated value in `JWT_SECRET` in `backend/.env`, then run:

```bash
.venv/bin/python -m alembic upgrade head
.venv/bin/python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

From the repository root in a second terminal:

```bash
cd frontend
cp .env.example .env
npm ci
npm run dev
```

Open `http://127.0.0.1:5173`. The API schema and Swagger UI are at `http://127.0.0.1:8000/docs`.

<details>
<summary>Run the supplied local assessment fixture</summary>

From `backend/`, start `.venv/bin/python -m uvicorn tests.lab_app:app --host 127.0.0.1 --port 8765` in another terminal. Register a fresh account, create a project and authorize `http://127.0.0.1:8765/` with host `127.0.0.1`, port `8765` and path `/`.

Configure only the modules and fixture routes you intend to exercise. Review findings and evidence before confirming a result. [USER_GUIDE.md](USER_GUIDE.md) describes the workflow.

</details>

## What is included

| Area | Implementation |
| --- | --- |
| Access | bcrypt password hashes, HS256 JWTs, logout token-version checks and project ownership |
| Assessment | Background jobs, cancellation, HTTP metadata, imported OpenAPI, optional Nmap, explicit authorization checks and probes |
| Evidence | Findings, review history, Burp XML / ZAP JSON imports with scope checks and selected header redaction |
| Reporting | Database-backed analytics, scan comparison, credential-free request export and PDF report library |

Keep `JWT_SECRET` stable: it also derives encryption for stored lab tokens. Local accounts, target databases, reports and previous run artifacts are excluded from the repository. This is a local lab platform; its scope validator deliberately rejects general internet targets.

[Architecture](ARCHITECTURE.md) · [API reference](API_DOCUMENTATION.md) · [Security testing](SECURITY_TESTING.md) · [Current verification](TEST_RESULTS.md)

No root license file was supplied. Dependency advisories and test coverage limits are recorded in [TEST_RESULTS.md](TEST_RESULTS.md).
