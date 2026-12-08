# Architecture

The React/Vite frontend calls the FastAPI `/api/v1` router using a sessionStorage bearer token. FastAPI handles account registration/login/logout, ownership checks and assessment/report operations. SQLAlchemy models and five Alembic revisions describe the SQLite schema.

The lifespan starts one background worker thread. Pending jobs are processed with persisted progress and cancellation state. HTTP work uses an asynchronous scoped client with loopback DNS validation and address pinning, disabled redirects, bounded body reads, timeout, rate, request and concurrency limits. Optional Nmap receives a constrained argument list. Findings are persisted separately from analyst review history; scan comparison uses the stored records.

The scanner modules implement HTTP header/cookie review, OpenAPI endpoint discovery, explicitly configured two-account access checks and harmless SQL-error/reflection probes. Burp and ZAP importers validate scope and redact selected sensitive HTTP headers. These heuristics require analyst review and do not establish exploitability automatically.

The reporting layer reads stored assessment data and renders ReportLab PDFs. No original account database, target authorization, finding report or imported evidence is carried into the publishing tree. A stable locally generated JWT_SECRET is required for stable sessions and encrypted scan tokens. This is a local single-process demonstration architecture.
