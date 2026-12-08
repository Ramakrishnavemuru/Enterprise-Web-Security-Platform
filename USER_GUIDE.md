# Local assessment walkthrough

1. Complete the root README setup, generate a private JWT_SECRET and apply Alembic migrations.
2. Start the supplied `tests.lab_app:app` fixture on loopback port 8765.
3. Register a fresh local account, create a project and register `http://127.0.0.1:8765/` with host `127.0.0.1`, port `8765`, path `/` and authorization acknowledgment.
4. Choose the bounded modules you want. HTTP analysis checks metadata; configured probes use harmless markers. Two-account checks require explicit local fixture paths and tokens. Optional Nmap must be on PATH.
5. Start the scan, follow progress and inspect evidence. New signals are potential/unverified until reviewed. Classify findings with an explanatory note.
6. Compare completed scans of the same target or generate a PDF in Reports. Exported evidence may contain target details; keep it out of public Git history.

External internet targets are outside the implemented scope. The registered target, allowed configuration and DNS results all have to satisfy the loopback validator. A scanner success response is not proof of exploitability.
