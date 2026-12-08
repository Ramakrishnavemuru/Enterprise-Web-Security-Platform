import asyncio
import logging
import threading
import copy
from datetime import datetime, timezone
from sqlalchemy import select, update
from app.db.session import SessionLocal
from app.models.entities import (
    ScanJob,
    DiscoveredEndpoint,
    DiscoveredService,
    ScanEvidence,
    OpenAPISpec,
)
from app.scanners.metadata import check_metadata
from app.scanners.scope import validate_target
from app.scanners.http_client import ScopedHTTPClient, ScanCancelled
from app.scanners import nmap, http_analysis, discovery, auth_tests, probes
from app.services.findings import record

log = logging.getLogger(__name__)
_stop = threading.Event()
_thread = None


def _cancelled(job_id):
    if _stop.is_set():
        return True
    with SessionLocal() as check:
        return (
            check.scalar(select(ScanJob.status).where(ScanJob.id == job_id))
            == "cancelled"
        )


def _progress(db, job, number, message, summary=None):
    db.refresh(job)
    if job.status == "cancelled" or _stop.is_set():
        raise ScanCancelled()
    job.progress = number
    if summary is not None:
        job.result = copy.deepcopy(summary)
    job.logs = (job.logs or []) + [message]
    db.commit()


def _save_findings(db, job, items):
    for item in items:
        record(db, job, **item)
    db.commit()


async def _http_stages(db, job, config, summary):
    target = job.target
    async with ScopedHTTPClient(
        target,
        max_requests=config["max_requests"],
        max_concurrency=config["max_concurrency"],
        requests_per_second=config["requests_per_second"],
        timeout=config["request_timeout"],
        max_response_bytes=config["max_response_bytes"],
        cancelled=lambda: _cancelled(job.id),
    ) as client:
        stages = [
            ("http_analysis", 40),
            ("endpoint_discovery", 60),
            ("auth_tests", 75),
            ("probes", 90),
        ]
        for stage, progress in stages:
            enabled = (
                config.get(stage) if stage != "probes" else bool(config.get("probes"))
            )
            if not enabled:
                continue
            if _cancelled(job.id):
                raise ScanCancelled()
            _progress(db, job, max(15, progress - 8), f"{stage} started")
            try:
                if stage == "http_analysis":
                    metadata, items = await http_analysis.analyze(client, target)
                    summary["metadata"] = metadata
                    db.add(
                        DiscoveredEndpoint(
                            scan_id=job.id,
                            url=target.url,
                            method="GET",
                            status_code=metadata["status_code"],
                            query_parameters=[],
                            source="http_analysis",
                        )
                    )
                    db.add(
                        ScanEvidence(
                            scan_id=job.id, kind="http_metadata", data=metadata
                        )
                    )
                    _save_findings(db, job, items)
                    summary["modules"][stage] = {
                        "status": "completed",
                        "findings": len(items),
                    }
                elif stage == "endpoint_discovery":
                    spec = db.scalar(
                        select(OpenAPISpec).where(OpenAPISpec.target_id == target.id)
                    )
                    endpoints = (
                        discovery.extract_openapi(spec.specification, target)
                        if spec
                        else []
                    )
                    existing = {
                        (e.url, e.method)
                        for e in db.scalars(
                            select(DiscoveredEndpoint).where(
                                DiscoveredEndpoint.scan_id == job.id
                            )
                        )
                    }
                    for item in endpoints:
                        if (item["url"], item["method"]) not in existing:
                            db.add(DiscoveredEndpoint(scan_id=job.id, **item))
                    db.commit()
                    summary["modules"][stage] = {
                        "status": "completed",
                        "endpoints": len(endpoints),
                    }
                elif stage == "auth_tests":
                    checks, items = await auth_tests.run(
                        client, target, config["auth_tests"]
                    )
                    db.add(
                        ScanEvidence(
                            scan_id=job.id, kind="auth_checks", data={"checks": checks}
                        )
                    )
                    _save_findings(db, job, items)
                    summary["modules"][stage] = {
                        "status": "completed",
                        "checks": len(checks),
                        "findings": len(items),
                    }
                elif stage == "probes":
                    checks, items = await probes.run(client, target, config["probes"])
                    db.add(
                        ScanEvidence(
                            scan_id=job.id,
                            kind="controlled_probes",
                            data={"checks": checks},
                        )
                    )
                    _save_findings(db, job, items)
                    summary["modules"][stage] = {
                        "status": "completed",
                        "checks": len(checks),
                        "findings": len(items),
                    }
                _progress(db, job, progress, f"{stage} completed", summary)
            except ScanCancelled:
                raise
            except Exception as exc:
                db.rollback()
                log.warning("Scan %s module %s failed: %s", job.id, stage, exc)
                summary["partial_failures"].append(
                    {"module": stage, "error": type(exc).__name__}
                )
                summary["modules"][stage] = {
                    "status": "failed",
                    "error": type(exc).__name__,
                }
                _progress(
                    db, job, progress, f"{stage} failed: {type(exc).__name__}", summary
                )
        summary["request_count"] = client.request_count


def _phase2(db, job):
    target = job.target
    config = job.config
    summary = {"modules": {}, "partial_failures": [], "request_count": 0}
    validate_target(
        target.url,
        target.permitted_hosts,
        target.permitted_ports,
        target.permitted_paths,
    )
    _progress(db, job, 15, "Scope validated")
    if config.get("nmap"):
        _progress(db, job, 20, "nmap started")
        try:
            services = nmap.scan(
                target,
                config.get("permitted_ports") or [],
                cancelled=lambda: _cancelled(job.id),
                timeout=config["nmap_timeout"],
            )
            for service in services:
                db.add(
                    DiscoveredService(
                        scan_id=job.id, host=target.permitted_hosts[0], **service
                    )
                )
            db.commit()
            summary["modules"]["nmap"] = {
                "status": "completed",
                "services": len(services),
            }
            _progress(db, job, 30, "Nmap reconnaissance completed", summary)
        except ScanCancelled:
            raise
        except Exception as exc:
            db.rollback()
            log.warning("Scan %s Nmap failed: %s", job.id, exc)
            summary["partial_failures"].append(
                {"module": "nmap", "error": type(exc).__name__}
            )
            summary["modules"]["nmap"] = {
                "status": "failed",
                "error": type(exc).__name__,
            }
            _progress(db, job, 30, f"Nmap failed: {type(exc).__name__}", summary)
    asyncio.run(_http_stages(db, job, config, summary))
    return summary


def process_one():
    with SessionLocal() as db:
        job = db.scalar(
            select(ScanJob)
            .where(ScanJob.status == "pending")
            .order_by(ScanJob.created_at)
            .limit(1)
        )
        if not job:
            return False
        job.status = "running"
        job.progress = 5
        job.started_at = datetime.now(timezone.utc)
        job.logs = ["Scan started"]
        db.commit()
        try:
            if job.config is None:
                result = asyncio.run(check_metadata(job.target))
                db.refresh(job)
                if job.status == "cancelled":
                    return True
                job.result = result
                db.add(
                    DiscoveredEndpoint(
                        scan_id=job.id,
                        url=job.target.url,
                        status_code=result["status_code"],
                    )
                )
                db.add(ScanEvidence(scan_id=job.id, kind="http_metadata", data=result))
            else:
                result = _phase2(db, job)
                db.refresh(job)
                if job.status == "cancelled":
                    return True
                job.result = result
            failures = (
                result.get("partial_failures", []) if isinstance(result, dict) else []
            )
            modules = result.get("modules", {}) if isinstance(result, dict) else {}
            job.status = (
                "failed" if modules and len(failures) == len(modules) else "completed"
            )
            job.progress = 100
            job.logs = (job.logs or []) + [f"Scan {job.status}"]
        except ScanCancelled:
            db.rollback()
            db.refresh(job)
            if job.status != "cancelled":
                job.status = "pending"
                job.progress = 0
                job.logs = (job.logs or []) + ["Interrupted; pending restart"]
            db.commit()
            return True
        except Exception as exc:
            db.rollback()
            db.refresh(job)
            if job.status == "cancelled":
                return True
            log.exception("Scan %s failed", job.id)
            job.status = "failed"
            job.logs = (job.logs or []) + [f"Scan failed: {type(exc).__name__}"]
        job.finished_at = datetime.now(timezone.utc)
        db.commit()
        return True


def _run():
    while not _stop.is_set():
        try:
            if not process_one():
                _stop.wait(0.5)
        except Exception:
            log.exception("Worker iteration failed")
            _stop.wait(1)


def start_worker():
    global _thread
    with SessionLocal() as db:
        db.execute(
            update(ScanJob)
            .where(ScanJob.status == "running")
            .values(status="pending", progress=0)
        )
        db.commit()
    _stop.clear()
    _thread = threading.Thread(target=_run, name="scan-worker", daemon=True)
    _thread.start()


def stop_worker():
    _stop.set()
    if _thread:
        _thread.join(timeout=6)
