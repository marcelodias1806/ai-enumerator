from celery import Celery
from app.config import settings

RECON_QUEUE = "ai_enumerator_v1"

celery = Celery("ai_enumerator", broker=settings.redis_url, backend=settings.redis_url)
celery.conf.task_default_queue = RECON_QUEUE
celery.conf.task_default_exchange = RECON_QUEUE
celery.conf.task_default_routing_key = RECON_QUEUE
celery.conf.worker_hijack_root_logger = False
celery.conf.beat_schedule = {
    "enumerate-ai-sources": {
        "task": "app.worker.enumerate_sources",
        "schedule": settings.intelligence_enumerate_interval_seconds,
        "options": {"queue": RECON_QUEUE},
    },
    "exposure-auto-scan": {
        "task": "app.worker.exposure_auto_scan",
        "schedule": settings.exposure_auto_scan_interval_seconds,
        "options": {"queue": RECON_QUEUE},
    },
}


@celery.task(name="app.worker.enumerate_sources")
def enumerate_sources():
    if not settings.intelligence_auto_enumerate:
        return {"status": "skipped", "reason": "INTELLIGENCE_AUTO_ENUMERATE=false"}
    from app.collectors.runner import run_sync
    result = run_sync()
    return {"status": "ok", **result}


@celery.task(name="app.worker.exposure_auto_scan")
def exposure_auto_scan():
    if not settings.exposure_auto_scan:
        return {"status": "skipped", "reason": "EXPOSURE_AUTO_SCAN=false"}
    import asyncio
    from app.db import SessionLocal
    from app.services.exposure import run_server_scan
    with SessionLocal() as db:
        scan = asyncio.run(run_server_scan(db))
        return {
            "status": "ok",
            "scan_id": scan.id,
            "targets": scan.target_count,
            "reachable": scan.reachable_count,
            "partial": scan.partial_count,
            "blocked": scan.blocked_count,
            "failed": scan.failed_count,
        }


@celery.task(bind=True, name="app.worker.discover_domain_and_probe")
def discover_domain_and_probe(self, domain: str, vendor: str, category_str: str):
    from app.services.recon_runner import execute_domain_recon_pipeline

    def on_progress(step: str, progress: int):
        self.update_state(state="PROGRESS", meta={"step": step, "progress": progress})

    return execute_domain_recon_pipeline(domain, vendor, category_str, progress_cb=on_progress)
