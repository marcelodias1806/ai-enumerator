from __future__ import annotations

import asyncio
import json
import logging
import uuid
from typing import Callable

import redis
from app.config import settings
from app.models import AssetKind, Category, SourceType
from app.services.ingest import ingest_candidate
from app.services.recon import clean_domain, discover_subdomains_detailed
from app.services.classifier import infer_category_for_subdomain, classify_subdomain_role
from app.services.exposure import probe_assets_into_latest_scan
from app.services.risk import ensure_vendor_records, vendor_risk_ranking
from app.services.alerts import dispatch_alert

logger = logging.getLogger("ai_enumerator.recon_runner")

_MEMORY_TASK_STORE: dict[str, dict] = {}


def _redis_client() -> redis.Redis | None:
    try:
        return redis.Redis.from_url(settings.redis_url, decode_responses=True, socket_timeout=1.5)
    except Exception:
        return None


def set_task_state(task_id: str, payload: dict) -> None:
    _MEMORY_TASK_STORE[task_id] = payload
    r = _redis_client()
    if r:
        try:
            r.setex(f"ai_enum:task:{task_id}", 3600, json.dumps(payload, ensure_ascii=False))
        except Exception:
            pass


def get_local_task_state(task_id: str) -> dict | None:
    r = _redis_client()
    if r:
        try:
            raw = r.get(f"ai_enum:task:{task_id}")
            if raw:
                return json.loads(raw)
        except Exception:
            pass
    return _MEMORY_TASK_STORE.get(task_id)


def execute_domain_recon_pipeline(
    domain: str,
    vendor: str,
    category_str: str,
    progress_cb: Callable[[str, int], None] | None = None,
) -> dict:
    from app.db import SessionLocal

    def report(step: str, pct: int):
        if progress_cb:
            try:
                progress_cb(step, pct)
            except Exception:
                pass

    target = clean_domain(domain)
    report(f"Consultando fontes passivas (CT/DNS) para {target}...", 15)
    base_cat = Category(category_str)

    subdomains_map = discover_subdomains_detailed(target, filter_live=True)
    if not subdomains_map:
        return {
            "status": "empty",
            "message": f"Nenhum subdomínio ativo encontrado para {target}",
            "discovered_total": 0,
        }

    subdomains = sorted(subdomains_map.keys())
    report(f"Validados {len(subdomains)} hosts ativos. Classificando e salvando...", 45)

    inserted = 0
    asset_ids: list[int] = []
    with SessionLocal() as db:
        total = len(subdomains)
        for i, sub in enumerate(subdomains):
            sources_used = ", ".join(subdomains_map.get(sub, ["crt.sh"]))
            inferred_cat = infer_category_for_subdomain(sub, base_cat)
            role_info = classify_subdomain_role(sub, inferred_cat)
            try:
                obj = ingest_candidate(
                    db,
                    kind=AssetKind.domain,
                    value=sub,
                    vendor=vendor,
                    category=inferred_cat,
                    source_type=SourceType.certificate_transparency,
                    source_ref=f"recon:{target}",
                    source_confidence=100,
                    evidence=f"Discovered via passive recon ({sources_used}) for root {target} · Class: {role_info['label']}",
                )
                inserted += 1
                asset_ids.append(obj.id)
            except Exception:
                db.rollback()
                continue

            if i % max(1, (total // 10)) == 0:
                prog = 45 + int((i / total) * 30)
                report(f"Ingerindo {sub} ({i+1}/{total})...", prog)

        ensure_vendor_records(db)
        db.commit()

        report(f"Executando sonda cirúrgica de Egress ({len(asset_ids)} alvos)...", 80)
        probe_stats = asyncio.run(probe_assets_into_latest_scan(db, asset_ids))

        try:
            ranking = vendor_risk_ranking(db)
            v_info = next((v for v in ranking["vendors"] if v["vendor"] == vendor), None)
            if (
                v_info
                and v_info["homologation_status"] in {"unapproved", "in_negotiation", "block_pending"}
                and v_info["risk_score"] >= 45
            ):
                dispatch_alert(
                    db,
                    event_type="new_shadow_ai",
                    severity=v_info["risk_level"],
                    title=f"IA Não Homologada Mapeada: {vendor} (Risk {v_info['risk_score']}/100)",
                    detail=(
                        f"Recon de '{target}' descobriu {len(subdomains)} subdomínios ativos ({probe_stats.get('reachable', 0)} acessíveis no perímetro). "
                        f"Status: {v_info['homologation_label']}. Controle recomendado: {v_info['recommended_control']}"
                    ),
                )
        except Exception:
            pass

    return {
        "status": "completed",
        "domain": target,
        "discovered_total": len(subdomains),
        "inserted_or_updated": inserted,
        "reachable_probed": probe_stats.get("reachable", 0),
        "subdomains": subdomains,
    }


def run_recon_in_background(task_id: str, domain: str, vendor: str, category_str: str) -> None:
    """Fallback em segundo plano na API caso o worker Celery dedicado ainda não esteja ativo."""
    def on_progress(step: str, progress: int):
        set_task_state(
            task_id,
            {"task_id": task_id, "state": "PROGRESS", "meta": {"step": step, "progress": progress}},
        )

    try:
        on_progress("Iniciando enumeração...", 10)
        res = execute_domain_recon_pipeline(domain, vendor, category_str, progress_cb=on_progress)
        set_task_state(task_id, {"task_id": task_id, "state": "SUCCESS", "result": res})
    except Exception as exc:
        logger.exception("Erro na execução em background do recon")
        set_task_state(task_id, {"task_id": task_id, "state": "FAILURE", "error": str(exc)})


def new_fallback_task_id() -> str:
    return f"local-{uuid.uuid4()}"
