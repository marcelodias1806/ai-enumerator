from __future__ import annotations

import logging
import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import settings
from app.models import (
    AlertWebhook, AlertEvent, PolicyAuditLog, ExposureScan, ExposureResult,
    ExposureStatus, AIAsset, Action, utcnow_naive
)

logger = logging.getLogger("ai_enumerator.alerts")


def record_audit_log(
    db: Session,
    *,
    actor: str,
    scope: str,
    target: str,
    new_state: str,
    previous_state: str | None = None,
    affected_count: int = 1,
    justification: str | None = None,
    source_ip: str | None = None,
) -> PolicyAuditLog:
    entry = PolicyAuditLog(
        created_at=utcnow_naive(),
        actor=actor or "system",
        scope=scope,
        target=target,
        previous_state=previous_state,
        new_state=new_state,
        affected_count=affected_count,
        justification=justification,
        source_ip=source_ip,
    )
    db.add(entry)
    return entry


def _build_webhook_payload(channel_type: str, event_type: str, severity: str, title: str, detail: str) -> dict:
    company = settings.assessment_company_name or "Organization"
    color_hex = "D91F2B" if severity == "critical" else "FFB64D" if severity == "high" else "54D6B0"

    if channel_type == "teams":
        return {
            "@type": "MessageCard",
            "@context": "http://schema.org/extensions",
            "themeColor": color_hex,
            "summary": f"[AI Enumerator - {company}] {title}",
            "sections": [
                {
                    "activityTitle": f"🛡️ AI Enumerator ({company}) — {title}",
                    "activitySubtitle": f"Severidade: {severity.upper()} | Evento: {event_type}",
                    "text": detail,
                    "markdown": True,
                }
            ],
        }

    if channel_type == "slack":
        emoji = "🚨" if severity == "critical" else "⚠️" if severity == "high" else "✅"
        return {
            "text": f"{emoji} *[AI Enumerator - {company}] {title}*",
            "attachments": [
                {
                    "color": f"#{color_hex}",
                    "fields": [
                        {"title": "Severidade", "value": severity.upper(), "short": True},
                        {"title": "Evento", "value": event_type, "short": True},
                        {"title": "Detalhes", "value": detail, "short": False},
                    ],
                }
            ],
        }

    # Generic JSON Webhook (SIEM / SOAR / PowerAutomate / n8n)
    return {
        "source": "ai-enumerator",
        "organization": company,
        "timestamp": utcnow_naive().isoformat() + "Z",
        "event_type": event_type,
        "severity": severity,
        "title": title,
        "detail": detail,
    }


def dispatch_alert(
    db: Session,
    *,
    event_type: str,
    severity: str,
    title: str,
    detail: str,
    force_all: bool = False,
) -> AlertEvent:
    webhooks = list(db.scalars(select(AlertWebhook).where(AlertWebhook.is_active.is_(True))))
    delivered = 0
    errors = []

    for wh in webhooks:
        if not force_all:
            if event_type == "firewall_regression" and not wh.on_firewall_regression:
                continue
            if event_type == "new_shadow_ai" and not wh.on_new_shadow_ai:
                continue
            if event_type == "block_pending" and not wh.on_block_pending:
                continue

        payload = _build_webhook_payload(wh.channel_type, event_type, severity, title, detail)
        try:
            with httpx.Client(timeout=10.0) as client:
                resp = client.post(wh.webhook_url, json=payload)
                wh.last_triggered_at = utcnow_naive()
                if 200 <= resp.status_code < 300:
                    delivered += 1
                    wh.last_status = f"OK ({resp.status_code})"
                else:
                    wh.last_status = f"HTTP {resp.status_code}"
                    errors.append(f"{wh.name}: HTTP {resp.status_code}")
        except Exception as exc:
            wh.last_triggered_at = utcnow_naive()
            wh.last_status = f"Erro: {type(exc).__name__}"
            errors.append(f"{wh.name}: {type(exc).__name__}")
            logger.warning(f"Falha ao enviar alerta para webhook {wh.name}: {exc}")

    status_summary = (
        f"Enviado para {delivered} canal(is)" if delivered > 0
        else ("Nenhum webhook ativo configurado" if not webhooks else f"Falha no envio ({'; '.join(errors)})")
    )

    ev = AlertEvent(
        created_at=utcnow_naive(),
        event_type=event_type,
        severity=severity,
        title=title,
        detail=detail,
        delivered_count=delivered,
        delivery_status=status_summary,
    )
    db.add(ev)
    db.commit()
    db.refresh(ev)
    return ev


def evaluate_scan_alerts(db: Session, scan: ExposureScan) -> list[AlertEvent]:
    """
    Avalia o resultado de uma sonda de Egress para disparar alertas automáticos:
    1. Regressão de Firewall: destino antes 'blocked' virou 'reachable'.
    2. Bloqueio Pendente Violado: ativo com política 'block' respondeu como 'reachable'.
    """
    created_events: list[AlertEvent] = []

    prev_scan = db.scalar(
        select(ExposureScan)
        .where(ExposureScan.probe_id == scan.probe_id, ExposureScan.id < scan.id)
        .order_by(ExposureScan.started_at.desc())
        .limit(1)
    )

    cur_rows = list(db.scalars(select(ExposureResult).where(ExposureResult.scan_id == scan.id)))
    prev_map: dict[int, ExposureResult] = {}
    if prev_scan:
        prev_rows = list(db.scalars(select(ExposureResult).where(ExposureResult.scan_id == prev_scan.id)))
        prev_map = {r.asset_id: r for r in prev_rows}

    regressions = []
    for r in cur_rows:
        old = prev_map.get(r.asset_id)
        if old and old.status == ExposureStatus.blocked and r.status in {ExposureStatus.reachable, ExposureStatus.partial}:
            regressions.append(f"{r.destination} ({r.vendor})")

    if regressions:
        sample = ", ".join(regressions[:8])
        more = f" (+{len(regressions) - 8} outros)" if len(regressions) > 8 else ""
        ev = dispatch_alert(
            db,
            event_type="firewall_regression",
            severity="critical",
            title=f"Regressão de Firewall Detectada ({len(regressions)} endpoints)",
            detail=f"Destinos previamente bloqueados voltaram a ficar acessíveis na rede: {sample}{more}.",
        )
        created_events.append(ev)

    # Verifica ativos marcados como BLOCK que continuam acessíveis
    blocked_assets = {
        a.id: a for a in db.scalars(select(AIAsset).where(AIAsset.action == Action.block))
    }
    violated_blocks = [
        f"{r.destination} ({r.vendor})"
        for r in cur_rows
        if r.asset_id in blocked_assets and r.status == ExposureStatus.reachable
    ]
    if violated_blocks:
        sample = ", ".join(violated_blocks[:8])
        more = f" (+{len(violated_blocks) - 8} outros)" if len(violated_blocks) > 8 else ""
        ev = dispatch_alert(
            db,
            event_type="block_pending",
            severity="high",
            title=f"Ativos com Bloqueio Aprovado Ainda Acessíveis ({len(violated_blocks)})",
            detail=f"Endpoints com política BLOCK responderam HTTP na última sonda: {sample}{more}.",
        )
        created_events.append(ev)

    return created_events
