from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone
from io import BytesIO, StringIO
import csv
from xml.sax.saxutils import escape as xml_escape

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import settings
from app.models import Probe, ExposureScan, ExposureResult, ExposureStatus, Category, PolicyAuditLog

CATEGORY_WEIGHTS = {
    Category.model_registry: 18,
    Category.model_cdn: 18,
    Category.llm_runtime: 16,
    Category.ai_api: 14,
    Category.ai_coding: 10,
    Category.genai_web: 8,
    Category.enterprise_approved: 2,
}

CATEGORY_LABELS_PT = {
    "genai_web": "GenAI Web (Chat / Portais)",
    "ai_api": "AI APIs (Integração Programática)",
    "ai_coding": "AI Coding (Assistentes de Código)",
    "model_registry": "Model Registry (Hub de Modelos)",
    "model_cdn": "Model CDN (Distribuição de Pesos)",
    "llm_runtime": "LLM Runtime (Execução Local)",
    "enterprise_approved": "Enterprise Approved (Homologada)",
}

STATUS_FACTOR = {
    ExposureStatus.reachable: 1.0,
    ExposureStatus.partial: 0.5,
    ExposureStatus.blocked: 0.0,
    ExposureStatus.failed: 0.0,
    ExposureStatus.unknown: 0.0,
}

def _latest_scan_for_probe(db: Session, probe_id: int) -> ExposureScan | None:
    return db.scalar(
        select(ExposureScan).where(ExposureScan.probe_id == probe_id)
        .order_by(ExposureScan.started_at.desc()).limit(1)
    )

def _latest_scans_by_probe(db: Session) -> list[tuple[Probe, ExposureScan]]:
    probes = list(db.scalars(select(Probe).where(Probe.is_active.is_(True)).order_by(Probe.name)))
    out = []
    for probe in probes:
        scan = _latest_scan_for_probe(db, probe.id)
        if scan:
            out.append((probe, scan))
    return out

def _scan_results(db: Session, scan_id: int) -> list[ExposureResult]:
    return list(db.scalars(
        select(ExposureResult).where(ExposureResult.scan_id == scan_id)
        .order_by(ExposureResult.vendor, ExposureResult.category, ExposureResult.destination)
    ))

def exposure_score(db: Session, scan_id: int) -> dict:
    rows = _scan_results(db, scan_id)
    by_category = defaultdict(list)
    for row in rows:
        by_category[row.category].append(row)

    weighted = 0.0
    weight_total = 0.0
    detail = []
    for category, items in sorted(by_category.items(), key=lambda x: x[0].value):
        weight = CATEGORY_WEIGHTS.get(category, 5)
        exposure_units = sum(STATUS_FACTOR.get(x.status, 0.0) for x in items)
        rate = exposure_units / len(items) if items else 0.0
        weighted += rate * weight
        weight_total += weight
        detail.append({
            "category": category.value,
            "weight": weight,
            "targets": len(items),
            "reachable": sum(1 for x in items if x.status == ExposureStatus.reachable),
            "partial": sum(1 for x in items if x.status == ExposureStatus.partial),
            "blocked": sum(1 for x in items if x.status == ExposureStatus.blocked),
            "exposure_rate": round(rate * 100, 1),
        })

    score = round((weighted / weight_total) * 100) if weight_total else 0
    band = "high" if score >= 75 else "elevated" if score >= 50 else "moderate" if score >= 25 else "low"
    return {
        "scan_id": scan_id,
        "score": score,
        "band": band,
        "methodology": "Acessibilidade ponderada: reachable=1.0, partial=0.5, blocked/failed=0.0, com maior peso para APIs, runtimes e distribuição de modelos.",
        "categories": detail,
    }

def scan_history(db: Session, probe_id: int, limit: int = 30) -> list[dict]:
    rows = list(db.scalars(
        select(ExposureScan).where(ExposureScan.probe_id == probe_id)
        .order_by(ExposureScan.started_at.desc()).limit(limit)
    ))
    return [{
        "scan_id": s.id,
        "started_at": s.started_at.isoformat(),
        "finished_at": s.finished_at.isoformat() if s.finished_at else None,
        "targets": s.target_count,
        "reachable": s.reachable_count,
        "partial": s.partial_count,
        "blocked": s.blocked_count,
        "failed": s.failed_count,
        "score": exposure_score(db, s.id)["score"],
    } for s in rows]

def scan_changes(db: Session, probe_id: int) -> dict:
    scans = list(db.scalars(
        select(ExposureScan).where(ExposureScan.probe_id == probe_id)
        .order_by(ExposureScan.started_at.desc()).limit(2)
    ))
    if not scans:
        return {"probe_id": probe_id, "current_scan_id": None, "previous_scan_id": None, "changes": []}
    current = scans[0]
    if len(scans) == 1:
        return {"probe_id": probe_id, "current_scan_id": current.id, "previous_scan_id": None, "changes": []}
    previous = scans[1]
    cur = {r.asset_id: r for r in _scan_results(db, current.id)}
    old = {r.asset_id: r for r in _scan_results(db, previous.id)}
    changes = []
    for asset_id in sorted(set(cur) | set(old)):
        a = old.get(asset_id); b = cur.get(asset_id)
        if a is None and b is not None:
            changes.append({"destination": b.destination, "vendor": b.vendor, "category": b.category.value, "from_status": None, "to_status": b.status.value, "change": "new_target"})
        elif a is not None and b is None:
            changes.append({"destination": a.destination, "vendor": a.vendor, "category": a.category.value, "from_status": a.status.value, "to_status": None, "change": "removed_target"})
        elif a and b and a.status != b.status:
            if b.status in {ExposureStatus.reachable, ExposureStatus.partial} and a.status not in {ExposureStatus.reachable, ExposureStatus.partial}:
                kind = "became_reachable"
            elif a.status in {ExposureStatus.reachable, ExposureStatus.partial} and b.status not in {ExposureStatus.reachable, ExposureStatus.partial}:
                kind = "became_unreachable"
            else:
                kind = "status_changed"
            changes.append({"destination": b.destination, "vendor": b.vendor, "category": b.category.value, "from_status": a.status.value, "to_status": b.status.value, "change": kind})
    return {
        "probe_id": probe_id,
        "current_scan_id": current.id,
        "previous_scan_id": previous.id,
        "current_started_at": current.started_at.isoformat(),
        "previous_started_at": previous.started_at.isoformat(),
        "changes": changes,
    }

def probe_comparison(db: Session) -> dict:
    latest = _latest_scans_by_probe(db)
    probes = []
    all_assets = set()
    result_maps = {}
    for probe, scan in latest:
        rows = _scan_results(db, scan.id)
        result_maps[probe.id] = {r.destination: r for r in rows}
        all_assets.update(r.destination for r in rows)
        score = exposure_score(db, scan.id)
        probes.append({
            "probe_id": probe.id, "probe": probe.name, "network_label": probe.network_label,
            "scan_id": scan.id, "started_at": scan.started_at.isoformat(), "score": score["score"],
            "reachable": scan.reachable_count, "partial": scan.partial_count,
            "blocked": scan.blocked_count, "failed": scan.failed_count,
        })
    matrix = []
    for destination in sorted(all_assets):
        first = next((m[destination] for m in result_maps.values() if destination in m), None)
        row = {"destination": destination, "vendor": first.vendor if first else None,
               "category": first.category.value if first else None, "probes": {}}
        for probe in probes:
            result = result_maps.get(probe["probe_id"], {}).get(destination)
            row["probes"][str(probe["probe_id"])] = result.status.value if result else "not_tested"
        matrix.append(row)
    return {"probes": probes, "matrix": matrix}

def assessment_summary(db: Session, probe_id: int | None = None) -> dict:
    if probe_id is None:
        pair = _latest_scans_by_probe(db)
        if not pair: return {"available": False}
        probe, scan = pair[0]
    else:
        probe = db.get(Probe, probe_id)
        if not probe: return {"available": False}
        scan = _latest_scan_for_probe(db, probe.id)
        if not scan: return {"available": False}

    rows = _scan_results(db, scan.id)
    score = exposure_score(db, scan.id)
    changes = scan_changes(db, probe.id)
    by_vendor = defaultdict(lambda: {"total": 0, "reachable": 0, "partial": 0})
    by_category = defaultdict(lambda: {"total": 0, "reachable": 0, "partial": 0, "blocked": 0})
    for r in rows:
        v = by_vendor[r.vendor]; v["total"] += 1
        if r.status == ExposureStatus.reachable: v["reachable"] += 1
        if r.status == ExposureStatus.partial: v["partial"] += 1
        c = by_category[r.category.value]; c["total"] += 1
        if r.status == ExposureStatus.reachable: c["reachable"] += 1
        if r.status == ExposureStatus.partial: c["partial"] += 1
        if r.status == ExposureStatus.blocked: c["blocked"] += 1

    exposed = [r for r in rows if r.status in {ExposureStatus.reachable, ExposureStatus.partial}]
    model_services = [r for r in exposed if r.category in {Category.model_registry, Category.model_cdn, Category.llm_runtime}]
    api_services = [r for r in exposed if r.category == Category.ai_api]
    return {
        "available": True,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "probe": {"id": probe.id, "name": probe.name, "network_label": probe.network_label},
        "scan": {"id": scan.id, "started_at": scan.started_at.isoformat(),
                 "finished_at": scan.finished_at.isoformat() if scan.finished_at else None,
                 "targets": scan.target_count, "reachable": scan.reachable_count,
                 "partial": scan.partial_count, "blocked": scan.blocked_count, "failed": scan.failed_count},
        "score": score,
        "reachable_model_distribution": len(model_services),
        "reachable_ai_apis": len(api_services),
        "vendors": [{"vendor": k, **v} for k, v in sorted(by_vendor.items())],
        "categories": [{"category": k, **v} for k, v in sorted(by_category.items())],
        "changes": changes["changes"],
        "limitations": [
            "A sonda valida a acessibilidade de rede a partir do segmento selecionado; não mede volume de tráfego individual sem correlação de logs.",
            "O comportamento TLS/HTTP pode refletir camadas corporativas de inspeção SSL (Proxy/NGFW) e políticas de DNS interno.",
            "Destinos classificados como Informativo/Docs possuem peso reduzido na matriz de risco de negócio."
        ],
        "next_phase": [
            "Priorizar o bloqueio administrativo dos endpoints de API e Coding de fornecedores Não Homologados.",
            "Acompanhar prazos contratuais e assinatura de DPA para ferramentas em fase de homologação.",
            "Implantar sondas adicionais em segmentos como VPN e VDI para validar consistência das regras de perímetro."
        ]
    }

def assessment_csv(db: Session, probe_id: int | None = None) -> bytes:
    summary = assessment_summary(db, probe_id)
    if not summary.get("available"): return b""
    rows = _scan_results(db, summary["scan"]["id"])
    buf = StringIO(); w = csv.writer(buf)
    w.writerow(["destination","vendor","category","status","dns_ok","tcp_ok","tls_ok","http_ok","http_status","latency_ms","resolved_ip","error"])
    for r in rows:
        w.writerow([r.destination,r.vendor,r.category.value,r.status.value,r.dns_ok,r.tcp_ok,r.tls_ok,r.http_ok,r.http_status,r.latency_ms,r.resolved_ip,r.error])
    return buf.getvalue().encode("utf-8-sig")

def assessment_pdf(db: Session, probe_id: int | None = None) -> bytes:
    """
    Gera o Relatório Executivo em PDF no padrão institucional Seguros Unimed
    (Azul Marinho #003B71 + Verde Unimed #00995D), consolidando exposição técnica,
    matriz de risco de negócio/homologação, mudanças recentes e trilha de auditoria.
    """
    summary = assessment_summary(db, probe_id)
    if not summary.get("available"):
        return b""

    from app.services.risk import vendor_risk_ranking
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units import mm
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle

    risk_data = vendor_risk_ranking(db)
    risk_sum = risk_data.get("summary", {})
    risk_vendors = risk_data.get("vendors", [])
    audit_rows = list(db.scalars(select(PolicyAuditLog).order_by(PolicyAuditLog.created_at.desc()).limit(10)))

    NAVY = colors.HexColor("#003B71")
    GREEN = colors.HexColor("#00995D")
    ICE = colors.HexColor("#E8F0FA")
    LIGHT_BG = colors.HexColor("#F4F7FB")
    BORDER = colors.HexColor("#B8CBE0")
    TEXT_DARK = colors.HexColor("#16283D")
    MUTED = colors.HexColor("#52667D")
    DANGER = colors.HexColor("#B4232C")
    WARN = colors.HexColor("#9A5B00")

    company = settings.assessment_company_name or "Seguros Unimed"
    now_str = datetime.now(timezone.utc).strftime("%d/%m/%Y %H:%M UTC")

    buf = BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=A4,
        rightMargin=14 * mm,
        leftMargin=14 * mm,
        topMargin=14 * mm,
        bottomMargin=16 * mm,
        title=f"{company} — Relatório Executivo de Exposição e Governança de IA",
        author="AI Enumerator · Segurança da Informação",
    )

    styles = getSampleStyleSheet()
    st_banner_eye = ParagraphStyle(
        name="BannerEye", parent=styles["Normal"],
        fontSize=8.5, leading=11, textColor=colors.HexColor("#8CE5BE"), fontName="Helvetica-Bold"
    )
    st_banner_title = ParagraphStyle(
        name="BannerTitle", parent=styles["Title"],
        fontSize=16, leading=20, textColor=colors.white, fontName="Helvetica-Bold", alignment=0, spaceAfter=3
    )
    st_banner_sub = ParagraphStyle(
        name="BannerSub", parent=styles["Normal"],
        fontSize=9, leading=12, textColor=colors.HexColor("#D6E5F5")
    )
    st_h2 = ParagraphStyle(
        name="SecH2", parent=styles["Heading2"],
        fontSize=11.5, leading=15, textColor=NAVY, fontName="Helvetica-Bold",
        spaceBefore=8, spaceAfter=5
    )
    st_body = ParagraphStyle(
        name="SuBody", parent=styles["BodyText"],
        fontSize=9, leading=13, textColor=TEXT_DARK
    )
    st_cell = ParagraphStyle(
        name="SuCell", parent=styles["BodyText"],
        fontSize=7.8, leading=10.5, textColor=TEXT_DARK
    )
    st_cell_bold = ParagraphStyle(
        name="SuCellBold", parent=styles["BodyText"],
        fontSize=8, leading=10.5, textColor=NAVY, fontName="Helvetica-Bold"
    )
    st_muted = ParagraphStyle(
        name="SuMuted", parent=styles["BodyText"],
        fontSize=8, leading=11, textColor=MUTED
    )

    def _footer(canvas, doc_obj):
        canvas.saveState()
        canvas.setStrokeColor(BORDER)
        canvas.setLineWidth(0.5)
        canvas.line(14 * mm, 12 * mm, A4[0] - 14 * mm, 12 * mm)
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(MUTED)
        canvas.drawString(14 * mm, 8.5 * mm, f"{company} · AI Enumerator — Governança & Segurança de IA (Uso Interno)")
        canvas.drawRightString(A4[0] - 14 * mm, 8.5 * mm, f"Página {doc_obj.page}")
        canvas.restoreState()

    story = []

    # 1. Cabeçalho Institucional Seguros Unimed
    probe_label = f"{summary['probe']['name']} ({summary['probe']['network_label'] or 'Segmento Principal'})"
    banner_table = Table(
        [[
            Paragraph(f"{xml_escape(company.upper())} · SEGURANÇA DA INFORMAÇÃO", st_banner_eye),
        ], [
            Paragraph("Relatório Executivo de Exposição e Governança de IA", st_banner_title),
        ], [
            Paragraph(f"Sonda de Referência: <b>{xml_escape(probe_label)}</b> &nbsp;|&nbsp; Emitido em: {now_str}", st_banner_sub),
        ]],
        colWidths=[182 * mm],
    )
    banner_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), NAVY),
        ("LINEBELOW", (0, -1), (-1, -1), 3, GREEN),
        ("TOPPADDING", (0, 0), (-1, 0), 10),
        ("BOTTOMPADDING", (0, -1), (-1, -1), 10),
        ("LEFTPADDING", (0, 0), (-1, -1), 12),
        ("RIGHTPADDING", (0, 0), (-1, -1), 12),
    ]))
    story.extend([banner_table, Spacer(1, 6 * mm)])

    # 2. Resumo Executivo & KPIs
    exposed = summary["scan"]["reachable"] + summary["scan"]["partial"]
    unapproved_total = (risk_sum.get("unapproved_vendors", 0) or 0) + (risk_sum.get("block_pending_vendors", 0) or 0)
    kpi_data = [
        ["Exposure Score", "Acessíveis / Alvos", "IAs Homologadas", "Em Homologação", "Não Homologadas"],
        [
            f"{summary['score']['score']}/100",
            f"{exposed} / {summary['scan']['targets']}",
            str(risk_sum.get("approved_vendors", 0)),
            str(risk_sum.get("in_negotiation_vendors", 0)),
            f"{unapproved_total} (Média {risk_sum.get('average_shadow_risk_score', 0)}/100)",
        ],
    ]
    kpi_table = Table(kpi_data, colWidths=[34 * mm, 36 * mm, 34 * mm, 34 * mm, 44 * mm])
    kpi_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), ICE),
        ("TEXTCOLOR", (0, 0), (-1, 0), NAVY),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, 0), 8),
        ("BACKGROUND", (0, 1), (-1, 1), colors.white),
        ("TEXTCOLOR", (0, 1), (1, 1), NAVY),
        ("TEXTCOLOR", (2, 1), (2, 1), GREEN),
        ("TEXTCOLOR", (3, 1), (3, 1), WARN),
        ("TEXTCOLOR", (4, 1), (4, 1), DANGER),
        ("FONTNAME", (0, 1), (-1, 1), "Helvetica-Bold"),
        ("FONTSIZE", (0, 1), (-1, 1), 11.5),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("GRID", (0, 0), (-1, -1), 0.5, BORDER),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
    ]))
    story.extend([kpi_table, Spacer(1, 5 * mm)])

    story.append(Paragraph("1. Síntese Executiva de Postura", st_h2))
    story.append(Paragraph(
        f"A avaliação técnica testou <b>{summary['scan']['targets']}</b> endpoints catalogados de Inteligência Artificial a partir de "
        f"<b>{xml_escape(probe_label)}</b>. Desse total, <b>{exposed}</b> demonstraram acessibilidade completa ou parcial no perímetro "
        f"(<b>{summary['scan']['blocked']}</b> bloqueados no firewall), resultando em um índice técnico de exposição de "
        f"<b>{summary['score']['score']}/100</b>. Sob a ótica de governança corporativa, foram mapeados "
        f"<b>{risk_sum.get('approved_vendors', 0)}</b> fornecedor(es) homologado(s), "
        f"<b>{risk_sum.get('in_negotiation_vendors', 0)}</b> em processo de homologação e "
        f"<b>{unapproved_total}</b> fornecedor(es) não homologado(s).",
        st_body,
    ))
    story.append(Spacer(1, 4 * mm))

    # 3. Matriz Executiva de Risco de Negócio & Homologação (Top 15 IAs)
    story.append(Paragraph("2. Matriz de Risco de Negócio & Homologação por IA", st_h2))
    risk_rows_pdf = [[
        Paragraph("<b>IA / Fornecedor</b>", ParagraphStyle("th", parent=st_cell_bold, textColor=colors.white)),
        Paragraph("<b>Risk Score</b>", ParagraphStyle("th", parent=st_cell_bold, textColor=colors.white)),
        Paragraph("<b>Homologação / DPA</b>", ParagraphStyle("th", parent=st_cell_bold, textColor=colors.white)),
        Paragraph("<b>Exposição</b>", ParagraphStyle("th", parent=st_cell_bold, textColor=colors.white)),
        Paragraph("<b>Controle Recomendado (Perímetro / DLP)</b>", ParagraphStyle("th", parent=st_cell_bold, textColor=colors.white)),
    ]]
    for v in risk_vendors[:15]:
        dpa_txt = "DPA Assinado" if v.get("dpa_signed") else "Sem DPA"
        exp_v = (v.get("reachable_count", 0) or 0) + (v.get("partial_count", 0) or 0)
        exp_str = f"{exp_v}/{v.get('total_assets', 0)} ativos" if v.get("homologation_status") == "approved" else f"{exp_v}/{v.get('total_assets', 0)} acessíveis"
        risk_rows_pdf.append([
            Paragraph(f"<b>{xml_escape(v['vendor'])}</b>", st_cell_bold),
            Paragraph(f"<b>{v['risk_score']}/100</b> ({xml_escape(v['risk_level'].upper())})", st_cell),
            Paragraph(f"{xml_escape(v['homologation_label'])}<br/><font color='#52667D'>{dpa_txt}</font>", st_cell),
            Paragraph(xml_escape(exp_str), st_cell),
            Paragraph(xml_escape(v.get("recommended_control", "—")), st_cell),
        ])

    risk_tbl = Table(risk_rows_pdf, colWidths=[32 * mm, 25 * mm, 35 * mm, 24 * mm, 66 * mm], repeatRows=1)
    risk_tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), NAVY),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, LIGHT_BG]),
        ("GRID", (0, 0), (-1, -1), 0.4, BORDER),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("LEFTPADDING", (0, 0), (-1, -1), 5),
        ("RIGHTPADDING", (0, 0), (-1, -1), 5),
    ]))
    story.extend([risk_tbl, Spacer(1, 5 * mm)])

    # 4. Exposição Técnica por Categoria
    story.append(Paragraph("3. Exposição Técnica por Categoria de Serviço", st_h2))
    cat_data = [[
        Paragraph("<b>Categoria</b>", ParagraphStyle("th", parent=st_cell_bold, textColor=colors.white)),
        Paragraph("<b>Total</b>", ParagraphStyle("th", parent=st_cell_bold, textColor=colors.white)),
        Paragraph("<b>Acessíveis</b>", ParagraphStyle("th", parent=st_cell_bold, textColor=colors.white)),
        Paragraph("<b>Parciais</b>", ParagraphStyle("th", parent=st_cell_bold, textColor=colors.white)),
        Paragraph("<b>Bloqueados</b>", ParagraphStyle("th", parent=st_cell_bold, textColor=colors.white)),
    ]]
    for r in summary["categories"]:
        cat_label = CATEGORY_LABELS_PT.get(r["category"], r["category"])
        cat_data.append([
            Paragraph(xml_escape(cat_label), st_cell),
            Paragraph(str(r["total"]), st_cell),
            Paragraph(str(r["reachable"]), st_cell),
            Paragraph(str(r["partial"]), st_cell),
            Paragraph(str(r.get("blocked", 0)), st_cell),
        ])
    cat_tbl = Table(cat_data, colWidths=[78 * mm, 26 * mm, 26 * mm, 26 * mm, 26 * mm], repeatRows=1)
    cat_tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), NAVY),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, LIGHT_BG]),
        ("GRID", (0, 0), (-1, -1), 0.4, BORDER),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 4.5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4.5),
    ]))
    story.extend([cat_tbl, Spacer(1, 5 * mm)])

    # 5. Mudanças Recentes no Perímetro
    story.append(Paragraph("4. Mudanças Detectadas Desde a Sonda Anterior", st_h2))
    if summary["changes"]:
        for c in summary["changes"][:15]:
            story.append(Paragraph(
                f"• <b>{xml_escape(c['destination'])}</b> ({xml_escape(c['vendor'])} / {xml_escape(c['category'])}): "
                f"{xml_escape(c['from_status'] or 'novo')} → <b>{xml_escape(c['to_status'] or 'removido')}</b> [{xml_escape(c['change'])}]",
                st_cell,
            ))
    else:
        story.append(Paragraph("Nenhuma alteração de estado de rede detectada entre as últimas duas sondas.", st_body))
    story.append(Spacer(1, 4 * mm))

    # 6. Trilha de Auditoria Recente
    story.append(Paragraph("5. Registro Recente da Trilha de Auditoria de Governança", st_h2))
    if audit_rows:
        aud_data = [[
            Paragraph("<b>Data/Hora</b>", ParagraphStyle("th", parent=st_cell_bold, textColor=colors.white)),
            Paragraph("<b>Analista</b>", ParagraphStyle("th", parent=st_cell_bold, textColor=colors.white)),
            Paragraph("<b>Alvo</b>", ParagraphStyle("th", parent=st_cell_bold, textColor=colors.white)),
            Paragraph("<b>Decisão</b>", ParagraphStyle("th", parent=st_cell_bold, textColor=colors.white)),
            Paragraph("<b>Justificativa</b>", ParagraphStyle("th", parent=st_cell_bold, textColor=colors.white)),
        ]]
        for a in audit_rows:
            aud_data.append([
                Paragraph(a.created_at.strftime("%d/%m/%Y %H:%M"), st_cell),
                Paragraph(xml_escape(a.actor), st_cell),
                Paragraph(xml_escape(a.target), st_cell),
                Paragraph(f"{xml_escape(a.previous_state or '—')} → <b>{xml_escape(a.new_state)}</b>", st_cell),
                Paragraph(xml_escape(a.justification or "—"), st_cell),
            ])
        aud_tbl = Table(aud_data, colWidths=[28 * mm, 24 * mm, 36 * mm, 36 * mm, 58 * mm], repeatRows=1)
        aud_tbl.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), GREEN),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, LIGHT_BG]),
            ("GRID", (0, 0), (-1, -1), 0.4, BORDER),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ]))
        story.extend([aud_tbl, Spacer(1, 4 * mm)])
    else:
        story.append(Paragraph("Nenhuma alteração registrada na trilha de auditoria até o momento.", st_body))

    # 7. Recomendações & Metodologia
    story.append(Paragraph("6. Próximos Passos Recomendados", st_h2))
    for item in summary["next_phase"]:
        story.append(Paragraph(f"• {xml_escape(item)}", st_body))
    story.append(Spacer(1, 4 * mm))
    story.append(Paragraph(f"<b>Metodologia:</b> {xml_escape(summary['score']['methodology'])}", st_muted))

    doc.build(story, onFirstPage=_footer, onLaterPages=_footer)
    return buf.getvalue()
