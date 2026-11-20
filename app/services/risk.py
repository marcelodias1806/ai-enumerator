from __future__ import annotations

from collections import defaultdict
import csv
from io import StringIO
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import AIAsset, AIVendor, Action, Category, ExposureResult, ExposureStatus, utcnow_naive
from app.services.exposure import latest_scan, scan_results, detect_ssl_inspection
from app.services.classifier import classify_subdomain_role
from app.services.alerts import record_audit_log

# Perfis padrão iniciais para autopreenchimento quando um novo fornecedor surge no catálogo
DEFAULT_VENDOR_PROFILES: dict[str, dict] = {
    "google gemini": {
        "privacy_pts": 0,
        "dpa_signed": True,
        "zero_data_retention": True,
        "notes": "Google Workspace Enterprise: proteção contratual DPA/LGPD e sem treinamento de modelos com dados corporativos.",
    },
    "microsoft copilot": {
        "privacy_pts": 2,
        "dpa_signed": False,
        "zero_data_retention": False,
        "notes": "Ecossistema Microsoft 365: requer validação de tenant corporativo (Entra ID) para garantir Commercial Data Protection.",
    },
    "anthropic": {
        "privacy_pts": 5,
        "dpa_signed": False,
        "zero_data_retention": False,
        "notes": "Em negociação enterprise: planos consumer sem DPA corporativo; API comercial não treina por padrão.",
    },
    "openai": {
        "privacy_pts": 8,
        "dpa_signed": False,
        "zero_data_retention": False,
        "notes": "Planos gratuitos/Plus sem DPA corporativo e com retenção/treino habilitados por padrão sem opt-out.",
    },
    "deepseek": {
        "privacy_pts": 10,
        "dpa_signed": False,
        "zero_data_retention": False,
        "notes": "Jurisdição e armazenamento de dados fora de adequação LGPD/SUSEP; alto risco regulatório para dados de segurados.",
    },
    "modelscope": {
        "privacy_pts": 10,
        "dpa_signed": False,
        "zero_data_retention": False,
        "notes": "Repositório externo sem garantias de governança corporativa ou conformidade LGPD.",
    },
    "cursor": {
        "privacy_pts": 8,
        "dpa_signed": False,
        "zero_data_retention": False,
        "notes": "IDE com indexação de código-fonte em nuvem; risco de exfiltração de propriedade intelectual e segredos.",
    },
    "github copilot": {
        "privacy_pts": 4,
        "dpa_signed": False,
        "zero_data_retention": False,
        "notes": "Assistente de código; seguro apenas sob licença GitHub Enterprise/Business com telemetria desativada.",
    },
    "windsurf": {
        "privacy_pts": 8,
        "dpa_signed": False,
        "zero_data_retention": False,
        "notes": "IDE com envio de contexto de repositórios para nuvem externa sem homologação.",
    },
    "replit": {
        "privacy_pts": 8,
        "dpa_signed": False,
        "zero_data_retention": False,
        "notes": "Ambiente cloud de execução e hospedagem de código fora do perímetro corporativo.",
    },
    "hugging face": {
        "privacy_pts": 7,
        "dpa_signed": False,
        "zero_data_retention": False,
        "notes": "Hub público de modelos e datasets; risco de download de artefatos não auditados ou upload de bases internas.",
    },
    "perplexity": {
        "privacy_pts": 7,
        "dpa_signed": False,
        "zero_data_retention": False,
        "notes": "Motor de busca generativo consumer; histórico de consultas e anexos fora de controle corporativo.",
    },
    "groq": {
        "privacy_pts": 7,
        "dpa_signed": False,
        "zero_data_retention": False,
        "notes": "Inferência API de alta velocidade; risco de integração não autorizada em scripts internos.",
    },
    "mistral ai": {
        "privacy_pts": 6,
        "dpa_signed": False,
        "zero_data_retention": False,
        "notes": "Provedor europeu (GDPR), porém sem contrato DPA firmado com a organização.",
    },
    "cohere": {
        "privacy_pts": 6,
        "dpa_signed": False,
        "zero_data_retention": False,
        "notes": "Plataforma de modelos enterprise sem homologação interna concluída.",
    },
    "ollama": {
        "privacy_pts": 6,
        "dpa_signed": False,
        "zero_data_retention": False,
        "notes": "Runtime local de LLMs; permite rodar modelos não homologados diretamente em estações de trabalho.",
    },
    "lm studio": {
        "privacy_pts": 6,
        "dpa_signed": False,
        "zero_data_retention": False,
        "notes": "Runtime desktop local para download e execução de modelos GGUF sem supervisão.",
    },
    "adapta": {
        "privacy_pts": 7,
        "dpa_signed": False,
        "zero_data_retention": False,
        "notes": "Agregador multi-modelo (GPT, Claude, Gemini) sem homologação formal; concentra múltiplos vetores de dados.",
    },
}

CATEGORY_VECTOR_WEIGHTS: dict[Category, tuple[int, str]] = {
    Category.enterprise_approved: (0, "Serviço homologado sob governança corporativa."),
    Category.genai_web: (18, "Interface Web (risco de copy-paste/upload de documentos, apólices e PII/LGPD)."),
    Category.ai_coding: (24, "Assistente de Código (risco de vazamento de código-fonte, credenciais e regras de negócio)."),
    Category.ai_api: (26, "API Programática (risco de exfiltração automatizada em alto volume via scripts/apps)."),
    Category.model_registry: (30, "Registry de Modelos/Datasets (risco de upload de bases ou download de modelos não auditados)."),
    Category.model_cdn: (28, "CDN de Distribuição de Modelos (tráfego pesado de pesos e artefatos de IA)."),
    Category.llm_runtime: (30, "Runtime Local de LLM (execução autônoma de modelos sem controle de perímetro)."),
}


def ensure_vendor_records(db: Session) -> dict[str, AIVendor]:
    """Garante que todo fornecedor presente em ai_assets possua registro estruturado em ai_vendors."""
    existing = {v.name: v for v in db.scalars(select(AIVendor))}
    assets = list(db.scalars(select(AIAsset).where(AIAsset.action != Action.ignore)))
    by_vendor: dict[str, list[AIAsset]] = defaultdict(list)
    for a in assets:
        by_vendor[a.vendor].append(a)

    created_any = False
    for vname, vassets in by_vendor.items():
        if vname in existing:
            continue
        vkey = vname.strip().lower()
        prof = DEFAULT_VENDOR_PROFILES.get(
            vkey,
            {
                "privacy_pts": 7,
                "dpa_signed": False,
                "zero_data_retention": False,
                "notes": "Provedor sem avaliação de privacidade e DPA corporativo concluída.",
            },
        )
        # Infere estado inicial com base nos ativos existentes
        if all(a.category == Category.enterprise_approved or a.action == Action.allow for a in vassets):
            init_status = "approved"
        elif all(a.action == Action.block for a in vassets):
            init_status = "blocked"
        elif any(a.action == Action.monitor for a in vassets):
            init_status = "in_negotiation"
        else:
            init_status = "unapproved"

        rec = AIVendor(
            name=vname,
            homologation_status=init_status,
            business_owner=None,
            dpa_signed=prof["dpa_signed"],
            zero_data_retention=prof["zero_data_retention"],
            privacy_risk_pts=prof["privacy_pts"],
            privacy_notes=prof["notes"],
            review_deadline=None,
            updated_by="system",
            updated_at=utcnow_naive(),
        )
        db.add(rec)
        existing[vname] = rec
        created_any = True

    if created_any:
        db.commit()
    return existing


def resolve_homologation_status(
    asset: AIAsset,
    exp: ExposureResult | None = None,
    vendor_rec: AIVendor | None = None,
) -> tuple[str, str]:
    """Determina o estado de homologação corporativa do ativo."""
    note_upper = (asset.analyst_note or "").upper()
    is_reachable = exp is not None and exp.status in {ExposureStatus.reachable, ExposureStatus.partial}
    is_blocked = exp is not None and exp.status == ExposureStatus.blocked

    if asset.category == Category.enterprise_approved or asset.action == Action.allow or "[GOV:HOMOLOGADA]" in note_upper:
        return "approved", "Homologada (Enterprise)"

    if asset.action == Action.block or "[GOV:BLOQUEADA]" in note_upper:
        if is_reachable:
            return "block_pending", "Bloqueio Pendente (Exposta)"
        if is_blocked:
            return "blocked", "Bloqueada no Firewall"
        return "block_pending", "Bloqueio Aprovado"

    if asset.action == Action.monitor or "[GOV:EM_HOMOLOGACAO]" in note_upper:
        return "in_negotiation", "Em Homologação"

    if asset.action == Action.ignore:
        return "ignored", "Ignorada"

    if vendor_rec and vendor_rec.homologation_status == "approved":
        return "approved", "Homologada (Enterprise)"
    if vendor_rec and vendor_rec.homologation_status == "in_negotiation":
        return "in_negotiation", "Em Homologação"

    return "unapproved", "Não Homologada"


def calculate_asset_risk(
    asset: AIAsset,
    exp: ExposureResult | None = None,
    vendor_rec: AIVendor | None = None,
) -> dict:
    """
    Calcula o Business Risk Score (0 a 100) de um ativo de IA com base em:
      1. Governança & Homologação (0-40 pts)
      2. Vetor de Exfiltração / Categoria (0-30 pts)
      3. Exposição Real de Rede / Sonda Egress (0-20 pts)
      4. Privacidade, DPA & Retenção do Provedor (0-10 pts)
    """
    status_code, status_label = resolve_homologation_status(asset, exp, vendor_rec)
    role_info = classify_subdomain_role(
        asset.value,
        asset.category,
        http_location=exp.http_location if exp else None,
        redirect_chain=exp.redirect_chain if exp else None,
        http_content_type=exp.http_content_type if exp else None,
        dns_cname=exp.dns_cname if exp else None,
    )

    if status_code == "ignored":
        return {
            "risk_score": 0,
            "risk_level": "low",
            "homologation_status": status_code,
            "homologation_label": status_label,
            "subdomain_role": role_info["role"],
            "subdomain_role_label": role_info["label"],
            "is_noise": role_info["is_noise"],
            "breakdown": {"governance_pts": 0, "vector_pts": 0, "exposure_pts": 0, "privacy_pts": 0},
            "business_impact": "Ativo marcado como ignorado pela equipe de segurança.",
        }

    # 1. Governança (0 a 40 pts) — reduzida para subdomínios puramente informativos/docs
    if status_code == "approved":
        gov_pts = 0
    elif role_info["is_noise"]:
        gov_pts = 5 if status_code == "blocked" else 12
    elif status_code == "blocked":
        gov_pts = 8
    elif status_code == "in_negotiation":
        gov_pts = 22
    elif status_code == "block_pending":
        gov_pts = 40
    else:  # unapproved
        gov_pts = 35

    # 2. Vetor Técnico (0 a 30 pts) ajustado pela função real do subdomínio
    if status_code == "approved":
        vec_pts = 0
        vec_desc = CATEGORY_VECTOR_WEIGHTS[Category.enterprise_approved][1]
    elif role_info["is_noise"]:
        vec_pts = role_info["vector_pts"]  # 3 pts
        vec_desc = "Subdomínio informativo/suporte (baixo risco de exfiltração de dados)."
    elif role_info["role"] == "auth_billing":
        vec_pts = role_info["vector_pts"]  # 10 pts
        vec_desc = "Portal de autenticação/conta (risco moderado de cadastro corporativo)."
    else:
        cat_pts, vec_desc = CATEGORY_VECTOR_WEIGHTS.get(
            asset.category, (20, "Serviço externo de IA generativa.")
        )
        vec_pts = max(cat_pts, role_info["vector_pts"])

    # 3. Exposição Real na Rede (0 a 20 pts)
    ssl_inspected = False
    if exp is not None:
        ssl_inspected, _ = detect_ssl_inspection(exp.tls_issuer, exp.failure_reason)
        if exp.status == ExposureStatus.reachable:
            exp_pts = 15 if ssl_inspected else 20
        elif exp.status == ExposureStatus.partial:
            exp_pts = 10 if ssl_inspected else 14
        elif exp.status == ExposureStatus.blocked:
            exp_pts = 0
        else:  # failed / unknown
            exp_pts = 4
    else:
        exp_pts = 10

    # 4. Privacidade, DPA & Retenção do Provedor (0 a 10 pts)
    if status_code == "approved":
        priv_pts = 0
    elif vendor_rec is not None:
        priv_pts = max(0, min(10, vendor_rec.privacy_risk_pts))
        if vendor_rec.dpa_signed:
            priv_pts = max(0, priv_pts - 3)
        if vendor_rec.zero_data_retention:
            priv_pts = max(0, priv_pts - 2)
    else:
        vkey = (asset.vendor or "").strip().lower()
        priv_pts = DEFAULT_VENDOR_PROFILES.get(vkey, {"privacy_pts": 7})["privacy_pts"]

    raw_score = gov_pts + vec_pts + exp_pts + priv_pts
    if status_code == "approved":
        raw_score = min(raw_score, 10)
    elif status_code == "blocked":
        raw_score = min(raw_score, 22)

    score = max(0, min(100, raw_score))
    level = (
        "critical" if score >= 70
        else "high" if score >= 45
        else "moderate" if score >= 20
        else "low"
    )

    if status_code == "approved":
        impact = "Ferramenta homologada pela empresa. Risco residual controlado sob políticas corporativas."
    elif status_code == "in_negotiation":
        impact = f"Uso não homologado durante negociação contratual. {vec_desc}"
    elif status_code == "block_pending":
        impact = f"Bloqueio definido, porém ainda acessível no perímetro (entrave operacional). {vec_desc}"
    elif status_code == "blocked":
        impact = "Acesso bloqueado no firewall de perímetro; risco contido tecnicamente."
    else:
        impact = f"IA Não Homologada sem cobertura LGPD/DPA. {vec_desc}"

    return {
        "risk_score": score,
        "risk_level": level,
        "homologation_status": status_code,
        "homologation_label": status_label,
        "subdomain_role": role_info["role"],
        "subdomain_role_label": role_info["label"],
        "is_noise": role_info["is_noise"],
        "breakdown": {
            "governance_pts": gov_pts,
            "vector_pts": vec_pts,
            "exposure_pts": exp_pts,
            "privacy_pts": priv_pts,
        },
        "business_impact": impact,
    }


def latest_exposure_map(db: Session) -> dict[int, ExposureResult]:
    scan = latest_scan(db)
    if not scan:
        return {}
    rows = scan_results(db, scan.id)
    return {r.asset_id: r for r in rows}


def vendor_risk_ranking(db: Session) -> dict:
    """
    Consolida o risco de negócio por Fornecedor de IA (Vendor) cruzando:
    - Governança estruturada (tabela ai_vendors: status, DPA, Zero Retention, Business Owner, Prazo)
    - Catálogo de Inteligência (ai_assets)
    - Última Sonda de Rede (acessibilidade real e inspeção SSL)
    """
    vendor_records = ensure_vendor_records(db)
    assets = list(db.scalars(select(AIAsset).where(AIAsset.action != Action.ignore)))
    exp_map = latest_exposure_map(db)

    grouped: dict[str, list[tuple[AIAsset, ExposureResult | None, dict]]] = defaultdict(list)
    for asset in assets:
        exp = exp_map.get(asset.id)
        vrec = vendor_records.get(asset.vendor)
        risk_info = calculate_asset_risk(asset, exp, vrec)
        grouped[asset.vendor].append((asset, exp, risk_info))

    vendors_out = []
    status_counters = {
        "approved": 0,
        "in_negotiation": 0,
        "unapproved": 0,
        "block_pending": 0,
        "blocked": 0,
    }

    for vendor_name, items in grouped.items():
        vrec = vendor_records.get(vendor_name)
        core_scores = [x[2]["risk_score"] for x in items if not x[2].get("is_noise")]
        all_scores = [x[2]["risk_score"] for x in items]
        eval_scores = core_scores if core_scores else all_scores
        peak_score = max(eval_scores) if eval_scores else 0
        avg_score = round(sum(eval_scores) / len(eval_scores)) if eval_scores else 0
        vendor_score = min(100, round(peak_score * 0.75 + avg_score * 0.25))

        statuses = [x[2]["homologation_status"] for x in items]
        if all(s == "approved" for s in statuses):
            v_status, v_label = "approved", "Homologada (Enterprise)"
            vendor_score = min(vendor_score, 10)
        elif all(s == "blocked" for s in statuses):
            v_status, v_label = "blocked", "Bloqueada no Firewall"
            vendor_score = min(vendor_score, 20)
        elif "block_pending" in statuses:
            v_status, v_label = "block_pending", "Bloqueio Pendente (Exposta)"
        elif "in_negotiation" in statuses:
            v_status, v_label = "in_negotiation", "Em Homologação"
        else:
            v_status, v_label = "unapproved", "Não Homologada"

        status_counters[v_status] = status_counters.get(v_status, 0) + 1

        level = (
            "critical" if vendor_score >= 70
            else "high" if vendor_score >= 45
            else "moderate" if vendor_score >= 20
            else "low"
        )

        reachable_eps = [x[0].value for x in items if x[1] and x[1].status == ExposureStatus.reachable]
        partial_eps = [x[0].value for x in items if x[1] and x[1].status == ExposureStatus.partial]
        blocked_eps = [x[0].value for x in items if x[1] and x[1].status == ExposureStatus.blocked]
        ssl_insp_count = sum(
            1 for x in items
            if x[1] and detect_ssl_inspection(x[1].tls_issuer, x[1].failure_reason)[0]
        )
        categories = sorted({x[0].category.value for x in items})

        priv_note = (
            vrec.privacy_notes
            if vrec and vrec.privacy_notes
            else "Serviço de IA sem avaliação formal de privacidade e DPA corporativo."
        )

        if v_status == "approved":
            rec = "Manter como padrão corporativo recomendado e monitorar uso fora do tenant oficial."
        elif v_status == "blocked":
            rec = "Manter regra de bloqueio ativo no firewall e monitorar tentativas de contorno."
        elif v_status == "in_negotiation":
            rec = (
                "Acelerar assinatura de DPA/Contrato Enterprise; enquanto não conclui, "
                "ativar aviso de conscientização (Coaching Page) no Proxy e bloquear upload de arquivos sensíveis via DLP."
            )
        elif v_status == "block_pending":
            rec = (
                "Escalar desbloqueio administrativo do firewall com evidência de risco; "
                "aplicar bloqueio imediato nos subdomínios de API (api.*) e inspeção SSL no Proxy."
            )
        else:
            if "ai_api" in categories or "ai_coding" in categories:
                rec = (
                    "Prioridade máxima: apresenta vetores de API/Código sem homologação. "
                    "Bloquear endpoints de API no Proxy/DNS e notificar áreas usuárias para migração ao Gemini Corporativo."
                )
            else:
                rec = (
                    "Incluir na fila de bloqueio administrativo; aplicar regra DLP para impedir upload de documentos "
                    "e direcionar colaboradores para o Google Gemini homologado."
                )

        vendors_out.append({
            "vendor": vendor_name,
            "risk_score": vendor_score,
            "risk_level": level,
            "homologation_status": v_status,
            "homologation_label": v_label,
            "business_owner": vrec.business_owner if vrec else None,
            "dpa_signed": vrec.dpa_signed if vrec else False,
            "zero_data_retention": vrec.zero_data_retention if vrec else False,
            "privacy_risk_pts": vrec.privacy_risk_pts if vrec else 7,
            "review_deadline": vrec.review_deadline if vrec else None,
            "updated_by": vrec.updated_by if vrec else None,
            "updated_at": vrec.updated_at.isoformat() if vrec and vrec.updated_at else None,
            "total_assets": len(items),
            "reachable_count": len(reachable_eps),
            "partial_count": len(partial_eps),
            "blocked_count": len(blocked_eps),
            "ssl_inspected_count": ssl_insp_count,
            "categories": categories,
            "top_exposed_endpoints": (reachable_eps + partial_eps)[:5],
            "privacy_assessment": priv_note,
            "recommended_control": rec,
        })

    vendors_out.sort(key=lambda x: (x["risk_score"], x["reachable_count"], x["total_assets"]), reverse=True)

    unapproved_scores = [
        v["risk_score"] for v in vendors_out
        if v["homologation_status"] in {"unapproved", "in_negotiation", "block_pending"}
    ]
    avg_shadow_risk = round(sum(unapproved_scores) / len(unapproved_scores)) if unapproved_scores else 0
    critical_shadow = sum(
        1 for v in vendors_out
        if v["risk_level"] == "critical" and v["homologation_status"] != "approved"
    )

    return {
        "summary": {
            "total_vendors": len(vendors_out),
            "approved_vendors": status_counters["approved"],
            "in_negotiation_vendors": status_counters["in_negotiation"],
            "unapproved_vendors": status_counters["unapproved"],
            "block_pending_vendors": status_counters["block_pending"],
            "blocked_vendors": status_counters["blocked"],
            "critical_shadow_vendors": critical_shadow,
            "average_shadow_risk_score": avg_shadow_risk,
        },
        "vendors": vendors_out,
    }


def apply_vendor_governance(
    db: Session,
    vendor: str,
    status: str,
    note: str | None = None,
    *,
    business_owner: str | None = None,
    dpa_signed: bool | None = None,
    zero_data_retention: bool | None = None,
    privacy_risk_pts: int | None = None,
    privacy_notes: str | None = None,
    review_deadline: str | None = None,
    actor: str = "analyst",
    source_ip: str | None = None,
) -> int:
    """Atualiza a governança estruturada (ai_vendors + ai_assets) e grava na trilha de auditoria imutável."""
    vendor_records = ensure_vendor_records(db)
    assets = list(db.scalars(select(AIAsset).where(AIAsset.vendor == vendor)))
    if not assets:
        return 0

    vrec = vendor_records.get(vendor)
    prev_state = vrec.homologation_status if vrec else "unapproved"

    if not vrec:
        vrec = AIVendor(name=vendor)
        db.add(vrec)

    vrec.homologation_status = status
    if business_owner is not None:
        vrec.business_owner = business_owner.strip() or None
    if dpa_signed is not None:
        vrec.dpa_signed = dpa_signed
    if zero_data_retention is not None:
        vrec.zero_data_retention = zero_data_retention
    if privacy_risk_pts is not None:
        vrec.privacy_risk_pts = max(0, min(10, privacy_risk_pts))
    if privacy_notes is not None and privacy_notes.strip():
        vrec.privacy_notes = privacy_notes.strip()
    if review_deadline is not None:
        vrec.review_deadline = review_deadline.strip() or None
    vrec.updated_by = actor
    vrec.updated_at = utcnow_naive()

    for asset in assets:
        if status == "approved":
            asset.action = Action.allow
            asset.category = Category.enterprise_approved
            asset.approved = True
            tag = "[GOV:HOMOLOGADA]"
        elif status == "in_negotiation":
            asset.action = Action.monitor
            asset.approved = True
            tag = "[GOV:EM_HOMOLOGACAO]"
        elif status == "blocked":
            asset.action = Action.block
            asset.approved = True
            tag = "[GOV:BLOQUEADA]"
        else:  # unapproved
            asset.action = Action.review
            asset.approved = False
            tag = "[GOV:NAO_HOMOLOGADA]"

        extra = f" {note.strip()}" if note and note.strip() else ""
        asset.analyst_note = f"{tag}{extra}"

    just_parts = []
    if note and note.strip():
        just_parts.append(note.strip())
    if business_owner:
        just_parts.append(f"Owner: {business_owner.strip()}")
    if dpa_signed is not None:
        just_parts.append(f"DPA: {'Sim' if dpa_signed else 'Não'}")
    if review_deadline:
        just_parts.append(f"Prazo: {review_deadline.strip()}")

    record_audit_log(
        db,
        actor=actor,
        scope="vendor",
        target=vendor,
        previous_state=prev_state,
        new_state=status,
        affected_count=len(assets),
        justification=" | ".join(just_parts) if just_parts else None,
        source_ip=source_ip,
    )

    db.commit()
    return len(assets)


def apply_corporate_baseline(db: Session, *, actor: str = "analyst", source_ip: str | None = None) -> dict:
    """
    Aplica o baseline corporativo padrão:
    - Google Gemini -> Homologada (Enterprise Workspace, DPA=True, Zero Retention=True)
    - Anthropic (Claude) -> Em Homologação (Negociação contratual em curso)
    - Demais IAs não bloqueadas -> Não Homologada
    """
    vendor_records = ensure_vendor_records(db)
    assets = list(db.scalars(select(AIAsset).where(AIAsset.action != Action.ignore)))
    counts = {"approved": 0, "in_negotiation": 0, "unapproved": 0}

    for vname, vrec in vendor_records.items():
        vlow = vname.strip().lower()
        if "gemini" in vlow:
            vrec.homologation_status = "approved"
            vrec.dpa_signed = True
            vrec.zero_data_retention = True
            vrec.privacy_risk_pts = 0
            vrec.business_owner = vrec.business_owner or "TI Corporativa / Google Workspace"
            vrec.updated_by = actor
            vrec.updated_at = utcnow_naive()
        elif "anthropic" in vlow or "claude" in vlow:
            vrec.homologation_status = "in_negotiation"
            vrec.updated_by = actor
            vrec.updated_at = utcnow_naive()
        elif vrec.homologation_status != "blocked":
            vrec.homologation_status = "unapproved"
            vrec.updated_by = actor
            vrec.updated_at = utcnow_naive()

    for asset in assets:
        vlow = (asset.vendor or "").strip().lower()
        if "gemini" in vlow or asset.value.endswith("gemini.google.com") or asset.value.endswith("aistudio.google.com") or asset.value.endswith("generativelanguage.googleapis.com"):
            asset.action = Action.allow
            asset.category = Category.enterprise_approved
            asset.approved = True
            asset.analyst_note = "[GOV:HOMOLOGADA] Google Gemini Pro homologado no Google Workspace Corporativo."
            counts["approved"] += 1
        elif "anthropic" in vlow or "claude" in vlow:
            asset.action = Action.monitor
            asset.approved = True
            asset.analyst_note = "[GOV:EM_HOMOLOGACAO] Claude em negociação contratual; uso monitorado."
            counts["in_negotiation"] += 1
        elif asset.action != Action.block:
            asset.action = Action.review
            asset.approved = False
            if not asset.analyst_note or "[GOV:" in asset.analyst_note:
                asset.analyst_note = "[GOV:NAO_HOMOLOGADA] IA Não Homologada pela organização."
            counts["unapproved"] += 1

    record_audit_log(
        db,
        actor=actor,
        scope="baseline",
        target="Corporate Baseline Preset",
        previous_state="mixed",
        new_state="gemini=approved, claude=in_negotiation, others=unapproved",
        affected_count=sum(counts.values()),
        justification="Aplicação automática do baseline corporativo de homologação de IA.",
        source_ip=source_ip,
    )

    db.commit()
    return counts


def risk_report_csv(db: Session) -> bytes:
    data = vendor_risk_ranking(db)
    buf = StringIO()
    w = csv.writer(buf)
    w.writerow([
        "Fornecedor (IA)",
        "Risk Score (0-100)",
        "Nivel de Risco",
        "Status de Homologacao",
        "Business Owner",
        "DPA Assinado",
        "Zero Data Retention",
        "Prazo Revisao",
        "Total Endpoints",
        "Acessiveis (Reachable)",
        "Parciais",
        "Bloqueados",
        "SSL Inspected",
        "Categorias",
        "Endpoints Expostos",
        "Avaliacao de Privacidade / LGPD",
        "Controle Recomendado",
    ])
    for v in data["vendors"]:
        w.writerow([
            v["vendor"],
            v["risk_score"],
            v["risk_level"].upper(),
            v["homologation_label"],
            v["business_owner"] or "Não definido",
            "Sim" if v["dpa_signed"] else "Não",
            "Sim" if v["zero_data_retention"] else "Não",
            v["review_deadline"] or "—",
            v["total_assets"],
            v["reachable_count"],
            v["partial_count"],
            v["blocked_count"],
            v["ssl_inspected_count"],
            ", ".join(v["categories"]),
            ", ".join(v["top_exposed_endpoints"]),
            v["privacy_assessment"],
            v["recommended_control"],
        ])
    return buf.getvalue().encode("utf-8-sig")
