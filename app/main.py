from contextlib import asynccontextmanager
import csv
from io import StringIO
from pathlib import Path
import secrets

from celery.result import AsyncResult
from fastapi import BackgroundTasks, FastAPI, Depends, Response, HTTPException, Query, Body, Form, Header, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from sqlalchemy.orm import Session, selectinload
from sqlalchemy import select

from app.config import settings
from app.db import get_db, engine, Base
from app.models import (
    AIAsset, AIVendor, PolicyAuditLog, AlertWebhook, AlertEvent,
    Action, AssetKind, Category, User, UserRole, Probe, ProbeType,
    ExposureScan, ExposureResult, ExposureStatus, utcnow_naive
)
from app.schemas import (
    AssetCreate, AssetOut, DecisionIn, BulkDecisionIn, VendorGovernanceIn,
    AlertWebhookCreate, UserOut, UserUpdateIn, ProbeCreate, ExposureBatchIn, PolicySimulationIn
)
from app.services.ingest import ingest_candidate
from app.security import (
    authenticate, create_access_token, hash_password, hash_probe_token,
    COOKIE_NAME, require_viewer, require_analyst, require_admin,
    require_feed_token, current_user, security_hardening_warnings
)
from app.services.exposure import (
    run_server_scan, exposure_targets, exposure_overview, scan_results,
    category_summary, vendor_summary, simulate_policy,
    detect_ssl_inspection, detect_takeover_risk
)
from app.services.assessment import exposure_score, scan_history, scan_changes, probe_comparison, assessment_summary, assessment_csv, assessment_pdf
from app.services.executive import executive_overview
from app.services.risk import (
    calculate_asset_risk, latest_exposure_map, vendor_risk_ranking,
    apply_vendor_governance, apply_corporate_baseline, risk_report_csv,
    ensure_vendor_records
)
from app.services.alerts import record_audit_log, dispatch_alert

VERSION = "1.5.0"

@asynccontextmanager
async def lifespan(app: FastAPI):
    try:
        Base.metadata.create_all(bind=engine)
    except Exception:
        pass
    yield

app = FastAPI(title="AI Enumerator", version=VERSION, lifespan=lifespan)
BASE_DIR = Path(__file__).resolve().parent
app.mount("/static", StaticFiles(directory=BASE_DIR/"static"), name="static")

def _client_ip(request: Request | None) -> str | None:
    if not request:
        return None
    fwd = request.headers.get("x-forwarded-for")
    if fwd:
        return fwd.split(",")[0].strip()
    return request.client.host if request.client else None

def _serialize_asset(asset: AIAsset, exp_map: dict[int, ExposureResult], vmap: dict[str, AIVendor]) -> AssetOut:
    out = AssetOut.model_validate(asset)
    rinfo = calculate_asset_risk(asset, exp_map.get(asset.id), vmap.get(asset.vendor))
    out.risk_score = rinfo["risk_score"]
    out.risk_level = rinfo["risk_level"]
    out.homologation_status = rinfo["homologation_status"]
    out.homologation_label = rinfo["homologation_label"]
    out.subdomain_role = rinfo.get("subdomain_role", "app_workspace")
    out.subdomain_role_label = rinfo.get("subdomain_role_label", "App / Workspace")
    out.is_noise = bool(rinfo.get("is_noise", False))
    out.business_impact = rinfo["business_impact"]
    return out

@app.get("/health")
def health():
    return {"status":"ok","service":"ai-enumerator","version":VERSION}

@app.get("/")
def root():
    return RedirectResponse("/dashboard", status_code=302)

@app.get("/login", response_class=HTMLResponse)
def login_page():
    return (BASE_DIR/"static"/"login.html").read_text(encoding="utf-8")

@app.post("/auth/login")
def login(username:str=Form(...), password:str=Form(...), db:Session=Depends(get_db)):
    user = authenticate(db, username, password)
    if not user:
        raise HTTPException(401, "Credenciais inválidas")
    token = create_access_token(user)
    response = RedirectResponse("/dashboard", status_code=303)
    response.set_cookie(COOKIE_NAME, token, httponly=True, secure=settings.auth_cookie_secure, samesite="strict", max_age=settings.jwt_ttl_minutes*60)
    return response

@app.post("/auth/logout")
def logout():
    response = RedirectResponse("/login", status_code=303)
    response.delete_cookie(COOKIE_NAME)
    return response

@app.get("/api/v1/auth/me", response_model=UserOut)
def me(user: User = Depends(current_user)):
    return user

@app.get("/api/v1/auth/sso/google/callback")
def google_sso_callback(code: str = Query(None)):
    """
    Endpoint reservado para futura integração OAuth2/OIDC com Google Workspace (Seguros Unimed).
    Atualmente retorna 501 Not Implemented até que o Client ID/Secret corporativo seja configurado.
    """
    raise HTTPException(status_code=501, detail="SSO do Google Workspace ainda não habilitado. Configure as chaves OIDC no ambiente corporativo.")

# === Administração de Usuários (RBAC) ===

@app.get("/admin", response_class=HTMLResponse, dependencies=[Depends(require_admin)])
def admin_page():
    return (BASE_DIR/"static"/"admin.html").read_text(encoding="utf-8")

@app.get("/api/v1/admin/users", response_model=list[UserOut], dependencies=[Depends(require_admin)])
def list_users(db: Session = Depends(get_db)):
    return list(db.scalars(select(User).order_by(User.id)))

@app.post("/api/v1/admin/users", response_model=UserOut, status_code=201)
def create_user(
    payload: dict = Body(...),
    request: Request = None,
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    username = str(payload.get("username") or "").strip()
    password = str(payload.get("password") or "")
    role_raw = str(payload.get("role") or "viewer")
    if not username or len(password) < 12:
        raise HTTPException(400, "Usuário obrigatório e senha deve ter pelo menos 12 caracteres.")
    try:
        role = UserRole(role_raw)
    except ValueError:
        raise HTTPException(400, "Perfil inválido (use viewer, analyst ou admin).")
    if db.scalar(select(User).where(User.username == username)):
        raise HTTPException(409, "Usuário já existe.")
    user = User(username=username, password_hash=hash_password(password), role=role, is_active=True)
    db.add(user)
    record_audit_log(
        db,
        actor=admin_user.username,
        scope="user_rbac",
        target=username,
        previous_state="none",
        new_state=f"created ({role.value})",
        affected_count=1,
        justification=f"Novo usuário cadastrado com perfil '{role.value}'.",
        source_ip=_client_ip(request),
    )
    db.commit()
    db.refresh(user)
    return user

@app.patch("/api/v1/admin/users/{user_id}", response_model=UserOut)
def update_user(
    user_id: int,
    payload: UserUpdateIn,
    request: Request,
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    target_user = db.get(User, user_id)
    if not target_user:
        raise HTTPException(404, "Usuário não encontrado.")

    changes_desc = []
    prev_summary = f"role={target_user.role.value}, active={target_user.is_active}"

    if payload.role is not None and payload.role != target_user.role:
        if target_user.id == admin_user.id and payload.role != UserRole.admin:
            raise HTTPException(400, "Você não pode remover seu próprio perfil de administrador.")
        target_user.role = payload.role
        changes_desc.append(f"perfil -> {payload.role.value}")

    if payload.is_active is not None and payload.is_active != target_user.is_active:
        if target_user.id == admin_user.id and not payload.is_active:
            raise HTTPException(400, "Você não pode desativar sua própria conta.")
        target_user.is_active = payload.is_active
        changes_desc.append("ativado" if payload.is_active else "desativado")

    if payload.password is not None and payload.password.strip():
        if len(payload.password) < 12:
            raise HTTPException(400, "A nova senha deve ter pelo menos 12 caracteres.")
        target_user.password_hash = hash_password(payload.password)
        changes_desc.append("senha redefinida")

    if changes_desc:
        record_audit_log(
            db,
            actor=admin_user.username,
            scope="user_rbac",
            target=target_user.username,
            previous_state=prev_summary,
            new_state=f"role={target_user.role.value}, active={target_user.is_active}",
            affected_count=1,
            justification="; ".join(changes_desc),
            source_ip=_client_ip(request),
        )
        db.commit()
        db.refresh(target_user)

    return target_user

@app.get("/dashboard",response_class=HTMLResponse,dependencies=[Depends(require_viewer)])
def dashboard_page():
    return (BASE_DIR/"static"/"dashboard.html").read_text(encoding="utf-8")

@app.get("/api/v1/executive/overview",dependencies=[Depends(require_viewer)])
def executive_overview_api(db:Session=Depends(get_db)):
    data = executive_overview(db)
    data["hardening_warnings"] = security_hardening_warnings()
    return data

# === Governança Estruturada de Fornecedores & Risco ===

@app.get("/api/v1/risk/vendors", dependencies=[Depends(require_viewer)])
def risk_vendors_api(db: Session = Depends(get_db)):
    return vendor_risk_ranking(db)

@app.post("/api/v1/risk/vendors/{vendor}/governance")
def update_vendor_governance_api(
    vendor: str,
    payload: VendorGovernanceIn,
    request: Request,
    user: User = Depends(require_analyst),
    db: Session = Depends(get_db),
):
    allowed = {"approved", "in_negotiation", "unapproved", "blocked"}
    if payload.status not in allowed:
        raise HTTPException(400, f"Invalid status. Allowed: {sorted(allowed)}")
    updated = apply_vendor_governance(
        db,
        vendor,
        payload.status,
        payload.note,
        business_owner=payload.business_owner,
        dpa_signed=payload.dpa_signed,
        zero_data_retention=payload.zero_data_retention,
        privacy_risk_pts=payload.privacy_risk_pts,
        privacy_notes=payload.privacy_notes,
        review_deadline=payload.review_deadline,
        actor=user.username,
        source_ip=_client_ip(request),
    )
    if updated == 0:
        raise HTTPException(404, f"Vendor '{vendor}' not found")
    return {"vendor": vendor, "status": payload.status, "updated_assets": updated}

@app.post("/api/v1/risk/preset/corporate-baseline")
def apply_corporate_baseline_api(
    request: Request,
    user: User = Depends(require_analyst),
    db: Session = Depends(get_db),
):
    counts = apply_corporate_baseline(db, actor=user.username, source_ip=_client_ip(request))
    return {"status": "ok", "updated": counts}

@app.get("/api/v1/risk/report.csv", dependencies=[Depends(require_viewer)])
def risk_report_csv_api(db: Session = Depends(get_db)):
    content = risk_report_csv(db)
    return Response(
        content=content,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="shadow-ai-business-risk-matrix.csv"'},
    )

# === Trilha de Auditoria Imutável (Audit Trail) ===

@app.get("/api/v1/audit/logs", dependencies=[Depends(require_viewer)])
def list_audit_logs(limit: int = Query(50, ge=1, le=500), db: Session = Depends(get_db)):
    rows = list(db.scalars(select(PolicyAuditLog).order_by(PolicyAuditLog.created_at.desc()).limit(limit)))
    return [
        {
            "id": r.id,
            "created_at": r.created_at.isoformat(),
            "actor": r.actor,
            "scope": r.scope,
            "target": r.target,
            "previous_state": r.previous_state,
            "new_state": r.new_state,
            "affected_count": r.affected_count,
            "justification": r.justification,
            "source_ip": r.source_ip,
        }
        for r in rows
    ]

@app.get("/api/v1/audit/report.csv", dependencies=[Depends(require_viewer)])
def audit_report_csv(db: Session = Depends(get_db)):
    rows = list(db.scalars(select(PolicyAuditLog).order_by(PolicyAuditLog.created_at.desc()).limit(1000)))
    buf = StringIO()
    w = csv.writer(buf)
    w.writerow(["Data/Hora (UTC)", "Analista", "Escopo", "Alvo", "Estado Anterior", "Novo Estado", "Ativos Afetados", "Justificativa", "IP Origem"])
    for r in rows:
        w.writerow([
            r.created_at.isoformat(),
            r.actor,
            r.scope,
            r.target,
            r.previous_state or "—",
            r.new_state,
            r.affected_count,
            r.justification or "—",
            r.source_ip or "—",
        ])
    return Response(
        content=buf.getvalue().encode("utf-8-sig"),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="governance-audit-trail.csv"'},
    )

# === Alertas Automáticos & Webhooks (Teams / Slack / SIEM) ===

@app.get("/api/v1/alerts/webhooks", dependencies=[Depends(require_analyst)])
def list_alert_webhooks(db: Session = Depends(get_db)):
    rows = list(db.scalars(select(AlertWebhook).order_by(AlertWebhook.created_at.desc())))
    return [
        {
            "id": w.id,
            "name": w.name,
            "channel_type": w.channel_type,
            "webhook_url": w.webhook_url,
            "on_firewall_regression": w.on_firewall_regression,
            "on_new_shadow_ai": w.on_new_shadow_ai,
            "on_block_pending": w.on_block_pending,
            "is_active": w.is_active,
            "created_by": w.created_by,
            "last_triggered_at": w.last_triggered_at.isoformat() if w.last_triggered_at else None,
            "last_status": w.last_status,
        }
        for w in rows
    ]

@app.post("/api/v1/alerts/webhooks", status_code=201)
def create_alert_webhook(
    payload: AlertWebhookCreate,
    request: Request,
    user: User = Depends(require_analyst),
    db: Session = Depends(get_db),
):
    ch = payload.channel_type.strip().lower()
    if ch not in {"teams", "slack", "generic"}:
        raise HTTPException(400, "channel_type must be teams, slack or generic")
    url = payload.webhook_url.strip()
    if not url.startswith(("http://", "https://")):
        raise HTTPException(400, "webhook_url must start with http:// or https://")

    wh = AlertWebhook(
        name=payload.name.strip(),
        channel_type=ch,
        webhook_url=url,
        on_firewall_regression=payload.on_firewall_regression,
        on_new_shadow_ai=payload.on_new_shadow_ai,
        on_block_pending=payload.on_block_pending,
        is_active=True,
        created_by=user.username,
    )
    db.add(wh)
    record_audit_log(
        db,
        actor=user.username,
        scope="alert_rule",
        target=wh.name,
        previous_state="none",
        new_state=f"active ({ch})",
        affected_count=1,
        justification="Webhook cadastrado para eventos de segurança.",
        source_ip=_client_ip(request),
    )
    db.commit()
    db.refresh(wh)
    return {"id": wh.id, "name": wh.name, "channel_type": wh.channel_type}

@app.delete("/api/v1/alerts/webhooks/{webhook_id}")
def delete_alert_webhook(
    webhook_id: int,
    request: Request,
    user: User = Depends(require_analyst),
    db: Session = Depends(get_db),
):
    wh = db.get(AlertWebhook, webhook_id)
    if not wh:
        raise HTTPException(404, "webhook not found")
    name = wh.name
    db.delete(wh)
    record_audit_log(
        db,
        actor=user.username,
        scope="alert_rule",
        target=name,
        previous_state="active",
        new_state="deleted",
        affected_count=1,
        justification="Webhook removido pelo analista.",
        source_ip=_client_ip(request),
    )
    db.commit()
    return {"deleted": webhook_id}

@app.post("/api/v1/alerts/test")
def test_alert_webhooks(
    user: User = Depends(require_analyst),
    db: Session = Depends(get_db),
):
    ev = dispatch_alert(
        db,
        event_type="test_notification",
        severity="high",
        title="Teste de Integração de Alertas — AI Enumerator",
        detail=f"Notificação de teste disparada por '{user.username}'. O canal de alertas automáticos para regressão de firewall e IAs Não Homologadas está operacional.",
        force_all=True,
    )
    return {
        "event_id": ev.id,
        "delivered_count": ev.delivered_count,
        "delivery_status": ev.delivery_status,
    }

@app.get("/api/v1/alerts/events", dependencies=[Depends(require_viewer)])
def list_alert_events(limit: int = Query(30, ge=1, le=200), db: Session = Depends(get_db)):
    rows = list(db.scalars(select(AlertEvent).order_by(AlertEvent.created_at.desc()).limit(limit)))
    return [
        {
            "id": e.id,
            "created_at": e.created_at.isoformat(),
            "event_type": e.event_type,
            "severity": e.severity,
            "title": e.title,
            "detail": e.detail,
            "delivered_count": e.delivered_count,
            "delivery_status": e.delivery_status,
        }
        for e in rows
    ]

# === Feeds EDL ===

@app.get("/api/v1/feeds/info", dependencies=[Depends(require_analyst)])
def feeds_info_api():
    tok = settings.feed_token or ""
    return {
        "token_configured": bool(tok and tok != "change-this-feed-token"),
        "ip_allowlist_configured": bool((settings.feed_allowed_ips or "").strip()),
        "feeds": [
            {"id": "block-all", "label": "Block All (Todos Bloqueados)", "path": f"/feeds/block-all.txt?token={tok}", "header_path": "/feeds/block-all.txt"},
            {"id": "genai-web", "label": "GenAI Web & Coding", "path": f"/feeds/genai-web.txt?token={tok}", "header_path": "/feeds/genai-web.txt"},
            {"id": "ai-api", "label": "AI APIs", "path": f"/feeds/ai-api.txt?token={tok}", "header_path": "/feeds/ai-api.txt"},
            {"id": "model-distribution", "label": "Model Registry / CDN / Runtime", "path": f"/feeds/model-distribution.txt?token={tok}", "header_path": "/feeds/model-distribution.txt"},
            {"id": "allow", "label": "Enterprise Allowlist", "path": f"/feeds/allow.txt?token={tok}", "header_path": "/feeds/allow.txt"},
        ]
    }

@app.get("/intelligence",response_class=HTMLResponse,dependencies=[Depends(require_analyst)])
def intelligence_page():
    return (BASE_DIR/"static"/"intelligence.html").read_text(encoding="utf-8")

@app.get("/api/v1/assets",response_model=list[AssetOut],dependencies=[Depends(require_viewer)])
def list_assets(action:Action|None=None,category:Category|None=None,vendor:str|None=None,min_confidence:int=Query(0,ge=0,le=100),db:Session=Depends(get_db)):
    vmap = ensure_vendor_records(db)
    stmt=select(AIAsset).options(selectinload(AIAsset.observations))
    if action: stmt=stmt.where(AIAsset.action==action)
    if category: stmt=stmt.where(AIAsset.category==category)
    if vendor: stmt=stmt.where(AIAsset.vendor==vendor)
    stmt=stmt.where(AIAsset.confidence>=min_confidence)
    rows=list(db.scalars(stmt.order_by(AIAsset.confidence.desc(),AIAsset.vendor,AIAsset.value)).unique())
    exp_map=latest_exposure_map(db)
    return [_serialize_asset(a, exp_map, vmap) for a in rows]

@app.get("/api/v1/assets/{asset_id}",response_model=AssetOut,dependencies=[Depends(require_viewer)])
def get_asset(asset_id:int,db:Session=Depends(get_db)):
    vmap = ensure_vendor_records(db)
    asset=db.scalar(select(AIAsset).options(selectinload(AIAsset.observations)).where(AIAsset.id==asset_id))
    if not asset: raise HTTPException(404,"asset not found")
    return _serialize_asset(asset, latest_exposure_map(db), vmap)

@app.post("/api/v1/assets",response_model=AssetOut,status_code=201)
def create_asset(
    asset:AssetCreate,
    request:Request,
    user:User=Depends(require_analyst),
    db:Session=Depends(get_db),
):
    obj=ingest_candidate(db,kind=asset.kind,value=asset.value,vendor=asset.vendor,category=asset.category,source_type=asset.source_type,source_ref=asset.source_ref,source_confidence=asset.source_confidence,evidence=asset.evidence)
    vmap = ensure_vendor_records(db)
    record_audit_log(
        db,
        actor=user.username,
        scope="asset",
        target=obj.value,
        previous_state="none",
        new_state=f"created ({obj.action.value})",
        affected_count=1,
        justification=asset.evidence,
        source_ip=_client_ip(request),
    )
    db.commit()
    fresh=db.scalar(select(AIAsset).options(selectinload(AIAsset.observations)).where(AIAsset.id==obj.id))
    return _serialize_asset(fresh, latest_exposure_map(db), vmap)

@app.patch("/api/v1/assets/{asset_id}/decision",response_model=AssetOut)
def decide_asset(
    asset_id:int,
    decision:DecisionIn,
    request:Request,
    user:User=Depends(require_analyst),
    db:Session=Depends(get_db),
):
    vmap = ensure_vendor_records(db)
    asset=db.scalar(select(AIAsset).options(selectinload(AIAsset.observations)).where(AIAsset.id==asset_id))
    if not asset: raise HTTPException(404,"asset not found")
    prev_action = asset.action.value
    asset.action=decision.action;asset.analyst_note=decision.analyst_note
    asset.approved=decision.action in {Action.block,Action.allow,Action.monitor}
    if decision.action in {Action.review,Action.ignore}: asset.approved=False
    record_audit_log(
        db,
        actor=user.username,
        scope="asset",
        target=asset.value,
        previous_state=prev_action,
        new_state=decision.action.value,
        affected_count=1,
        justification=decision.analyst_note,
        source_ip=_client_ip(request),
    )
    db.commit();db.refresh(asset)
    return _serialize_asset(asset, latest_exposure_map(db), vmap)

@app.post("/api/v1/assets/bulk-decision")
def bulk_decide_assets(
    payload: BulkDecisionIn,
    request: Request,
    user: User = Depends(require_analyst),
    db: Session = Depends(get_db),
):
    if not payload.asset_ids:
        raise HTTPException(400, "asset_ids required")
    assets = list(db.scalars(select(AIAsset).where(AIAsset.id.in_(payload.asset_ids))))
    approved = payload.action in {Action.block, Action.allow, Action.monitor}
    for asset in assets:
        asset.action = payload.action
        if payload.mark_enterprise_approved and payload.action == Action.allow:
            asset.category = Category.enterprise_approved
        if payload.analyst_note is not None:
            asset.analyst_note = payload.analyst_note
        asset.approved = approved
    sample_targets = ", ".join(a.value for a in assets[:5])
    if len(assets) > 5:
        sample_targets += f" (+{len(assets)-5})"
    record_audit_log(
        db,
        actor=user.username,
        scope="bulk_asset",
        target=sample_targets or "bulk",
        previous_state="mixed",
        new_state=payload.action.value,
        affected_count=len(assets),
        justification=payload.analyst_note,
        source_ip=_client_ip(request),
    )
    db.commit()
    return {"updated": len(assets), "action": payload.action.value}

def _feed_assets(db,action,kinds=None,categories=None):
    stmt=select(AIAsset).where(AIAsset.action==action,AIAsset.approved.is_(True))
    if kinds: stmt=stmt.where(AIAsset.kind.in_(kinds))
    if categories: stmt=stmt.where(AIAsset.category.in_(categories))
    return list(db.scalars(stmt.order_by(AIAsset.value)))

def _plain(values):
    values=sorted(set(v.strip().lower() for v in values if v.strip()))
    return Response(
        "\n".join(values)+("\n" if values else ""),
        media_type="text/plain",
        headers={"Cache-Control": "no-store, max-age=0"},
    )

@app.get("/feeds/block-all.txt",dependencies=[Depends(require_feed_token)])
def block_all_feed(db:Session=Depends(get_db)):
    return _plain([x.value for x in _feed_assets(db,Action.block)])

@app.get("/feeds/genai-web.txt",dependencies=[Depends(require_feed_token)])
def genai_web_feed(db:Session=Depends(get_db)):
    return _plain([x.value for x in _feed_assets(db,Action.block,categories=[Category.genai_web,Category.ai_coding])])

@app.get("/feeds/ai-api.txt",dependencies=[Depends(require_feed_token)])
def ai_api_feed(db:Session=Depends(get_db)):
    return _plain([x.value for x in _feed_assets(db,Action.block,categories=[Category.ai_api])])

@app.get("/feeds/model-distribution.txt",dependencies=[Depends(require_feed_token)])
def model_distribution_feed(db:Session=Depends(get_db)):
    return _plain([x.value for x in _feed_assets(db,Action.block,categories=[Category.model_registry,Category.model_cdn,Category.llm_runtime])])

@app.get("/feeds/allow.txt",dependencies=[Depends(require_feed_token)])
def allow_feed(db:Session=Depends(get_db)):
    return _plain([x.value for x in _feed_assets(db,Action.allow)])

@app.get("/exposure", response_class=HTMLResponse, dependencies=[Depends(require_viewer)])
def exposure_page():
    return (BASE_DIR/"static"/"exposure.html").read_text(encoding="utf-8")

@app.get("/api/v1/exposure/overview", dependencies=[Depends(require_viewer)])
def exposure_overview_api(db:Session=Depends(get_db)):
    return exposure_overview(db)

@app.post("/api/v1/exposure/scan/server", dependencies=[Depends(require_analyst)])
async def exposure_server_scan(db:Session=Depends(get_db)):
    scan=await run_server_scan(db)
    return {"scan_id":scan.id,"targets":scan.target_count,"reachable":scan.reachable_count,"blocked":scan.blocked_count,"partial":scan.partial_count,"failed":scan.failed_count}

@app.get("/api/v1/exposure/scans/{scan_id}/results", dependencies=[Depends(require_viewer)])
def exposure_results_api(scan_id:int, db:Session=Depends(get_db)):
    rows=scan_results(db,scan_id)
    out = []
    for r in rows:
        ssl_inspected, proxy_vendor = detect_ssl_inspection(r.tls_issuer, r.failure_reason)
        takeover_risk = detect_takeover_risk(r.dns_cname, r.http_status, r.tcp_ok)
        out.append({
            "id":r.id,"destination":r.destination,"vendor":r.vendor,"category":r.category.value,
            "status":r.status.value,"dns_ok":r.dns_ok,"tcp_ok":r.tcp_ok,"tls_ok":r.tls_ok,
            "http_ok":r.http_ok,"http_status":r.http_status,"latency_ms":r.latency_ms,
            "resolved_ip":r.resolved_ip,"error":r.error,"failure_reason":r.failure_reason,
            "dns_cname":r.dns_cname,"tls_version":r.tls_version,"tls_cipher":r.tls_cipher,
            "tls_issuer":r.tls_issuer,"tls_subject":r.tls_subject,"http_server":r.http_server,
            "http_location":r.http_location,"http_content_type":r.http_content_type,
            "redirect_chain":r.redirect_chain,"exposure_confidence":r.exposure_confidence,
            "ssl_inspected": ssl_inspected, "proxy_vendor": proxy_vendor,
            "takeover_risk": takeover_risk
        })
    return out

@app.get("/api/v1/exposure/scans/{scan_id}/categories", dependencies=[Depends(require_viewer)])
def exposure_categories_api(scan_id:int, db:Session=Depends(get_db)):
    return category_summary(db,scan_id)

@app.get("/api/v1/exposure/scans/{scan_id}/vendors", dependencies=[Depends(require_viewer)])
def exposure_vendors_api(scan_id:int, db:Session=Depends(get_db)):
    return vendor_summary(db,scan_id)

@app.post("/api/v1/exposure/policy-simulation", dependencies=[Depends(require_analyst)])
def exposure_policy_simulation(payload:PolicySimulationIn, db:Session=Depends(get_db)):
    return simulate_policy(db,payload.category_actions)

# === Gestão de Sondas Multi-Segmento (Probes) ===

@app.post("/api/v1/probes")
def create_probe(
    payload: ProbeCreate,
    request: Request,
    user: User = Depends(require_analyst),
    db: Session = Depends(get_db),
):
    name = payload.name.strip()
    if not name:
        raise HTTPException(400, "Nome da sonda é obrigatório.")
    if db.scalar(select(Probe).where(Probe.name == name)):
        raise HTTPException(409, "Já existe uma sonda com este nome.")
    token = secrets.token_urlsafe(32)
    probe = Probe(
        name=name,
        probe_type=ProbeType.agent,
        network_label=(payload.network_label or "").strip() or None,
        description=(payload.description or "").strip() or None,
        token_hash=hash_probe_token(token),
        is_active=True,
    )
    db.add(probe)
    record_audit_log(
        db,
        actor=user.username,
        scope="probe",
        target=name,
        previous_state="none",
        new_state=f"created ({probe.network_label or 'sem segmento'})",
        affected_count=1,
        justification="Nova sonda remota multi-segmento cadastrada.",
        source_ip=_client_ip(request),
    )
    db.commit()
    db.refresh(probe)
    return {"id": probe.id, "name": probe.name, "network_label": probe.network_label, "token": token}

@app.patch("/api/v1/probes/{probe_id}/toggle")
def toggle_probe(
    probe_id: int,
    request: Request,
    user: User = Depends(require_analyst),
    db: Session = Depends(get_db),
):
    probe = db.get(Probe, probe_id)
    if not probe:
        raise HTTPException(404, "Sonda não encontrada.")
    prev = "active" if probe.is_active else "inactive"
    probe.is_active = not probe.is_active
    curr = "active" if probe.is_active else "inactive"
    record_audit_log(
        db,
        actor=user.username,
        scope="probe",
        target=probe.name,
        previous_state=prev,
        new_state=curr,
        affected_count=1,
        justification=f"Sonda {'ativada' if probe.is_active else 'desativada'}.",
        source_ip=_client_ip(request),
    )
    db.commit()
    return {"id": probe.id, "name": probe.name, "active": probe.is_active}

@app.delete("/api/v1/probes/{probe_id}")
def delete_probe(
    probe_id: int,
    request: Request,
    user: User = Depends(require_analyst),
    db: Session = Depends(get_db),
):
    probe = db.get(Probe, probe_id)
    if not probe:
        raise HTTPException(404, "Sonda não encontrada.")
    if probe.probe_type == ProbeType.server:
        raise HTTPException(400, "A sonda interna do servidor não pode ser removida.")
    name = probe.name
    db.delete(probe)
    record_audit_log(
        db,
        actor=user.username,
        scope="probe",
        target=name,
        previous_state="active",
        new_state="deleted",
        affected_count=1,
        justification="Sonda remota removida pelo analista.",
        source_ip=_client_ip(request),
    )
    db.commit()
    return {"deleted": probe_id}

def _probe_auth(x_probe_token:str|None, db:Session):
    if not x_probe_token: raise HTTPException(401,"missing probe token")
    probe=db.scalar(select(Probe).where(Probe.token_hash==hash_probe_token(x_probe_token),Probe.is_active.is_(True)))
    if not probe: raise HTTPException(401,"invalid probe token")
    return probe

@app.get("/api/v1/probe/targets")
def probe_targets_api(x_probe_token:str|None=Header(default=None), db:Session=Depends(get_db)):
    probe=_probe_auth(x_probe_token,db);probe.last_seen_at=utcnow_naive();db.commit()
    return [{"asset_id":a.id,"destination":a.value,"vendor":a.vendor,"category":a.category.value} for a in exposure_targets(db)]

@app.post("/api/v1/probe/results")
def probe_results_api(payload:ExposureBatchIn, x_probe_token:str|None=Header(default=None), db:Session=Depends(get_db)):
    probe=_probe_auth(x_probe_token,db)
    scan=ExposureScan(probe_id=probe.id,started_at=payload.scan_started_at.replace(tzinfo=None),
                      finished_at=payload.scan_finished_at.replace(tzinfo=None),target_count=len(payload.results),
                      scanner_version=payload.scanner_version)
    db.add(scan);db.flush();counters={x.value:0 for x in ExposureStatus};accepted=0
    for item in payload.results:
        asset=db.scalar(select(AIAsset).where(AIAsset.id==item.asset_id))
        if not asset: continue
        try: status=ExposureStatus(item.status)
        except ValueError: status=ExposureStatus.unknown
        counters[status.value]+=1
        db.add(ExposureResult(scan_id=scan.id,asset_id=asset.id,checked_at=utcnow_naive(),destination=asset.value,
            vendor=asset.vendor,category=asset.category,status=status,dns_ok=item.dns_ok,tcp_ok=item.tcp_ok,
            tls_ok=item.tls_ok,http_ok=item.http_ok,http_status=item.http_status,latency_ms=item.latency_ms,
            resolved_ip=item.resolved_ip,error=item.error))
        accepted+=1
    scan.reachable_count=counters["reachable"];scan.blocked_count=counters["blocked"]
    scan.partial_count=counters["partial"];scan.failed_count=counters["failed"];probe.last_seen_at=utcnow_naive()
    db.commit();db.refresh(scan)
    try:
        from app.services.alerts import evaluate_scan_alerts
        evaluate_scan_alerts(db, scan)
    except Exception:
        pass
    return {"scan_id":scan.id,"accepted":accepted,"reachable":scan.reachable_count,"blocked":scan.blocked_count,"partial":scan.partial_count,"failed":scan.failed_count}

@app.get("/api/v1/probes", dependencies=[Depends(require_viewer)])
def list_probes(db:Session=Depends(get_db)):
    probes=list(db.scalars(select(Probe).order_by(Probe.id)))
    return [{"id":p.id,"name":p.name,"type":p.probe_type.value,"network_label":p.network_label,
             "description":p.description,
             "last_seen_at":p.last_seen_at.isoformat() if p.last_seen_at else None,"active":p.is_active} for p in probes]

@app.get("/assessment", response_class=HTMLResponse, dependencies=[Depends(require_viewer)])
def assessment_page():
    return (BASE_DIR/"static"/"assessment.html").read_text(encoding="utf-8")

@app.get("/api/v1/assessment/summary", dependencies=[Depends(require_viewer)])
def assessment_summary_api(probe_id:int|None=None, db:Session=Depends(get_db)):
    return assessment_summary(db, probe_id)

@app.get("/api/v1/assessment/score/{scan_id}", dependencies=[Depends(require_viewer)])
def assessment_score_api(scan_id:int, db:Session=Depends(get_db)):
    return exposure_score(db, scan_id)

@app.get("/api/v1/assessment/history/{probe_id}", dependencies=[Depends(require_viewer)])
def assessment_history_api(probe_id:int, limit:int=Query(30,ge=1,le=365), db:Session=Depends(get_db)):
    return scan_history(db, probe_id, limit)

@app.get("/api/v1/assessment/changes/{probe_id}", dependencies=[Depends(require_viewer)])
def assessment_changes_api(probe_id:int, db:Session=Depends(get_db)):
    return scan_changes(db, probe_id)

@app.get("/api/v1/assessment/comparison", dependencies=[Depends(require_viewer)])
def assessment_comparison_api(db:Session=Depends(get_db)):
    return probe_comparison(db)

@app.get("/api/v1/assessment/report.csv", dependencies=[Depends(require_viewer)])
def assessment_csv_api(probe_id:int|None=None, db:Session=Depends(get_db)):
    content=assessment_csv(db,probe_id)
    if not content: raise HTTPException(404,"no assessment data available")
    return Response(content=content,media_type="text/csv; charset=utf-8",headers={"Content-Disposition":'attachment; filename="seguros-unimed-ai-egress-assessment.csv"'})

@app.get("/api/v1/assessment/report.pdf", dependencies=[Depends(require_viewer)])
def assessment_pdf_api(probe_id:int|None=None, db:Session=Depends(get_db)):
    content=assessment_pdf(db,probe_id)
    if not content: raise HTTPException(404,"no assessment data available")
    return Response(content=content,media_type="application/pdf",headers={"Content-Disposition":'attachment; filename="seguros-unimed-ai-executive-report.pdf"'})

@app.get("/api/v1/exposure/specialized", dependencies=[Depends(require_viewer)])
def exposure_specialized_api(db:Session=Depends(get_db)):
    from app.services.exposure import latest_scan, scan_results
    scan=latest_scan(db)
    if not scan: return {"scan_id":None,"ai_api":{"total":0,"exposed":0},"model_distribution":{"total":0,"exposed":0}}
    rows=scan_results(db,scan.id)
    api=[r for r in rows if r.category==Category.ai_api]
    model=[r for r in rows if r.category in {Category.model_registry,Category.model_cdn,Category.llm_runtime}]
    exposed=lambda rows:sum(1 for r in rows if r.status in {ExposureStatus.reachable,ExposureStatus.partial})
    return {"scan_id":scan.id,"ai_api":{"total":len(api),"exposed":exposed(api)},
            "model_distribution":{"total":len(model),"exposed":exposed(model)}}

class ReconRequest(BaseModel):
    domain: str
    vendor: str = "Custom"
    category: Category = Category.genai_web


def _has_active_recon_worker(celery_app, queue_name: str) -> bool:
    try:
        insp = celery_app.control.inspect(timeout=0.35)
        active = insp.active_queues() or {}
        for queues in active.values():
            for q in queues:
                if q.get("name") == queue_name:
                    return True
    except Exception:
        pass
    return False


@app.post("/api/v1/recon/domain", tags=["Recon"])
def start_domain_recon(
    payload: ReconRequest,
    background_tasks: BackgroundTasks,
    request: Request,
    user: User = Depends(require_analyst),
    db: Session = Depends(get_db),
):
    from app.worker import celery, RECON_QUEUE
    from app.services.recon_runner import (
        new_fallback_task_id,
        run_recon_in_background,
        set_task_state,
    )

    if _has_active_recon_worker(celery, RECON_QUEUE):
        task = celery.send_task(
            "app.worker.discover_domain_and_probe",
            args=[payload.domain, payload.vendor, payload.category.value],
            queue=RECON_QUEUE,
        )
        task_id = task.id
        runner_mode = "celery"
    else:
        task_id = new_fallback_task_id()
        set_task_state(
            task_id,
            {"task_id": task_id, "state": "PROGRESS", "meta": {"step": "Iniciando coleta passiva...", "progress": 10}},
        )
        background_tasks.add_task(
            run_recon_in_background,
            task_id,
            payload.domain,
            payload.vendor,
            payload.category.value,
        )
        runner_mode = "background"

    record_audit_log(
        db,
        actor=user.username,
        scope="recon",
        target=payload.domain,
        previous_state="none",
        new_state=f"recon_started ({payload.vendor} · {runner_mode})",
        affected_count=1,
        justification=f"Descoberta passiva + sonda cirúrgica ({payload.category.value}).",
        source_ip=_client_ip(request),
    )
    db.commit()
    return {
        "message": f"Enumeração iniciada em background para '{payload.domain}'",
        "task_id": task_id,
        "runner": runner_mode,
        "vendor": payload.vendor,
        "category": payload.category.value,
    }


@app.get("/api/v1/tasks/{task_id}", tags=["Tasks"], dependencies=[Depends(require_analyst)])
def get_task_status(task_id: str):
    from app.services.recon_runner import get_local_task_state

    local_state = get_local_task_state(task_id)
    if local_state is not None:
        return local_state

    from app.worker import celery
    task_result = AsyncResult(task_id, app=celery)
    response = {
        "task_id": task_id,
        "state": task_result.state,
    }
    if task_result.state == "PROGRESS":
        response["meta"] = task_result.info
    elif task_result.state == "SUCCESS":
        response["result"] = task_result.result
    elif task_result.state == "FAILURE":
        response["error"] = str(task_result.info)
    return response
