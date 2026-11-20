from datetime import datetime
from pydantic import BaseModel, Field
from app.models import (
    AssetKind, Category, Action, SourceType, UserRole
)

class AssetCreate(BaseModel):
    kind: AssetKind
    value: str
    vendor: str
    category: Category
    source_type: SourceType = SourceType.manual
    source_ref: str
    evidence: str | None = None
    source_confidence: int = Field(ge=0, le=100)

class DecisionIn(BaseModel):
    action: Action
    analyst_note: str | None = None

class BulkDecisionIn(BaseModel):
    asset_ids: list[int]
    action: Action
    analyst_note: str | None = None
    mark_enterprise_approved: bool = False

class VendorGovernanceIn(BaseModel):
    status: str  # approved | in_negotiation | unapproved | blocked
    note: str | None = None
    business_owner: str | None = None
    dpa_signed: bool | None = None
    zero_data_retention: bool | None = None
    privacy_risk_pts: int | None = Field(default=None, ge=0, le=10)
    privacy_notes: str | None = None
    review_deadline: str | None = None

class AlertWebhookCreate(BaseModel):
    name: str
    channel_type: str = "generic"  # teams | slack | generic
    webhook_url: str
    on_firewall_regression: bool = True
    on_new_shadow_ai: bool = True
    on_block_pending: bool = True

class UserUpdateIn(BaseModel):
    role: UserRole | None = None
    is_active: bool | None = None
    password: str | None = None

class ObservationOut(BaseModel):
    source_type: SourceType
    source_ref: str
    evidence: str | None
    source_confidence: int
    first_seen: datetime
    last_seen: datetime
    model_config = {"from_attributes": True}

class AssetOut(BaseModel):
    id: int
    kind: AssetKind
    value: str
    vendor: str
    category: Category
    action: Action
    confidence: int
    approved: bool
    analyst_note: str | None
    first_seen: datetime
    last_seen: datetime
    observations: list[ObservationOut] = []
    risk_score: int = 0
    risk_level: str = "low"
    homologation_status: str = "unapproved"
    homologation_label: str = "Não Homologada"
    subdomain_role: str = "app_workspace"
    subdomain_role_label: str = "App / Workspace"
    is_noise: bool = False
    business_impact: str | None = None
    model_config = {"from_attributes": True}

class UserOut(BaseModel):
    id: int
    username: str
    role: UserRole
    is_active: bool
    created_at: datetime | None = None
    last_login_at: datetime | None = None
    model_config = {"from_attributes": True}

class ProbeCreate(BaseModel):
    name: str
    network_label: str | None = None
    description: str | None = None

class ProbeOut(BaseModel):
    id: int
    name: str
    probe_type: str
    network_label: str | None
    description: str | None
    is_active: bool
    last_seen_at: datetime | None
    model_config = {"from_attributes": True}

class ExposureResultIn(BaseModel):
    asset_id: int
    destination: str
    status: str
    dns_ok: bool = False
    tcp_ok: bool = False
    tls_ok: bool = False
    http_ok: bool = False
    http_status: int | None = None
    latency_ms: int | None = None
    resolved_ip: str | None = None
    error: str | None = None

class ExposureBatchIn(BaseModel):
    scan_started_at: datetime
    scan_finished_at: datetime
    scanner_version: str = "1.0"
    results: list[ExposureResultIn]

class PolicySimulationIn(BaseModel):
    category_actions: dict[str, str]
