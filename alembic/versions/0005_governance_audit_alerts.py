"""Add structured vendor governance, immutable audit trail and alert webhooks.

Revision ID: 0005_governance_audit_alerts
Revises: 0004_public_v1
"""
from alembic import op

revision = "0005_governance_audit_alerts"
down_revision = "0004_public_v1"
branch_labels = None
depends_on = None

def upgrade():
    bind = op.get_bind()
    from app.db import Base
    from app import models  # noqa: F401
    Base.metadata.create_all(bind=bind)

def downgrade():
    pass
