"""Add user roles and audit events.

Revision ID: 0002_identity_audit
Revises: 0001_initial
"""
from alembic import op
import sqlalchemy as sa

revision = "0002_identity_audit"
down_revision = "0001_initial"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("user", sa.Column("role", sa.String(), nullable=False, server_default="member"))
    op.create_table(
        "audit_event",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("owner_id", sa.String(), nullable=False),
        sa.Column("action", sa.String(), nullable=False),
        sa.Column("resource_type", sa.String(), nullable=False),
        sa.Column("resource_id", sa.String()),
        sa.Column("metadata_json", sa.String(), nullable=False, server_default="{}"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_audit_event_owner_id", "audit_event", ["owner_id"])


def downgrade() -> None:
    op.drop_index("ix_audit_event_owner_id", table_name="audit_event")
    op.drop_table("audit_event")
    op.drop_column("user", "role")
