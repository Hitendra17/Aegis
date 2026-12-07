"""initial Aegis schema

Revision ID: 0001_initial
Revises:
"""
from alembic import op
import sqlalchemy as sa

revision = "0001_initial"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table("user", sa.Column("id", sa.String(), primary_key=True), sa.Column("owner_id", sa.String(), nullable=False, unique=True),
                    sa.Column("api_key_hash", sa.String(), nullable=False), sa.Column("active", sa.Boolean(), nullable=False, server_default=sa.true()),
                    sa.Column("created_at", sa.DateTime(timezone=True), nullable=False))
    op.create_table("target", sa.Column("id", sa.Integer(), primary_key=True), sa.Column("name", sa.String(), nullable=False),
                    sa.Column("base_url", sa.String(), nullable=False), sa.Column("authorization_confirmed", sa.Boolean(), nullable=False, server_default=sa.false()),
                    sa.Column("owner_id", sa.String(), nullable=False, server_default="local"), sa.Column("created_at", sa.DateTime(timezone=True), nullable=False))
    op.create_table("scan", sa.Column("id", sa.String(), primary_key=True), sa.Column("target_id", sa.Integer(), sa.ForeignKey("target.id"), nullable=False),
                    sa.Column("status", sa.String(), nullable=False, server_default="queued"), sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
                    sa.Column("finished_at", sa.DateTime(timezone=True)), sa.Column("artifact_path", sa.String()), sa.Column("started_at", sa.DateTime(timezone=True)),
                    sa.Column("lease_expires_at", sa.DateTime(timezone=True)), sa.Column("worker_id", sa.String()),
                    sa.Column("cancel_requested", sa.Boolean(), nullable=False, server_default=sa.false()))
    op.create_table("finding", sa.Column("id", sa.Integer(), primary_key=True), sa.Column("scan_id", sa.String(), sa.ForeignKey("scan.id"), nullable=False),
                    sa.Column("title", sa.String(), nullable=False), sa.Column("severity", sa.String(), nullable=False, server_default="info"),
                    sa.Column("confidence", sa.Float(), nullable=False, server_default="1.0"), sa.Column("evidence", sa.String(), nullable=False),
                    sa.Column("verified", sa.Boolean(), nullable=False, server_default=sa.false()), sa.Column("category", sa.String(), nullable=False, server_default="unknown"),
                    sa.Column("endpoint", sa.String(), nullable=False, server_default=""), sa.Column("severity_rationale", sa.String()), sa.Column("remediation", sa.String()))
    op.create_table("scan_event", sa.Column("id", sa.Integer(), primary_key=True), sa.Column("scan_id", sa.String(), sa.ForeignKey("scan.id"), nullable=False),
                    sa.Column("event_type", sa.String(), nullable=False), sa.Column("payload", sa.String(), nullable=False), sa.Column("created_at", sa.DateTime(timezone=True), nullable=False))
    op.create_index("ix_target_owner_id", "target", ["owner_id"])
    op.create_index("ix_finding_scan_id", "finding", ["scan_id"])
    op.create_index("ix_scan_event_scan_id", "scan_event", ["scan_id"])


def downgrade() -> None:
    op.drop_table("scan_event")
    op.drop_table("finding")
    op.drop_table("scan")
    op.drop_table("target")
    op.drop_table("user")
