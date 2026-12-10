"""Initial migration - Create all tables for OSINT-RCE-Enterprise

Revision ID: 001_initial
Revises: 
Create Date: 2024-01-15 00:00:00.000000

"""
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

# revision identifiers, used by Alembic.
revision = "001_initial"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Enable required extensions
    op.execute('CREATE EXTENSION IF NOT EXISTS "uuid-ossp"')
    op.execute('CREATE EXTENSION IF NOT EXISTS "pgcrypto"')
    op.execute('CREATE EXTENSION IF NOT EXISTS "pg_trgm"')
    op.execute('CREATE EXTENSION IF NOT EXISTS "btree_gin"')
    op.execute('CREATE EXTENSION IF NOT EXISTS "btree_gist"')

    # Create enum types
    asset_type_enum = postgresql.ENUM(
        "domain",
        "subdomain",
        "ip_address",
        "cidr",
        "url",
        "service",
        "certificate",
        "email",
        "social_media",
        "mobile_app",
        "cloud_resource",
        "iot_device",
        name="asset_type",
        create_type=True,
    )
    asset_type_enum.create(op.get_bind(), checkfirst=True)

    asset_status_enum = postgresql.ENUM(
        "active",
        "inactive",
        "unknown",
        "decommissioned",
        name="asset_status",
        create_type=True,
    )
    asset_status_enum.create(op.get_bind(), checkfirst=True)

    asset_criticality_enum = postgresql.ENUM(
        "critical",
        "high",
        "medium",
        "low",
        "info",
        name="asset_criticality",
        create_type=True,
    )
    asset_criticality_enum.create(op.get_bind(), checkfirst=True)

    vulnerability_severity_enum = postgresql.ENUM(
        "critical",
        "high",
        "medium",
        "low",
        "none",
        "unknown",
        name="vulnerability_severity",
        create_type=True,
    )
    vulnerability_severity_enum.create(op.get_bind(), checkfirst=True)

    vulnerability_status_enum = postgresql.ENUM(
        "open",
        "in_progress",
        "remediated",
        "false_positive",
        "accepted_risk",
        "ignored",
        name="vulnerability_status",
        create_type=True,
    )
    vulnerability_status_enum.create(op.get_bind(), checkfirst=True)

    exploit_status_enum = postgresql.ENUM(
        "not_available",
        "poc_available",
        "exploit_available",
        "active_exploitation",
        name="exploit_status",
        create_type=True,
    )
    exploit_status_enum.create(op.get_bind(), checkfirst=True)

    scan_type_enum = postgresql.ENUM(
        "subdomain_enumeration",
        "port_scan",
        "service_detection",
        "ssl_certificate",
        "dns_records",
        "whois",
        "technology_detection",
        "content_discovery",
        "vulnerability_scan",
        "threat_intelligence",
        name="scan_type",
        create_type=True,
    )
    scan_type_enum.create(op.get_bind(), checkfirst=True)

    scan_status_enum = postgresql.ENUM(
        "pending",
        "running",
        "completed",
        "failed",
        "cancelled",
        name="scan_status",
        create_type=True,
    )
    scan_status_enum.create(op.get_bind(), checkfirst=True)

    subscription_tier_enum = postgresql.ENUM(
        "free",
        "starter",
        "professional",
        "enterprise",
        name="subscription_tier",
        create_type=True,
    )
    subscription_tier_enum.create(op.get_bind(), checkfirst=True)

    # Create organizations table
    op.create_table(
        "organizations",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            primary_key=True,
            server_default=sa.text("uuid_generate_v4()"),
        ),
        sa.Column("name", sa.String(255), nullable=False, unique=True),
        sa.Column("slug", sa.String(100), nullable=False, unique=True),
        sa.Column("description", sa.Text()),
        sa.Column("website", sa.String(500)),
        sa.Column("industry", sa.String(100)),
        sa.Column("size", sa.String(50)),
        sa.Column("settings", postgresql.JSONB, nullable=False, server_default="{}"),
        sa.Column("features", postgresql.JSONB, nullable=False, server_default="{}"),
        sa.Column("max_assets", sa.Integer, nullable=False, server_default="10000"),
        sa.Column("max_users", sa.Integer, nullable=False, server_default="100"),
        sa.Column(
            "max_scans_per_month", sa.Integer, nullable=False, server_default="1000"
        ),
        sa.Column("is_active", sa.Boolean, nullable=False, server_default="true"),
        sa.Column("trial_ends_at", sa.DateTime(timezone=True)),
        sa.Column(
            "subscription_tier",
            subscription_tier_enum,
            nullable=False,
            server_default="free",
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("NOW()"),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("NOW()"),
        ),
    )
    op.create_index("ix_orgs_slug", "organizations", ["slug"])

    # Create users table
    op.create_table(
        "users",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            primary_key=True,
            server_default=sa.text("uuid_generate_v4()"),
        ),
        sa.Column(
            "organization_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("organizations.id", ondelete="CASCADE"),
            nullable=False,
            index=True,
        ),
        sa.Column("email", sa.String(255), nullable=False, unique=True, index=True),
        sa.Column("full_name", sa.String(255)),
        sa.Column("hashed_password", sa.String(255), nullable=False),
        sa.Column("is_active", sa.Boolean, nullable=False, server_default="true"),
        sa.Column("is_superuser", sa.Boolean, nullable=False, server_default="false"),
        sa.Column(
            "scopes", postgresql.ARRAY(sa.String), nullable=False, server_default="{}"
        ),
        sa.Column("mfa_enabled", sa.Boolean, nullable=False, server_default="false"),
        sa.Column("mfa_secret", sa.String(32)),
        sa.Column("mfa_backup_codes", postgresql.ARRAY(sa.String)),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("NOW()"),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("NOW()"),
        ),
        sa.Column("last_login", sa.DateTime(timezone=True)),
    )
    op.create_index("ix_users_org_email", "users", ["organization_id", "email"])
    op.create_index("ix_users_org_active", "users", ["organization_id", "is_active"])

    # Create assets table
    op.create_table(
        "assets",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            primary_key=True,
            server_default=sa.text("uuid_generate_v4()"),
        ),
        sa.Column(
            "organization_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("organizations.id", ondelete="CASCADE"),
            nullable=False,
            index=True,
        ),
        sa.Column(
            "parent_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("assets.id", ondelete="SET NULL"),
            index=True,
        ),
        sa.Column("name", sa.String(255), nullable=False),
        sa.Column("type", asset_type_enum, nullable=False, index=True),
        sa.Column("value", sa.String(500), nullable=False, index=True),
        sa.Column("description", sa.Text),
        sa.Column(
            "tags", postgresql.ARRAY(sa.String), nullable=False, server_default="{}"
        ),
        sa.Column(
            "criticality",
            asset_criticality_enum,
            nullable=False,
            server_default="medium",
        ),
        sa.Column(
            "status", asset_status_enum, nullable=False, server_default="unknown"
        ),
        sa.Column("metadata", postgresql.JSONB, nullable=False, server_default="{}"),
        sa.Column(
            "discovered_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("NOW()"),
        ),
        sa.Column(
            "last_seen",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("NOW()"),
        ),
        sa.Column("last_scanned", sa.DateTime(timezone=True)),
        sa.Column(
            "scan_status", sa.String(50), nullable=False, server_default="pending"
        ),
        sa.Column("risk_score", sa.Float, nullable=False, server_default="0.0"),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("NOW()"),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("NOW()"),
        ),
    )
    op.create_index("ix_assets_org_type", "assets", ["organization_id", "type"])
    op.create_index("ix_assets_org_status", "assets", ["organization_id", "status"])
    op.create_index(
        "ix_assets_org_criticality", "assets", ["organization_id", "criticality"]
    )
    op.create_index("ix_assets_org_parent", "assets", ["organization_id", "parent_id"])
    op.create_index("ix_assets_value_type", "assets", ["value", "type"])
    op.create_index(
        "ix_assets_risk_score",
        "assets",
        ["risk_score"],
        postgresql_using="btree",
        postgresql_ops={"risk_score": "DESC"},
    )
    op.create_index(
        "ix_assets_last_seen",
        "assets",
        ["last_seen"],
        postgresql_using="btree",
        postgresql_ops={"last_seen": "DESC"},
    )
    op.create_index("ix_assets_tags", "assets", ["tags"], postgresql_using="gin")

    # Create vulnerabilities table
    op.create_table(
        "vulnerabilities",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            primary_key=True,
            server_default=sa.text("uuid_generate_v4()"),
        ),
        sa.Column(
            "organization_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("organizations.id", ondelete="CASCADE"),
            nullable=False,
            index=True,
        ),
        sa.Column("cve_id", sa.String(20), unique=True, index=True),
        sa.Column("title", sa.String(500), nullable=False),
        sa.Column("description", sa.Text),
        sa.Column(
            "severity",
            vulnerability_severity_enum,
            nullable=False,
            server_default="unknown",
            index=True,
        ),
        sa.Column("cvss_score", sa.Float, index=True),
        sa.Column("cvss_vector", sa.String(200)),
        sa.Column(
            "cwe_ids", postgresql.ARRAY(sa.String), nullable=False, server_default="{}"
        ),
        sa.Column(
            "references",
            postgresql.ARRAY(sa.String),
            nullable=False,
            server_default="{}",
        ),
        sa.Column(
            "tags", postgresql.ARRAY(sa.String), nullable=False, server_default="{}"
        ),
        sa.Column(
            "status",
            vulnerability_status_enum,
            nullable=False,
            server_default="open",
            index=True,
        ),
        sa.Column(
            "exploit_status",
            exploit_status_enum,
            nullable=False,
            server_default="not_available",
        ),
        sa.Column("remediation", sa.Text),
        sa.Column("published_at", sa.DateTime(timezone=True)),
        sa.Column(
            "discovered_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("NOW()"),
        ),
        sa.Column(
            "last_seen",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("NOW()"),
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("NOW()"),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("NOW()"),
        ),
    )
    op.create_index(
        "ix_vulns_org_severity", "vulnerabilities", ["organization_id", "severity"]
    )
    op.create_index(
        "ix_vulns_org_status", "vulnerabilities", ["organization_id", "status"]
    )
    op.create_index(
        "ix_vulns_cvss_score",
        "vulnerabilities",
        ["cvss_score"],
        postgresql_using="btree",
        postgresql_ops={"cvss_score": "DESC"},
    )
    op.create_index(
        "ix_vulns_discovered",
        "vulnerabilities",
        ["discovered_at"],
        postgresql_using="btree",
        postgresql_ops={"discovered_at": "DESC"},
    )
    op.create_index(
        "ix_vulns_cwe_ids", "vulnerabilities", ["cwe_ids"], postgresql_using="gin"
    )
    op.create_index(
        "ix_vulns_tags", "vulnerabilities", ["tags"], postgresql_using="gin"
    )

    # Create vulnerability_assets junction table
    op.create_table(
        "vulnerability_assets",
        sa.Column(
            "vulnerability_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("vulnerabilities.id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column(
            "asset_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("assets.id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column(
            "detected_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("NOW()"),
        ),
        sa.Column("confirmed", sa.Boolean, nullable=False, server_default="false"),
        sa.Column("evidence", postgresql.JSONB, nullable=False, server_default="{}"),
    )

    # Create scans table
    op.create_table(
        "scans",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            primary_key=True,
            server_default=sa.text("uuid_generate_v4()"),
        ),
        sa.Column(
            "organization_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("organizations.id", ondelete="CASCADE"),
            nullable=False,
            index=True,
        ),
        sa.Column(
            "asset_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("assets.id", ondelete="SET NULL"),
            index=True,
        ),
        sa.Column("name", sa.String(255), nullable=False),
        sa.Column("scan_types", postgresql.ARRAY(scan_type_enum), nullable=False),
        sa.Column("targets", postgresql.ARRAY(sa.String), nullable=False),
        sa.Column("options", postgresql.JSONB, nullable=False, server_default="{}"),
        sa.Column(
            "status",
            scan_status_enum,
            nullable=False,
            server_default="pending",
            index=True,
        ),
        sa.Column("progress", sa.Integer, nullable=False, server_default="0"),
        sa.Column("results", postgresql.JSONB, nullable=False, server_default="{}"),
        sa.Column("error", sa.Text),
        sa.Column("started_at", sa.DateTime(timezone=True)),
        sa.Column("completed_at", sa.DateTime(timezone=True)),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("NOW()"),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("NOW()"),
        ),
    )
    op.create_index("ix_scans_org_status", "scans", ["organization_id", "status"])
    op.create_index("ix_scans_asset", "scans", ["asset_id"])
    op.create_index(
        "ix_scans_created",
        "scans",
        ["created_at"],
        postgresql_using="btree",
        postgresql_ops={"created_at": "DESC"},
    )

    # Create audit_logs table
    op.create_table(
        "audit_logs",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            primary_key=True,
            server_default=sa.text("uuid_generate_v4()"),
        ),
        sa.Column(
            "organization_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("organizations.id", ondelete="CASCADE"),
            nullable=False,
            index=True,
        ),
        sa.Column(
            "user_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            index=True,
        ),
        sa.Column("action", sa.String(100), nullable=False, index=True),
        sa.Column("resource_type", sa.String(50), index=True),
        sa.Column("resource_id", postgresql.UUID(as_uuid=True), index=True),
        sa.Column("old_values", postgresql.JSONB),
        sa.Column("new_values", postgresql.JSONB),
        sa.Column("ip_address", postgresql.INET),
        sa.Column("user_agent", sa.Text),
        sa.Column("success", sa.Boolean, nullable=False, server_default="true"),
        sa.Column("error_message", sa.Text),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("NOW()"),
        ),
    )
    op.create_index(
        "ix_audit_logs_org_user", "audit_logs", ["organization_id", "user_id"]
    )
    op.create_index(
        "ix_audit_logs_resource", "audit_logs", ["resource_type", "resource_id"]
    )
    op.create_index(
        "ix_audit_logs_created",
        "audit_logs",
        ["created_at"],
        postgresql_using="btree",
        postgresql_ops={"created_at": "DESC"},
    )
    op.create_index("ix_audit_logs_action", "audit_logs", ["action"])

    # Create api_keys table
    op.create_table(
        "api_keys",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            primary_key=True,
            server_default=sa.text("uuid_generate_v4()"),
        ),
        sa.Column(
            "organization_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("organizations.id", ondelete="CASCADE"),
            nullable=False,
            index=True,
        ),
        sa.Column("name", sa.String(100), nullable=False),
        sa.Column("key_hash", sa.String(255), nullable=False),
        sa.Column("key_prefix", sa.String(20), nullable=False),
        sa.Column(
            "scopes", postgresql.ARRAY(sa.String), nullable=False, server_default="{}"
        ),
        sa.Column("expires_at", sa.DateTime(timezone=True)),
        sa.Column("last_used_at", sa.DateTime(timezone=True)),
        sa.Column("is_active", sa.Boolean, nullable=False, server_default="true"),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("NOW()"),
        ),
        sa.Column(
            "created_by",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
        ),
    )

    # Create notifications table
    op.create_table(
        "notifications",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            primary_key=True,
            server_default=sa.text("uuid_generate_v4()"),
        ),
        sa.Column(
            "organization_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("organizations.id", ondelete="CASCADE"),
            nullable=False,
            index=True,
        ),
        sa.Column(
            "user_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            nullable=False,
            index=True,
        ),
        sa.Column("type", sa.String(50), nullable=False),
        sa.Column("title", sa.String(255), nullable=False),
        sa.Column("message", sa.Text),
        sa.Column("data", postgresql.JSONB, nullable=False, server_default="{}"),
        sa.Column("read", sa.Boolean, nullable=False, server_default="false"),
        sa.Column("read_at", sa.DateTime(timezone=True)),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("NOW()"),
        ),
    )

    # Create risk_scores table
    op.create_table(
        "risk_scores",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            primary_key=True,
            server_default=sa.text("uuid_generate_v4()"),
        ),
        sa.Column(
            "organization_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("organizations.id", ondelete="CASCADE"),
            nullable=False,
            index=True,
        ),
        sa.Column(
            "asset_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("assets.id", ondelete="CASCADE"),
            nullable=False,
            index=True,
        ),
        sa.Column("risk_score", sa.Float, nullable=False),
        sa.Column("risk_level", sa.String(20), nullable=False),
        sa.Column("factors", postgresql.JSONB, nullable=False, server_default="{}"),
        sa.Column(
            "calculated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("NOW()"),
        ),
    )
    op.create_index(
        "ix_risk_scores_org_asset", "risk_scores", ["organization_id", "asset_id"]
    )
    op.create_index(
        "ix_risk_scores_calculated",
        "risk_scores",
        ["calculated_at"],
        postgresql_using="btree",
        postgresql_ops={"calculated_at": "DESC"},
    )

    # Create updated_at trigger function
    op.execute(
        """
        CREATE OR REPLACE FUNCTION update_updated_at_column()
        RETURNS TRIGGER AS $$
        BEGIN
            NEW.updated_at = NOW();
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql;
    """
    )

    # Apply updated_at triggers
    for table in ["organizations", "users", "assets", "vulnerabilities", "scans"]:
        op.execute(
            f"""
            DROP TRIGGER IF EXISTS update_{table}_updated_at ON {table};
            CREATE TRIGGER update_{table}_updated_at
                BEFORE UPDATE ON {table}
                FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();
        """
        )

    # Insert default organization
    op.execute(
        """
        INSERT INTO organizations (id, name, slug, description, subscription_tier, max_assets, max_users, max_scans_per_month)
        VALUES (
            '00000000-0000-0000-0000-000000000001',
            'OSINT-RCE Demo Organization',
            'demo-org',
            'Default organization for development and testing',
            'enterprise',
            100000,
            1000,
            100000
        ) ON CONFLICT (id) DO NOTHING;
    """
    )


def downgrade() -> None:
    # Drop triggers
    for table in ["organizations", "users", "assets", "vulnerabilities", "scans"]:
        op.execute(f"DROP TRIGGER IF EXISTS update_{table}_updated_at ON {table};")

    # Drop function
    op.execute("DROP FUNCTION IF EXISTS update_updated_at_column();")

    # Drop tables in reverse order
    op.drop_table("risk_scores")
    op.drop_table("notifications")
    op.drop_table("api_keys")
    op.drop_table("audit_logs")
    op.drop_table("scans")
    op.drop_table("vulnerability_assets")
    op.drop_table("vulnerabilities")
    op.drop_table("assets")
    op.drop_table("users")
    op.drop_table("organizations")

    # Drop enum types
    for enum_name in [
        "subscription_tier",
        "scan_status",
        "scan_type",
        "exploit_status",
        "vulnerability_status",
        "vulnerability_severity",
        "asset_criticality",
        "asset_status",
        "asset_type",
    ]:
        op.execute(f"DROP TYPE IF EXISTS {enum_name};")

    # Drop extensions (optional - usually kept)
    # op.execute('DROP EXTENSION IF EXISTS "uuid-ossp"')
    # op.execute('DROP EXTENSION IF EXISTS "pgcrypto"')
    # op.execute('DROP EXTENSION IF EXISTS "pg_trgm"')
    # op.execute('DROP EXTENSION IF EXISTS "btree_gin"')
    # op.execute('DROP EXTENSION IF EXISTS "btree_gist"')
