from alembic import op

revision = "0002_cve_mcp"
down_revision = "0001_core"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("ALTER TABLE passages ADD COLUMN scope TEXT NOT NULL DEFAULT ''")
    op.execute("CREATE INDEX passages_scope ON passages (tenant_id, scope)")
    op.execute("""
        CREATE TABLE cve_advisories (
            tenant_id TEXT NOT NULL,
            cve_id TEXT NOT NULL,
            body JSONB NOT NULL,
            PRIMARY KEY (tenant_id, cve_id)
        )
    """)


def downgrade() -> None:
    op.execute("DROP TABLE cve_advisories")
    op.execute("DROP INDEX passages_scope")
    op.execute("ALTER TABLE passages DROP COLUMN scope")
