from alembic import op

revision = "0001_core"
down_revision = None
branch_labels = None
depends_on = None


def upgrade():
    op.execute("CREATE EXTENSION IF NOT EXISTS vector")
    op.execute("""
        CREATE TABLE cases (
            id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, body JSONB NOT NULL,
            created_at TIMESTAMPTZ NOT NULL DEFAULT now(), UNIQUE(tenant_id,id)
        )
    """)
    op.execute("""
        CREATE TABLE passages (
            tenant_id TEXT NOT NULL, id TEXT NOT NULL, body JSONB NOT NULL,
            embedding vector NOT NULL, PRIMARY KEY(tenant_id,id)
        )
    """)
    op.execute("""
        CREATE TABLE events (
            id BIGSERIAL PRIMARY KEY, tenant_id TEXT NOT NULL, case_id TEXT NOT NULL,
            node TEXT NOT NULL, kind TEXT NOT NULL, message TEXT NOT NULL, data JSONB NOT NULL,
            created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
            FOREIGN KEY(tenant_id,case_id) REFERENCES cases(tenant_id,id)
        )
    """)
    op.execute("CREATE INDEX events_case ON events(tenant_id,case_id,id)")
    op.execute("""
        CREATE TABLE decisions (
            id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, case_id TEXT NOT NULL UNIQUE,
            payload_hash TEXT NOT NULL, approval_nonce TEXT NOT NULL UNIQUE, body JSONB NOT NULL,
            created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
            FOREIGN KEY(tenant_id,case_id) REFERENCES cases(tenant_id,id)
        )
    """)


def downgrade():
    for table in ["decisions", "events", "passages", "cases"]:
        op.drop_table(table)
