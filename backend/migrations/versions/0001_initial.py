# backend/migrations/versions/0001_initial.py

from alembic import op
import sqlalchemy as sa

# --- Alembic identifiers (ROOT MIGRATION) ---
revision = '0001_initial'   # ✅ ইউনিক রিভিশন আইডি
down_revision = None        # ✅ রুট মাইগ্রেশন
branch_labels = None
depends_on = None

def upgrade():
    # users
    op.create_table(
        'users',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('username', sa.String(length=50), nullable=False, unique=True),
        sa.Column('email', sa.String(length=100), nullable=False, unique=True),
        sa.Column('password', sa.String(length=255), nullable=False)
    )

    # scans
    op.create_table(
        'scans',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('target_url', sa.String(length=255), nullable=False),
        sa.Column('status', sa.String(length=50), nullable=False)
    )

    # findings
    op.create_table(
        'findings',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('scan_id', sa.Integer(), nullable=False),
        sa.Column('url', sa.String(length=255), nullable=False),
        sa.Column('vuln_type', sa.String(length=100), nullable=False),
        sa.Column('payload', sa.String(length=255), nullable=True)
    )

def downgrade():
    op.drop_table('findings')
    op.drop_table('scans')
    op.drop_table('users')
