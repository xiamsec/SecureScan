# backend/migrations/versions/fb4b80c05728_init_db.py
"""init db

Revision ID: fb4b80c05728
Revises: 0001_initial
Create Date: 2025-08-30 18:00:00.000000
"""
from alembic import op
import sqlalchemy as sa

# --- Alembic identifiers (SECOND MIGRATION) ---
revision = 'fb4b80c05728'      # ✅ আলাদা রিভিশন আইডি
down_revision = '0001_initial'  # ✅ রুটের উপর নির্ভর
branch_labels = None
depends_on = None

def upgrade():
    # users টেবিলে created_at কলাম যোগ
    op.add_column(
        'users',
        sa.Column(
            'created_at',
            sa.DateTime(),
            server_default=sa.text('CURRENT_TIMESTAMP'),  # ✅ SQLite-এ কাজ করে
            nullable=False
        )
    )

    # ভবিষ্যতে দরকার হলে এখানে অন্য ALTER/INDEX অপারেশন যোগ করবেন
    # উদাহরণ:
    # op.add_column('scans', sa.Column('started_at', sa.DateTime(), nullable=True))

def downgrade():
    # রোলব্যাকে created_at তুলে দিন
    op.drop_column('users', 'created_at')
 