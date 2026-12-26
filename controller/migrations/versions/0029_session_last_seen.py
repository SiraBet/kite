"""A session records when it was last used, so an idle one can end.

Revision ID: 0029_session_last_seen
Revises: 0028_schedule_week_of_month

Additive: one nullable column. Open sessions keep NULL, and count as last
used when they were created.
"""
from alembic import op
import sqlalchemy as sa


revision = '0029_session_last_seen'
down_revision = '0028_schedule_week_of_month'
branch_labels = None
depends_on = None


def upgrade():
    with op.batch_alter_table('sessions') as batch:
        batch.add_column(sa.Column('last_seen_at', sa.DateTime(), nullable=True))


def downgrade():
    with op.batch_alter_table('sessions') as batch:
        batch.drop_column('last_seen_at')
