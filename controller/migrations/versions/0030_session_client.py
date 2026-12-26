"""A session records the browser and address it was signed in from.

Revision ID: 0030_session_client
Revises: 0029_session_last_seen

Additive: two nullable columns, shown to the account's owner so they can
tell their own sign-ins apart from one they don't recognise. Open
sessions keep NULL.
"""
from alembic import op
import sqlalchemy as sa


revision = '0030_session_client'
down_revision = '0029_session_last_seen'
branch_labels = None
depends_on = None


def upgrade():
    with op.batch_alter_table('sessions') as batch:
        batch.add_column(sa.Column('user_agent', sa.String(), nullable=True))
        batch.add_column(sa.Column('client_ip', sa.String(), nullable=True))


def downgrade():
    with op.batch_alter_table('sessions') as batch:
        batch.drop_column('client_ip')
        batch.drop_column('user_agent')
