"""Checklist items keep an order of their own.

Revision ID: 0031_checklist_position
Revises: 0030_session_client

Additive: one nullable column, filled from the id so existing items keep
the order they were shown in.
"""
from alembic import op
import sqlalchemy as sa


revision = '0031_checklist_position'
down_revision = '0030_session_client'
branch_labels = None
depends_on = None


def upgrade():
    with op.batch_alter_table('checklist_items') as batch:
        batch.add_column(sa.Column('position', sa.Integer(), nullable=True))
    op.execute("UPDATE checklist_items SET position = id")


def downgrade():
    with op.batch_alter_table('checklist_items') as batch:
        batch.drop_column('position')
