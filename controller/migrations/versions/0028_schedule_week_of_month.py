"""A schedule can fire on one weekday of the month, such as Patch Tuesday.

Revision ID: 0028_schedule_week_of_month
Revises: 0027_schedule_rollout

Additive: one nullable column. Existing schedules keep NULL and fire
every week, as before.
"""
from alembic import op
import sqlalchemy as sa


revision = '0028_schedule_week_of_month'
down_revision = '0027_schedule_rollout'
branch_labels = None
depends_on = None


def upgrade():
    with op.batch_alter_table('schedules') as batch:
        batch.add_column(sa.Column('week_of_month', sa.Integer(), nullable=True))


def downgrade():
    with op.batch_alter_table('schedules') as batch:
        batch.drop_column('week_of_month')
