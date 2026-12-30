"""shell_actors

Revision ID: c4f81b2d6e37
Revises: a7d3c1e95b20
Create Date: 2026-12-30 20:00:00

Auteur de chaque ligne tapée dans un terminal distant, de l'ouverture et de la fermeture de la
session — ce journal est permanent, la commande qui portait le nom est purgée après 90 jours.
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = 'c4f81b2d6e37'
down_revision: Union[str, None] = 'a7d3c1e95b20'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    with op.batch_alter_table('shell_sessions', schema=None) as batch_op:
        batch_op.add_column(sa.Column('started_by', sa.String(length=100), nullable=True))
        batch_op.add_column(sa.Column('stopped_by', sa.String(length=100), nullable=True))
    with op.batch_alter_table('shell_session_events', schema=None) as batch_op:
        batch_op.add_column(sa.Column('actor', sa.String(length=100), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table('shell_session_events', schema=None) as batch_op:
        batch_op.drop_column('actor')
    with op.batch_alter_table('shell_sessions', schema=None) as batch_op:
        batch_op.drop_column('stopped_by')
        batch_op.drop_column('started_by')
