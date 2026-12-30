"""group_asset_context

Revision ID: d92e5a7c1f40
Revises: c4f81b2d6e37
Create Date: 2026-12-30 22:30:00

Contexte des postes d'un groupe, facteur de la matrice de priorisation des CVE.
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = 'd92e5a7c1f40'
down_revision: Union[str, None] = 'c4f81b2d6e37'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    with op.batch_alter_table('device_groups', schema=None) as batch_op:
        batch_op.add_column(sa.Column('asset_context', sa.Integer(), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table('device_groups', schema=None) as batch_op:
        batch_op.drop_column('asset_context')
