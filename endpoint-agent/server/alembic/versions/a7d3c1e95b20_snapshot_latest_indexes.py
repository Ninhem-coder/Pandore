"""snapshot_latest_indexes

Revision ID: a7d3c1e95b20
Revises: 42c44e8449ad
Create Date: 2026-12-30 18:00:00

Index composites `(agent_id, collected_at)` sur les deux tables de relevés : la recherche du dernier
relevé de chaque poste (app/snapshots.py) est au coeur de tous les agrégats du parc.
"""
from typing import Sequence, Union

from alembic import op


revision: str = 'a7d3c1e95b20'
down_revision: Union[str, None] = '42c44e8449ad'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_index('ix_inventory_snapshots_agent_collected', 'inventory_snapshots', ['agent_id', 'collected_at'])
    op.create_index('ix_compliance_snapshots_agent_collected', 'compliance_snapshots', ['agent_id', 'collected_at'])


def downgrade() -> None:
    op.drop_index('ix_compliance_snapshots_agent_collected', table_name='compliance_snapshots')
    op.drop_index('ix_inventory_snapshots_agent_collected', table_name='inventory_snapshots')
