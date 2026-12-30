"""Dernier relevé de chaque poste, en UNE requête (audit du 2026-12-30).

Les agrégats du parc faisaient une requête par poste, voire par logiciel de chaque poste : 61 s
pour `/vulnerabilities/top` sur une base simulée de 1 000 postes. S'appuie sur l'index composite
`(agent_id, collected_at)` des deux tables de relevés.
"""
from sqlalchemy import Select, func, select

from .models import ComplianceSnapshot, InventorySnapshot


def latest_snapshot_ids(
    model: type[InventorySnapshot] | type[ComplianceSnapshot], agent_id: str | None = None
) -> Select:
    """Sélection `(agent_id, snapshot_id)`, une ligne par poste ; `agent_id` la limite à un seul.
    `max(id)` départage deux relevés portant le même horodatage."""
    newest = select(model.agent_id, func.max(model.collected_at).label("max_at")).group_by(model.agent_id)
    if agent_id is not None:
        newest = newest.where(model.agent_id == agent_id)
    newest = newest.subquery()
    return (
        select(model.agent_id, func.max(model.id).label("snapshot_id"))
        .join(newest, (model.agent_id == newest.c.agent_id) & (model.collected_at == newest.c.max_at))
        .group_by(model.agent_id)
    )
