"""Endpoints de consultation des CVE rapprochées de l'inventaire d'un agent.

🔧 Revue de sécurité du 2026-09-07 : gatées par `require_shell_token` (même correctif que
`routes/agents.py`/`routes/commands.py`, voir leurs en-têtes) — exposaient l'inventaire logiciel
et l'exposition CVE de tout le parc sans authentification.

🔧 Revue du 2026-09-09 : `POST /agents/{id}/refresh-vulnerabilities` (rafraîchissement manuel
par agent, `cve_matching.refresh_agent`) retirée — jamais câblée côté proxy Pandore ni
frontend depuis sa création, donc du code mort pur (et une surface d'attaque en moins : un
appelant authentifié aurait pu la marteler pour épuiser le quota partagé de l'API NVD). Le
rafraîchissement automatique fleet-wide (`cve_matching.refresh_fleet`, boucle périodique) reste
la seule voie de mise à jour.
"""
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy.orm import Session

from ..cve_matching import is_version_affected
from ..db import get_db
from ..group_membership import asset_context_for_agent
from ..models import Agent, CveFinding, InstalledApp, InventorySnapshot
from ..security import require_shell_token
from ..snapshots import latest_snapshot_ids

router = APIRouter(tags=["vulnerabilities"])


class VulnerabilityOut(BaseModel):
    product_name: str
    installed_version: str | None
    cve_id: str
    cvss_score: float | None
    severity: str | None
    published: datetime | None
    # None = indéterminable (version non comparable) — jamais présenté comme une certitude
    # positive ou négative dans ce cas, voir cve_matching.is_version_affected.
    version_affected: bool | None
    # Contexte du poste (`DeviceGroup.asset_context`), pour la matrice de priorisation côté Pandore.
    asset_context: int | None


def _latest_snapshot(db: Session, agent_id: str) -> InventorySnapshot | None:
    return (
        db.query(InventorySnapshot)
        .filter(InventorySnapshot.agent_id == agent_id)
        .order_by(InventorySnapshot.collected_at.desc())
        .first()
    )


# Colonnes utiles d'un `CveFinding` — sans construire d'objet ORM par ligne (un produit très suivi
# en compte des milliers).
_FINDING_COLUMNS = (
    CveFinding.cve_id,
    CveFinding.cvss_score,
    CveFinding.severity,
    CveFinding.published,
    CveFinding.version_start_including,
    CveFinding.version_start_excluding,
    CveFinding.version_end_including,
    CveFinding.version_end_excluding,
    CveFinding.exact_version,
)


def _findings_by_cve(db: Session, product_name: str) -> dict[str, list]:
    by_cve: dict[str, list] = {}
    for row in db.query(*_FINDING_COLUMNS).filter(CveFinding.product_name == product_name):
        by_cve.setdefault(row.cve_id, []).append(row)
    return by_cve


def _affected_cves(findings_by_cve: dict[str, list], version: str | None) -> list[tuple]:
    """`(cve_id, ligne de référence, version_affected)` pour une version installée, CVE écartées
    exclues — règle décrite dans `vulnerabilities_for_snapshot`."""
    results = []
    for cve_id, rows in findings_by_cve.items():
        verdicts = [is_version_affected(version, row) for row in rows]
        if any(v is True for v in verdicts):
            affected: bool | None = True
        elif all(v is False for v in verdicts):
            continue  # aucune condition connue ne s'applique à la version installée
        else:
            affected = None  # au moins une condition indéterminable, jamais tranché à tort
        results.append((cve_id, rows[0], affected))  # cvss/sévérité/date identiques par cve_id
    return results


def vulnerabilities_for_snapshot(
    db: Session, snapshot: InventorySnapshot, asset_context: int | None
) -> list[VulnerabilityOut]:
    """Croise les apps d'un snapshot avec le cache CveFinding par nom de produit — réutilisée
    par l'endpoint de rafraîchissement manuel (même forme de résultat après un refresh).

    🔧 Bug réel corrigé (signalé par Nicolas — une même CVE affichée des dizaines de fois pour
    un même logiciel) : une CVE peut avoir PLUSIEURS lignes `CveFinding` pour un même produit
    (une par condition de version disjointe trouvée dans NVD — voir nvd_client.py). Le code
    d'origine renvoyait UNE ENTRÉE PAR LIGNE, sans les regrouper ni les filtrer — pour un
    logiciel avec un long historique de versions listées individuellement par NVD (ex.
    CVE-2008-6536 sur 7-Zip, 36 conditions de version disjointes, TOUTES `version_affected:
    False` pour un 7-Zip 26.02 installé), ça affichait 36 fois la "même" CVE, dont AUCUNE ne
    s'applique en réalité à la version installée — visuellement indiscernables (mêmes cve_id/
    cvss/sévérité), lues à tort comme des doublons plutôt que comme des conditions de version
    non pertinentes déjà écartées par le calcul `is_version_affected` lui-même.

    Regroupé ICI par (produit, cve_id) : `True` si AU MOINS une condition confirme que la
    version installée est concernée, `None` si aucune ne confirme mais qu'au moins une reste
    indéterminable (jamais tranché à tort), sinon EXCLU (toutes les conditions écartent
    positivement la version installée — ne jamais présenter un faux positif déjà écarté par le
    code lui-même comme un risque réel)."""
    results: list[VulnerabilityOut] = []
    for app in snapshot.apps:
        for cve_id, reference, affected in _affected_cves(_findings_by_cve(db, app.name), app.version):
            results.append(VulnerabilityOut(
                product_name=app.name,
                installed_version=app.version,
                cve_id=cve_id,
                cvss_score=reference.cvss_score,
                severity=reference.severity,
                published=reference.published,
                version_affected=affected,
                asset_context=asset_context,
            ))

    results.sort(key=lambda v: (v.cvss_score is None, -(v.cvss_score or 0)))
    return results


class TopVulnerabilityOut(BaseModel):
    cve_id: str
    product_name: str
    cvss_score: float | None
    severity: str | None
    device_count: int


@router.get("/vulnerabilities/top", response_model=list[TopVulnerabilityOut])
def get_top_vulnerabilities(
    limit: int = 5, db: Session = Depends(get_db), _auth: None = Depends(require_shell_token)
) -> list[TopVulnerabilityOut]:
    """Top CVE les plus répandues sur le parc, jalon "Vue d'ensemble" (2026-09-06) — comptées
    par nombre d'AGENTS DISTINCTS affectés (pas par nombre de logiciels/versions concordantes) :
    une CVE qui touche 2 logiciels différents sur le même poste ne compte qu'une fois pour ce
    poste. Même règle de version que `vulnerabilities_for_snapshot` (`_affected_cves`), sur le
    DERNIER relevé de chaque agent, mais calculée une fois par couple (logiciel, version) et non
    une fois par poste (audit du 2026-12-30 : 61 s pour 1 000 postes auparavant)."""
    latest = latest_snapshot_ids(InventorySnapshot).subquery()
    # name -> version -> postes
    installed: dict[str, dict[str | None, set[str]]] = {}
    for agent_id, name, version in db.query(latest.c.agent_id, InstalledApp.name, InstalledApp.version).join(
        InstalledApp, InstalledApp.snapshot_id == latest.c.snapshot_id
    ):
        installed.setdefault(name, {}).setdefault(version, set()).add(agent_id)

    by_cve: dict[str, TopVulnerabilityOut] = {}
    agents_by_cve: dict[str, set[str]] = {}
    for name in sorted(installed):
        findings = _findings_by_cve(db, name)
        for version, agent_ids in installed[name].items():
            for cve_id, reference, _affected in _affected_cves(findings, version):
                agents_by_cve.setdefault(cve_id, set()).update(agent_ids)
                if cve_id not in by_cve:
                    by_cve[cve_id] = TopVulnerabilityOut(
                        cve_id=cve_id,
                        product_name=name,
                        cvss_score=reference.cvss_score,
                        severity=reference.severity,
                        device_count=0,
                    )
    for cve_id, entry in by_cve.items():
        entry.device_count = len(agents_by_cve[cve_id])

    ranked = sorted(by_cve.values(), key=lambda e: (-e.device_count, -(e.cvss_score or 0)))
    return ranked[:limit]


@router.get("/agents/{agent_id}/vulnerabilities", response_model=list[VulnerabilityOut])
def get_agent_vulnerabilities(
    agent_id: str, db: Session = Depends(get_db), _auth: None = Depends(require_shell_token)
) -> list[VulnerabilityOut]:
    agent = db.get(Agent, agent_id)
    if agent is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Agent inconnu.")

    snapshot = _latest_snapshot(db, agent_id)
    if snapshot is None:
        return []

    return vulnerabilities_for_snapshot(db, snapshot, asset_context_for_agent(db, agent))
