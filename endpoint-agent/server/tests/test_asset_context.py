"""Contexte des postes, facteur de la matrice de priorisation des CVE (2026-12-30)."""
import json

from app import models
from app.group_membership import asset_context_for_agent

from .conftest import TEST_SHELL_TOKEN

HEADERS = {"X-Shell-Token": TEST_SHELL_TOKEN}


def _group(db, name, context, pattern):
    rules = {"combinator": "all", "conditions": [{"field": "hostname", "operator": "glob", "value": pattern}]}
    group = models.DeviceGroup(name=name, rules=json.dumps(rules), asset_context=context)
    db.add(group)
    db.commit()
    return group.id


def test_highest_group_context_wins(db):
    agent = models.Agent(id="a", hostname="FIN-1")
    db.add(agent)
    _group(db, "tous", None, "*")
    assert asset_context_for_agent(db, agent) is None
    _group(db, "secondaires", 1, "FIN-*")
    assert asset_context_for_agent(db, agent) == 1
    _group(db, "finance", 3, "FIN-*")
    _group(db, "autres", 3, "WEB-*")
    assert asset_context_for_agent(db, agent) == 3


def test_context_is_set_cleared_and_validated(client, db):
    group_id = _group(db, "finance", None, "FIN-*")

    def update(body):
        return client.put(f"/groups/{group_id}", json=body, headers=HEADERS)

    assert update({"asset_context": 3}).json()["asset_context"] == 3
    assert update({"name": "Finance"}).json()["asset_context"] == 3
    assert update({"asset_context": 0}).json()["asset_context"] is None
    assert update({"asset_context": 4}).status_code == 422


def test_agent_vulnerabilities_carry_the_context(client, db):
    db.add(models.Agent(id="a", hostname="FIN-1"))
    snapshot = models.InventorySnapshot(agent_id="a")
    snapshot.apps = [models.InstalledApp(name="App", version="1.0")]
    db.add(snapshot)
    db.add(models.CveFinding(product_name="App", cve_id="CVE-1", version_end_excluding="2.0"))
    _group(db, "finance", 3, "FIN-*")
    [row] = client.get("/agents/a/vulnerabilities", headers=HEADERS).json()
    assert row["asset_context"] == 3
