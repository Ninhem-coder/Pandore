"""Agrégats du parc, purge et cycle CVE (audit du 2026-12-30)."""
import asyncio
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from sqlalchemy import event, insert

from app import cve_matching, models
from app.group_membership import agents_matching_rules
from app.routes import maintenance

NOW = datetime(2026, 12, 30, tzinfo=timezone.utc)
OS_RULE = {"combinator": "all", "conditions": [{"field": "os", "operator": "contains", "value": "Windows 11"}]}


def _device(db, name, os_caption="Windows 11 Pro", apps=(), old_apps=()):
    """Un poste avec un ANCIEN relevé (jamais censé compter) et un relevé courant."""
    db.add(models.Agent(id=name, hostname=name))
    for collected_at, caption, installed in (
        (NOW - timedelta(days=2), "Windows 10 Pro", old_apps),
        (NOW, os_caption, apps),
    ):
        snapshot = models.InventorySnapshot(agent_id=name, collected_at=collected_at, os_caption=caption)
        snapshot.apps = [models.InstalledApp(name=n, version=v) for n, v in installed]
        db.add(snapshot)
    db.commit()


def _cve(db, product, cve_id, fixed_in, score=7.0):
    db.add(models.CveFinding(
        product_name=product, cve_id=cve_id, cvss_score=score, severity="HIGH", version_end_excluding=fixed_in,
    ))
    db.commit()


def _count_queries(engine, call):
    seen = []
    listener = lambda *args: seen.append(args[2])  # noqa: E731
    event.listen(engine, "before_cursor_execute", listener)
    try:
        return call(), len(seen)
    finally:
        event.remove(engine, "before_cursor_execute", listener)


def test_agents_count_only_latest_apps(client, auth_headers, db):
    _device(db, "pc1", apps=[("A", "1"), ("B", "1")], old_apps=[("A", "1")] * 5)
    db.add(models.Agent(id="pc2", hostname="pc2"))  # jamais inventorié
    db.commit()
    body = client.get("/agents", headers=auth_headers).json()
    assert {a["id"]: a["apps_count"] for a in body} == {"pc1": 2, "pc2": 0}


def test_top_vulnerabilities_latest_snapshot_and_version(client, auth_headers, db):
    _device(db, "pc1", apps=[("A", "1.0"), ("A", "1.0")])
    _device(db, "pc2", apps=[("A", "1.5")])
    _device(db, "pc3", apps=[("A", "3.0")], old_apps=[("A", "1.0")])  # corrigé depuis
    _cve(db, "A", "CVE-1", fixed_in="2.0")
    _cve(db, "A", "CVE-2", fixed_in="0.5")  # ne touche personne
    body = client.get("/vulnerabilities/top?limit=10", headers=auth_headers).json()
    assert [(v["cve_id"], v["device_count"]) for v in body] == [("CVE-1", 2)]


def test_queries_do_not_grow_with_fleet(client, auth_headers, db, engine):
    _cve(db, "A", "CVE-1", fixed_in="2.0")
    paths = ("/agents", "/vulnerabilities/top", "/compliance/summary")

    def _counts():
        return [_count_queries(engine, lambda p=p: client.get(p, headers=auth_headers))[1] for p in paths]

    _device(db, "pc0", apps=[("A", "1.0")])
    before = _counts()
    for i in range(1, 15):
        _device(db, f"pc{i}", apps=[("A", "1.0")])
    assert _counts() == before


def test_compliance_summary_latest_snapshot(client, auth_headers, db):
    for name, old, new in (("pc1", False, True), ("pc2", True, False), ("pc3", True, None)):
        db.add(models.Agent(id=name, hostname=name))
        for collected_at, compliant in ((NOW - timedelta(days=1), old), (NOW, new)):
            snapshot = models.ComplianceSnapshot(agent_id=name, collected_at=collected_at)
            snapshot.results = [models.ComplianceResult(rule_id="r1", rule_name="Pare-feu", compliant=compliant)]
            db.add(snapshot)
    db.commit()
    (rule,) = client.get("/compliance/summary", headers=auth_headers).json()
    assert (rule["compliant_count"], rule["non_compliant_count"], rule["error_count"]) == (1, 1, 1)


def test_os_rule_uses_latest_snapshot(db):
    _device(db, "pc1")
    _device(db, "pc2", os_caption="Windows Server 2022")
    agents = db.query(models.Agent).all()
    assert [a.id for a in agents_matching_rules(db, OS_RULE, agents)] == ["pc1"]
    # Chemin "un seul poste" (interrogation de politique par l'agent).
    assert [bool(agents_matching_rules(db, OS_RULE, [a])) for a in sorted(agents, key=lambda a: a.id)] == [True, False]


def test_purge_beyond_sqlite_variable_limit(db):
    db.add(models.Agent(id="pc1", hostname="pc1"))
    db.commit()
    old, count = datetime.now(timezone.utc) - timedelta(days=100), 33_000  # limite SQLite : 32 766
    db.execute(
        insert(models.InventorySnapshot),
        [{"id": i, "agent_id": "pc1", "collected_at": old} for i in range(1, count + 1)],
    )
    db.add(models.InstalledApp(snapshot_id=1, name="A"))
    db.add(models.InventorySnapshot(id=count + 1, agent_id="pc1", collected_at=datetime.now(timezone.utc)))
    db.add(models.InstalledApp(snapshot_id=count + 1, name="B"))
    db.commit()
    maintenance.purge_history(maintenance.PurgeHistoryIn(days=90), db)
    assert db.query(models.InventorySnapshot).count() == 1
    assert [a.name for a in db.query(models.InstalledApp)] == ["B"]


@pytest.fixture
def nvd(monkeypatch):
    """NVD factice : `down` = produits dont l'appel échoue."""
    down: set[str] = set()
    calls: list[str] = []

    async def match(name):
        return ("vendor", name)

    async def fetch(_vendor, product, *_):
        calls.append(product)
        if product in down:
            raise httpx.ReadTimeout("NVD")
        return [cve_matching.nvd_client.CveFindingData(f"CVE-{product}", 9.0, "CRITICAL", None)]

    monkeypatch.setattr(cve_matching, "match_product_to_cpe", match)
    monkeypatch.setattr(cve_matching.nvd_client, "fetch_cves_for_cpe", fetch)
    return down, calls


def test_nvd_error_skips_one_product_and_keeps_its_cves(db, nvd):
    down, _ = nvd
    _cve(db, "B", "CVE-OLD", fixed_in="9")
    down.add("B")
    asyncio.run(cve_matching.refresh_products(db, ["A", "B", "C"]))
    db.rollback()  # seul ce qui a été validé compte
    assert {f.cve_id for f in db.query(models.CveFinding)} == {"CVE-A", "CVE-OLD", "CVE-C"}


def test_nvd_outage_stops_the_cycle(db, nvd):
    down, calls = nvd
    names = [f"P{i}" for i in range(20)]
    down.update(names)
    asyncio.run(cve_matching.refresh_products(db, names))
    assert len(calls) == cve_matching._MAX_CONSECUTIVE_FAILURES
