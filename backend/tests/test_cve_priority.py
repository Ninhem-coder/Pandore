"""Matrice Contexte × Sévérité × Exploitabilité (common/cve_priority.py), catalogues simulés."""
import gzip
import json

import pytest

from common import cve_priority


class _Fixed:
    def __init__(self, data):
        self._data = data

    def get(self):
        return self._data


@pytest.fixture(autouse=True)
def feeds(monkeypatch):
    monkeypatch.setattr(cve_priority, "_kev", _Fixed(frozenset({"CVE-KEV"})))
    monkeypatch.setattr(cve_priority, "_epss", _Fixed({"CVE-EPSS": 0.42}))


@pytest.mark.parametrize(
    ("cve", "cvss", "context", "score", "level", "sla"),
    [
        ("CVE-KEV", 9.8, 3, 27, "P0", 1),
        ("CVE-KEV", 9.0, 2, 18, "P0", 1),
        ("CVE-KEV", 7.0, 2, 12, "P1", 7),
        ("CVE-EPSS", 9.8, 2, 12, "P1", 7),
        ("CVE-X", 9.8, 2, 6, "P2", 30),  # critique mais sans exploit connu : pas une urgence
        ("CVE-KEV", 5.0, 2, 6, "P2", 30),
        ("CVE-X", 8.9, 2, 4, "P3", 90),
        ("CVE-X", 6.9, 1, 1, "P4", None),
    ],
)
def test_matrix(cve, cvss, context, score, level, sla):
    result = cve_priority.priority(cve, None, cvss, context)
    assert (result["score"], result["level"], result["sla_days"]) == (score, level, sla)


def test_cvss_wins_over_label_and_label_is_used_without_cvss():
    assert cve_priority.priority("CVE-X", "Low", 9.9)["severity"] == 3
    assert cve_priority.priority("CVE-X", "CRITICAL")["severity"] == 3
    assert cve_priority.priority("CVE-X", "Medium")["severity"] == 1


def test_unknown_severity_is_not_buried():
    assert cve_priority.priority("CVE-X")["severity"] == 2


def test_no_level_without_both_feeds(monkeypatch):
    monkeypatch.setattr(cve_priority, "_epss", _Fixed(None))
    assert cve_priority.priority("CVE-KEV", None, 9.8) is None


def test_failed_refresh_keeps_the_previous_catalogue_and_waits(monkeypatch):
    calls = []

    def download(_url):
        calls.append(1)
        if len(calls) > 1:
            raise OSError("down")
        return json.dumps({"vulnerabilities": [{"cveID": "CVE-1"}]}).encode()

    monkeypatch.setattr(cve_priority, "_download", download)
    feed = cve_priority._Feed("url", cve_priority.parse_kev)
    assert feed.get() == {"CVE-1"}
    feed._next_attempt = 0.0
    assert feed.get() == {"CVE-1"}
    assert feed.get() == {"CVE-1"}
    assert len(calls) == 2


def test_parse_epss_keeps_likely_scores_only():
    raw = gzip.compress(b"#model_version:x\ncve,epss,percentile\nCVE-A,0.10,0.9\nCVE-B,0.0999,0.8\n")
    assert cve_priority.parse_epss(raw) == {"CVE-A": 0.10}


def test_add_priority_leaves_error_rows_alone():
    rows = [{"error": True, "message": "x"}]
    assert cve_priority.add_priority(rows, "cve_id") == [{"error": True, "message": "x"}]


def test_add_priority_uses_the_device_context():
    rows = [{"cve_id": "CVE-X", "cvss_score": 9.8, "asset_context": c} for c in (None, 1, 3)]
    assert [r["priority"]["score"] for r in cve_priority.add_priority(rows, "cve_id")] == [6, 3, 9]
