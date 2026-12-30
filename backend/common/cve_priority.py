"""Matrice de priorisation des CVE : Contexte × Sévérité × Exploitabilité → P0 à P4 (2026-12-30).

Barème du cours DevSecOps/AppSec suivi par Nicolas (grille P0-P4, compétence C6) :

    Contexte de l'actif   3 exposé sur Internet ou critique · 2 interne avec données · 1 secondaire
    Sévérité              3 critique (CVSS ≥ 9) · 2 haute (≥ 7) · 1 moyenne ou basse
    Exploitabilité        3 exploitée (CISA KEV) · 2 exploitation probable (EPSS ≥ 10 %) ·
                          1 rien de connu · 0 non atteignable, prouvé

L'exploitabilité 0 n'est JAMAIS déduite automatiquement : elle annule le score et ferme la CVE, il
faut donc une preuve et une décision humaine. « Aucun exploit connu » vaut 1. Une sévérité inconnue
compte comme haute, pour ne pas enterrer une CVE trop récente pour être notée.

Les deux catalogues sont téléchargés EN ENTIER : la liste des CVE du parc n'est envoyée nulle part.
Tant que l'un manque, `priority` renvoie `None` plutôt qu'un niveau trop rassurant.
"""
import csv
import gzip
import io
import json
import logging
import threading
import time

import httpx

logger = logging.getLogger(__name__)

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"

DEFAULT_CONTEXT = 2  # poste de travail : interne, avec des données de l'entreprise
EPSS_LIKELY = 0.10
_UNKNOWN_SEVERITY_FACTOR = 2

_REFRESH_SECONDS = 24 * 3600
_RETRY_SECONDS = 10 * 60
_TIMEOUT_SECONDS = 20

# Score minimal de chaque niveau, et délai de correction en jours (None : rien à faire).
LEVELS = (("P0", 18, 1), ("P1", 12, 7), ("P2", 6, 30), ("P3", 2, 90), ("P4", 0, None))
_SEVERITY_FACTORS = {"critical": 3, "high": 2, "medium": 1, "moderate": 1, "low": 1, "none": 1}


def _download(url: str) -> bytes:
    response = httpx.get(url, timeout=_TIMEOUT_SECONDS, follow_redirects=True)
    response.raise_for_status()
    return response.content


def parse_kev(raw: bytes) -> frozenset[str]:
    return frozenset(v["cveID"] for v in json.loads(raw)["vulnerabilities"])


def parse_epss(raw: bytes) -> dict[str, float]:
    """Seulement les scores ≥ `EPSS_LIKELY` : environ 18 000 CVE sur 437 000, le reste vaut 1."""
    lines = (line for line in io.StringIO(gzip.decompress(raw).decode("utf-8")) if not line.startswith("#"))
    return {row["cve"]: float(row["epss"]) for row in csv.DictReader(lines) if float(row["epss"]) >= EPSS_LIKELY}


class _Feed:
    """Catalogue rafraîchi chaque jour. En cas d'échec, l'ancien reste servi et l'essai suivant
    attend 10 minutes : une source injoignable ne ralentit pas chaque chargement de page."""

    def __init__(self, url: str, parse):
        self._url, self._parse = url, parse
        self._lock = threading.Lock()
        self._data = None
        self._next_attempt = 0.0

    def get(self):
        with self._lock:
            if time.monotonic() >= self._next_attempt:
                try:
                    self._data = self._parse(_download(self._url))
                    self._next_attempt = time.monotonic() + _REFRESH_SECONDS
                except (httpx.HTTPError, OSError, ValueError, KeyError) as error:
                    logger.warning("Catalogue %s indisponible : %s", self._url, error)
                    self._next_attempt = time.monotonic() + _RETRY_SECONDS
            return self._data


_kev = _Feed(KEV_URL, parse_kev)
_epss = _Feed(EPSS_URL, parse_epss)


def _severity_factor(severity: str | None, cvss: float | None) -> int:
    if cvss is not None:
        return 3 if cvss >= 9 else 2 if cvss >= 7 else 1
    return _SEVERITY_FACTORS.get((severity or "").lower(), _UNKNOWN_SEVERITY_FACTOR)


def priority(
    cve_id: str, severity: str | None = None, cvss: float | None = None, context: int = DEFAULT_CONTEXT
) -> dict | None:
    """Niveau d'une CVE et les facteurs qui l'expliquent ; `None` si un catalogue est indisponible."""
    kev, epss_scores = _kev.get(), _epss.get()
    if kev is None or epss_scores is None:
        return None
    in_kev, epss = cve_id in kev, epss_scores.get(cve_id)
    severity_factor = _severity_factor(severity, cvss)
    exploit_factor = 3 if in_kev else 2 if epss is not None else 1
    score = context * severity_factor * exploit_factor
    level, _minimum, sla_days = next(entry for entry in LEVELS if score >= entry[1])
    return {
        "level": level,
        "score": score,
        "sla_days": sla_days,
        "context": context,
        "severity": severity_factor,
        "exploit": exploit_factor,
        "kev": in_kev,
        "epss": epss,
    }


def add_priority(rows: list[dict], id_key: str) -> list[dict]:
    """Ajoute `priority` à chaque ligne de CVE (`asset_context` : contexte du poste, s'il est connu). Une liste `[erreur]` traverse sans changement."""
    for row in rows:
        if row.get(id_key):
            row["priority"] = priority(
                row[id_key], row.get("severity"), row.get("cvss_score"), row.get("asset_context") or DEFAULT_CONTEXT
            )
    return rows
