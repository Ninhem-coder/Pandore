"""Qui peut appeler quoi sur le serveur Vanitas (2026-12-30).

Deux accès, jamais interchangeables : le jeton du dashboard (`X-Shell-Token`) et le certificat d'un
agent. Toute route qui n'est ni publique ni listée dans `AGENT_ROUTES` doit exiger le jeton : une route
ajoutée sans garde fait donc échouer ces tests.
"""
import re

import pytest
from fastapi.routing import APIRoute

from app import models
from app.main import app
from app.security import get_current_agent

PUBLIC = {"GET /health", "GET /ca", "POST /enroll"}

# Route → corps valide minimal (`None` : pas de corps).
AGENT_ROUTES = {
    "GET /agents/{agent_id}/commands/pending": None,
    "POST /agents/{agent_id}/commands/{command_id}/result": {"success": True},
    "GET /agents/{agent_id}/compliance/rules": None,
    "POST /agents/{agent_id}/compliance/results": {"results": []},
    "POST /agents/{agent_id}/inventory": {"apps": []},
    "POST /agents/{agent_id}/renew": {"csr_pem": "x"},
    "POST /agents/{agent_id}/shell/sessions": None,
    "GET /agents/{agent_id}/shell/sessions/{session_id}/poll-input": None,
    "POST /agents/{agent_id}/shell/sessions/{session_id}/output": {"chunks": []},
    "POST /agents/{agent_id}/shell/sessions/{session_id}/close": {"status": "closed"},
    "POST /agents/{agent_id}/suspicious-events": {"events": []},
    "GET /agents/{agent_id}/suspicious-rules": None,
    # Ignorent l'identifiant du chemin et n'utilisent que celui du certificat.
    "GET /agents/{agent_id}/patch-policy": None,
    "POST /agents/{agent_id}/patch-status": {},
    # Catalogues communs à tous les postes.
    "GET /installers/{installer_id}/download": None,
    "GET /agent-package/{package_id}/download": None,
}
CERTIFICATE_IDENTITY_ONLY = {"GET /agents/{agent_id}/patch-policy", "POST /agents/{agent_id}/patch-status"}


def _all_routes(routes):
    for route in routes:
        if hasattr(route, "original_router"):
            yield from _all_routes(route.original_router.routes)
        elif isinstance(route, APIRoute):
            yield from (f"{method} {route.path}" for method in route.methods)


ALL = sorted(_all_routes(app.routes))
DASHBOARD = [r for r in ALL if r not in PUBLIC and r not in AGENT_ROUTES]


def _send(client, route, headers=None, body=None, agent_id="1"):
    method, path = route.split(" ")
    path = re.sub(r"\{\w+\}", "1", path.replace("{agent_id}", agent_id))
    return client.request(method, path, headers=headers, json=body)


def test_listed_routes_exist():
    assert PUBLIC | set(AGENT_ROUTES) <= set(ALL)
    assert len(DASHBOARD) > 40


@pytest.mark.parametrize("route", [*DASHBOARD, *AGENT_ROUTES])
def test_refused_without_credentials(client, route):
    assert _send(client, route, body=AGENT_ROUTES.get(route)).status_code == 401


@pytest.mark.parametrize("route", AGENT_ROUTES)
def test_dashboard_token_does_not_open_agent_routes(client, auth_headers, route):
    assert _send(client, route, auth_headers, AGENT_ROUTES[route]).status_code == 401


@pytest.fixture
def as_agent_a(client, db):
    """Requêtes authentifiées par le certificat du poste A."""
    agent = models.Agent(id="aaaa", hostname="A")
    db.add_all([agent, models.Agent(id="bbbb", hostname="B")])
    db.commit()
    app.dependency_overrides[get_current_agent] = lambda: agent
    return client


@pytest.mark.parametrize("route", DASHBOARD)
def test_agent_certificate_does_not_open_dashboard_routes(as_agent_a, route):
    assert _send(as_agent_a, route).status_code == 401


@pytest.mark.parametrize(
    "route", [r for r in AGENT_ROUTES if "{agent_id}" in r and r not in CERTIFICATE_IDENTITY_ONLY]
)
def test_agent_cannot_act_as_another(as_agent_a, route):
    assert _send(as_agent_a, route, body=AGENT_ROUTES[route], agent_id="bbbb").status_code == 403


def test_patch_status_is_stored_for_the_certificate_owner(as_agent_a, db):
    route = "POST /agents/{agent_id}/patch-status"
    assert _send(as_agent_a, route, body=AGENT_ROUTES[route], agent_id="bbbb").status_code == 200
    assert [row.agent_id for row in db.query(models.PatchStatus)] == ["aaaa"]
