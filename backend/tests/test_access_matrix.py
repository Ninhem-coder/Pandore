"""Matrice des droits : chaque route de Pandore × chaque type de compte (2026-12-30).

`EXPECTED` dit qui a le droit d'appeler quoi, indépendamment du code :
- une route ajoutée sans y figurer fait échouer `test_every_route_is_classified` ;
- une garde oubliée ou affaiblie fait échouer `test_access_matrix`.
Avant d'élargir un droit ici, se demander si c'est voulu : le terminal, les installeurs et les règles
de conformité exécutent du code en SYSTEM sur les postes.

Les requêtes passent par la vraie application (middleware de session, gardes, vrais profils) ; seul le
traitement est remplacé, donc aucun appel réseau ni aucune écriture.
"""
import ast
import re
from pathlib import Path

import pytest
from fastapi import routing
from fastapi.responses import JSONResponse
from fastapi.testclient import TestClient

import api_server
import routers.vanitas as vanitas_router
from api_common import SESSION_COOKIE_NAME
from auth import store, vanitas_profiles

# public : sans compte · any : tout compte · profile : tout profil Vanitas · admin ·
# <module>:read / <module>:write : profil Vanitas donnant ce droit. Un admin a toujours accès.
EXPECTED = {
    "public": [
        "POST /api/auth/login",
        "GET /api/health",
    ],
    "any": [
        "POST /api/auth/logout",
        "GET /api/auth/me",
        "PUT /api/auth/me",
        "GET /api/defender/summary",
        "GET /api/defender/machines",
        "GET /api/defender/machines/{machine_id}",
        "GET /api/defender/alerts",
        "GET /api/defender/machines/{machine_id}/alerts",
        "GET /api/defender/alerts/{alert_id}",
        "GET /api/defender/non-onboarded",
        "GET /api/defender/vulnerabilities",
        "GET /api/defender/watched-cves",
        "GET /api/defender/exposure-score",
        "GET /api/defender/recommendations",
        "GET /api/defender/anssi-matches",
        "GET /api/defender/top-vulnerable-software",
        "GET /api/defender/top-vulnerabilities",
        "GET /api/defender/vulnerability-inventory",
        "GET /api/defender/expiring-certificates",
        "GET /api/defender/top-alerts",
        "GET /api/defender/exposure-vulnerable-apps",
        "GET /api/defender/machines/{machine_id}/vulnerable-software",
        "GET /api/intune/devices",
        "GET /api/intune/devices/{device_id}",
        "GET /api/intune/non-compliant",
        "GET /api/intune/compliance-policies",
        "GET /api/intune/compliance-policy-summary",
        "GET /api/intune/configuration-profiles",
        "GET /api/intune/apps",
        "GET /api/intune/apps-catalog",
        "GET /api/intune/devices/{device_id}/compliance-status",
        "GET /api/intune/users",
        "GET /api/intune/summary",
        "GET /api/intune/discovered-apps",
        "GET /api/intune/discovered-apps/{app_id}/devices",
        "GET /api/intune/devices/{device_id}/detected-apps",
        "GET /api/intune/apps/{app_id}/assignments",
        "GET /api/intune/apps/{app_id}/install-status",
        "GET /api/intune/apps/install-summary",
        "GET /api/intune/packaging/jobs/{job_id}/download",
        "GET /api/intune/app-library",
        "GET /api/intune/app-library/{entry_id}/download",
        "GET /api/intune/compliance-policies/{policy_id}/device-statuses",
        "GET /api/intune/compliance-detail",
        "GET /api/intune/secure-score",
        "GET /api/intune/secure-score-control-profiles",
        "GET /api/history",
        "GET /api/device-overview",
        "GET /api/device-inventory",
    ],
    "admin": [
        "GET /api/auth/users",
        "POST /api/auth/users",
        "PUT /api/auth/users/{username}",
        "DELETE /api/auth/users/{username}",
        "GET /api/vanitas/profiles",
        "POST /api/vanitas/profiles",
        "PUT /api/vanitas/profiles/{profile_id}",
        "DELETE /api/vanitas/profiles/{profile_id}",
        "POST /api/defender/hunting-query",
        "POST /api/defender/watched-cves",
        "DELETE /api/defender/watched-cves/{cve_code}",
        "POST /api/defender/watched-cves/{cve_code}/refresh",
        "POST /api/intune/packaging/jobs",
        "POST /api/intune/packaging/jobs/{job_id}/source/upload",
        "POST /api/intune/packaging/jobs/{job_id}/source/github-releases",
        "POST /api/intune/packaging/jobs/{job_id}/source/github-lookup",
        "POST /api/intune/packaging/jobs/{job_id}/source/github-fetch",
        "POST /api/intune/packaging/jobs/{job_id}/package",
        "POST /api/intune/app-library/manual",
        "POST /api/intune/app-library/packaged",
        "POST /api/intune/app-library/check-updates",
        "PUT /api/intune/app-library/{entry_id}",
        "POST /api/intune/app-library/{entry_id}/repackage",
        "DELETE /api/intune/app-library/{entry_id}",
    ],
    "postes:read": [
        "GET /api/vanitas/cve-avis/{cve_id}",
        "GET /api/vanitas/agents",
        "GET /api/vanitas/agents/{agent_id}",
        "GET /api/vanitas/agents/{agent_id}/vulnerabilities",
        "GET /api/vanitas/agents/{agent_id}/commands",
        "GET /api/vanitas/commands",
        "GET /api/vanitas/enrollment-defaults",
        "GET /api/vanitas/agents/{agent_id}/eol",
        "GET /api/vanitas/patch-status",
    ],
    "postes:write": [
        "POST /api/vanitas/agents/{agent_id}/commands",
        "DELETE /api/vanitas/agents/{agent_id}",
        "POST /api/vanitas/enrollment-tokens",
    ],
    "profile": [
        "GET /api/vanitas/vulnerabilities/top",
        "GET /api/vanitas/history",
        "GET /api/vanitas/alerts/recent",
        "GET /api/vanitas/activity-log",
    ],
    "terminal:read": [
        "GET /api/vanitas/agents/{agent_id}/shell/sessions/latest",
        "GET /api/vanitas/shell/sessions/{session_id}",
        "GET /api/vanitas/shell/sessions/{session_id}/events",
    ],
    "terminal:write": [
        "POST /api/vanitas/shell/sessions/{session_id}/input",
        "POST /api/vanitas/shell/sessions/{session_id}/stop",
    ],
    "conformite:read": [
        "GET /api/vanitas/compliance/rules/summary",
        "GET /api/vanitas/agents/{agent_id}/compliance",
        "GET /api/vanitas/compliance/summary",
    ],
    "conformite:write": [
        "GET /api/vanitas/compliance/rules",
        "POST /api/vanitas/compliance/rules",
        "PUT /api/vanitas/compliance/rules/{rule_id}",
        "DELETE /api/vanitas/compliance/rules/{rule_id}",
    ],
    "groupes:read": [
        "GET /api/vanitas/groups",
        "GET /api/vanitas/groups/{group_id}/members",
    ],
    "groupes:write": [
        "PUT /api/vanitas/groups/{group_id}/patch-policy",
        "POST /api/vanitas/groups",
        "PUT /api/vanitas/groups/{group_id}",
        "DELETE /api/vanitas/groups/{group_id}",
        "POST /api/vanitas/agents/{agent_id}/groups/{group_id}",
        "DELETE /api/vanitas/agents/{agent_id}/groups/{group_id}",
        "POST /api/vanitas/groups/{parent_id}/children/{child_id}",
        "DELETE /api/vanitas/groups/{parent_id}/children/{child_id}",
    ],
    "applications:read": [
        "GET /api/vanitas/installers",
        "GET /api/vanitas/installer-deployments",
        "GET /api/vanitas/agent-packages",
        "GET /api/vanitas/agent-packages/latest",
    ],
    "applications:write": [
        "POST /api/vanitas/installers",
        "PUT /api/vanitas/installers/{installer_id}",
        "DELETE /api/vanitas/installers/{installer_id}",
        "POST /api/vanitas/groups/{group_id}/push-install",
        "GET /api/vanitas/installers/github-releases",
        "GET /api/vanitas/installers/github-release",
        "POST /api/vanitas/installers/github",
        "POST /api/vanitas/agent-packages",
        "DELETE /api/vanitas/agent-packages/{package_id}",
        "POST /api/vanitas/groups/{group_id}/push-update",
    ],
    "activites_suspectes:read": [
        "GET /api/vanitas/suspicious-events/summary",
        "GET /api/vanitas/suspicious-events",
        "GET /api/vanitas/suspicious-events/{event_id}",
        "GET /api/vanitas/suspicious-events/{event_id}/correlation",
    ],
    "activites_suspectes:write": [
        "PUT /api/vanitas/suspicious-events/{event_id}",
    ],
}

RULES = {route: rule for rule, routes in EXPECTED.items() for route in routes}

# Seule route dont la garde est dans le traitement (elle dépend du type de commande) : il s'exécute
# donc vraiment, avec l'envoi au serveur Vanitas remplacé.
GUARDED_INSIDE = vanitas_router.vanitas_queue_command
COMMAND_RULES = {
    "force_inventory": set(),
    "hardware_inventory": set(),
    "system_diagnostic": set(),
    "check_windows_updates": set(),
    "compliance_check": set(),  # lance les règles existantes ; les écrire demande conformite:write
    "restart_service": set(),
    "force_reboot": set(),
    "start_shell_session": {"terminal"},
    "install_application": {"applications"},
    "update_agent": {"applications"},
    "uninstall_agent": {"applications"},
    "kill_process": {"activites_suspectes"},
    "isolate_network": {"activites_suspectes"},
    "lift_isolation": {"activites_suspectes"},
    "fetch_event_log": {"activites_suspectes"},
}

NO_ACCOUNT, NO_PROFILE, ADMIN = "sans compte", "sans profil", "admin"
PROFILES = {
    f"{module}:{level}": {module: level} for module in vanitas_profiles.MODULES for level in ("read", "write")
}


def _is_allowed(rule: str, account: str) -> bool:
    if rule == "public" or (account == ADMIN):
        return True
    if account == NO_ACCOUNT:
        return False
    if rule == "any":
        return True
    if account == NO_PROFILE or rule == "admin":
        return False
    return rule == "profile" or account == rule or account == rule.replace(":read", ":write")


def _all_routes(routes):
    for route in routes:
        if hasattr(route, "original_router"):
            yield from _all_routes(route.original_router.routes)
        elif isinstance(route, routing.APIRoute):
            yield from (f"{method} {route.path}" for method in route.methods)


@pytest.fixture
def call(monkeypatch, tmp_path):
    """`call(compte, "GET /chemin")` → `True` si la requête a franchi les gardes."""
    monkeypatch.setattr(vanitas_profiles, "PROFILES_FILE", tmp_path / "profiles.json")
    accounts = {ADMIN: {"username": "a", "role": "admin", "profile_id": None}}
    accounts[NO_PROFILE] = {"username": "v", "role": "viewer", "profile_id": None}
    for name, perms in PROFILES.items():
        profile = vanitas_profiles.create_profile(name, perms=perms)
        accounts[name] = {"username": "v", "role": "viewer", "profile_id": profile["id"]}
    monkeypatch.setattr(store, "get_session", lambda token: accounts.get(bytes.fromhex(token).decode()))
    monkeypatch.setattr(vanitas_router.vanitas_client, "queue_command", lambda **_: {"id": 1})

    async def reached(*, dependant, values, is_coroutine):
        if dependant.call is GUARDED_INSIDE:
            dependant.call(**values)
        return JSONResponse({"reached": True})

    monkeypatch.setattr(routing, "run_endpoint_function", reached)
    client = TestClient(api_server.app)
    # Sans ce remplacement, les vraies actions s'exécuteraient : vérifié sur une route sans effet.
    assert client.get("/api/health").json() == {"reached": True}

    def _call(account, route, body=None):
        method, path = route.split(" ")
        client.cookies.clear()
        if account != NO_ACCOUNT:
            client.cookies.set(SESSION_COOKIE_NAME, account.encode().hex())
        response = client.request(method, re.sub(r"\{\w+\}", "a1b2c3d4", path), json=body)
        if response.status_code in (401, 403):
            assert (response.status_code == 401) == (account == NO_ACCOUNT), route
            return False
        # 422 : gardes franchies, puis paramètres manquants (FastAPI résout les gardes d'abord).
        assert response.status_code == 422 or response.json() == {"reached": True}, (route, response.text)
        return True

    yield _call
    monkeypatch.undo()
    vanitas_profiles._load()


def test_every_route_is_classified():
    routes = list(_all_routes(api_server.app.routes))
    listed = [route for group in EXPECTED.values() for route in group]
    assert len(listed) == len(set(listed)), "route classée deux fois"
    assert sorted(routes) == sorted(listed)


def test_nothing_is_reachable_outside_the_listed_routes(call):
    """Documentation automatique de FastAPI et routes inconnues : jamais sans compte."""
    client = TestClient(api_server.app)
    for path in ("/docs", "/redoc", "/openapi.json", "/api/unknown"):
        assert client.get(path).status_code == 401, path


@pytest.mark.parametrize("account", [NO_ACCOUNT, NO_PROFILE, *PROFILES, ADMIN])
def test_access_matrix(call, account):
    wrong = []
    for route, rule in RULES.items():
        body = {"command_type": "force_reboot"} if route.endswith("/agents/{agent_id}/commands") else None
        allowed = call(account, route, body if route.startswith("POST") else None)
        if allowed != _is_allowed(rule, account):
            wrong.append(f"{route} : {'accepté' if allowed else 'refusé'}, règle « {rule} »")
    assert not wrong, f"compte « {account} »\n" + "\n".join(wrong)


def test_every_command_is_classified():
    """Une commande absente des listes de la route ne demande que postes:write : tout nouveau type
    du serveur Vanitas doit donc être classé ici."""
    source = Path(__file__).parents[2] / "endpoint-agent" / "server" / "app" / "commands.py"
    catalogue = next(
        node.value.args[0]
        for node in ast.parse(source.read_text(encoding="utf-8")).body
        if isinstance(node, ast.AnnAssign) and node.target.id == "COMMAND_TYPES"
    )
    assert set(COMMAND_RULES) == ast.literal_eval(catalogue)


@pytest.mark.parametrize("command", COMMAND_RULES)
def test_command_needs_every_module_it_touches(call, monkeypatch, command):
    route = "POST /api/vanitas/agents/{agent_id}/commands"
    needed = {"postes", *COMMAND_RULES[command]}

    def allowed_with(modules):
        profile = vanitas_profiles.create_profile("-".join(sorted(modules)) or "aucun", dict.fromkeys(modules, "write"))
        user = {"username": "v", "role": "viewer", "profile_id": profile["id"]}
        monkeypatch.setattr(store, "get_session", lambda _token: user)
        return call("compte", route, {"command_type": command})

    assert allowed_with(needed)
    for module in needed:
        assert not allowed_with(set(vanitas_profiles.MODULES) - {module}), f"{command} accepté sans {module}"
