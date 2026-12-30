"""Commande d'installation Vanitas : visible seulement avec "applications" en écriture."""
import json

import pytest
from fastapi.testclient import TestClient

import api_server
import routers.vanitas as vanitas_router
from api_common import SESSION_COOKIE_NAME
from auth import store, vanitas_profiles

SECRET = "LICENCE-1234"
PARAMS = {"installer_id": "i1", "original_filename": "app.msi", "install_command": f"msiexec /i app.msi KEY={SECRET}"}
COMMAND = {"id": "c1", "command_type": "install_application", "result": "ok", "parameters": json.dumps(PARAMS)}
SOURCES = {
    "list_installers": [{"id": "i1", "name": "App", "install_command": PARAMS["install_command"]}],
    "get_agent_commands": [COMMAND],
    "list_commands": [COMMAND],
    "list_activity_log": [
        {"id": "c1", "source": "command", "action": "install_application", "detail": "ok", "parameters": PARAMS}
    ],
}
PATHS = [
    "/api/vanitas/installers",
    "/api/vanitas/agents/a1b2c3d4/commands",
    "/api/vanitas/commands",
    "/api/vanitas/activity-log",
]


@pytest.fixture
def get(monkeypatch, tmp_path):
    monkeypatch.setattr(vanitas_profiles, "PROFILES_FILE", tmp_path / "profiles.json")
    for name, rows in SOURCES.items():
        monkeypatch.setattr(vanitas_router.vanitas_client, name, lambda rows=rows, **_: rows)

    def _get(path, perms):
        user = {"username": "u", "role": "admin", "profile_id": None}
        if perms is not None:
            user = {"username": "u", "role": "viewer", "profile_id": vanitas_profiles.create_profile(str(perms), perms)["id"]}
        monkeypatch.setattr(store, "get_session", lambda _t: user)
        response = TestClient(api_server.app, cookies={SESSION_COOKIE_NAME: "x"}).get(path)
        assert response.status_code == 200, response.text
        return response

    yield _get
    monkeypatch.undo()
    vanitas_profiles._load()


@pytest.mark.parametrize("path", PATHS)
@pytest.mark.parametrize("perms", [None, {"postes": "read", "applications": "write"}])
def test_visible_with_write_access(get, path, perms):
    assert SECRET in get(path, perms).text


@pytest.mark.parametrize("path", PATHS)
def test_hidden_with_read_access(get, path):
    response = get(path, {"postes": "write", "applications": "read"})
    assert SECRET not in response.text
    assert response.json()[0]["id"]
    if path != PATHS[0]:
        assert "app.msi" in response.text  # le reste des paramètres reste lisible


@pytest.mark.parametrize("path", PATHS[1:])
def test_hidden_with_devices_only(get, path):
    assert SECRET not in get(path, {"postes": "read"}).text


@pytest.mark.parametrize("raw", ["pas du json", None, "[1]"])
def test_unreadable_parameters_are_dropped(raw):
    assert vanitas_router._without_install_command(raw) in (None, "null")
