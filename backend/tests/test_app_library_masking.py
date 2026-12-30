"""Commandes et script de détection des paquets Intune : lisibles par un admin seulement."""
import pytest
from fastapi.testclient import TestClient

import api_server
import routers.intune as intune_router
from api_common import SESSION_COOKIE_NAME
from auth import store

SECRET = "LICENCE-1234"
ENTRIES = [
    {
        "id": "a1",
        "displayName": "App",
        "package": {
            "installCommand": f"install.cmd {SECRET}",
            "uninstallCommand": f"uninstall.cmd {SECRET}",
            "detectionScript": f"# {SECRET}",
            "requirements": {"architecture": "x64"},
        },
    },
    {"id": "a2", "displayName": "Manuelle", "package": None},
]


@pytest.mark.parametrize("role, visible", [("admin", True), ("viewer", False)])
def test_package_texts_are_admin_only(monkeypatch, role, visible):
    monkeypatch.setattr(store, "get_session", lambda _t: {"username": "u", "role": role, "profile_id": None})
    monkeypatch.setattr(intune_router.intune_library_tools, "list_library_apps", lambda: ENTRIES)
    client = TestClient(api_server.app, cookies={SESSION_COOKIE_NAME: "x"})
    response = client.get("/api/intune/app-library")
    assert response.status_code == 200
    assert (SECRET in response.text) is visible
    rows = response.json()
    assert [r["displayName"] for r in rows] == ["App", "Manuelle"]
    assert rows[0]["package"]["requirements"] == {"architecture": "x64"}
    assert SECRET in ENTRIES[0]["package"]["installCommand"]  # la source n'est pas modifiée
