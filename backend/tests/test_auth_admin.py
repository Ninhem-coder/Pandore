"""Non-régression de l'audit du 2026-12-30 : profils Vanitas créables, sessions coupées à la
réinitialisation d'un mot de passe, contenu des commandes masqué sans le bon module, échec
endoflife.date mémorisé. Fichiers de comptes/profils TEMPORAIRES : les vrais ne sont jamais lus.

Lancer depuis backend/ : python -m unittest tests.test_auth_admin
"""
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from fastapi.testclient import TestClient

import api_server
from auth import store, vanitas_profiles
from auth.passwords import hash_password
from routers import vanitas as vanitas_router
from vanitas import eol

SECRET = "contenu du journal Security"


class AuthAdminTestCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        for target, name, value in (
            (store, "USERS_FILE", base / "users.json"),
            (store, "SESSIONS_FILE", base / "sessions.json"),
            (vanitas_profiles, "PROFILES_FILE", base / "profiles.json"),
            (store, "_users", {}),
            (store, "_sessions", {}),
            (vanitas_profiles, "_profiles", {}),
            # Jamais égal à un vrai mtime : force la relecture des fichiers temporaires.
            (store, "_users_mtime", -2),
            (store, "_sessions_mtime", -2),
            (vanitas_profiles, "_profiles_mtime", -2),
        ):
            patcher = mock.patch.object(target, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        store.create_user("chef", hash_password("motdepasse1"), "admin")
        self.admin = self._login("chef", "motdepasse1")

    def _login(self, username, password):
        client = TestClient(api_server.app)
        res = client.post("/api/auth/login", json={"username": username, "password": password})
        self.assertEqual(res.status_code, 200)
        return client

    def _viewer(self, **perms):
        profile = vanitas_profiles.create_profile("profil", perms)
        store.create_user("bob", hash_password("motdepasse2"), "viewer", profile_id=profile["id"])
        return self._login("bob", "motdepasse2")

    def test_profile_create_and_update_keep_every_module(self):
        perms = {m: "write" for m in vanitas_profiles.MODULES}
        res = self.admin.post("/api/vanitas/profiles", json={"name": "SOC", "perms": perms})
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.json()["perms"], perms)
        perms = {m: "read" for m in vanitas_profiles.MODULES}
        res = self.admin.put(f"/api/vanitas/profiles/{res.json()['id']}", json={"perms": perms})
        self.assertEqual(res.json()["perms"], perms)

    def test_admin_reset_closes_target_sessions_only(self):
        bob = self._viewer()
        self.assertEqual(bob.get("/api/auth/me").status_code, 200)
        res = self.admin.put("/api/auth/users/bob", json={"new_password": "nouveaumdp"})
        self.assertEqual(res.status_code, 200)
        self.assertEqual(bob.get("/api/auth/me").status_code, 401)
        self.assertEqual(self.admin.get("/api/auth/me").status_code, 200)

    def _contents(self, client):
        """Contenu vu par ce compte : (journal, historique du poste, historique du parc)."""
        command = {"command_type": "fetch_event_log", "result": SECRET, "parameters": "{}"}
        entry = {"source": "command", "action": "fetch_event_log", "detail": SECRET, "parameters": {}}
        vc = vanitas_router.vanitas_client
        with (
            mock.patch.object(vc, "list_activity_log", return_value=[entry]),
            mock.patch.object(vc, "get_agent_commands", return_value=[command]),
            mock.patch.object(vc, "list_commands", return_value=[command]),
        ):
            return [
                client.get(path).text
                for path in (
                    "/api/vanitas/activity-log",
                    "/api/vanitas/agents/abc/commands",
                    "/api/vanitas/commands",
                )
            ]

    def test_security_log_masked_without_module(self):
        for body in self._contents(self._viewer(postes="write")):
            self.assertIn("fetch_event_log", body)  # la ligne reste visible
            self.assertNotIn(SECRET, body)

    def test_security_log_visible_with_module_or_admin(self):
        for client in (self._viewer(postes="read", activites_suspectes="read"), self.admin):
            for body in self._contents(client):
                self.assertIn(SECRET, body)

    def test_mask_leaves_audit_rows_and_errors_untouched(self):
        rows = [{"source": "audit", "action": "created", "detail": "x"}, {"error": True, "message": "m"}]
        user = {"role": "viewer", "profile_id": None}
        self.assertEqual(vanitas_router._mask_command_content(rows, user, "action", "detail"), rows)

    def test_eol_failure_is_remembered(self):
        with (
            mock.patch.object(eol, "_failed_cache", eol.TTLCache(600)),
            mock.patch.object(eol, "_releases_cache", eol.TTLCache(600)),
            mock.patch.object(eol.httpx, "Client", side_effect=OSError) as http,
        ):
            self.assertEqual(eol._fetch_releases("php"), [])
            self.assertEqual(eol._fetch_releases("php"), [])
        self.assertEqual(http.call_count, 1)


if __name__ == "__main__":
    unittest.main()
