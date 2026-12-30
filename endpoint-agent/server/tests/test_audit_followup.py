"""Suites de l'audit du 2026-12-30 : auteurs du terminal, rétention des activités suspectes,
empreinte de la CA à l'enrôlement, MSI d'agent non signé refusé."""
from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from app import ca, models
from app.main import app
from app.routes import agent_package
from app.security import get_current_agent


@pytest.fixture
def ca_cert(tmp_path, monkeypatch):
    """CA jetable — jamais celle de `data/ca`."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "CA de test")])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(1).not_valid_before(now).not_valid_after(now + timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    path = tmp_path / "ca.pem"
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    monkeypatch.setattr(ca, "CA_CERT_PATH", path)
    return cert


def test_shell_journal_names_everyone(client, db, auth_headers):
    agent = models.Agent(id="a1", hostname="PC")
    db.add(agent)
    for actor in ("ancien", "alice"):
        db.add(models.AgentCommand(agent_id="a1", command_type="start_shell_session", actor=actor))
    db.add(models.AgentCommand(agent_id="a1", command_type="force_reboot", actor="autre"))
    db.commit()
    app.dependency_overrides[get_current_agent] = lambda: agent

    sid = client.post("/agents/a1/shell/sessions").json()["id"]
    for actor in ("alice", "bob"):
        client.post(f"/shell/sessions/{sid}/input", json={"line": "whoami"}, headers={**auth_headers, "X-Actor": actor})
    client.post(f"/agents/a1/shell/sessions/{sid}/output", json={"chunks": [{"content": "x", "source": "stdout"}]})
    for actor in ("bob", "alice"):  # seule la première demande compte
        client.post(f"/shell/sessions/{sid}/stop", headers={**auth_headers, "X-Actor": actor})

    session = client.get(f"/shell/sessions/{sid}", headers=auth_headers).json()
    assert (session["started_by"], session["stopped_by"]) == ("alice", "bob")
    events = client.get(f"/shell/sessions/{sid}/events", headers=auth_headers).json()
    assert [e["actor"] for e in events] == ["alice", "bob", None]


def test_suspicious_events_have_their_own_retention(client, db, auth_headers):
    now = datetime.now(timezone.utc)
    for age in (10, 200, 400):
        db.add(models.SuspiciousEvent(
            agent_id="a1", hostname="PC", signal_type="usb", severity="low", matched_rule="r", summary="s",
            local_event_id=str(age), occurred_at=now - timedelta(days=1000), received_at=now - timedelta(days=age),
        ))
    db.commit()

    def purge(**body):
        r = client.post("/maintenance/purge-history", json={"days": 90, **body}, headers=auth_headers)
        return r.status_code, r.json().get("suspicious_events_deleted")

    assert purge() == (200, 0)
    assert purge(suspicious_days=30)[0] == 422
    assert purge(suspicious_days=365) == (200, 1)
    assert db.query(models.SuspiciousEvent).count() == 2


def test_ca_fingerprint_matches_served_certificate(client, auth_headers, ca_cert):
    fingerprint = client.post("/enrollment-tokens", headers=auth_headers).json()["ca_fingerprint"]
    assert fingerprint == ca_cert.fingerprint(hashes.SHA256()).hex().upper()
    served = x509.load_pem_x509_certificate(client.get("/ca").content)  # sans authentification
    assert served.fingerprint(hashes.SHA256()).hex().upper() == fingerprint


def test_no_token_without_ca(client, db, auth_headers, tmp_path, monkeypatch):
    monkeypatch.setattr(ca, "CA_CERT_PATH", tmp_path / "absente.pem")
    assert client.post("/enrollment-tokens", headers=auth_headers).status_code == 503
    assert client.get("/ca").status_code == 503
    assert db.query(models.EnrollmentToken).count() == 0


@pytest.mark.parametrize(
    ("content", "expected"),
    [(b"", 400), (b"MSI sans signature", 400), (b"xx" + "\x05DigitalSignature".encode("utf-16-le") + b"yy", 200)],
)
def test_unsigned_agent_package_is_refused(client, db, auth_headers, tmp_path, monkeypatch, content, expected):
    monkeypatch.setattr(agent_package, "AGENT_PACKAGES_DIR", tmp_path)
    r = client.post(
        "/agent-package", data={"version": "9.9.9"}, files={"file": ("EndpointAgent.msi", content)}, headers=auth_headers
    )
    assert r.status_code == expected
    assert db.query(models.AgentPackage).count() == (1 if expected == 200 else 0)
    assert len(list(tmp_path.iterdir())) == (1 if expected == 200 else 0)
