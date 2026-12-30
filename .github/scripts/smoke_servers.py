"""Start both servers on empty data and walk the critical path between them.

Covers what unit tests cannot: a fresh database going through every migration, the TLS link between
the Pandore backend and the Vanitas server, and an agent's enrollment up to its first mTLS request.

Writes to `backend/data/` and `endpoint-agent/server/data/`, so it refuses to run where a CA, a
Vanitas database or Pandore accounts already exist. Meant for CI, or a separate clone.

Run it with the Vanitas server's interpreter:
    python .github/scripts/smoke_servers.py --backend-python <python with backend/requirements.txt>
"""
import argparse
import hashlib
import os
import secrets
import ssl
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import httpx
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

ROOT = Path(__file__).resolve().parents[2]
BACKEND = ROOT / "backend"
VANITAS = ROOT / "endpoint-agent" / "server"
CA_CERT = VANITAS / "data" / "ca" / "ca.pem"
API = "http://127.0.0.1:8000"
VANITAS_URL = "https://localhost:8443"

CREATE_ADMIN = (
    "import os; from auth import store; from auth.passwords import hash_password; "
    "store.create_user('smoke-admin', hash_password(os.environ['SMOKE_PASSWORD']), 'admin')"
)


def check(condition: bool, label: str, detail: object = "") -> None:
    if not condition:
        raise AssertionError(f"{label}: {detail}")
    print(f"ok  {label}", flush=True)


def wait_for(url: str, process: subprocess.Popen, **kwargs) -> None:
    for _ in range(60):
        if process.poll() is not None:
            raise AssertionError(f"{url}: server exited with code {process.returncode}")
        try:
            if httpx.get(url, timeout=2, **kwargs).status_code == 200:
                return
        except httpx.TransportError:
            pass
        time.sleep(0.5)
    raise AssertionError(f"{url}: no answer after 30 s")


def walk(password: str, workdir: Path) -> None:
    ca_tls = ssl.create_default_context(cafile=str(CA_CERT))
    with httpx.Client(base_url=API, timeout=30) as api, httpx.Client(
        base_url=VANITAS_URL, verify=ca_tls, timeout=30
    ) as anonymous:
        check(api.get("/api/vanitas/agents").status_code == 401, "API refuses an anonymous request")
        check(anonymous.get("/agents").status_code == 401, "Vanitas refuses a request without its token")

        login = api.post("/api/auth/login", json={"username": "smoke-admin", "password": password})
        check(login.status_code == 200, "login", login.text)

        perms = {"postes": "read", "activites_suspectes": "write"}
        profile = api.post("/api/vanitas/profiles", json={"name": "Smoke", "perms": perms})
        check(profile.status_code == 200, "create a Vanitas profile", profile.text)
        check(api.get("/api/vanitas/agents").json() == [], "fleet is empty through the TLS link")

        token = api.post("/api/vanitas/enrollment-tokens").json()
        check(bool(token.get("token")), "create an enrollment token", token.keys())
        ca = x509.load_pem_x509_certificate(anonymous.get("/ca").content)
        fingerprint = hashlib.sha256(ca.public_bytes(serialization.Encoding.DER)).hexdigest()
        check(token["ca_fingerprint"].lower() == fingerprint, "fingerprint matches the served CA")

        key = ec.generate_private_key(ec.SECP256R1())
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "smoke")])
        csr = x509.CertificateSigningRequestBuilder().subject_name(subject).sign(key, hashes.SHA256())
        body = {
            "enrollment_token": token["token"],
            "hostname": "SMOKE-01",
            "csr_pem": csr.public_bytes(serialization.Encoding.PEM).decode(),
        }
        enrolled = anonymous.post("/enroll", json=body)
        check(enrolled.status_code == 200, "enroll an endpoint", enrolled.text)
        check(anonymous.post("/enroll", json=body).status_code == 401, "token cannot be used twice")

        agent_id = enrolled.json()["agent_id"]
        pending = f"/agents/{agent_id}/commands/pending"
        check(anonymous.get(pending).status_code == 401, "agent route refuses a missing certificate")

        cert_path, key_path = workdir / "agent.pem", workdir / "agent-key.pem"
        cert_path.write_text(enrolled.json()["certificate_pem"])
        key_path.write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
            )
        )
        agent_tls = ssl.create_default_context(cafile=str(CA_CERT))
        agent_tls.load_cert_chain(cert_path, key_path)
        with httpx.Client(base_url=VANITAS_URL, verify=agent_tls, timeout=30) as agent:
            answer = agent.get(pending)
            check(answer.status_code == 200, "agent authenticates with its certificate", answer.text)

        names = [a["hostname"] for a in api.get("/api/vanitas/agents").json()]
        check(names == ["SMOKE-01"], "endpoint is listed in the dashboard API", names)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--backend-python", required=True)
    backend_python = parser.parse_args().backend_python

    existing = [
        p
        for p in (CA_CERT.parent, VANITAS / "data" / "endpoint_agent.db", BACKEND / "data" / "auth_users.json")
        if p.exists()
    ]
    if existing:
        print(f"Refusing to run on existing data: {', '.join(map(str, existing))}", file=sys.stderr)
        return 2

    password, shell_token = secrets.token_urlsafe(24), secrets.token_urlsafe(32)
    unused_id = "00000000-0000-0000-0000-000000000000"
    env = {
        **os.environ,
        "PYTHONUTF8": "1",
        "CA_KEY_PASSPHRASE": secrets.token_urlsafe(24),
        "SHELL_SESSION_TOKEN": shell_token,
        "VANITAS_SHELL_TOKEN": shell_token,
        "VANITAS_SERVER_URL": VANITAS_URL,
        "VANITAS_CA_CERT_PATH": str(CA_CERT),
        "SMOKE_PASSWORD": password,
        # Required by the configuration module; nothing here calls Microsoft successfully.
        **{f"{p}_{k}": unused_id for p in ("MDE", "AZURE") for k in ("TENANT_ID", "CLIENT_ID", "CLIENT_SECRET")},
    }
    subprocess.run([sys.executable, "scripts/generate_ca.py"], cwd=VANITAS, env=env, check=True)
    subprocess.run([backend_python, "-c", CREATE_ADMIN], cwd=BACKEND, env=env, check=True)

    with tempfile.TemporaryDirectory() as tmp:
        workdir = Path(tmp)
        servers: list[tuple[str, subprocess.Popen, Path]] = []
        failed = True
        try:
            for name, command, cwd in (
                ("vanitas", [sys.executable, "scripts/run_server.py"], VANITAS),
                ("backend", [backend_python, "api_server.py"], BACKEND),
            ):
                log = workdir / f"{name}.log"
                with log.open("wb") as output:
                    process = subprocess.Popen(command, cwd=cwd, env=env, stdout=output, stderr=subprocess.STDOUT)
                servers.append((name, process, log))
            wait_for(f"{VANITAS_URL}/health", servers[0][1], verify=ssl.create_default_context(cafile=str(CA_CERT)))
            wait_for(f"{API}/api/health", servers[1][1])
            walk(password, workdir)
            failed = False
        except AssertionError as error:
            print(f"FAILED  {error}", file=sys.stderr)
        finally:
            for name, process, log in servers:
                process.terminate()
                process.wait(timeout=15)
                if failed:
                    print(f"--- {name} log ---\n{log.read_text(encoding='utf-8', errors='replace')[-6000:]}", file=sys.stderr)
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
