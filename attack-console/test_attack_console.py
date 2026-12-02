"""Focused tests for the standalone Security-Lab Attack Console."""

import importlib.util
from pathlib import Path
import sys

from fastapi.testclient import TestClient
import httpx

CONSOLE_DIR = Path(__file__).resolve().parent
if str(CONSOLE_DIR) not in sys.path:
    sys.path.insert(0, str(CONSOLE_DIR))

_spec = importlib.util.spec_from_file_location("attack_console_app", CONSOLE_DIR / "app.py")
console_mod = importlib.util.module_from_spec(_spec)
assert _spec and _spec.loader
_spec.loader.exec_module(console_mod)


def test_attack_console_no_secrets_and_target_not_ready_when_unavailable(monkeypatch):
    monkeypatch.setenv("NEXUSGUARD_API_KEY", "ng_live_secret_must_never_leak")
    monkeypatch.setenv("TARGET_PORTAL_URL", "http://127.0.0.1:49999")
    monkeypatch.setenv("TARGET_SITE_DOMAIN", "127.0.0.1")

    class _DownClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def get(self, *args, **kwargs):
            raise httpx.ConnectError("refused")

        async def post(self, *args, **kwargs):
            raise httpx.ConnectError("refused")

    monkeypatch.setattr(console_mod.httpx, "AsyncClient", _DownClient)

    with TestClient(console_mod.app) as client:
        html = client.get("/").text
        assert "LAB-ONLY SECURITY CONSOLE" in html
        assert "ng_live_secret_must_never_leak" not in html
        assert "Arbitrary SQL" not in html

        status = client.get("/api/console/target-status").json()
        assert status["target_ready"] is False
        assert status["supported_scenarios"] == []
        assert "ng_live_secret_must_never_leak" not in str(status)

        # Running a scenario while target is down fails honestly with 503 (never fabricates telemetry)
        run_res = client.post("/api/console/scenarios/critical_decoy_salary_access/run")
        assert run_res.status_code == 503

        # Arbitrary non-allowlisted scenario rejected with 400
        bad_res = client.post("/api/console/scenarios/rm_rf_shell/run")
        assert bad_res.status_code == 400


def test_attack_console_runs_allowlisted_scenarios_and_surfaces_containment(monkeypatch):
    monkeypatch.setenv("NEXUSGUARD_API_KEY", "ng_live_secret_console_test")
    monkeypatch.setenv("TARGET_PORTAL_URL", "http://127.0.0.1:4000")
    monkeypatch.setenv("TARGET_SITE_DOMAIN", "127.0.0.1")
    console_mod.console_state.active_device_session_id = None

    class _FakeResp:
        def __init__(self, status_code: int, payload: dict):
            self.status_code = status_code
            self._payload = payload
            self.content = b"{}"

        def json(self):
            return self._payload

    class _MockTargetClient:
        call_count = 0

        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def get(self, url, headers=None):
            assert headers and "X-NexusGuard-Test-Signature" in headers
            return _FakeResp(
                200,
                {
                    "ready": True,
                    "decoy_engine_ready": True,
                    "scenarios": [
                        {"id": "low_discovery_probe", "severity": "LOW"},
                        {"id": "high_repeated_schema_access", "severity": "HIGH"},
                        {"id": "critical_decoy_salary_access", "severity": "CRITICAL"},
                        {"id": "critical_schema_enumeration", "severity": "CRITICAL"},
                    ],
                },
            )

        async def post(self, url, headers=None, json=None):
            if url.endswith("/lab-session"):
                return _FakeResp(
                    200,
                    {"device_session_id": "labdev_test123", "source_ip": "198.51.100.77"},
                )
            _MockTargetClient.call_count += 1
            if _MockTargetClient.call_count == 1:
                return _FakeResp(
                    200,
                    {
                        "status": "executed",
                        "is_decoy": True,
                        "records": [{"employee_code": "DECOY-9001"}],
                        "nexusguard_delivery": {"accepted": True},
                    },
                )
            return _FakeResp(403, {"detail": "Session labdev_test123 has been revoked"})

    monkeypatch.setattr(console_mod.httpx, "AsyncClient", _MockTargetClient)

    with TestClient(console_mod.app) as client:
        st = client.get("/attack-console/api/console/target-status").json()
        assert st["target_ready"] is True
        assert "critical_decoy_salary_access" in st["supported_scenarios"]
        assert "LAB-ONLY SECURITY CONSOLE" in client.get("/attack-console/").text

        r1 = client.post("/api/console/scenarios/critical_decoy_salary_access/run")
        assert r1.status_code == 200
        assert r1.json()["blocked"] is False
        assert r1.json()["device_session_id"] == "labdev_test123"

        r2 = client.post("/api/console/scenarios/low_discovery_probe/run")
        assert r2.status_code == 200
        assert r2.json()["blocked"] is True
