"""Suite funcional CI para LogixPay-API v2.2.0:
Cubre sesiones válidas (200), revocación compartida (401 + X-FinLogix-AZ), fallo S3 / AccessDenied 403 -> fail-closed 503,
aislamiento bidireccional entre tenants (403), contraseña no-ASCII (401), salud de dependencias (/health 200 vs 503),
refresco restringido a operador (/api/v1/admin/refresh-secrets) y visibilidad de fallos de auditoría S3.
"""
import json
from unittest.mock import MagicMock

from botocore.exceptions import ClientError
from fastapi.testclient import TestClient
import pytest

import app as api


def _client_error(code: str, http_status: int) -> ClientError:
    return ClientError(
        {"Error": {"Code": code, "Message": code}, "ResponseMetadata": {"HTTPStatusCode": http_status}},
        "S3Op",
    )


@pytest.fixture(autouse=True)
def mock_aws(monkeypatch):
    revoked_keys = set()
    audit_objects = []
    s3_state = {"fail_head_bucket": False, "fail_head_object": None, "fail_put_audit": False, "fail_put_revoke": False}
    sm_state = {"fail": False}

    sm_values = {
        api.OPERATOR_SECRET_NAME: json.dumps({"username": "operador@finlogix.cl", "service_password": "OpSecretPassword123456"}),
        api.CLIENT_SECRET_NAME: json.dumps({"username": "cliente.araucania@finlogix.cl", "client_password": "Cli1SecretPassword12345"}),
        api.CLIENT2_SECRET_NAME: json.dumps({"username": "cliente.loslagos@finlogix.cl", "client2_password": "Cli2SecretPassword12345"}),
        api.JWT_SECRET_NAME: json.dumps({"jwt_secret": "a" * 48}),
    }

    sm_mock = MagicMock()
    def _get_secret(SecretId):
        if sm_state["fail"]:
            raise _client_error("InternalServiceError", 500)
        return {"SecretString": sm_values[SecretId]}
    sm_mock.get_secret_value.side_effect = _get_secret

    ssm_mock = MagicMock()
    ssm_mock.get_parameter.return_value = {"Parameter": {"Value": "finlogix-austral-prod"}}

    s3_mock = MagicMock()
    def _head_bucket(Bucket):
        if s3_state["fail_head_bucket"]:
            raise _client_error("AccessDenied", 403)
        return {}
    def _head_object(Bucket, Key):
        if s3_state["fail_head_object"] is not None:
            raise s3_state["fail_head_object"]
        if Key in revoked_keys:
            return {}
        raise _client_error("404", 404)
    def _put_object(Bucket, Key, Body, **kwargs):
        if Key.startswith("session-revocations/"):
            if s3_state["fail_put_revoke"]:
                raise _client_error("AccessDenied", 403)
            revoked_keys.add(Key)
        elif Key.startswith("app-audit-logs/"):
            if s3_state["fail_put_audit"]:
                raise _client_error("AccessDenied", 403)
            audit_objects.append((Key, json.loads(Body.decode("utf-8"))))
        return {}

    s3_mock.head_bucket.side_effect = _head_bucket
    s3_mock.head_object.side_effect = _head_object
    s3_mock.put_object.side_effect = _put_object

    monkeypatch.setattr(api, "_sm_client", sm_mock)
    monkeypatch.setattr(api, "_ssm_client", ssm_mock)
    monkeypatch.setattr(api, "_s3_client", s3_mock)
    monkeypatch.setattr(api, "ARTIFACTS_BUCKET", "test-artifacts-bucket")
    monkeypatch.setattr(api, "REVOCATIONS_BUCKET", "test-revocations-bucket")
    monkeypatch.setattr(api, "_SECRET_CACHE", {"loaded_at": 0.0, "expires_at": 0.0, "data": None})
    monkeypatch.setattr(api, "_S3_HEALTH_CACHE", {"checked_at": 0.0, "ok": False})
    monkeypatch.setattr(api, "_AUDIT_PERSIST_FAILURES", 0)
    monkeypatch.setattr(api, "_METADATA_CACHE", ("i-testnode", "us-east-1a"))

    return {"s3_state": s3_state, "sm_state": sm_state, "revoked": revoked_keys, "audits": audit_objects}


client = TestClient(api.app)


def _login(username: str, password: str):
    r = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    return r


def test_health_ok_and_dependency_failures(mock_aws):
    r = client.get("/health")
    assert r.status_code == 200
    assert r.headers["X-FinLogix-AZ"] == "us-east-1a"
    assert r.headers["X-Request-Id"]
    assert r.json()["revocation_store_s3"]["reachable"] is True

    # Simular caída de S3 -> /health debe devolver 503
    mock_aws["s3_state"]["fail_head_bucket"] = True
    api._S3_HEALTH_CACHE["checked_at"] = 0.0
    r_s3 = client.get("/health")
    assert r_s3.status_code == 503
    assert r_s3.json()["status"] == "degraded"

    # Simular caída de Secrets Manager sin caché -> /health devuelve 503
    mock_aws["s3_state"]["fail_head_bucket"] = False
    mock_aws["sm_state"]["fail"] = True
    api._SECRET_CACHE["data"] = None
    r_sm = client.get("/health")
    assert r_sm.status_code == 503


def test_bidirectional_tenant_isolation_and_non_ascii_password(mock_aws):
    r_na = _login("operador@finlogix.cl", "contraseñañáé_no_ascii")
    assert r_na.status_code == 401

    t1 = _login("cliente.araucania@finlogix.cl", "Cli1SecretPassword12345").json()["access_token"]
    t2 = _login("cliente.loslagos@finlogix.cl", "Cli2SecretPassword12345").json()["access_token"]
    op = _login("operador@finlogix.cl", "OpSecretPassword123456").json()["access_token"]

    assert client.get("/api/v1/liquidaciones/LIQ-2026-0841", headers={"Authorization": f"Bearer {t1}"}).status_code == 200
    assert client.get("/api/v1/liquidaciones/LIQ-2026-0842", headers={"Authorization": f"Bearer {t1}"}).status_code == 403

    assert client.get("/api/v1/liquidaciones/LIQ-2026-0842", headers={"Authorization": f"Bearer {t2}"}).status_code == 200
    assert client.get("/api/v1/liquidaciones/LIQ-2026-0841", headers={"Authorization": f"Bearer {t2}"}).status_code == 403

    r_op = client.get("/api/v1/liquidaciones", headers={"Authorization": f"Bearer {op}"})
    assert r_op.status_code == 200
    assert r_op.json()["total"] == 3


def test_revocation_200_401_and_503_fail_closed(mock_aws, monkeypatch):
    tok = _login("cliente.araucania@finlogix.cl", "Cli1SecretPassword12345").json()["access_token"]
    hdrs = {"Authorization": f"Bearer {tok}"}

    # Sesión activa -> 200
    assert client.get("/api/v1/liquidaciones", headers=hdrs).status_code == 200

    # Logout persiste en S3 -> 200
    assert client.post("/api/v1/auth/logout", headers=hdrs).status_code == 200

    # Reuso en nodo us-east-1b -> 401 con X-FinLogix-AZ=us-east-1b
    monkeypatch.setattr(api, "_METADATA_CACHE", ("i-nodeb", "us-east-1b"))
    r_rev = client.get("/api/v1/liquidaciones", headers=hdrs)
    assert r_rev.status_code == 401
    assert r_rev.headers["X-FinLogix-AZ"] == "us-east-1b"

    # Si S3 devuelve 403 AccessDenied (ej. falta s3:ListBucket) -> fail-closed 503
    mock_aws["s3_state"]["fail_head_object"] = _client_error("403", 403)
    r_503 = client.get("/api/v1/liquidaciones", headers=hdrs)
    assert r_503.status_code == 503

    # Si REVOCATIONS_BUCKET está vacío -> fail-closed 503
    mock_aws["s3_state"]["fail_head_object"] = None
    monkeypatch.setattr(api, "REVOCATIONS_BUCKET", "")
    r_empty = client.get("/api/v1/liquidaciones", headers=hdrs)
    assert r_empty.status_code == 503


def test_admin_refresh_rbac_and_audit_failure_visibility(mock_aws):
    cli_tok = _login("cliente.araucania@finlogix.cl", "Cli1SecretPassword12345").json()["access_token"]
    op_tok = _login("operador@finlogix.cl", "OpSecretPassword123456").json()["access_token"]

    assert client.post("/api/v1/admin/refresh-secrets", headers={"Authorization": f"Bearer {cli_tok}"}).status_code == 403
    assert client.post("/api/v1/admin/refresh-secrets", headers={"Authorization": f"Bearer {op_tok}"}).status_code == 200

    # Verificar que LIQUIDACIONES_LIST se persiste en S3 y que fallos de PutObject incrementan contador visible
    assert client.get("/api/v1/liquidaciones", headers={"Authorization": f"Bearer {op_tok}"}).status_code == 200
    assert any(ev["event"] == "LIQUIDACIONES_LIST" for _, ev in mock_aws["audits"])

    mock_aws["s3_state"]["fail_put_audit"] = True
    assert client.get("/api/v1/liquidaciones", headers={"Authorization": f"Bearer {op_tok}"}).status_code == 200
    assert api._AUDIT_PERSIST_FAILURES >= 1
    assert client.get("/health").json()["audit_persist_failures"] >= 1
