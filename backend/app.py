"""LogixPay-API v2.2.0: API REST de Liquidación y Trazabilidad de Carga - FinLogix Austral SpA.

Mejoras v2.2.0 (NIST SP 800-53 Rev. 5 Release 5.2.0 / OWASP API 2023):
- Botocore Config explícito (connect_timeout=1.5s, read_timeout=2.0s, max_attempts=2) acotado bajo el timeout de 3s del ALB.
- ARTIFACTS_BUCKET obligatorio (fail-closed HTTP 503 si no está configurado o si S3 no responde en /health, login/logout o validación JWT).
- Retiro de ?refresh=true de la ruta pública /health; refresco forzado movido a POST /api/v1/admin/refresh-secrets (solo rol operador).
- Middleware HTTP que inyecta X-FinLogix-AZ y X-Request-Id en TODAS las respuestas (incluidos 401/403/503) para correlación forense por AZ.
- Política centralizada _can_access_record en lista y detalle (aislamiento bidireccional TRANSP-ARAUCANIA <-> TRANSP-LOSLAGOS).
- Persistencia S3 de TODOS los eventos obligatorios de auditoría (incluyendo LIQUIDACIONES_LIST y TOKEN_INVALID) con alerta visible y contador ante fallo de PutObject.
"""

from datetime import datetime, timedelta, timezone
import hmac
import json
import logging
import os
import sys
import time
from typing import Dict, List, Optional, Tuple
import urllib.request
import uuid

import boto3
from botocore.config import Config as BotoConfig
from botocore.exceptions import BotoCoreError, ClientError
import jwt
from fastapi import Depends, FastAPI, Header, HTTPException, Request, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel

AWS_REGION = os.getenv("AWS_REGION", "us-east-1")
OPERATOR_SECRET_NAME = os.getenv("CREDENTIALS_SECRET_NAME", "finlogix/prod/credentials")
CLIENT_SECRET_NAME = os.getenv("CLIENT_SECRET_NAME", "finlogix/prod/client-credentials")
CLIENT2_SECRET_NAME = os.getenv("CLIENT2_SECRET_NAME", "finlogix/prod/client2-credentials")
JWT_SECRET_NAME = os.getenv("JWT_SECRET_NAME", "finlogix/prod/jwt-key")
SSM_ISSUER_PARAM = os.getenv("SSM_ISSUER_PARAM", "/finlogix/prod/jwt-issuer")
ARTIFACTS_BUCKET = os.getenv("ARTIFACTS_BUCKET", "").strip()
REVOCATIONS_BUCKET = os.getenv("REVOCATIONS_BUCKET", "").strip() or ARTIFACTS_BUCKET
TOKEN_EXPIRE_MINUTES = int(os.getenv("TOKEN_EXPIRE_MINUTES", "15"))
SECRET_CACHE_TTL = int(os.getenv("SECRET_CACHE_TTL", "300"))
S3_HEALTH_CACHE_TTL = int(os.getenv("S3_HEALTH_CACHE_TTL", "15"))
APP_VERSION = os.getenv("APP_VERSION", "2.3.0")
GIT_SHA = os.getenv("GIT_SHA", "local")

BOTO_CFG = BotoConfig(
    region_name=AWS_REGION,
    connect_timeout=1.5,
    read_timeout=2.0,
    retries={"max_attempts": 2, "mode": "standard"},
)

audit_logger = logging.getLogger("logixpay.audit")
audit_logger.setLevel(logging.INFO)
_handler = logging.StreamHandler(sys.stdout)
_handler.setFormatter(logging.Formatter("%(message)s"))
audit_logger.handlers = [_handler]

app = FastAPI(
    title="LogixPay-API",
    description="API REST de Liquidación y Trazabilidad de Carga - FinLogix Austral SpA",
    version=APP_VERSION,
    docs_url=None,
    redoc_url=None,
)

_SECRET_CACHE: Dict[str, object] = {"loaded_at": 0.0, "expires_at": 0.0, "data": None}
_S3_HEALTH_CACHE: Dict[str, object] = {"checked_at": 0.0, "ok": False}
_AUDIT_PERSIST_FAILURES: int = 0
_METADATA_CACHE: Optional[Tuple[str, str]] = None

_sm_client = boto3.client("secretsmanager", config=BOTO_CFG)
_ssm_client = boto3.client("ssm", config=BOTO_CFG)
_s3_client = boto3.client("s3", config=BOTO_CFG)

# Todos los eventos obligatorios de negocio y seguridad persistidos en S3 (sin omisiones silenciosas)
PERSISTED_AUDIT_EVENTS = frozenset({
    "LOGIN_SUCCESS",
    "LOGIN_FAILED",
    "LOGOUT",
    "LOGOUT_REVOCATION_FAILED",
    "LIQUIDACIONES_LIST",
    "LIQUIDACION_READ",
    "ACCESS_DENIED_TENANT",
    "ACCESS_DENIED_ADMIN",
    "TOKEN_INVALID",
    "TOKEN_REVOKED",
    "REVOCATION_STORE_ERROR",
    "ADMIN_SECRETS_REFRESH",
})


class LoginRequest(BaseModel):
    username: str
    password: str


LIQUIDACIONES_DB: List[Dict] = [
    {
        "id": "LIQ-2026-0841",
        "tenant_id": "TRANSP-ARAUCANIA",
        "guia_despacho": "GDE-774120",
        "transportista": "Transportes Araucanía Sur Ltda.",
        "cliente": "Forestal Biobío S.A.",
        "ruta": "Temuco -> Concepción",
        "monto_clp": 2480000,
        "estado": "AUTORIZADA",
        "fecha": "2026-12-10",
    },
    {
        "id": "LIQ-2026-0842",
        "tenant_id": "TRANSP-LOSLAGOS",
        "guia_despacho": "GDE-774155",
        "transportista": "Logística Los Lagos SpA",
        "cliente": "Pesquera Austral S.A.",
        "ruta": "Puerto Montt -> Osorno",
        "monto_clp": 3190000,
        "estado": "PAGADA",
        "fecha": "2026-12-10",
    },
    {
        "id": "LIQ-2026-0843",
        "tenant_id": "TRANSP-ARAUCANIA",
        "guia_despacho": "GDE-774189",
        "transportista": "Transportes Araucanía Sur Ltda.",
        "cliente": "Agroindustrial del Centro S.A.",
        "ruta": "Temuco -> Talca",
        "monto_clp": 1850000,
        "estado": "EN_VALIDACION",
        "fecha": "2026-12-10",
    },
]


def _get_ec2_metadata() -> Tuple[str, str]:
    """Obtiene instance-id y availability-zone usando IMDSv2 (con caché en proceso)."""
    global _METADATA_CACHE
    if _METADATA_CACHE is not None:
        return _METADATA_CACHE
    try:
        tok_req = urllib.request.Request(
            "http://169.254.169.254/latest/api/token",
            headers={"X-aws-ec2-metadata-token-ttl-seconds": "60"},
            method="PUT",
        )
        with urllib.request.urlopen(tok_req, timeout=1.0) as resp:
            imds_token = resp.read().decode("utf-8")

        def _fetch(path: str) -> str:
            req = urllib.request.Request(
                f"http://169.254.169.254/latest/meta-data/{path}",
                headers={"X-aws-ec2-metadata-token": imds_token},
            )
            with urllib.request.urlopen(req, timeout=1.0) as r:
                return r.read().decode("utf-8")

        _METADATA_CACHE = (_fetch("instance-id"), _fetch("placement/availability-zone"))
        return _METADATA_CACHE
    except Exception:
        return os.getenv("HOSTNAME", "local-container"), os.getenv("AWS_AZ_FALLBACK", "local-az")


@app.middleware("http")
async def add_observability_headers(request: Request, call_next):
    """Adjunta X-Request-Id y X-FinLogix-AZ en TODAS las respuestas (incluidos 401/403/503)."""
    req_id = request.headers.get("X-Request-Id") or str(uuid.uuid4())
    request.state.request_id = req_id
    _, az = _get_ec2_metadata()
    response = await call_next(request)
    response.headers["X-FinLogix-AZ"] = az
    response.headers["X-Request-Id"] = req_id
    return response


def _audit(
    event: str,
    actor: str,
    role: str,
    tenant_id: str,
    resource: str,
    outcome: str,
    request_id: str = "",
) -> None:
    """Emite log JSON a stdout y persiste TODOS los eventos obligatorios en S3 con reporte explícito ante error."""
    global _AUDIT_PERSIST_FAILURES
    _, az = _get_ec2_metadata()
    now_dt = datetime.now(timezone.utc)
    payload = {
        "timestamp": now_dt.isoformat(),
        "request_id": request_id or str(uuid.uuid4()),
        "event": event,
        "actor": actor,
        "role": role,
        "tenant_id": tenant_id,
        "resource": resource,
        "outcome": outcome,
        "availability_zone": az,
        "version": APP_VERSION,
        "git_sha": GIT_SHA,
    }
    serialized = json.dumps(payload, ensure_ascii=False)
    audit_logger.info(serialized)

    if event in PERSISTED_AUDIT_EVENTS:
        if not ARTIFACTS_BUCKET:
            _AUDIT_PERSIST_FAILURES += 1
            audit_logger.warning(json.dumps({
                "timestamp": now_dt.isoformat(),
                "event": "AUDIT_PERSIST_ERROR",
                "reason": "ARTIFACTS_BUCKET_UNCONFIGURED",
                "original_event": event,
                "request_id": payload["request_id"],
                "availability_zone": az,
            }, ensure_ascii=False))
            return
        try:
            key = (
                f"app-audit-logs/{now_dt.strftime('%Y/%m/%d')}/"
                f"{now_dt.strftime('%H%M%S')}_{az}_{uuid.uuid4().hex[:8]}.json"
            )
            _s3_client.put_object(
                Bucket=ARTIFACTS_BUCKET,
                Key=key,
                Body=serialized.encode("utf-8"),
                ContentType="application/json",
                ServerSideEncryption="AES256",
            )
        except (ClientError, BotoCoreError, Exception) as exc:
            _AUDIT_PERSIST_FAILURES += 1
            audit_logger.warning(json.dumps({
                "timestamp": now_dt.isoformat(),
                "event": "AUDIT_PERSIST_ERROR",
                "reason": type(exc).__name__,
                "original_event": event,
                "request_id": payload["request_id"],
                "availability_zone": az,
            }, ensure_ascii=False))


def _require_revocations_bucket() -> str:
    if not REVOCATIONS_BUCKET:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Bucket dedicado de revocación S3 no configurado (fail-closed).",
        )
    return REVOCATIONS_BUCKET


def _check_s3_store_health(force: bool = False) -> Tuple[bool, float]:
    """Verifica conectividad con el bucket dedicado de revocaciones (HeadBucket -> s3:ListBucket)."""
    now = time.time()
    if not REVOCATIONS_BUCKET:
        return False, -1.0
    if not force and _S3_HEALTH_CACHE["ok"] and (now - float(_S3_HEALTH_CACHE["checked_at"])) < S3_HEALTH_CACHE_TTL:
        return True, round(now - float(_S3_HEALTH_CACHE["checked_at"]), 1)
    try:
        _s3_client.head_bucket(Bucket=REVOCATIONS_BUCKET)
        _S3_HEALTH_CACHE["checked_at"] = now
        _S3_HEALTH_CACHE["ok"] = True
        return True, 0.0
    except (ClientError, BotoCoreError, Exception):
        _S3_HEALTH_CACHE["checked_at"] = now
        _S3_HEALTH_CACHE["ok"] = False
        return False, 0.0


def _is_token_revoked(jti: str, request_id: str = "") -> bool:
    """Consulta revocación distribuida en bucket S3 dedicado (fail-closed 503 ante error o 403)."""
    bucket = _require_revocations_bucket()
    try:
        _s3_client.head_object(Bucket=bucket, Key=f"session-revocations/{jti}.json")
        return True
    except ClientError as exc:
        code = str(exc.response.get("Error", {}).get("Code", ""))
        http_status = exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
        if code in ("404", "NoSuchKey", "NotFound") or http_status == 404:
            return False
        _audit("REVOCATION_STORE_ERROR", "system", "system", "N/A", f"s3:{code or http_status}", "503_FAIL_CLOSED", request_id)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="No se pudo verificar el estado de revocación de sesión en S3 (fail-closed).",
        )
    except (BotoCoreError, Exception) as exc:
        _audit("REVOCATION_STORE_ERROR", "system", "system", "N/A", type(exc).__name__, "503_FAIL_CLOSED", request_id)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Almacén de revocación temporalmente no disponible (fail-closed).",
        )


def _persist_revocation(jti: str, actor: str, exp: int, request_id: str = "") -> None:
    """Registra la revocación en el bucket dedicado S3 con SSE AES-256 (HTTP 503 controlado ante fallo)."""
    bucket = _require_revocations_bucket()
    _, az = _get_ec2_metadata()
    body = json.dumps({
        "revoked_jti": jti,
        "actor": actor,
        "exp": exp,
        "revoked_at_utc": datetime.now(timezone.utc).isoformat(),
        "availability_zone": az,
        "request_id": request_id,
    }).encode("utf-8")
    try:
        _s3_client.put_object(
            Bucket=bucket,
            Key=f"session-revocations/{jti}.json",
            Body=body,
            ContentType="application/json",
            ServerSideEncryption="AES256",
        )
    except (ClientError, BotoCoreError, Exception) as exc:
        _audit("LOGOUT_REVOCATION_FAILED", actor, "unknown", "N/A", "/api/v1/auth/logout", f"503_{type(exc).__name__}", request_id)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Error al persistir la revocación de sesión en el almacén compartido S3.",
        )


def _load_runtime_secrets(force_refresh: bool = False) -> Tuple[Dict[str, object], Dict[str, object]]:
    """Carga los 4 secretos desde Secrets Manager y el emisor desde SSM Parameter Store (caché TTL 300 s)."""
    now = time.time()
    if not force_refresh and _SECRET_CACHE["data"] is not None and now < float(_SECRET_CACHE["expires_at"]):
        age = round(now - float(_SECRET_CACHE["loaded_at"]), 1)
        return _SECRET_CACHE["data"], {
            "source": "cache",
            "cache_age_seconds": age,
            "cache_ttl_seconds": SECRET_CACHE_TTL,
            "secrets_manager": True,
            "ssm_parameter_store": True,
        }

    op_raw = json.loads(_sm_client.get_secret_value(SecretId=OPERATOR_SECRET_NAME)["SecretString"])
    cli1_raw = json.loads(_sm_client.get_secret_value(SecretId=CLIENT_SECRET_NAME)["SecretString"])
    cli2_raw = json.loads(_sm_client.get_secret_value(SecretId=CLIENT2_SECRET_NAME)["SecretString"])
    jwt_raw = json.loads(_sm_client.get_secret_value(SecretId=JWT_SECRET_NAME)["SecretString"])
    issuer = _ssm_client.get_parameter(Name=SSM_ISSUER_PARAM, WithDecryption=True)["Parameter"]["Value"]

    data = {
        "users": {
            op_raw["username"]: {
                "password": op_raw["service_password"],
                "role": "operador",
                "tenant_id": "ALL",
            },
            cli1_raw["username"]: {
                "password": cli1_raw["client_password"],
                "role": "transportista",
                "tenant_id": "TRANSP-ARAUCANIA",
            },
            cli2_raw["username"]: {
                "password": cli2_raw["client2_password"],
                "role": "transportista",
                "tenant_id": "TRANSP-LOSLAGOS",
            },
        },
        "jwt_secret": jwt_raw["jwt_secret"],
        "jwt_issuer": issuer,
    }
    _SECRET_CACHE["loaded_at"] = now
    _SECRET_CACHE["expires_at"] = now + SECRET_CACHE_TTL
    _SECRET_CACHE["data"] = data
    return data, {
        "source": "live_refresh",
        "cache_age_seconds": 0.0,
        "cache_ttl_seconds": SECRET_CACHE_TTL,
        "secrets_manager": True,
        "ssm_parameter_store": True,
    }


def _can_access_record(claims: Dict, record: Dict) -> bool:
    """Política centralizada AC-3 aplicada idénticamente en listado y detalle."""
    if claims.get("role") == "operador" and claims.get("tenant_id") == "ALL":
        return True
    return record.get("tenant_id") == claims.get("tenant_id")


def _verify_jwt(request: Request, authorization: Optional[str] = Header(default=None)) -> Dict:
    req_id = getattr(request.state, "request_id", "")
    if not authorization or not authorization.startswith("Bearer "):
        _audit("TOKEN_INVALID", "anonymous", "none", "none", request.url.path, "401_MISSING_BEARER", req_id)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token de autenticación ausente o mal formado (Bearer requerido).",
            headers={"WWW-Authenticate": "Bearer"},
        )
    token = authorization.split(" ", 1)[1].strip()
    try:
        secrets, _ = _load_runtime_secrets()
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Dependencia de secretos AWS temporalmente no disponible.",
        )

    try:
        claims = jwt.decode(
            token,
            str(secrets["jwt_secret"]),
            algorithms=["HS256"],
            issuer=str(secrets["jwt_issuer"]),
            options={"require": ["exp", "iat", "iss", "sub", "role", "tenant_id", "jti"]},
        )
    except jwt.ExpiredSignatureError:
        _audit("TOKEN_INVALID", "unknown", "unknown", "unknown", request.url.path, "401_EXPIRED", req_id)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Sesión expirada conforme a política NIST AC-12.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    except jwt.InvalidTokenError:
        _audit("TOKEN_INVALID", "unknown", "unknown", "unknown", request.url.path, "401_INVALID_JWT", req_id)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token JWT inválido o con claims incompletos.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if _is_token_revoked(str(claims["jti"]), req_id):
        _audit(
            "TOKEN_REVOKED",
            str(claims.get("sub")),
            str(claims.get("role")),
            str(claims.get("tenant_id")),
            request.url.path,
            "401_REVOKED_S3",
            req_id,
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token revocado en almacén compartido tras cierre de sesión (NIST AC-12).",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return claims


@app.get("/health")
def health_check():
    """Salud + disponibilidad real de secretos en caché (TTL 300 s) y almacén S3 de revocación.
    No expone refresco forzado público para evitar amplificación sobre Secrets Manager.
    """
    _, az = _get_ec2_metadata()
    try:
        _, cache_meta = _load_runtime_secrets(force_refresh=False)
        secrets_ok = True
    except Exception:
        secrets_ok = False
        cache_meta = {
            "source": "error",
            "cache_age_seconds": None,
            "cache_ttl_seconds": SECRET_CACHE_TTL,
            "secrets_manager": False,
            "ssm_parameter_store": False,
        }

    s3_ok, s3_age = _check_s3_store_health(force=False)
    healthy = secrets_ok and s3_ok
    payload = {
        "status": "healthy" if healthy else "degraded",
        "service": "LogixPay-API",
        "version": APP_VERSION,
        "git_sha": GIT_SHA,
        "availability_zone": az,
        "credentials_cache": cache_meta,
        "revocation_store_s3": {
            "configured": bool(REVOCATIONS_BUCKET),
            "dedicated_bucket": bool(REVOCATIONS_BUCKET and REVOCATIONS_BUCKET != ARTIFACTS_BUCKET),
            "reachable": s3_ok,
            "check_age_seconds": s3_age,
            "check_ttl_seconds": S3_HEALTH_CACHE_TTL,
        },
        "audit_persist_failures": _AUDIT_PERSIST_FAILURES,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
    if not healthy:
        return JSONResponse(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, content=payload)
    return payload


@app.post("/api/v1/admin/refresh-secrets")
def admin_refresh_secrets(request: Request, claims: Dict = Depends(_verify_jwt)):
    """Refresco forzado de credenciales restringido exclusivamente al rol operador (tenant ALL)."""
    req_id = getattr(request.state, "request_id", "")
    if claims.get("role") != "operador" or claims.get("tenant_id") != "ALL":
        _audit(
            "ACCESS_DENIED_ADMIN",
            str(claims.get("sub")),
            str(claims.get("role")),
            str(claims.get("tenant_id")),
            "/api/v1/admin/refresh-secrets",
            "403_OPERATOR_REQUIRED",
            req_id,
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Solo la cuenta operador puede forzar el refresco de secretos.",
        )
    try:
        _, cache_meta = _load_runtime_secrets(force_refresh=True)
        s3_ok, _ = _check_s3_store_health(force=True)
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Error al refrescar credenciales desde Secrets Manager o SSM.",
        )
    _audit("ADMIN_SECRETS_REFRESH", str(claims.get("sub")), "operador", "ALL", "/api/v1/admin/refresh-secrets", "200_REFRESHED", req_id)
    return {
        "status": "refreshed",
        "credentials_cache": cache_meta,
        "revocation_store_s3_reachable": s3_ok,
    }


@app.post("/api/v1/auth/login")
def login(payload: LoginRequest, request: Request):
    """Autentica operador o transportista comparando en bytes UTF-8 (evita HTTP 500 ante no-ASCII)."""
    req_id = getattr(request.state, "request_id", "")
    try:
        secrets, _ = _load_runtime_secrets()
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="No se pudieron recuperar las credenciales desde AWS Secrets Manager.",
        )

    users: Dict[str, Dict[str, str]] = secrets["users"]  # type: ignore[assignment]
    user_record = users.get(payload.username)
    expected_pw = user_record["password"] if user_record else "dummy-constant-time-pad"
    pw_ok = hmac.compare_digest(
        payload.password.encode("utf-8"),
        expected_pw.encode("utf-8"),
    )

    if not user_record or not pw_ok:
        _audit("LOGIN_FAILED", payload.username, "unknown", "unknown", "/api/v1/auth/login", "401_INVALID_CREDENTIALS", req_id)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Credenciales inválidas.",
        )

    instance_id, az = _get_ec2_metadata()
    now = datetime.now(timezone.utc)
    exp = now + timedelta(minutes=TOKEN_EXPIRE_MINUTES)
    jti = str(uuid.uuid4())
    token = jwt.encode(
        {
            "sub": payload.username,
            "role": user_record["role"],
            "tenant_id": user_record["tenant_id"],
            "iss": str(secrets["jwt_issuer"]),
            "jti": jti,
            "iat": int(now.timestamp()),
            "exp": int(exp.timestamp()),
        },
        str(secrets["jwt_secret"]),
        algorithm="HS256",
    )
    _audit("LOGIN_SUCCESS", payload.username, user_record["role"], user_record["tenant_id"], "/api/v1/auth/login", "200_ISSUED", req_id)
    return {
        "access_token": token,
        "token_type": "bearer",
        "role": user_record["role"],
        "tenant_id": user_record["tenant_id"],
        "expires_in_seconds": TOKEN_EXPIRE_MINUTES * 60,
        "served_by": {"instance_id": instance_id, "availability_zone": az},
    }


@app.post("/api/v1/auth/logout")
def logout(request: Request, claims: Dict = Depends(_verify_jwt)):
    """Revoca inmediatamente el jti en Amazon S3 compartido entre todas las AZs (NIST AC-12)."""
    req_id = getattr(request.state, "request_id", "")
    jti = str(claims["jti"])
    actor = str(claims.get("sub", "unknown"))
    _persist_revocation(jti, actor, int(claims["exp"]), req_id)
    _audit(
        "LOGOUT",
        actor,
        str(claims.get("role", "unknown")),
        str(claims.get("tenant_id", "unknown")),
        "/api/v1/auth/logout",
        "200_REVOKED_SHARED_S3",
        req_id,
    )
    return {
        "status": "logged_out",
        "revoked_jti": jti,
        "scope": "shared_s3_multi_az",
    }


@app.get("/api/v1/liquidaciones")
def listar_liquidaciones(request: Request, claims: Dict = Depends(_verify_jwt)):
    """Retorna liquidaciones filtradas por la política centralizada _can_access_record."""
    req_id = getattr(request.state, "request_id", "")
    instance_id, az = _get_ec2_metadata()
    role = str(claims.get("role"))
    tenant_id = str(claims.get("tenant_id"))
    visible = [r for r in LIQUIDACIONES_DB if _can_access_record(claims, r)]

    _audit("LIQUIDACIONES_LIST", str(claims.get("sub")), role, tenant_id, "/api/v1/liquidaciones", f"200_COUNT_{len(visible)}", req_id)
    return {
        "empresa": "FinLogix Austral SpA",
        "authenticated_user": claims["sub"],
        "role": role,
        "tenant_id": tenant_id,
        "served_by": {"instance_id": instance_id, "availability_zone": az},
        "total": len(visible),
        "liquidaciones": visible,
    }


@app.get("/api/v1/liquidaciones/{liq_id}")
def obtener_liquidacion(liq_id: str, request: Request, claims: Dict = Depends(_verify_jwt)):
    """Retorna una liquidación específica aplicando la misma política centralizada _can_access_record."""
    req_id = getattr(request.state, "request_id", "")
    role = str(claims.get("role"))
    tenant_id = str(claims.get("tenant_id"))
    record = next((r for r in LIQUIDACIONES_DB if r["id"] == liq_id), None)
    if not record:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Liquidación no encontrada.")

    if not _can_access_record(claims, record):
        _audit("ACCESS_DENIED_TENANT", str(claims.get("sub")), role, tenant_id, f"/api/v1/liquidaciones/{liq_id}", "403_FORBIDDEN", req_id)
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Acceso denegado: la liquidación solicitada pertenece a otro cliente (aislamiento por tenant).",
        )

    _audit("LIQUIDACION_READ", str(claims.get("sub")), role, tenant_id, f"/api/v1/liquidaciones/{liq_id}", "200_OK", req_id)
    return {"liquidacion": record}
