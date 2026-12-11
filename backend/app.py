"""LogixPay-API v2.1: API REST de Liquidación y Trazabilidad de Carga - FinLogix Austral SpA.

Mejoras de seguridad y confiabilidad v2.1 (NIST SP 800-53 Rev. 5 Release 5.2.0 / OWASP API 2023):
- AC-3: Política centralizada _can_access_record aplicada en lista y detalle; aislamiento bidireccional
  entre dos clientes transportistas (TRANSP-ARAUCANIA y TRANSP-LOSLAGOS) y cuenta operador global.
- AC-12: Revocación distribuida compartida entre nodos vía Amazon S3 (consistencia fuerte read-after-write,
  SSE AES-256) + verificación estricta de claims JWT (exp, iat, iss, sub, role, tenant_id, jti).
- IA-2 / IA-8 / IA-5: Comparación de contraseñas en bytes UTF-8 con hmac.compare_digest (evita HTTP 500
  ante caracteres no-ASCII), secretos en AWS Secrets Manager y caché con TTL explícito (300 s).
- AU-2 / AU-9 / AU-12: Logs JSON estructurados emitidos a stdout y persistidos en S3 (app-audit-logs/)
  para sobrevivir reemplazos de contenedores o pérdida de instancia (sin contraseñas ni tokens).
- Disponibilidad: /health expone cache_age_seconds y devuelve HTTP 503 cuando falla carga/refresco.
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
from botocore.exceptions import ClientError
import jwt
from fastapi import Depends, FastAPI, Header, HTTPException, Query, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel

AWS_REGION = os.getenv("AWS_REGION", "us-east-1")
OPERATOR_SECRET_NAME = os.getenv("CREDENTIALS_SECRET_NAME", "finlogix/prod/credentials")
CLIENT_SECRET_NAME = os.getenv("CLIENT_SECRET_NAME", "finlogix/prod/client-credentials")
CLIENT2_SECRET_NAME = os.getenv("CLIENT2_SECRET_NAME", "finlogix/prod/client2-credentials")
JWT_SECRET_NAME = os.getenv("JWT_SECRET_NAME", "finlogix/prod/jwt-key")
SSM_ISSUER_PARAM = os.getenv("SSM_ISSUER_PARAM", "/finlogix/prod/jwt-issuer")
ARTIFACTS_BUCKET = os.getenv("ARTIFACTS_BUCKET", "")
TOKEN_EXPIRE_MINUTES = int(os.getenv("TOKEN_EXPIRE_MINUTES", "15"))
SECRET_CACHE_TTL = int(os.getenv("SECRET_CACHE_TTL", "300"))
APP_VERSION = os.getenv("APP_VERSION", "2.1.0")
GIT_SHA = os.getenv("GIT_SHA", "local")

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
_s3_client = boto3.client("s3", region_name=AWS_REGION)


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


def _get_imds_metadata() -> Dict[str, str]:
    """Obtiene AZ e Instance ID mediante IMDSv2 (HttpTokens=required)."""
    try:
        token_req = urllib.request.Request(
            "http://169.254.169.254/latest/api/token",
            method="PUT",
            headers={"X-aws-ec2-metadata-token-ttl-seconds": "60"},
        )
        with urllib.request.urlopen(token_req, timeout=1.5) as resp:
            token = resp.read().decode("utf-8")

        headers = {"X-aws-ec2-metadata-token": token}
        az_req = urllib.request.Request(
            "http://169.254.169.254/latest/meta-data/placement/availability-zone",
            headers=headers,
        )
        id_req = urllib.request.Request(
            "http://169.254.169.254/latest/meta-data/instance-id",
            headers=headers,
        )
        with urllib.request.urlopen(az_req, timeout=1.5) as r_az:
            az = r_az.read().decode("utf-8")
        with urllib.request.urlopen(id_req, timeout=1.5) as r_id:
            inst_id = r_id.read().decode("utf-8")
        return {"availability_zone": az, "instance_id": inst_id}
    except Exception:
        return {
            "availability_zone": os.getenv("FALLBACK_AZ", "local"),
            "instance_id": os.getenv("HOSTNAME", "local-node"),
        }


def _emit_audit(event: str, actor: str, role: str, tenant_id: str, resource: str, outcome: str) -> None:
    meta = _get_imds_metadata()
    now = datetime.now(timezone.utc)
    record = {
        "timestamp": now.isoformat(),
        "event": event,
        "actor": actor,
        "role": role,
        "tenant_id": tenant_id,
        "resource": resource,
        "outcome": outcome,
        "availability_zone": meta["availability_zone"],
        "version": APP_VERSION,
        "git_sha": GIT_SHA[:7],
    }
    payload = json.dumps(record, ensure_ascii=False)
    audit_logger.info(payload)

    # Persistencia en S3 cifrado para sobrevivir reemplazo de contenedores o pérdida de instancia
    if ARTIFACTS_BUCKET and event in (
        "AUTH_LOGIN",
        "AUTH_LOGOUT",
        "LIQUIDACION_READ",
        "TOKEN_EXPIRED",
        "TOKEN_REVOKED",
        "AUTHZ_DENIED",
    ):
        try:
            key = f"app-audit-logs/{now.strftime('%Y/%m/%d')}/{now.strftime('%H%M%S')}_{meta['availability_zone']}_{uuid.uuid4().hex[:8]}.json"
            _s3_client.put_object(
                Bucket=ARTIFACTS_BUCKET,
                Key=key,
                Body=payload.encode("utf-8"),
                ContentType="application/json",
                ServerSideEncryption="AES256",
            )
        except Exception:
            pass


def _is_jti_revoked(jti: str) -> bool:
    """Verifica revocación distribuida en Amazon S3 (consistencia fuerte entre todos los nodos)."""
    if not ARTIFACTS_BUCKET:
        return False
    try:
        _s3_client.head_object(Bucket=ARTIFACTS_BUCKET, Key=f"session-revocations/{jti}.json")
        return True
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "")
        if code in ("404", "NoSuchKey", "NotFound"):
            return False
        raise


def _revoke_jti(jti: str, actor: str, exp_ts: int) -> None:
    """Registra revocación distribuida en Amazon S3 (SSE AES-256) visible inmediatamente en todas las AZs."""
    if not ARTIFACTS_BUCKET:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Almacén compartido de revocación de sesiones no configurado.",
        )
    body = json.dumps({
        "revoked_jti": jti,
        "actor": actor,
        "revoked_at_utc": datetime.now(timezone.utc).isoformat(),
        "exp": exp_ts,
    }).encode("utf-8")
    _s3_client.put_object(
        Bucket=ARTIFACTS_BUCKET,
        Key=f"session-revocations/{jti}.json",
        Body=body,
        ContentType="application/json",
        ServerSideEncryption="AES256",
    )


def _load_runtime_secrets(force_refresh: bool = False) -> Tuple[Dict, Dict[str, object]]:
    """Carga secretos desde Secrets Manager y SSM con TTL explícito; reporta antigüedad de caché."""
    now_ts = time.time()
    if not force_refresh and _SECRET_CACHE["data"] is not None and now_ts < float(_SECRET_CACHE["expires_at"]):
        age = round(now_ts - float(_SECRET_CACHE["loaded_at"]), 1)
        return _SECRET_CACHE["data"], {
            "source": "cache",
            "cache_age_seconds": age,
            "cache_ttl_seconds": SECRET_CACHE_TTL,
            "secrets_manager": True,
            "ssm_parameter_store": True,
        }

    sm_client = boto3.client("secretsmanager", region_name=AWS_REGION)
    op_payload = json.loads(sm_client.get_secret_value(SecretId=OPERATOR_SECRET_NAME)["SecretString"])
    cli1_payload = json.loads(sm_client.get_secret_value(SecretId=CLIENT_SECRET_NAME)["SecretString"])
    cli2_payload = json.loads(sm_client.get_secret_value(SecretId=CLIENT2_SECRET_NAME)["SecretString"])
    jwt_payload = json.loads(sm_client.get_secret_value(SecretId=JWT_SECRET_NAME)["SecretString"])

    ssm_client = boto3.client("ssm", region_name=AWS_REGION)
    issuer = ssm_client.get_parameter(Name=SSM_ISSUER_PARAM, WithDecryption=True)["Parameter"]["Value"]

    accounts = {
        op_payload.get("username", "operador@finlogix.cl"): {
            "password": op_payload["service_password"],
            "role": "operador",
            "tenant_id": "ALL",
        },
        cli1_payload.get("username", "cliente.araucania@finlogix.cl"): {
            "password": cli1_payload["client_password"],
            "role": "transportista",
            "tenant_id": "TRANSP-ARAUCANIA",
        },
        cli2_payload.get("username", "cliente.loslagos@finlogix.cl"): {
            "password": cli2_payload["client2_password"],
            "role": "transportista",
            "tenant_id": "TRANSP-LOSLAGOS",
        },
    }

    data = {"jwt_secret": jwt_payload["jwt_secret"], "issuer": issuer, "accounts": accounts}
    _SECRET_CACHE["data"] = data
    _SECRET_CACHE["loaded_at"] = now_ts
    _SECRET_CACHE["expires_at"] = now_ts + SECRET_CACHE_TTL
    return data, {
        "source": "live_refresh",
        "cache_age_seconds": 0.0,
        "cache_ttl_seconds": SECRET_CACHE_TTL,
        "secrets_manager": True,
        "ssm_parameter_store": True,
    }


def _can_access_record(claims: Dict, record: Dict) -> bool:
    """Política centralizada de autorización aplicada uniformemente en lista y consulta por ID."""
    role = claims.get("role")
    tenant_id = claims.get("tenant_id")
    if role == "operador" and tenant_id == "ALL":
        return True
    if role == "transportista" and tenant_id == record.get("tenant_id"):
        return True
    return False


def _verify_token(authorization: str = Header(default="")) -> Dict:
    if not authorization.startswith("Bearer "):
        _emit_audit("AUTHZ_DENIED", "anonymous", "none", "none", "protected_endpoint", "401_MISSING_TOKEN")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token de autenticación ausente o mal formado (Bearer requerido).",
        )
    token = authorization.split(" ", 1)[1].strip()
    try:
        secrets, _ = _load_runtime_secrets()
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Dependencia de secretos no disponible temporalmente.",
        )

    try:
        claims = jwt.decode(
            token,
            secrets["jwt_secret"],
            algorithms=["HS256"],
            issuer=secrets["issuer"],
            options={"require": ["exp", "iat", "iss", "sub", "role", "tenant_id", "jti"]},
        )
    except jwt.ExpiredSignatureError:
        _emit_audit("TOKEN_EXPIRED", "unknown", "none", "none", "protected_endpoint", "401_EXPIRED")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Sesión expirada conforme a política NIST AC-12.",
        )
    except jwt.InvalidTokenError:
        _emit_audit("TOKEN_INVALID", "unknown", "none", "none", "protected_endpoint", "401_INVALID")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token JWT inválido o con claims incompletos.",
        )

    try:
        if _is_jti_revoked(claims["jti"]):
            _emit_audit("TOKEN_REVOKED", claims["sub"], claims["role"], claims["tenant_id"], "protected_endpoint", "401_REVOKED")
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Token revocado en almacén compartido tras cierre de sesión (NIST AC-12).",
            )
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="No se pudo verificar el estado de revocación de la sesión.",
        )
    return claims


@app.get("/health")
@app.get("/api/health")
def health_check(refresh: bool = Query(default=False)):
    """Comprobación de disponibilidad: retorna 200 con secretos utilizables (TTL 300 s) o 503 al fallar carga/refresco."""
    meta = _get_imds_metadata()
    try:
        _, dep_info = _load_runtime_secrets(force_refresh=refresh)
        return {
            "status": "healthy",
            "service": "LogixPay-API",
            "version": APP_VERSION,
            "git_sha": GIT_SHA[:7],
            "availability_zone": meta["availability_zone"],
            "credentials_cache": dep_info,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
    except Exception as exc:
        _emit_audit("HEALTH_DEGRADED", "system", "system", "system", "/health", f"503_{type(exc).__name__}")
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content={
                "status": "degraded",
                "service": "LogixPay-API",
                "version": APP_VERSION,
                "availability_zone": meta["availability_zone"],
                "detail": "Fallo al cargar o refrescar dependencias críticas (Secrets Manager / SSM).",
                "timestamp": datetime.now(timezone.utc).isoformat(),
            },
        )


@app.post("/api/v1/auth/login")
def auth_login(req: LoginRequest):
    try:
        secrets, _ = _load_runtime_secrets()
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Servicio de credenciales no disponible.",
        )

    acct: Optional[Dict] = secrets["accounts"].get(req.username)
    # Comparación constante en bytes UTF-8 para admitir cualquier carácter sin HTTP 500
    expected_bytes = (acct["password"] if acct else "dummy-constant-time-placeholder").encode("utf-8")
    provided_bytes = req.password.encode("utf-8")
    password_ok = hmac.compare_digest(provided_bytes, expected_bytes)

    if acct is None or not password_ok:
        _emit_audit("AUTH_LOGIN", req.username, "unknown", "none", "/api/v1/auth/login", "401_INVALID_CREDENTIALS")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Credenciales inválidas.",
        )

    now = datetime.now(timezone.utc)
    exp = now + timedelta(minutes=TOKEN_EXPIRE_MINUTES)
    jti = str(uuid.uuid4())
    token = jwt.encode(
        {
            "sub": req.username,
            "role": acct["role"],
            "tenant_id": acct["tenant_id"],
            "iss": secrets["issuer"],
            "jti": jti,
            "iat": int(now.timestamp()),
            "exp": int(exp.timestamp()),
        },
        secrets["jwt_secret"],
        algorithm="HS256",
    )
    meta = _get_imds_metadata()
    _emit_audit("AUTH_LOGIN", req.username, acct["role"], acct["tenant_id"], "/api/v1/auth/login", "200_OK")
    return {
        "access_token": token,
        "token_type": "Bearer",
        "role": acct["role"],
        "tenant_id": acct["tenant_id"],
        "expires_in_seconds": TOKEN_EXPIRE_MINUTES * 60,
        "version": APP_VERSION,
        "git_sha": GIT_SHA[:7],
        "served_by": meta,
    }


@app.post("/api/v1/auth/logout")
def auth_logout(claims: Dict = Depends(_verify_token)):
    _revoke_jti(claims["jti"], claims["sub"], int(claims["exp"]))
    _emit_audit("AUTH_LOGOUT", claims["sub"], claims["role"], claims["tenant_id"], "/api/v1/auth/logout", "200_REVOKED_SHARED")
    return {"status": "logged_out", "revoked_jti": claims["jti"], "scope": "shared_s3_multi_az"}


@app.get("/api/v1/liquidaciones")
def list_liquidaciones(claims: Dict = Depends(_verify_token)):
    role = claims["role"]
    tenant_id = claims["tenant_id"]
    if role not in ("operador", "transportista"):
        _emit_audit("LIQUIDACIONES_LIST", claims["sub"], role, tenant_id, "/api/v1/liquidaciones", "403_FORBIDDEN")
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Rol sin permisos para listar liquidaciones.")

    visible = [item for item in LIQUIDACIONES_DB if _can_access_record(claims, item)]
    meta = _get_imds_metadata()
    _emit_audit("LIQUIDACIONES_LIST", claims["sub"], role, tenant_id, "/api/v1/liquidaciones", f"200_COUNT_{len(visible)}")
    return {
        "authenticated_user": claims["sub"],
        "role": role,
        "tenant_id": tenant_id,
        "version": APP_VERSION,
        "git_sha": GIT_SHA[:7],
        "served_by": meta,
        "total": len(visible),
        "liquidaciones": visible,
    }


@app.get("/api/v1/liquidaciones/{liq_id}")
def get_liquidacion_by_id(liq_id: str, claims: Dict = Depends(_verify_token)):
    record = next((item for item in LIQUIDACIONES_DB if item["id"] == liq_id), None)
    if record is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Liquidación no encontrada.")

    if not _can_access_record(claims, record):
        _emit_audit("LIQUIDACION_READ", claims["sub"], claims["role"], claims["tenant_id"], f"/api/v1/liquidaciones/{liq_id}", "403_TENANT_ISOLATION")
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Acceso denegado: la liquidación solicitada pertenece a otro cliente (aislamiento por tenant).",
        )

    meta = _get_imds_metadata()
    _emit_audit("LIQUIDACION_READ", claims["sub"], claims["role"], claims["tenant_id"], f"/api/v1/liquidaciones/{liq_id}", "200_OK")
    return {
        "authenticated_user": claims["sub"],
        "role": claims["role"],
        "tenant_id": claims["tenant_id"],
        "served_by": meta,
        "liquidacion": record,
    }
