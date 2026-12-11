"""LogixPay-API v2.0: API REST de Liquidación y Trazabilidad de Carga - FinLogix Austral SpA.

Controles técnicos implementados en capa de aplicación (NIST SP 800-53 Rev. 5 / OWASP API 2023):
- IA-2 / IA-5: Autenticación JWT (HS256) con secretos cargados desde AWS Secrets Manager y
  parámetro cifrado en AWS SSM Parameter Store (SecureString), con caché con TTL configurable.
- AC-3 / AC-6: Autorización real por rol (operador, transportista, auditor) y aislamiento
  estricto por cliente (tenant_id), previniendo OWASP API1 (BOLA) y API5 (BFLA).
- AC-12: Verificación obligatoria de claims (exp, iat, iss, sub, role, tenant_id, jti),
  expiración estricta (900 s) y revocación de sesión en POST /api/v1/auth/logout.
- AU-2 / AU-3: Registro estructurado JSON de eventos de aplicación (sin credenciales ni tokens).
- Disponibilidad: GET /health retorna HTTP 503 si falla Secrets Manager o SSM (fail-closed).
"""

from datetime import datetime, timedelta, timezone
import hmac
import json
import logging
import os
import sys
import time
from typing import Dict, List, Optional, Set, Tuple
import urllib.request
import uuid

import boto3
import jwt
from fastapi import Depends, FastAPI, Header, HTTPException, Response, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel

AWS_REGION = os.getenv("AWS_REGION", "us-east-1")
OPERATOR_SECRET_NAME = os.getenv("CREDENTIALS_SECRET_NAME", "finlogix/prod/credentials")
CLIENT_SECRET_NAME = os.getenv("CLIENT_SECRET_NAME", "finlogix/prod/client-credentials")
JWT_SECRET_NAME = os.getenv("JWT_SECRET_NAME", "finlogix/prod/jwt-key")
SSM_ISSUER_PARAM = os.getenv("SSM_ISSUER_PARAM", "/finlogix/prod/jwt-issuer")
TOKEN_EXPIRE_MINUTES = int(os.getenv("TOKEN_EXPIRE_MINUTES", "15"))
SECRET_CACHE_TTL = int(os.getenv("SECRET_CACHE_TTL", "300"))
APP_VERSION = os.getenv("APP_VERSION", "2.0.0")
GIT_SHA = os.getenv("GIT_SHA", "local")

# Logger estructurado JSON a stdout (sin credenciales ni tokens)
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

# Caché en memoria con TTL para permitir refresco tras rotación de secretos
_SECRET_CACHE: Dict[str, object] = {"expires_at": 0.0, "data": None}
# Lista de revocación de tokens (jti) en memoria del nodo (alcance prototipo)
_REVOKED_JTIS: Set[str] = set()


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
    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event": event,
        "actor": actor,
        "role": role,
        "tenant_id": tenant_id,
        "resource": resource,
        "outcome": outcome,
        "availability_zone": meta["availability_zone"],
        "version": APP_VERSION,
    }
    audit_logger.info(json.dumps(record, ensure_ascii=False))


def _load_runtime_secrets(force_refresh: bool = False) -> Tuple[Dict, Dict[str, bool]]:
    """Carga secretos cifrados desde Secrets Manager y SSM con TTL; no oculta fallos."""
    now_ts = time.time()
    if not force_refresh and _SECRET_CACHE["data"] is not None and now_ts < float(_SECRET_CACHE["expires_at"]):
        return _SECRET_CACHE["data"], {"secrets_manager": True, "ssm_parameter_store": True}

    deps = {"secrets_manager": False, "ssm_parameter_store": False}
    sm_client = boto3.client("secretsmanager", region_name=AWS_REGION)
    op_payload = json.loads(
        sm_client.get_secret_value(SecretId=OPERATOR_SECRET_NAME)["SecretString"]
    )
    cli_payload = json.loads(
        sm_client.get_secret_value(SecretId=CLIENT_SECRET_NAME)["SecretString"]
    )
    jwt_payload = json.loads(
        sm_client.get_secret_value(SecretId=JWT_SECRET_NAME)["SecretString"]
    )
    deps["secrets_manager"] = True

    ssm_client = boto3.client("ssm", region_name=AWS_REGION)
    param = ssm_client.get_parameter(Name=SSM_ISSUER_PARAM, WithDecryption=True)
    issuer = param["Parameter"]["Value"]
    deps["ssm_parameter_store"] = True

    accounts = {
        op_payload.get("username", "operador@finlogix.cl"): {
            "password": op_payload["service_password"],
            "role": "operador",
            "tenant_id": "ALL",
        },
        cli_payload.get("username", "cliente.araucania@finlogix.cl"): {
            "password": cli_payload["client_password"],
            "role": "transportista",
            "tenant_id": "TRANSP-ARAUCANIA",
        },
    }

    data = {
        "jwt_secret": jwt_payload["jwt_secret"],
        "issuer": issuer,
        "accounts": accounts,
    }
    _SECRET_CACHE["data"] = data
    _SECRET_CACHE["expires_at"] = now_ts + SECRET_CACHE_TTL
    return data, deps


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

    if claims["jti"] in _REVOKED_JTIS:
        _emit_audit("TOKEN_REVOKED", claims["sub"], claims["role"], claims["tenant_id"], "protected_endpoint", "401_REVOKED")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token revocado tras cierre de sesión (NIST AC-12).",
        )
    return claims


@app.get("/health")
@app.get("/api/health")
def health_check():
    """Readiness probe estricto: devuelve HTTP 503 si falla Secrets Manager o SSM."""
    meta = _get_imds_metadata()
    try:
        _, deps = _load_runtime_secrets()
        return {
            "status": "healthy",
            "service": "LogixPay-API",
            "version": APP_VERSION,
            "git_sha": GIT_SHA[:7],
            "availability_zone": meta["availability_zone"],
            "dependencies": deps,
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
                "detail": "Dependencia crítica de autenticación no disponible (Secrets Manager/SSM).",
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
    if acct is None or not hmac.compare_digest(req.password, acct["password"]):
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
    _REVOKED_JTIS.add(claims["jti"])
    _emit_audit("AUTH_LOGOUT", claims["sub"], claims["role"], claims["tenant_id"], "/api/v1/auth/logout", "200_REVOKED")
    return {"status": "logged_out", "revoked_jti": claims["jti"]}


@app.get("/api/v1/liquidaciones")
def list_liquidaciones(claims: Dict = Depends(_verify_token)):
    role = claims["role"]
    tenant_id = claims["tenant_id"]

    if role == "operador" and tenant_id == "ALL":
        visible = LIQUIDACIONES_DB
    elif role == "transportista":
        visible = [item for item in LIQUIDACIONES_DB if item["tenant_id"] == tenant_id]
    else:
        _emit_audit("LIQUIDACIONES_LIST", claims["sub"], role, tenant_id, "/api/v1/liquidaciones", "403_FORBIDDEN")
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Rol sin permisos para listar liquidaciones.",
        )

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

    role = claims["role"]
    tenant_id = claims["tenant_id"]
    if role != "operador" and record["tenant_id"] != tenant_id:
        _emit_audit("LIQUIDACION_READ", claims["sub"], role, tenant_id, f"/api/v1/liquidaciones/{liq_id}", "403_TENANT_ISOLATION")
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Acceso denegado: la liquidación solicitada pertenece a otro cliente (aislamiento por tenant).",
        )

    meta = _get_imds_metadata()
    _emit_audit("LIQUIDACION_READ", claims["sub"], role, tenant_id, f"/api/v1/liquidaciones/{liq_id}", "200_OK")
    return {
        "authenticated_user": claims["sub"],
        "role": role,
        "tenant_id": tenant_id,
        "served_by": meta,
        "liquidacion": record,
    }
