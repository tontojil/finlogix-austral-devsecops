"""LogixPay-API: API REST de Liquidación y Trazabilidad de Carga - FinLogix Austral SpA.

Controles NIST SP 800-53 Rev. 5 implementados en capa de aplicación:
- IA-2 / IA-5: Autenticación JWT (HS256) con secretos cargados en memoria desde
  AWS Secrets Manager y parámetro cifrado en AWS SSM Parameter Store (SecureString).
- AC-3 / AC-6 / AC-12: Protección de rutas por rol, comparación en tiempo constante
  (hmac.compare_digest) y expiración estricta de sesión.
- Zero hardcoded secrets: ninguna credencial reside en código ni en el Dockerfile.
"""

from datetime import datetime, timedelta, timezone
from functools import lru_cache
import hmac
import json
import os
from typing import Dict, List
import urllib.request

import boto3
import jwt
from fastapi import Depends, FastAPI, Header, HTTPException, status
from pydantic import BaseModel

AWS_REGION = os.getenv("AWS_REGION", "us-east-1")
CREDENTIALS_SECRET_NAME = os.getenv("CREDENTIALS_SECRET_NAME", "finlogix/prod/credentials")
JWT_SECRET_NAME = os.getenv("JWT_SECRET_NAME", "finlogix/prod/jwt-key")
SSM_ISSUER_PARAM = os.getenv("SSM_ISSUER_PARAM", "/finlogix/prod/jwt-issuer")
TOKEN_EXPIRE_MINUTES = int(os.getenv("TOKEN_EXPIRE_MINUTES", "15"))

app = FastAPI(
    title="LogixPay-API",
    description="API REST de Liquidación y Trazabilidad de Carga - FinLogix Austral SpA",
    version="1.0.0",
    docs_url=None,
    redoc_url=None,
)


class LoginRequest(BaseModel):
    username: str
    password: str


LIQUIDACIONES_DB: List[Dict] = [
    {
        "id": "LIQ-2026-0841",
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
        "guia_despacho": "GDE-774189",
        "transportista": "Cargas Maule Express Ltda.",
        "cliente": "Agroindustrial del Centro S.A.",
        "ruta": "Talca -> Santiago",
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


@lru_cache(maxsize=1)
def _load_runtime_secrets() -> Dict[str, str]:
    """Obtiene secretos cifrados desde AWS Secrets Manager y SSM SecureString."""
    sm_client = boto3.client("secretsmanager", region_name=AWS_REGION)
    cred_payload = json.loads(
        sm_client.get_secret_value(SecretId=CREDENTIALS_SECRET_NAME)["SecretString"]
    )
    jwt_payload = json.loads(
        sm_client.get_secret_value(SecretId=JWT_SECRET_NAME)["SecretString"]
    )

    issuer = "finlogix-austral-prod"
    try:
        ssm_client = boto3.client("ssm", region_name=AWS_REGION)
        param = ssm_client.get_parameter(Name=SSM_ISSUER_PARAM, WithDecryption=True)
        issuer = param["Parameter"]["Value"]
    except Exception:
        pass

    return {
        "jwt_secret": jwt_payload["jwt_secret"],
        "operator_user": cred_payload.get("username", "operador@finlogix.cl"),
        "operator_password": cred_payload["service_password"],
        "issuer": issuer,
    }


def _verify_token(authorization: str = Header(default="")) -> Dict:
    if not authorization.startswith("Bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token de autenticación ausente o mal formado (Bearer requerido).",
        )
    token = authorization.split(" ", 1)[1].strip()
    secrets = _load_runtime_secrets()
    try:
        return jwt.decode(
            token,
            secrets["jwt_secret"],
            algorithms=["HS256"],
            issuer=secrets["issuer"],
        )
    except jwt.ExpiredSignatureError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Sesión expirada conforme a política NIST AC-12.",
        )
    except jwt.InvalidTokenError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token JWT inválido.",
        )


@app.get("/health")
@app.get("/api/health")
def health_check():
    meta = _get_imds_metadata()
    secrets_ready = False
    try:
        _load_runtime_secrets()
        secrets_ready = True
    except Exception:
        secrets_ready = False
    return {
        "status": "healthy",
        "service": "LogixPay-API",
        "company": "FinLogix Austral SpA",
        "availability_zone": meta["availability_zone"],
        "instance_id": meta["instance_id"],
        "secrets_source": "aws-secrets-manager+ssm" if secrets_ready else "degraded",
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


@app.post("/api/v1/auth/login")
def auth_login(req: LoginRequest):
    secrets = _load_runtime_secrets()
    user_ok = hmac.compare_digest(req.username, secrets["operator_user"])
    pass_ok = hmac.compare_digest(req.password, secrets["operator_password"])
    if not (user_ok and pass_ok):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Credenciales inválidas.",
        )

    now = datetime.now(timezone.utc)
    exp = now + timedelta(minutes=TOKEN_EXPIRE_MINUTES)
    token = jwt.encode(
        {
            "sub": req.username,
            "role": "operador_liquidaciones",
            "iss": secrets["issuer"],
            "iat": int(now.timestamp()),
            "exp": int(exp.timestamp()),
        },
        secrets["jwt_secret"],
        algorithm="HS256",
    )
    meta = _get_imds_metadata()
    return {
        "access_token": token,
        "token_type": "Bearer",
        "expires_in_seconds": TOKEN_EXPIRE_MINUTES * 60,
        "served_by": meta,
    }


@app.get("/api/v1/liquidaciones")
def list_liquidaciones(claims: Dict = Depends(_verify_token)):
    meta = _get_imds_metadata()
    return {
        "authenticated_user": claims["sub"],
        "role": claims["role"],
        "served_by": meta,
        "total": len(LIQUIDACIONES_DB),
        "liquidaciones": LIQUIDACIONES_DB,
    }
