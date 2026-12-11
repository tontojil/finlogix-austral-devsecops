# FinLogix Austral SpA — Plataforma Multi-AZ DevSecOps en AWS (v2.2.0)

Proyecto integrador de la asignatura **Gestión de Seguridad de la Información (TI3062)** — Unidad 4 (INACAP Sede Temuco).

## Arquitectura de Tres Planos

1. **Plano de Aplicación (Contenedores Docker endurecidos no-root, dependencias y bases fijadas por versión/digest):**
   - `frontend/` (**LogixPortal**): SPA servida en `nginxinc/nginx-unprivileged:1.27-alpine@sha256:...` (puerto `8080`, UID `101`, `--read-only`, `--cap-drop=ALL`, `no-new-privileges`, CSP estricta). Invalida el token de inmediato al cambiar de cuenta, deshabilita consultas durante la transición de login y protege mensajes tardíos de logout.
   - `backend/` (**LogixPay-API v2.2.0**): API REST en `python:3.12-alpine@sha256:...` con dependencias fijadas (`requirements.txt`), clientes `botocore` con timeouts acotados (`connect=1.5s`, `read=2.0s`), middleware de cabeceras `X-FinLogix-AZ` y `X-Request-Id` en todas las respuestas (incluidos `401`/`403`/`503`), `GET /health` (verifica secretos en caché y conectividad S3, sin refresco público), `POST /api/v1/admin/refresh-secrets` (solo `operador`), `POST /api/v1/auth/login`, `POST /api/v1/auth/logout`, `GET /api/v1/liquidaciones` y `GET /api/v1/liquidaciones/{id}`.
   - **Seguridad aplicativa (NIST IA-2 / IA-8 / AC-3 / AC-12 / AU-2 / AU-12):**
     - 4 secretos gestionados en **AWS Secrets Manager** (`operador`, `cliente.araucania`, `cliente.loslagos`, `jwt-key`) y emisor en **SSM SecureString**.
     - `ARTIFACTS_BUCKET` obligatorio: revocación compartida en S3 (`session-revocations/`, expiración automática a 1 día) con comportamiento *fail-closed* (`HTTP 503`) si S3 falla o falta configuración.
     - Todos los eventos obligatorios de negocio y seguridad (`LOGIN_*`, `LOGOUT`, `LIQUIDACIONES_LIST`, `LIQUIDACION_READ`, `ACCESS_DENIED_*`, `TOKEN_INVALID`, `TOKEN_REVOKED`) se emiten a `stdout` y se persisten en S3 (`app-audit-logs/`) con alerta visible y contador `audit_persist_failures` ante fallo de `PutObject`.
     - Suite funcional automatizada en `backend/tests/test_app_functional.py` ejecutada en CI (`Gate 0`).

2. **Plano de Infraestructura Cloud Resiliente (`infra/template.yaml` — 42 recursos lógicos):**
   - VPC `10.20.0.0/16` en `us-east-1a` y `us-east-1b` con 2 subredes públicas, 2 subredes privadas, **2 NAT Gateways independientes (uno por AZ)** y **`S3GatewayEndpoint` privado** adjunto a ambas tablas privadas (el tráfico hacia S3 no depende de los NAT Gateways).
   - ALB público con `deregistration_delay = 15 s`, health checks cada `5 s`, Security Groups encadenados (`ALBSecurityGroup` → `AppSecurityGroup`), 2 EC2 privadas (`t3.micro`, EBS `gp3` cifrado, IMDSv2, `UserData` estático sin reinicios en actualizaciones).
   - Buckets S3 cifrados (`AES256`), versionados, BPA 4/4, ciclo de vida diferenciado (`auditlogs`: 90 d actuales/anteriores; `artifacts`: 30 d versiones anteriores y 1 d en `session-revocations/`), CloudTrail multi-región con validación SHA-256 + `SourceArn` acotado y VPC Flow Logs.

3. **Plano DevSecOps (`.github/workflows/devsecops.yml` — acciones fijadas por commit SHA):**
   - **Gate 0 — pytest:** Pruebas funcionales y de fallos de dependencias (`200`, `401`, `403`, `503`).
   - **Gate 1 — Gitleaks (`v8.21.2`):** Escaneo de secretos (`--exit-code 1`).
   - **Gate 2 — cfn-lint (`1.63.0`) + Checkov (`v12`):** Validación sintáctica y auditoría estática IaC.
   - **Gate 3 — Build-Once + Trivy (`0.58.2@sha256:...`):** Construcción única, escaneo bloqueante `CRITICAL`, reporte transparente `HIGH,CRITICAL` sin `--ignore-unfixed` y registro de metadatos de la base de vulnerabilidades.
   - **Deploy AWS (serializado con `concurrency`):** Verificación de identidad del artefacto, publicación segura en ECR `IMMUTABLE` (tolerante a reintentos del mismo commit), actualización CloudFormation, **rolling update planificado con drenaje ALB** (`deregister → unused → SSM update + digest check → re-register → healthy`) con rollback automático si un nodo falla, verificación estricta de los 2 Instance IDs esperados + smoke test autenticado, y promoción final de SSM y `release-manifest.json` en S3.

## Evidencia reproducible

Las mediciones depuradas (incluyendo las 40 duraciones individuales de latencia, trazabilidad `X-FinLogix-AZ` en los 8 rechazos post-logout y ensayos de despliegue planificado + falla abrupta) se conservan en [`evidencias/validation_v2_2_summary.json`](evidencias/validation_v2_2_summary.json).
