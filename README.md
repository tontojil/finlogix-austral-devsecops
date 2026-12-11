# FinLogix Austral SpA — Plataforma Multi-AZ DevSecOps en AWS (v2.3.0)

Proyecto integrador de la asignatura **Gestión de Seguridad de la Información (TI3062)** — Unidad 4 (INACAP Sede Temuco).

## Arquitectura de Tres Planos (v2.3.0)

1. **Plano de Aplicación (Contenedores Docker endurecidos no-root, bases y dependencias fijadas):**
   - `frontend/` (**LogixPortal**): SPA servida en `nginxinc/nginx-unprivileged:1.27-alpine@sha256:...` (UID `101`, `--read-only`, `--cap-drop=ALL`, CSP estricta, cambio de cuenta sin carreras).
   - `backend/` (**LogixPay-API v2.3.0**): API REST en `python:3.12-alpine@sha256:...` con dependencias exactas en `requirements.txt`, timeouts `botocore` (`1,5 s` / `2,0 s`), cabeceras `X-FinLogix-AZ` y `X-Request-Id` en todas las respuestas (incluidos `401`/`403`/`503`), bucket S3 dedicado `REVOCATIONS_BUCKET` con *fail-closed* `503`, `/api/v1/admin/refresh-secrets` exclusivo para operador, aislamiento bidireccional entre tenants (`TRANSP-ARAUCANIA` y `TRANSP-LOSLAGOS`) y persistencia S3 de todos los eventos obligatorios en `app-audit-logs/`.
   - Suite funcional automatizada en `backend/tests/test_app_functional.py` (`Gate 0`).

2. **Plano de Infraestructura Cloud Resiliente (`infra/template.yaml` — 47 recursos lógicos):**
   - VPC `10.20.0.0/16` en `us-east-1a` y `us-east-1b` con 2 NAT Gateways independientes (uno por AZ) y **`S3GatewayEndpoint` privado** en ambas tablas privadas.
   - **Arquitectura de ingreso redundante en 3 niveles de Security Groups:** `ALB público (ALBSecurityGroup)` → **`ProxyNodeA` y `ProxyNodeB` (`ProxySecurityGroup`)** con Nginx no-root y `proxy_next_upstream` acotado a lecturas idempotentes (`GET`/`HEAD`, `1 s` connect timeout, `max_fails=1`) → **`AppNodeA` y `AppNodeB` (`AppSecurityGroup`)** sin acceso directo ni movimiento lateral. Permite **0% de errores en el primer intento externo ante la detención abrupta de un nodo de aplicación**.
   - **Tres buckets S3 diferenciados** (todos cifrados `AES256`, versionados, BPA 4/4 y solo TLS): `auditlogs` (CloudTrail, Flow Logs y S3 Access Logs, retención 90 d), `artifacts` (manifiestos IaC y `app-audit-logs/`, retención 30 d versiones anteriores) y **`revocations` dedicado** (`session-revocations/`, expiración automática a 1 día), acompañado por la política IAM objetivo validada con AWS IAM Policy Simulator (`infra/target-least-privilege-policy.json`).

3. **Plano DevSecOps (`.github/workflows/devsecops.yml` — acciones fijadas por commit SHA):**
   - **Gate 0 (`pytest`):** 4 pruebas funcionales y de fallos (`200`, `401`, `403`, `503`).
   - **Gate 1 (`Gitleaks v8.21.2`):** Escaneo de secretos (`--exit-code 1`).
   - **Gate 2 (`cfn-lint 1.63.0` + `Checkov v12`):** Auditoría sintáctica y de seguridad IaC.
   - **Gate 3 (`Build-Once` + `Trivy 0.58.2@sha256:...`):** Reporte bloqueante `CRITICAL` + transparente `HIGH,CRITICAL` sin `--ignore-unfixed` + metadatos de base de vulnerabilidades.
   - **Deploy AWS serializado (`concurrency`) + Rollback verificable:** Verificación de artefacto y digest en ECR `IMMUTABLE`, actualización secuencial de `AppNodeA` y `AppNodeB` detrás de `ProxyNodeA/B`, smoke test autenticado y soporte de **ensayo controlado de rollback automático** (`workflow_dispatch` `simulate_rollback_test=true`).

## Evidencia reproducible

Las mediciones depuradas (incluyendo simulación AWS IAM Policy Simulator sobre `target-least-privilege-policy.json`, detención abrupta con **0 errores**, ensayo real de rollback automático, 40 latencias individuales y 10 rechazos AC-12 por AZ) se conservan en [`evidencias/validation_v2_3_summary.json`](evidencias/validation_v2_3_summary.json).
