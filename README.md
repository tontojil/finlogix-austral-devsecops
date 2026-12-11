# FinLogix Austral SpA — Plataforma Multi-AZ DevSecOps en AWS (v2.3.0)

Proyecto integrador de la asignatura **Gestión de Seguridad de la Información (TI3062)** — Unidad 4 (INACAP Sede Temuco).

## Arquitectura de Tres Planos (v2.3.0)

1. **Plano de Aplicación (Contenedores Docker endurecidos no-root, bases y dependencias fijadas):**
   - `frontend/` (**LogixPortal**): SPA servida en `nginxinc/nginx-unprivileged:1.27-alpine@sha256:...` (UID `101`, `--read-only`, `--cap-drop=ALL`, CSP estricta, cambio de cuenta sin carreras).
   - `backend/` (**LogixPay-API v2.3.0**): API REST en `python:3.12-alpine@sha256:...` con dependencias exactas en `requirements.txt`, timeouts `botocore` (`1,5 s` / `2,0 s`), cabeceras `X-FinLogix-AZ` y `X-Request-Id` en todas las respuestas (incluidos `401`/`403`/`503`), bucket S3 dedicado `REVOCATIONS_BUCKET` con *fail-closed* `503`, `/api/v1/admin/refresh-secrets` exclusivo para operador, aislamiento bidireccional entre tenants (`TRANSP-ARAUCANIA` y `TRANSP-LOSLAGOS`) y persistencia S3 de todos los eventos obligatorios en `app-audit-logs/`.
   - Suite funcional automatizada en `backend/tests/test_app_functional.py` (`Gate 0`).

2. **Plano de Infraestructura Cloud Resiliente (`infra/template.yaml` — 47 recursos lógicos):**
   - VPC `10.20.0.0/16` en `us-east-1a` y `us-east-1b` con 2 NAT Gateways independientes (uno por AZ) y **`S3GatewayEndpoint` privado** en ambas tablas privadas.
   - **Enrutamiento L7 100% en el ALB público (`ALBHttpListener` `/` → `:8080`, `BackendApiListenerRule` `/api/*` → `:8000`, `BackendHealthListenerRule` `/health` → `:8000`)** con encadenamiento de 3 Security Groups (`ALBSecurityGroup` → `ProxySecurityGroup` → `AppSecurityGroup`): **`ProxyNodeA` y `ProxyNodeB`** actúan como relés privados por puerto (Nginx no-root sin ruteo L7, `proxy_next_upstream` acotado a lecturas idempotentes `GET`/`HEAD`, `1 s` connect timeout, `max_fails=1`) hacia **`AppNodeA` y `AppNodeB`** sin acceso directo ni movimiento lateral. Logra **0% de errores en el primer intento externo ante la detención abrupta de un nodo de aplicación**.
   - **Tres buckets S3 diferenciados** (todos cifrados `AES256`, versionados, BPA 4/4 y solo TLS): `auditlogs` (CloudTrail, Flow Logs y S3 Access Logs, retención 90 d), `artifacts` (manifiestos IaC y `app-audit-logs/`, retención 30 d versiones anteriores) y **`revocations` dedicado** (`session-revocations/`, expiración automática a 1 día), acompañado por la política IAM objetivo validada con AWS IAM Policy Simulator (`infra/target-least-privilege-policy.json`).

3. **Plano DevSecOps (`.github/workflows/devsecops.yml` — acciones fijadas por commit SHA):**
   - **Gate 0 (`pytest`):** 4 pruebas funcionales y de fallos (`200`, `401`, `403`, `503`).
   - **Gate 1 (`Gitleaks v8.21.2`):** Escaneo de secretos (`--exit-code 1`).
   - **Gate 2 (`cfn-lint 1.63.0` + `Checkov 3.4.14`):** Auditoría sintáctica y de seguridad IaC (`48` aprobadas, `0` fallidas, `10` omitidas justificadas por AWS Academy).
   - **Gate 3 (`Build-Once` + `Trivy 0.58.2@sha256:...`):** Reporte bloqueante `CRITICAL` + transparente `HIGH,CRITICAL` sin `--ignore-unfixed` + metadatos de base de vulnerabilidades.
   - **Deploy AWS serializado (`concurrency`) + Rollback verificable:** Verificación de artefacto y digest en ECR `IMMUTABLE`, actualización secuencial de `AppNodeA` y `AppNodeB` detrás de `ProxyNodeA/B`, smoke test autenticado y soporte de **ensayo controlado de rollback automático** (`workflow_dispatch` `simulate_rollback_test=true`).

## Evidencia reproducible

- **Servicio desplegado (ALB público):** http://finlogix-austral-alb-918046497.us-east-1.elb.amazonaws.com/
- **Despliegue verde `v2.3.0` (`9f58e5a`):** [Run `#48722732315`](https://github.com/tontojil/finlogix-austral-devsecops/actions/runs/48722732315)
- **Prueba 1 Shift-Left rojo (`test/prueba1-shift-left-v23`, `59a1c67`):** [Run `#48723505885`](https://github.com/tontojil/finlogix-austral-devsecops/actions/runs/48723505885)
- **Ensayo controlado de rollback automático (`62/62 HTTP 200`, `0` errores):** [Run `#48723790608`](https://github.com/tontojil/finlogix-austral-devsecops/actions/runs/48723790608)
- **Resumen depurado de pruebas en vivo (Policy Simulator `13/13`, caída abrupta `33/33` sin errores, 40 latencias y `AC-12` por AZ):** [`evidencias/validation_v2_3_summary.json`](evidencias/validation_v2_3_summary.json)
- **Evidencia visual directa de MFA/2FA (NIST `IA-2`):** [`evidencias/mfa_github_2fa.png`](evidencias/mfa_github_2fa.png)
