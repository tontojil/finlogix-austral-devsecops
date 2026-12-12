# FinLogix Austral SpA - Plataforma Multi-AZ DevSecOps en AWS (v2.4.0)

Proyecto integrador de la asignatura **Gestión de Seguridad de la Información (TI3062)** - Unidad 4 (INACAP Sede Temuco).

## Arquitectura Oficial de Tres Planos (v2.4.0)

1. **Plano de Aplicación (Contenedores Docker endurecidos no-root, bases y dependencias fijadas):**
   - `frontend/` (**LogixPortal**): SPA servida en `nginxinc/nginx-unprivileged:1.27-alpine@sha256:...` (UID `101`, `--read-only`, `--cap-drop=ALL`, CSP estricta, cambio de cuenta sin carreras).
   - `backend/` (**LogixPay-API v2.4.0**): API REST en `python:3.12-alpine@sha256:...` con dependencias exactas en `requirements.txt`, timeouts `botocore` (`1,5 s` / `2,0 s`), cabeceras `X-FinLogix-AZ` y `X-Request-Id` en todas las respuestas (incluidos `401`/`403`/`503`), bucket S3 dedicado `REVOCATIONS_BUCKET` con *fail-closed* `503`, `/api/v1/admin/refresh-secrets` exclusivo para operador, aislamiento bidireccional entre tenants (`TRANSP-ARAUCANIA` y `TRANSP-LOSLAGOS`) y persistencia S3 de todos los eventos obligatorios en `app-audit-logs/`.
   - Suite funcional automatizada en `backend/tests/test_app_functional.py` (`Gate 0`).

2. **Plano de Infraestructura Cloud Resiliente (`infra/template.yaml` - 42 recursos lógicos, topología oficial exacta):**
   - VPC `10.20.0.0/16` en `us-east-1a` y `us-east-1b` con **1 NAT Gateway** para salida HTTPS `:443` y **`S3GatewayEndpoint` privado** (`vpce-00583fefaaf69581d`) en ambas tablas privadas.
   - **Enrutamiento L7 100% en el ALB público hacia 2 nodos de cómputo privados (`AppNodeA` en `us-east-1a` y `AppNodeB` en `us-east-1b`):** `ALBHttpListener` (`/` -> `FrontendTargetGroup :8080`), `BackendApiListenerRule` (`/api/*` -> `BackendTargetGroup :8000`) y `BackendHealthListenerRule` (`/health` -> `BackendTargetGroup :8000`), con drenaje de conexiones de `15 s` y chequeo de salud cada `5 s`.
   - **Encadenamiento directo de 2 Security Groups (`ALBSecurityGroup` -> `AppSecurityGroup`):** `AppSecurityGroup` acepta tráfico únicamente desde `ALBSecurityGroup` (`IpRanges=[]`), bloqueando acceso directo desde Internet y movimiento lateral `AppNodeA <-> AppNodeB` (sin SSH 22; administración exclusivamente vía AWS SSM).
   - **Tres buckets S3 diferenciados** (todos cifrados `AES256`, versionados, BPA 4/4 y solo TLS): `auditlogs` (CloudTrail, Flow Logs y S3 Access Logs, retención 90 d), `artifacts` (manifiestos IaC y `app-audit-logs/`, retención 30 d versiones anteriores) y **`revocations` dedicado** (`session-revocations/`, expiración automática a 1 día), acompañado por la política IAM objetivo validada con AWS IAM Policy Simulator (`infra/target-least-privilege-policy.json`).

3. **Plano DevSecOps (`.github/workflows/devsecops.yml` - acciones fijadas por commit SHA):**
   - **Gate 0 (`pytest`):** 4 pruebas funcionales y de fallos (`200`, `401`, `403`, `503`).
   - **Gate 1 (`Gitleaks v8.21.2`):** Escaneo de secretos (`--exit-code 1`).
   - **Gate 2 (`cfn-lint 1.63.0` + `Checkov 3.4.14`):** Auditoría sintáctica y de seguridad IaC (`40` aprobadas, `0` fallidas, `10` omitidas justificadas por AWS Academy).
   - **Gate 3 (`Build-Once` + `Trivy 0.58.2@sha256:...`):** Gate bloqueante `CRITICAL` con parche (`--ignore-unfixed --exit-code 1`) + reporte informativo `HIGH,CRITICAL` incluso sin parche (`--exit-code 0`, `0` hallazgos) + metadatos de base de vulnerabilidades.
   - **Deploy AWS serializado (`concurrency`) + Drenaje ALB + Rollback verificable:** Verificación de artefacto y digest en ECR `IMMUTABLE`, drenaje controlado por nodo (`deregister -> unused -> SSM digest check -> register -> healthy`) y rollback automático probado ante fallo de SSM (`workflow_dispatch` `simulate_rollback_test=true`, `74/74 HTTP 200`, `0` errores).

## Evidencia reproducible (v2.4.0)

- **Servicio desplegado (ALB público):** http://finlogix-austral-alb-918046497.us-east-1.elb.amazonaws.com/
- **Despliegue verde `v2.4.0` (`48356d2`):** [Run `#48906270663`](https://github.com/tontojil/finlogix-austral-devsecops/actions/runs/48906270663)
- **Prueba 1 Shift-Left rojo (`test/prueba1-shift-left-v24`, `e2a69f4`):** [Run `#48907246540`](https://github.com/tontojil/finlogix-austral-devsecops/actions/runs/48907246540)
- **Ensayo controlado de rollback automático ante fallo de SSM (`74/74 HTTP 200`, `0` errores):** [Run `#48907795585`](https://github.com/tontojil/finlogix-austral-devsecops/actions/runs/48907795585)
- **Resumen depurado y anonimizado de pruebas en vivo (Policy Simulator `13/13` sobre política objetivo, rollback `74/74`, caída abrupta `38/42` con recuperación desde `15,453 s`, CloudTrail `5/5` digests y `151/151` logs, 40 latencias y `AC-12` `5/5` por AZ):** [`evidencias/validation_v2_4_summary.json`](evidencias/validation_v2_4_summary.json)
- **Evidencia visual directa de 2FA en cuenta GitHub (`IA-2` parcial; MFA federado AWS Academy pendiente de evidencia):** [`evidencias/mfa_github_2fa.png`](evidencias/mfa_github_2fa.png)
