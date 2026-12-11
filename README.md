# FinLogix Austral SpA — Plataforma Multi-AZ DevSecOps en AWS (v2.1.0)

Proyecto integrador de la asignatura **Gestión de Seguridad de la Información (TI3062)** — Unidad 4 (INACAP Sede Temuco).

## Arquitectura de Tres Planos

1. **Plano de Aplicación (Contenedores Docker endurecidos no-root, imágenes base fijadas por digest SHA-256):**
   - `frontend/` (**LogixPortal**): SPA servida en `nginxinc/nginx-unprivileged:1.27-alpine` (puerto `8080`, UID `101`, `--read-only`, `--cap-drop=ALL`, `no-new-privileges`, cabeceras HTTP de seguridad). Limpia el estado visual al cambiar de cuenta, descarta respuestas obsoletas y muestra el resultado real de revocación en servidor.
   - `backend/` (**LogixPay-API v2.1.0**): API REST en `python:3.12-alpine` con FastAPI (UID `10001`), rutas `GET /health` (con TTL explícito de caché de 300 s y soporte `?refresh=true`), `POST /api/v1/auth/login`, `POST /api/v1/auth/logout`, `GET /api/v1/liquidaciones` y `GET /api/v1/liquidaciones/{id}`.
   - **Seguridad aplicativa (NIST IA-2 / IA-8 / AC-3 / AC-12 / AU-2 / AU-12):**
     - Ninguna credencial reside en el código ni en los Dockerfiles; 4 secretos se gestionan en **AWS Secrets Manager** (`operador`, `cliente.araucania`, `cliente.loslagos`, `jwt-key`) y el emisor en **AWS SSM Parameter Store (`SecureString`)**.
     - Comparación de contraseñas en bytes UTF-8 con `hmac.compare_digest` (manejo seguro de caracteres no-ASCII sin HTTP 500).
     - Política centralizada `_can_access_record` aplicada de forma idéntica en lista y detalle con aislamiento bidireccional entre tenants (`TRANSP-ARAUCANIA` y `TRANSP-LOSLAGOS`) y rol global `operador`.
     - Revocación distribuida de sesiones JWT (`jti`) compartida entre nodos Multi-AZ vía **Amazon S3** (`session-revocations/{jti}.json`, cifrado SSE AES-256, consistencia fuerte *read-after-write*).
     - Logs JSON de auditoría emitidos a `stdout` y persistidos en **Amazon S3** (`app-audit-logs/YYYY/MM/DD/`) para sobrevivir reemplazos de contenedores o pérdida de instancia.

2. **Plano de Infraestructura Cloud Resiliente (`infra/template.yaml` — 41 recursos lógicos):**
   - VPC personalizada `10.20.0.0/16` en `us-east-1a` y `us-east-1b` (2 subredes públicas, 2 subredes privadas y **2 NAT Gateways independientes, uno por AZ** con tablas de enrutamiento separadas).
   - Application Load Balancer (ALB) público que enruta `/` al Frontend (`:8080`) y `/api/*` + `/health` al Backend (`:8000`) entre 2 nodos EC2 privados (`t3.micro`, 16 GB EBS `gp3` cifrado, IMDSv2 obligatorio, `UserData` estático que lee los digests desde SSM sin provocar reinicios en futuros despliegues).
   - Security Groups encadenados (`ALBSecurityGroup` con egress acotado exclusivamente a `:8080` y `:8000` de `10.20.11.0/24` y `10.20.12.0/24` → `AppSecurityGroup` sin acceso desde `0.0.0.0/0` y egress solo HTTPS `443`).
   - Buckets S3 cifrados (`AES256`), versionados, con Block Public Access total, retención diferenciada (`auditlogs`: 90 días versiones actuales y anteriores; `artifacts`: 30 días versiones anteriores) y política explícita `Deny` ante acciones destructivas y tráfico no-TLS.
   - Auditoría centralizada mediante **AWS CloudTrail** multi-región con validación criptográfica de archivos (`EnableLogFileValidation`) y `SourceArn` acotado, más **VPC Flow Logs** en S3.

3. **Plano DevSecOps (`.github/workflows/devsecops.yml` — acciones fijadas por commit SHA):**
   - **Gate 1 — Gitleaks (`v8.21.2`):** Escaneo de secretos en código e historial Git (`--exit-code 1`).
   - **Gate 2 — cfn-lint (`1.63.0`) + Checkov:** Validación sintáctica y auditoría estática de seguridad IaC CloudFormation (`soft_fail: false`).
   - **Gate 3 — Build-Once + Trivy (`aquasec/trivy:0.58.2@sha256:...`):** Construcción única de imágenes endurecidas, registro de versión de base de vulnerabilidades, escaneo bloqueante `CRITICAL` + reporte transparente `HIGH,CRITICAL` sin filtro `--ignore-unfixed`, y empaquetado inmutable con `Image ID`.
   - **Deploy AWS:** Verificación de igualdad `scanned_image_id == loaded_image_id`, publicación idempotente en **Amazon ECR `IMMUTABLE`**, actualización de parámetros SSM y stack CloudFormation, **rolling update zero-downtime vía SSM Run Command** (actualiza Nodo A, verifica `docker inspect` Image ID + RepoDigest, espera estado `healthy` en ambos Target Groups del ALB antes de actualizar Nodo B) y respaldo de `release-manifest.json` en S3.

## Evidencia reproducible

Las métricas depuradas (sin credenciales ni tokens) de la validación en vivo sobre AWS v2.1.0 se conservan en [`evidencias/validation_v2_1_summary.json`](evidencias/validation_v2_1_summary.json).
