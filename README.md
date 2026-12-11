# FinLogix Austral SpA — Plataforma Multi-AZ DevSecOps en AWS

Proyecto integrador de la asignatura **Gestión de Seguridad de la Información (TI3062)** — Unidad 4 (INACAP).

## Arquitectura de Tres Planos

1. **Plano de Aplicación (Contenedores Docker endurecidos no-root):**
   - `frontend/` (**LogixPortal**): SPA servida en `nginxinc/nginx-unprivileged:1.27-alpine` (puerto `8080`, usuario no-root UID `101`, cabeceras de seguridad HTTP).
   - `backend/` (**LogixPay-API**): API REST en `python:3.12-alpine` con FastAPI (usuario no-root UID `10001`), rutas `GET /health`, `POST /api/v1/auth/login` y `GET /api/v1/liquidaciones`. Ninguna credencial reside en el código ni en el Dockerfile; los secretos se cargan en tiempo de ejecución desde **AWS Secrets Manager** y **AWS SSM Parameter Store (`SecureString`)**.
2. **Plano de Infraestructura Cloud Resiliente (`infra/template.yaml`):**
   - VPC personalizada `10.20.0.0/16` en `us-east-1a` y `us-east-1b` (2 subredes públicas + 2 subredes privadas + NAT Gateway).
   - Application Load Balancer (ALB) público que enruta `/` al Frontend y `/api/*` + `/health` al Backend entre 2 nodos EC2 (uno por AZ).
   - Security Groups encadenados (`ALBSecurityGroup` → `AppSecurityGroup`), cero acceso directo desde `0.0.0.0/0` a los contenedores, IMDSv2 obligatorio y EBS cifrado (`gp3`).
   - Bucket S3 cifrado (`AES256`), versionado, con bloqueo total de acceso público y política explícita de denegación de borrado y tráfico no-TLS.
   - Auditoría centralizada mediante **AWS CloudTrail** multi-región con validación de integridad de logs + **VPC Flow Logs**.
3. **Plano DevSecOps (`.github/workflows/devsecops.yml`):**
   - **Gate 1 — Gitleaks:** Escaneo de secretos en código e historial Git.
   - **Gate 2 — cfn-lint + Checkov:** Validación sintáctica y auditoría estática de seguridad IaC.
   - **Gate 3 — Trivy:** Análisis de vulnerabilidades `CRITICAL` en ambas imágenes Docker.
   - **Deploy AWS:** Publicación en Amazon ECR privado + despliegue automatizado vía `aws cloudformation deploy`.
