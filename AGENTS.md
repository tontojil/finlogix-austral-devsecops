# Guardrails de Ingeniería — FinLogix Austral SpA (TI3062)

Reglas técnicas y de verificación obligatorias para cualquier modificación en este repositorio:

## 1. Restricciones verificadas de AWS Academy Learner Lab
- **IAM (`AC-6` parcial):** La cuenta educativa bloquea `iam:CreateRole`, `iam:CreateUser` y `iam:PutRolePolicy` (`AccessDenied`). Usar `ExistingInstanceProfileName: LabInstanceProfile` (`LabRole`) y compensar con políticas basadas en recursos (Bucket Policy S3 con `Deny` explícito a borrado y a tráfico no-TLS). En producción fuera de Academy, aplicar roles mínimos por servicio (`s3:GetObject` + `s3:ListBucket` acotado al prefijo `session-revocations/*`, nunca `s3:HeadObject` inexistente).
- **Credenciales temporales:** GitHub Actions requiere los **3 secretos**: `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` y `AWS_SESSION_TOKEN` (caducan cada ~4 horas).
- **Transporte (`SC-8` parcial):** Sin dominio propio ni certificado ACM, el ALB opera en HTTP `:80`; documentar siempre como parcial y priorizar TLS extremo a extremo en producción.

## 2. Verificación obligatoria antes de declarar listo (`verificacion-final`)
- **Backend (pruebas funcionales y de fallos):** `PYTHONPATH=backend pytest -v backend/tests/test_app_functional.py`
- **Plantilla CloudFormation:** `cfn-lint infra/template.yaml` y `aws cloudformation validate-template --template-body file://infra/template.yaml`
- **Secretos:** `gitleaks detect --source . --log-opts="HEAD" --redact --exit-code 1`
- Nunca afirmar cumplimiento sin ejecutar la prueba sobre el commit congelado y conservar la evidencia depurada (sin secretos ni tokens) en `evidencias/`.

## 3. Estándares de diseño y cumplimiento
- **Dependencias S3 críticas:** `ARTIFACTS_BUCKET` es obligatorio en tiempo de ejecución; si falta o S3 no responde, la validación JWT y `/health` fallan cerrado (`HTTP 503`). El tráfico hacia S3 cursa privadamente por el `S3GatewayEndpoint` en ambas tablas privadas.
- **Normativa chilena:** Ley N° 21.663 (*Ley Marco de Ciberseguridad*, Arts. 4 y 9), Ley N° 19.628 modificada por Ley N° 21.719 (Art. 27 y derechos ARCO, portabilidad y bloqueo) y Política Nacional de Ciberseguridad 2023–2028.
- **Límites documentales del informe:** PDF de 8 a 12 páginas de cuerpo (sin portada ni referencias), Arial 11 pt, interlineado sencillo, bloques de código <= 20 líneas, capturas incrustadas en el texto y URL del repositorio en portada.
