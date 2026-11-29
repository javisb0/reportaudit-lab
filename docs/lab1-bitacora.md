# Laboratorio 1 — Bitácora de auditoría de la cadena de suministro

- **Autor/a:** Javier Sarabia Bernal
- **Repositorio:** https://github.com/javisb0/reportaudit-lab
- **Sistema operativo y versión de Python usados:** Ubuntu en WSL2 sobre Windows 11; Python 3.12

> Completa cada sección en el momento en que la guía te lo pide, no al final.
> Una bitácora escrita "de memoria" al terminar no sirve como evidencia.

---

## Parte B — Auditoría manual (antes de usar ninguna herramienta)

| # | Función | Línea | Qué sospechas | Dato de entrada (*source*) | Destino peligroso (*sink*) |
|---|---|---|---|---|---|
| 1 | `buscar_reportes_cliente` | 30-32 | Consulta SQL construida dinámicamente | `nombre_cliente` recibido por la ruta `/reportes` | `cursor.execute` |
| 2 | `convertir_a_pdf` | 43-46 | Nombre de archivo usado por un programa externo | Parámetro `archivo` recibido por la ruta `/convertir` | `subprocess.run` / `wkhtmltopdf` |
| 3 | `cargar_configuracion` | 21-24 | YAML cargado desde disco | Contenido de `app/config.yaml` | `yaml.safe_load` |
| 4 | `hash_password_legacy` | 49-52 | Uso de un derivador criptográfico inadecuado para contraseñas | `password` recibido por la función | `hashlib.pbkdf2_hmac` |
| 5 | Constantes de configuración | 18-25 | Credenciales reutilizables escritas en el código | API key y contraseña SMTP | Aplicaciones externas de notificación y SMTP |

**Impacto en el negocio:** para cada sospecha, explica en una frase qué
consecuencia tendría para ReportAudit y sus clientes si fuera real (qué datos,
qué sistema o qué credencial quedarían expuestos).

-H1: una inyección SQL podría exponer o modificar todos los reportes de auditoría almacenados.
-H2: una inyección de comandos podría ejecutar procesos no autorizados en el servidor.
-H3: una deserialización YAML insegura podría provocar ejecución de código al cargar la configuración.
-H4: MD5 permitiría recuperar contraseñas de forma más rápida mediante ataques de diccionario o fuerza bruta.
-H5/H6: la clave de API y la contraseña SMTP podrían utilizarse para enviar notificaciones falsas o acceder al correo y causar suplantación.

---

## Matriz de detección (se completa a lo largo del laboratorio)

Marca ✓ (lo detectó, anota la regla) o ✗ (no lo detectó) en cada columna cuando
llegues a la parte correspondiente.

| Hallazgo | Manual (B) | SonarQube for IDE sin conexión (D) | SonarQube for IDE en Connected Mode (E) | SonarQube Cloud (F) | CodeQL (F) | Semgrep (G) | Trivy (K) |
|---|---|---|---|---|---|---|---|
| Inyección SQL en `buscar_reportes_cliente` | ✓  | ✓ | ✗ | ✓ | ✗ | ✗ | ✗|
| Inyección de comandos en `convertir_a_pdf` | ✓  | ✗ | ✓ | ✗ | ✓ | ✗ | ✗|
| Deserialización YAML insegura en `cargar_configuracion` | ✓ | ✓ | ✗ |✓ | ✓ | ✓ | ✗ |
| Hash MD5 en `hash_password_legacy` | ✓ | ✗| ✓ | ✗| ✓| ✗ | ✗|
| Clave de API escrita en el código | ✓  |  ✗|  ✗ |  ✗ | ✓  | ✓  | ✓  |
| Contraseña SMTP escrita en el código | ✓  | ✗  | ✗ | ✓  | ✓  | ✗ | ✓  |

**Conclusión de la matriz** (Parte K): No existe una herramienta que detecte todas las vulnerabilidades, esto significa que depender de una sola herramienta puede llevar a dejarse vulnerabilidades sin solucionar.

---

## Parte J — SBOM: el iceberg medido

| Dato | Valor |
|---|---|
| Dependencias directas (`requirements.in`) | 2: `flask==3.1.3`, `pyyaml==6.0.3` |
| Componentes Python en el SBOM | 9 componentes catalogados en el SBOM base (8 paquetes PyPI + 1 archivo de requisitos); 8 paquetes Python reales |
| Otros componentes que aparezcan en el SBOM (si los hay) y de dónde salen | El SBOM base incluye GitHub Actions usadas por el workflow: `SonarSource/sonarqube-scan-action`, `actions/checkout` y `github/codeql-action`; además se catalogan los archivos del workflow y el lockfile |
| Formato y versión de especificación del SBOM (`bomFormat`, `specVersion`) | CycloneDX 1.7 |

---

## Parte J — Triage de vulnerabilidades de dependencias (Grype)

| Paquete | Versión | ¿Directa o transitiva? (usa `# via`) | CVE / GHSA | Severidad | Corregida en | ¿Explotable en ReportAudit? ¿Por qué? | Decisión |
|---|---|---|---|---|---|---|---|
| Werkzeug | 3.0.1 | Transitiva, `# via flask` | GHSA-2g68-c3qc-8985 | High | 3.0.3 | - | Actualizar dependencias |
| Jinja2 | 3.1.2 | Transitiva, `# via flask` | GHSA-h5c8-rqwp-cp95 | Medium | 3.1.3 | - | Actualizar dependencias |

**Comparación con Dependabot** (Parte H): los resultados locales de Grype deben coincidir aproximadamente con las alertas de Dependabot, porque ambos usan bases de vulnerabilidades, aunque pueden diferir por la fecha de actualización y por el motor de correlación.

**Documento VEX:** [docs/evidencias/reportaudit.openvex.json](/home/javier/reportaudit-lab/docs/evidencias/reportaudit.openvex.json).

El documento VEX existente conserva aún valores de plantilla (`TU-USUARIO`, `CVE-XXXX-XXXXX`,`paquete@version`), por lo que no se considera publicado ni se puede afirmar una justificación real hasta sustituirlos por una vulnerabilidad y un producto verificados.

---

## Parte L y M — Antes y después

| Medida | Antes | Después |
|---|---|---|
| Hallazgos de Semgrep en `app/` | | 0 esperado |
| Alertas abiertas de CodeQL  || 0 esperado |
| Vulnerabilidades en SonarQube Cloud  | | |
| Security Hotspots por revisar en SonarQube Cloud |  | 0 esperado |
| Vulnerabilidades de Grype sobre el SBOM | Werkzeug 3.0.1 y Jinja2 3.1.2 tienen vulnerabilidades conocidas en el SBOM antes |  |
| Alertas abiertas de Dependabot |  | 0 esperado |

---

## Preguntas de comprobación (Sección 7 de la guía)

1. Windows, Ubuntu y GitHub. Windows aloja el navegador, VS Code (como interfaz) y el sistema anfitrión. Ubuntu contiene el repositorio, Python, Git y las herramientas de línea de comandos. GitHub guarda el repositorio remoto, los workflows y las alertas. Se trabaja en Ubuntu porque las herramientas (Syft, Grype, Semgrep, Gitleaks, etc) están pensadas para Linux.

2. Directa vs transitiva. Directa: la que se declara en `requirements.in` (Flask 3.1.3 y PyYAML 6.0.3). Transitiva: la que llega arrastrada por otra. En el SBOM/lockfile aparecen, por ejemplo, Werkzeug 3.0.1 y Jinja2 3.1.2 como componentes transitivos de Flask.

3. Source y sink. Source: punto por donde entra un dato no confiable; sink: función peligrosa donde acaba. Ejemplo: el parámetro cliente de la URL en servicio.py llega como nombre_cliente a cursor.execute en reporte_auditoria.py.

4. El apóstrofe, El ' de o'brien_ltd cerraba la cadena SQL antes de tiempo y el resto se interpretaba como código, de ahí el error de sintaxis.

5. El hook de Semgrep. Actúa en local, antes del commit, así que impide que el código inseguro llegue a existir en el historial; SonarQube Cloud y CodeQL actúan después, en el Pull Request. No basta porque vive solo en tu copia y se puede saltar con --no-verify.

6. Herramientas distintas. No es un error, cada una usa un enfoque diferente (patrones, seguimiento de datos, formatos de secretos).

7. Dos correcciones distintas. El PR de código arregla SAST y secretos (tu código); Dependabot arregla SCA (versiones de librerías de terceros). Son problemas de naturaleza diferente y cada alerta se cierra con su propia corrección.

8. Borrar vs corregir un secreto. Borrar la línea no quita el valor del historial de git, la credencial sigue siendo válida y además es conocida. Corregir de verdad es rotarla en el proveedor y moverla a una variable de entorno o gestor de secretos.

9. VEX, ignorar la alerta no deja constancia ni justificación, un VEX declara de forma verificable que una vulnerabilidad existe en el componente pero no es explotable en tu producto, y por qué. El VEX actual sigue siendo una plantilla sin CVE ni producto reales, por lo que todavía no constituye una declaración válida.

10. Instalador y caso Trivy 2026. Comprueba la versión fijada y la suma SHA-256 antes de ejecutar el binario. No garantiza que esa versión no sea maliciosa de origen ni protege de cambios futuros.

11. Código limpio, historial no. Gitleaks sobre el código actual no ve nada porque los secretos ya no están, el historial conserva los commits antiguos. La rotación de credenciales cierra el riesgo moveiendo los valores a variables de entorno y el .gitleaksignore no lo cierran.

12. Ratchet con pip-audit. Si se exige desde el principio, el repositorio, que arranca con dependencias vulnerables, no podría fusionar nada. Se exige cuando ya está limpio y a partir de ahí solo puede mejorar.

13. Alerta vs check obligatorio. Una alerta de Dependabot informa, el check SCA - pip-audit bloquea el merge del PR si introduces una dependencia vulnerable.

14. gh attestation verify. Demuestra que el archivo fue construido por tu workflow de GitHub en tu repositorio y que no se ha alterado desde entonces. No demuestra que el código esté libre de vulnerabilidades. SHA256SUMS solo prueba integridad, si alguien reemplaza archivo y sumas, el hash coincide.

15. Canal privado. Un Issue es público, publica la vulnerabilidad antes de que exista el parche. SECURITY.md indica cómo y dónde reportar, y qué versiones tienen soporte.

16. Maintained = 0. No es un problema de seguridad del código: es una práctica de proyecto reciente o sin actividad. Enseña que una métrica señala algo concreto y hay que entender qué mide antes de reaccionar.

17. 
---
## Bloque final — Publicar y demostrar (Partes O–T)
### O. Secretos en el historial (Gitleaks)
| Escaneo | Comando | N.º de hallazgos | Commit(s) donde aparecen |
|---|---|---|---|
| Código actual, reglas por defecto | `gitleaks dir app` | 0 | Ninguno |
| Historial, reglas por defecto | `gitleaks git .` | 2 | d95528a042b2a648967a9d8fbcd0f1c868b091b1 |
| Historial, con regla propia | `gitleaks git . -c .gitleaks.toml` | 2 | d95528a042b2a648967a9d8fbcd0f1c868b091b1 |
| Historial, tras .gitleaksignore | `gitleaks git . -c .gitleaks.toml` | 0 | Ninguno nuevo; los 2 conocidos están baselined |
El código actual está limpio porque las credenciales se eliminaron de la versión vigente y se reemplazaron por variables de entorno; el historial conserva el commit que las añadió. Rotar las credenciales en el proveedor cerró el riesgo operativo; borrar la línea o añadir `.gitleaksignore` solo evita que la filtración vuelva a utilizarse como hallazgo. La baseline registra exclusivamente los dos fingerprints conocidos y no desactiva la detección de secretos nuevos.
### P. Puertas obligatorias en main
| Check | ¿Exigido en main? | Resultado en el PR de prueba (test/puerta-sca) |
|---|---|---|
| SAST - SonarQube Cloud |  |  |
| SAST - CodeQL |  |  |
| SCA - pip-audit |  |  |
| Secretos - Gitleaks | |  |
### Q. Divulgación coordinada (simulacro)
- Informe recibido de (usuario de GitHub): Pendiente; requiere crear y revisar el simulacro en GitHub.
- Identificador del borrador de aviso (GHSA-…): Pendiente.
- Severidad y vector CVSS: Pendiente.
- CWE: Pendiente; el caso de práctica corresponde a CWE-89.
- Versiones afectadas / versión corregida: Pendiente.
### R. Versión 1.0.0 verificable
| Comprobación | Comando | Resultado |
|---|---|---|
| Huellas SHA-256 | `sha256sum -c SHA256SUMS` |  |
| Procedencia (SLSA) | `gh attestation verify reportaudit-1.0.0.tar.gz --repo javisb0/reportaudit-lab` |  |
| SBOM atestado | `gh attestation verify reportaudit-1.0.0.tar.gz --repo javisb0/reportaudit-lab --predicate-type https://cyclonedx.org/bom` | |
| Archivo alterado | `gh attestation verify alterado.tar.gz --repo javisb0/reportaudit-lab` |  |
### S. Madurez (OpenSSF Scorecard)
| Check | Puntuación (0–10) | Qué la explica |
|---|---|---|
| Puntuación global |  | Ejecutar el workflow de Scorecard y consultar la rama principal |
| Security-Policy |  | La política debe existir en `SECURITY.md` |
| Signed-Releases |  | Debe comprobar si Scorecard reconoce las atestaciones de la Release |
| Dependency-Update-Tool |  | Dependabot está configurado; confirmar la puntuación remota |
| Vulnerabilities |  | Depende de las alertas cerradas y de las dependencias finales |
| Code-Review |  | Debe verificarse el historial de PR aprobados |
### T. Expediente de evidencias
Ver `docs/cra/expediente-evidencias.md`.


