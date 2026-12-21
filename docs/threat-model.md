# Modelo de amenazas (STRIDE) — APIShield

Alcance: el gateway, la API del panel, la base de datos, el panel y el laboratorio, tal como corren con
`docker compose up` en el laboratorio de Acme Andina (empresa ficticia). La API de la tienda (`demo/target`) es
vulnerable a propósito y está fuera de alcance: es lo que el gateway protege.

## Activos

- **Los datos de la API protegida**: pedidos, facturas, perfiles y el `password_hash` que la API filtra por error.
- **El contrato OpenAPI y la política**: si alguien los cambia, cambia lo que el gateway deja pasar.
- **La lista de bloqueos**: liberar a un atacante o bloquear a un cliente legítimo.
- **Los eventos del gateway**: son la evidencia de qué pasó.
- **Los tokens** de ingesta (laboratorio y CI) y de analista (personas), y las contraseñas de prueba de la tienda.

## Fronteras de confianza

1. Cliente de Internet → gateway (`127.0.0.1:9084`). Todo lo que llega aquí se trata como hostil.
2. Gateway → API protegida, en la red interna de Docker (la API no se publica).
3. Gateway → PostgreSQL, desde un hilo aparte, nunca durante una petición.
4. Navegador → nginx → API del panel, con token de analista para escribir.
5. Laboratorio / CI → API del panel (`POST /api/runs`), con el token de ingesta.

## STRIDE

| Amenaza | Ejemplo en APIShield | Control | Prueba |
|---|---|---|---|
| **S**uplantación | Un atacante envía `X-Forwarded-For` para esconder su IP y esquivar el bloqueo por fuerza bruta. | Esa cabecera solo se acepta si la conexión viene de una IP en `trusted_proxies`; de cualquier otra se ignora y se usa la IP real. | `test_forwarded_for_only_from_trusted_proxy` |
| **S**uplantación | Un cliente usa un token inventado para pasar el control de rol. | El gateway pregunta a la propia API quién es el token (`/me`); si no responde 200, 401. | `test_token_and_role_are_enforced` |
| **S**uplantación | Alguien libera un bloqueo con el nombre de otro analista. | El nombre sale del token, no del formulario; comparación en tiempo constante. | `test_release_needs_analyst_and_reaches_the_gateway` |
| **T**ampering | Asignación masiva: el cliente envía `"role": "admin"` en su perfil. | El cuerpo se valida contra el esquema con `additionalProperties: false`; no llega a la API. | `test_mass_assignment_and_bad_input_are_rejected_before_reaching_the_api` |
| **T**ampering | Un contrato con `$ref` remoto hace que el gateway descargue un esquema del atacante. | Solo se aceptan referencias locales `#/...`; también se rechazan las circulares. | `test_external_or_missing_refs_are_rejected`, `test_circular_ref_is_rejected` |
| **T**ampering | Subir un reporte falso "sin hallazgos" al panel. | `POST /api/runs` exige el token de ingesta y valida la forma del reporte. | `test_runs_need_ingest_token_and_valid_shape` |
| **R**epudio | "Yo no liberé a esa IP." | Cada liberación guarda quién, cuándo y por qué (motivo obligatorio) en la bitácora. | `test_release_needs_analyst_and_reaches_the_gateway` |
| **I**nformación | BOLA: un cliente lee el pedido de otro. | `x-apishield.owner_field`: el gateway compara el dueño del objeto con quien pregunta y responde 404. | `test_bola_is_blocked_but_owner_and_admin_can_read` |
| **I**nformación | La API devuelve `password_hash` u otros campos internos. | Se quitan de la respuesta los campos que el contrato no documenta, y queda el evento. | `test_undocumented_fields_are_removed_from_responses` |
| **I**nformación | Un error 500 muestra la traza con rutas o claves internas. | El gateway reemplaza cualquier 5xx por un 502 genérico. | `test_upstream_errors_are_hidden` |
| **I**nformación | Escaneo de rutas (`/.env`, `/actuator/env`, `/graphql`). | Lo que no está en el contrato responde 404 sin llegar a la API. | `test_unknown_route_and_method_are_blocked_and_logged` |
| **D**enegación | Fuerza bruta contra el login. | 5 fallos en 5 minutos bloquean la IP 15 minutos (configurable); el bloqueo vence solo. | `test_bruteforce_blocks_only_the_attacker`, `test_block_expires` |
| **D**enegación | Ráfaga de peticiones o cuerpos gigantes. | Límite por cliente (120 cada 10 s) y de cuerpo (64 KB); las tablas internas tienen tope para que IP falsas no llenen la memoria. | `test_rate_limit_and_body_size` |
| **D**enegación | La base de datos cae y el gateway deja de responder. | Los eventos van a una cola y se escriben desde otro hilo; si registrar falla, el tráfico sigue. | `test_sink_failure_never_breaks_traffic` |
| **E**levación | Un cliente llama `/admin/reports`. | `x-apishield.role`: exige el rol consultando la identidad del token. | `test_token_and_role_are_enforced` |
| **E**levación | El token de ingesta sirve para liberar bloqueos. | Son tokens distintos; el de ingesta responde 401 en las acciones de analista. | `test_release_needs_analyst_and_reaches_the_gateway` |

## Riesgos aceptados

- **El bloqueo es por IP.** Un atacante con muchas IP (botnet) reparte los intentos. Lo siguiente sería contar también
  por usuario atacado y pedir CAPTCHA o MFA, pero bloquear por usuario permite a un atacante dejar fuera a una persona.
- **Clientes detrás de la misma IP** (una oficina con NAT) comparten el contador de fallos: el panel permite liberarlos.
- **El control de dueño depende del contrato**: si a una operación le falta `owner_field`, el gateway no la protege
  contra BOLA. La corrección de fondo está en la API; el gateway es una segunda capa.
- **Los bloqueos viven en una sola instancia** con recarga desde PostgreSQL cada 2 s; con varias réplicas haría falta
  un almacén compartido (Redis) para el conteo de fallos.
- **Leer el panel no exige token**: escucha solo en `127.0.0.1`. Con usuarios reales exigiría sesión (OIDC).
- **No se validan cabeceras ni cookies** contra el contrato, ni esquemas con `oneOf`/`anyOf` al filtrar respuestas.
