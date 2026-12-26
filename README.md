# APIShield

[![CI](https://github.com/carlosatencia27/apishield/actions/workflows/ci.yml/badge.svg)](https://github.com/carlosatencia27/apishield/actions/workflows/ci.yml)

> **In English:** an API security gateway that enforces an OpenAPI contract, plus a fuzzer that generates its tests from that same contract. The lab sends identical traffic with and without the gateway to compare results. Python, PostgreSQL, TypeScript and Docker, with synthetic data.

**Gateway de seguridad para APIs que hace cumplir el contrato OpenAPI, y fuzzer que genera sus pruebas a partir de ese
mismo contrato.** Laboratorio con la tienda en línea de **Acme Andina** (empresa ficticia) y datos sintéticos.

![Panel de APIShield](docs/panel.png)

> Proyecto de portafolio. Solo se probó en un laboratorio propio. El fuzzer hace peticiones reales: úsalo solo contra
> APIs propias o con permiso. Ver [SECURITY.md](SECURITY.md).

## El problema

Las APIs son hoy la principal puerta de entrada de los ataques, y sus fallas típicas no son de dependencias sino de
lógica: una persona lee el pedido de otra (BOLA), cambia su propio rol enviando un campo de más, la respuesta trae
datos internos, el login acepta miles de intentos. Los escáneres de dependencias no ven nada de eso, y corregir cada
API toma semanas.

APIShield ataca el problema desde dos lados con **una sola fuente de verdad, el contrato OpenAPI**:

1. **El fuzzer** lee el contrato y genera las pruebas que demuestran esas fallas (OWASP API Security Top 10 2023).
2. **El gateway** se pone delante de la API y no deja pasar nada que el contrato no permita, mientras el equipo corrige
   la API de fondo.

## Probarlo en 1 comando

Necesitas Docker.

```bash
docker compose up --build -d --wait db target gateway api web
docker compose run --build --rm lab
```

1. Abre <http://localhost:8084> (cada panel del portafolio usa su propio puerto: SecureFlow 8080, VulnTrack 8081,
   AccessFlow 8082, SentinelSOC 8083 y APIShield 8084).
2. El laboratorio envía el **mismo tráfico** (83 peticiones normales y 31 ataques) **sin y con gateway**, y corre el
   fuzzer contra los dos. Termina con `laboratorio: todo dio lo esperado`.
3. Para liberar a un cliente bloqueado necesitas un token de analista:
   `docker compose exec api cat /run/lab-secrets/analysts`
4. El gateway queda en <http://localhost:9084>. La API vulnerable **no** se publica.
5. Para apagar y borrar todo: `docker compose down -v`.

## Arquitectura

```mermaid
flowchart LR
  C[Clientes y atacantes] -->|HTTP| G[Gateway APIShield<br/>:9084]
  G -->|solo lo que el contrato permite| T[API de la tienda<br/>vulnerable a propósito]
  G -->|¿quién es este token? /me| T
  G -. cola de eventos y bloqueos .-> DB[(PostgreSQL)]
  OA[[openapi.yaml + policy.yml]] --> G
  OA --> F[Fuzzer]
  F -->|pruebas generadas| T
  F -->|las mismas pruebas| G
  L[Laboratorio / CI] -->|reportes con token de ingesta| A[API del panel]
  A --> DB
  W[Panel React :8084] --> A
```

- **`src/apishield/spec.py`** lee el contrato (solo `$ref` locales).
- **`src/apishield/gateway.py`** es el gateway.
- **`src/apishield/fuzzer.py`** es el fuzzer.
- **`src/apishield/traffic.py`** es el tráfico etiquetado del laboratorio.
- **`backend/apishield_api/`** tiene la API del panel y el gateway conectado a la base. El gateway escribe en la base
  desde otro hilo, nunca durante una petición.
- **`demo/target/`** es la API vulnerable, su contrato y la lista de fallas sembradas (`vulns.yml`).

## Qué hace el gateway con cada petición

| Paso | Si falla | Contra qué protege |
|---|---|---|
| ¿Cliente bloqueado? | 403 | fuerza bruta en curso |
| Límite por cliente (120 cada 10 s) | 429 | abuso y consumo excesivo (API4) |
| Ruta y método están en el contrato | 404 / 405 | escaneo, APIs ocultas (API9) |
| Parámetros y cuerpo cumplen el esquema, sin campos de más | 400 | asignación masiva (API3), entradas que rompen la API (API8) |
| Hay token si la operación lo exige | 401 | autenticación rota (API2) |
| Rol requerido (`x-apishield.role`) | 403 | función de administración abierta (API5) |
| El objeto es de quien pregunta (`x-apishield.owner_field`) | 404 | BOLA (API1) |
| La respuesta solo trae campos documentados | se quitan | exposición de datos (API3) |
| La API respondió 5xx | 502 genérico | filtrar trazas internas |
| 5 logins fallidos en 5 min | bloqueo 15 min | fuerza bruta (API2/API4) |

Para saber quién es el dueño de un token, el gateway pregunta a la propia API (`/me`) y guarda la respuesta 30 s.
El contrato solo necesita dos extensiones (`role` y `owner_field`) para lo que OpenAPI no expresa.

## Métricas (pruebas automáticas)

`apishield metrics` monta todo en memoria y compara contra una verdad conocida: `demo/target/vulns.yml` lista las 7
fallas sembradas en la API, y el tráfico etiqueta cada petición como `legit` o `attack`. CI falla si cualquiera de
estos números cambia:

| Medida | Sin gateway | Con gateway |
|---|---|---|
| Ataques que tuvieron éxito (2xx o 5xx), de 31 | 8 | **0** |
| Respuestas que dejaron salir `password_hash` | 9 | **0** |
| Peticiones legítimas bloqueadas, de 83 (incluye un login con la clave mal escrita) | 0 | **0** |
| Hallazgos del fuzzer | 7 | **0** |

| Fuzzer contra la API sin protección | Valor |
|---|---|
| Verdaderos positivos (fallas sembradas encontradas) | 7 de 7 |
| Falsos positivos | 0 |
| Verdaderos negativos (controles bien hechos que no marcó) | 24 |
| Precisión / exhaustividad | 1.0 / 1.0 |

Algunos ataques no los frena el gateway sino la API, y se cuentan como detenidos sin atribuírselos al gateway:

- **Fuerza bruta:** de 15 intentos, los 4 primeros llegan a la API, que los rechaza. El quinto activa el bloqueo y desde
  ahí ni siquiera la clave correcta entra.
- **BOLA sobre facturas:** esa ruta ya está bien hecha en la API.

Además, `pytest` corre 29 pruebas, entre ellas:

- Una por cada paso del gateway.
- La expiración del bloqueo.
- Que `X-Forwarded-For` solo se acepta de un proxy de confianza.
- Que un error al registrar no corta el tráfico.
- Que el fuzzer deshace la asignación masiva.
- Pruebas negativas de la métrica: con una política permisiva, o con una verdad equivocada, la métrica **falla**.

Además verifiqué las pruebas a mano rompiendo el gateway a propósito de tres formas: sin el control de dueño, sin
filtrar campos y sin exigir token. Cada vez fallaron 3 pruebas.

## Usarlo con tu propia API

```bash
pip install .
apishield fuzz --spec tu-openapi.yaml --target http://localhost:8000 --users-file usuarios --out reporte
```

- **`usuarios`** tiene la forma `ana=clave,bruno=clave`: dos cuentas normales de prueba.
- **`reporte`** guarda `report.json` y `report.md`. El comando sale con código 2 si hay hallazgos, así sirve de
  compuerta en CI.
- **Para el gateway**, define `APISHIELD_UPSTREAM`, `APISHIELD_SPEC` y `APISHIELD_POLICY` y corre
  `uvicorn apishield_api.gateway_app:create_app --factory`.

## Limitaciones y qué mejoraría

- **Se probó solo contra la API del laboratorio**, que diseñé yo. Contra una API real el fuzzer va a necesitar más
  casos: paginación, IDs no numéricos, OAuth y otros tipos de contenido.
- **El fuzzer solo encuentra BOLA si hay una lista** (`/orders`) junto al detalle (`/orders/{id}`), y solo prueba la
  asignación masiva con `role`, `is_admin` y `credit_limit`.
- **El bloqueo por fuerza bruta es por IP.** Una botnet lo reparte, y una oficina con NAT comparte el contador (el panel
  permite liberarla). Ver el [modelo de amenazas](docs/threat-model.md).
- **El gateway es estricto:** rechaza parámetros que no están en el contrato. Si los clientes agregan `utm_source`, hay
  que documentarlo.
- **No valida cabeceras ni cookies**, y al filtrar respuestas no entiende `oneOf`/`anyOf`.
- **Una sola instancia:** con varias réplicas, el conteo de fallos debería vivir en Redis.
- **No reemplaza corregir la API.** Es una segunda capa mientras se corrige.

## Seguridad del propio proyecto

- [Modelo de amenazas STRIDE](docs/threat-model.md) y [política de seguridad](SECURITY.md).
- Sin secretos en el repositorio: tokens y contraseñas de prueba se generan en un volumen de Docker.
- Contenedores sin root, nginx sin privilegios con CSP estricta, todo publicado solo en `127.0.0.1`.
- CI: pruebas en Python 3.11–3.13, métricas, compilación del panel, el laboratorio completo en Docker, y escaneo con
  Gitleaks, Semgrep y Trivy (las mismas imágenes fijadas que usa SecureFlow).

## Licencia

MIT

---

**Created By: Carlos Atencia**
