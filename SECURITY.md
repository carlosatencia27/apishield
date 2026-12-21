# Política de seguridad

## Uso permitido

APIShield es un proyecto de portafolio. Se probó **solo** en un laboratorio propio (empresa ficticia Acme Andina) con
datos sintéticos.

- El **fuzzer** hace peticiones reales y cambia datos (y los restaura cuando puede): úsalo solo contra APIs propias o con
  permiso escrito de quien las administra.
- `demo/target` es una API **vulnerable a propósito** (BOLA, asignación masiva, exposición de `password_hash`, login sin
  límite, error 500 y una función de administración abierta). El compose no la publica: solo es accesible dentro de la
  red del laboratorio. No la despliegues en ningún servidor.

## Reportar una vulnerabilidad

Abre un aviso privado en la pestaña **Security → Report a vulnerability** de este repositorio. No publiques el detalle en
un issue. Incluye pasos para reproducir y el impacto. Respondo en un máximo de 7 días.

## Prácticas del proyecto

- Ningún token ni contraseña vive en el repositorio. El compose genera tokens y contraseñas de prueba aleatorias en un
  volumen de Docker.
- Liberar un bloqueo exige token de analista; subir reportes exige un token de ingesta distinto. Cada liberación guarda
  quién, cuándo y por qué.
- El gateway nunca toca la base de datos durante una petición, y un error al registrar no corta el tráfico.
- Contenedores sin root; panel servido por nginx sin privilegios con CSP estricta; solo se publica en `127.0.0.1`.
- CI con pruebas, métricas que fallan si el gateway deja pasar un ataque, y escaneo de código, secretos y dependencias.
