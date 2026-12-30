# Avance de kp-icons

El diseño está en [README.md](README.md) y no cambia. Aquí va lo que sí cambia.

| Paso | Estado |
|---|---|
| 1. Crate vacía y normas | Hecho |
| 2. Interfaces vacías | Hecho |
| 3. Comparar con lo que hay hoy | Hecho |
| 4. Escribir cada parte | Hecho |
| 5. Conectar Desktop | Hecho y visto en una sesión aparte, con otra bóveda |
| 6. Borrar lo viejo | Hecho |
| 7. Conectar Android | Compila. No se ha instalado ni visto en el teléfono |

## Cómo se reutiliza sin ensuciar

1. Cada parte se escribe desde el README y su interfaz, sin mirar lo viejo.
2. Después se abre lo viejo para buscar **casos** que ya costaron un fallo, no código.
3. Un trozo se copia solo si es mejor que lo escrito y cumple las normas.
4. Al final, un subagente compara el README con el código, norma por norma.

## Lo que hay hoy

| Pieza | Líneas | Qué se hace |
|---|---|---|
| `favicon_service.cpp` y `.h` | 366 | Se tira. Se guardan los casos de sus pruebas |
| `entry_icons.cpp` y `.h` | 255 | Se queda la forma del `QQuickAsyncImageProvider`; lo demás se tira |
| `entry_icon_image.cpp` y `.h` | 120 | Se tira |
| `kp-icon-cache` | 259 | Se tira: usa claves propias (norma 1) |
| `kp-backend/entry_icons.rs` | 205 | Se tira: cuatro enganches globales |
| `icon_cache.rs` de Desktop | 51 | Se tira |
| `kp-core/entry_icon.rs` | 204 | Se reutiliza la validación estricta del PNG, con errores con tipo |
| `kp-core/vault/icon.rs` | 51 | Se queda: decide qué icono lleva un elemento, y eso no es de esta crate |

### Fallos de hoy que desaparecen

- Si la portada pasa de 256 KB se descarta entera, y el sitio se queda sin icono.
- Se comprueba el nombre del sitio pero no su IP: un nombre público puede llevar a la red local.
- Primero se pide `/favicon.ico`, que suele ser el más pequeño, y de la página se toma el primero que
  aparece, no el mejor.
- «No tiene» se olvida al cerrar: cada arranque vuelve a preguntar a los mismos sitios.
- Un icono guardado no se renueva nunca.
- La misma imagen elegida dos veces se guarda dos veces.

### Casos que hay que respetar

- Veinte pedidos del mismo sitio son una descarga, y lo visible adelanta a lo que está en cola.
- Seis a la vez como mucho; una descarga que falla o se cancela libera su sitio.
- El tiempo máximo corta también una respuesta a medias.
- El tope de bytes se aplica mientras llegan, no al final.
- Una redirección solo lleva a otro sitio público.
- Un nombre reservado (`local`, `internal`, `test`, `onion`…), una IP o una dirección con puerto no
  tienen icono.
- Qt puede destruir la respuesta justo después de `finished`: es lo último que se hace.
- D-Bus manda los píxeles sin multiplicar por el alfa y `draw` los da multiplicados.

### Lo que se pierde

- El perfil de color de una foto: `image` no lo aplica y los tonos muy vivos salen algo más apagados.

## Cómo se resolvió lo que el diseño no detalla

- **Cuándo se espera a otro equipo:** lo que ya se le pidió con `request` no se descarga hasta que
  responda o pase el mismo tiempo que se le da a un sitio.
- **Al llegar al límite de RAM** no entran más iconos de sitios. Nunca se saca uno, porque la RAM es lo
  que luego se guarda. Un `Custom` entra siempre.
- **D-Bus y QML necesitan saber si un icono cambió:** cada app lleva la cuenta con `Observer`.

## Lo que cambió al escribirlo

En las interfaces del README:

- `Storage::add` y `Storage::replace` devuelven el `BlobId`: sin él, la crate no sabe qué fila juntar luego.
- `AddError` tiene también `Seal(SealError)`: al elegir una imagen puede fallar OpenPGP.
- `downloads = 0` es «no descargar nada». Lo usa Android con el ajuste apagado o si la regla de la VPN no deja.
- El paquete de cada clave guarda también qué otras claves ven cada icono.
- `qt.rs` publica `install` y `address`.

Fuera de la crate:

- Desktop y Android: `SessionHello.icons_version` y el mensaje `IconsPart` (37). Se pide al conectar y cada vez que los
  elementos usan otros iconos.
- El formato de la bóveda y el de las copias cambian en los dos y siguen siendo la versión 1: no hay migración, se empieza
  de cero. Una bóveda de antes no se abre.
- `kp-ffi` da a Android `VaultIcons` e `icon_site`.

## Lo que encontró el validador

Un subagente comparó el README con el código y las interfaces, norma por norma. Arreglado:

- **Cada desbloqueo volvía a descargar los iconos visibles que ya estaban guardados:** la lista los pedía mientras se
  abría el blob. Ahora se comprueba justo antes de descargar.
- «No permitido» se guardaba como «no tiene» durante 7 días, aunque fuera culpa de la red de ese momento. Ahora no se
  guarda y se reintenta en un día.
- Un icono caducado que se pedía a otro equipo perdía su turno, y su cuenta de fallos se borraba.
- Si una clave no se podía leer, las demás se quedaban sin pedir lo que les faltaba.
- Con `RUST_LOG=debug`, las librerías de red de Desktop escribían los sitios.
- Desktop echaba la culpa a la imagen cuando lo que fallaba era guardarla.

## Comparado con la extracción anterior (2026-12-30)

Los dos caminos contra 190 sitios públicos, con el mismo cliente:

- **Arreglado: el importador pedía el icono de Apple.** También la ficha en Android. Ahora se pide siempre el normal, y el
  de Apple queda para cuando no hay otro.
- **Arreglado: SVG en negro o vacíos.** 4 de 41 usaban `:root`, `var()` o `color(display-p3 …)`, que `usvg` no entiende. Se
  rechazan como los que llevan texto, y se usa el siguiente icono del sitio.
- **Falta decidir: `/favicon.ico` como último recurso.** Antes era lo primero que se pedía. Si la portada no responde a
  tiempo, ahora no se prueba. Pasó en 1 de 190.
- **Falta decidir: el logo del gestor en el asistente inicial.** No sale, porque sin bóveda no hay iconos abiertos.

## Decidido por la persona

- **«Solo por VPN» en Desktop no cuenta para los iconos.** Con la VPN puesta, el sistema ya los lleva por ella. En Android
  sí se respeta.
- **El tope sigue en 64 MB de iconos en RAM.** Por el relleno, más de 32 MB ocupan 64 en disco, y entonces la copia de
  seguridad entera no cabe en su límite, que también es 64.

## Lo que queda distinto o falta

- «Hasta tres» intentos por sitio son tres para la versión normal y tres para la de Apple.
- Con dos equipos conectados, la primera respuesta termina la espera del otro.
- La espera de un sitio que no responde vive en RAM: al bloquear se olvida.
- Las apps dicen a la crate solo las claves abiertas de cada icono. Un `Custom` compartido con una clave cerrada llega a
  su blob la próxima vez que las dos estén abiertas.
- Si el sistema tiene un proxy definido, el nombre lo resuelve el proxy y la IP no se comprueba.
- En Android, entre que se cae la VPN y el sistema avisa, una descarga ya empezada puede seguir un instante.
- No muestran el icono: en Desktop, los conflictos, lo borrado en otros dispositivos y el historial de contraseñas; en
  Android, una versión antigua (enseña el dispositivo) y las sugerencias del teclado.

- Android no tiene pantalla para elegir una imagen. Las que se eligen en Desktop sí se ven, y se conservan al editar.
- Android trae las descargas apagadas, como antes. Sin ellas solo llegan los iconos de los otros dispositivos.
- Al bloquear Android, las imágenes dibujadas se borran en el momento y la memoria de Rust justo después, en otro hilo:
  antes guarda lo pendiente.
- Al pasar los bytes entre Kotlin y Rust queda una copia que nadie puede borrar a mano. La recoge Java cuando toca.
- Si llegan elementos nuevos con otro equipo conectado, hasta seis descargas pueden haber empezado antes de preguntarle.
- Un icono que ven varias claves se pide por una sola de ellas.
- Desktop no usa `close_key`: su bóveda se abre y se cierra entera.
- D-Bus (KRunner, Plasma) no sabe el color del texto, así que los SVG que lo siguen salen en un gris neutro.
- Las carpetas siguen con el nombre de un icono del tema. No son elementos y el diseño no las menciona.
- El selector de iconos de Plasma solo enseña los que tiene el tema en uso.
- Los logotipos del importador salen genéricos si todavía no hay una bóveda abierta.

## Ideas para después

- Iconos escritos dentro de la propia página (`data:`).
