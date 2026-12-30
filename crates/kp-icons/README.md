# kp-icons

El componente de iconos de KryptoPass, el mismo en Desktop y en Android. Los trae de Internet, los
limpia, los cifra, los guarda, los renueva, los entrega y los comparte entre equipos. Quien lo usa
pide un icono y lo recibe; no sabe de red, caché, caducidad ni cifrado.

> **Diseño aprobado y congelado el 30 de diciembre de 2026.** Es la referencia para escribir el código:
> si el código no encaja, se cambia el código. Si aparece un hueco, se para, se anota en
> [AVANCE.md](AVANCE.md) y lo decide la persona. Nadie más cambia este archivo ni las interfaces.

## Cómo funciona

| Momento | Qué pasa |
|---|---|
| **Desbloqueas** | Abre el blob de iconos (unos 140 ms) y pasa entero a la RAM |
| **Ves la lista** | Cada icono sale de la RAM, sin disco ni red |
| **Falta uno o caducó** | Se lo pide a otro equipo tuyo; si nadie lo tiene, lo descarga. Luego avisa |
| **Entra una imagen como archivo** | La limpia, la pone en la RAM y la guarda en el acto |
| **Algo cambió** | Cifra la RAM otra vez y reemplaza el blob (unos 25 ms con 2 MB) |
| **Otro equipo te pide** | Saca eso de la RAM y lo cifra en un blob pequeño |
| **Te llega ese blob** | Lo abre, lo valida, lo junta en la RAM y guarda |
| **Bloqueas** | Cancela descargas, guarda lo pendiente y borra la RAM |

```text
   sitio ──► fetch ──┐
                     ├──► clean ──┐
   archivo ──────────┘            ▼
                              ┌────────┐ ──► get ──► pantalla
   otro equipo ◄── exchange ─►│ memory │
                              └────────┘ ◄─► storage ──► base de datos
```

## Qué hace y qué no

| Hace | No hace |
|---|---|
| Descargar el icono de un sitio | Decidir qué icono lleva un elemento |
| Limpiar cualquier imagen, SVG incluido | Colocarla en la pantalla |
| Dibujarla al tamaño que se pida | Elegir el tema claro u oscuro |
| Evitar duplicados | Abrir la conexión con otro equipo |
| Administrar su tabla | Abrir la base de datos |
| Decidir qué se cifra y cuándo | Conocer las claves: recibe quien cifra |
| Armar y juntar los blobs que viajan | Mostrar textos a la persona |

## Normas

El código nuevo y el que se copie de otro sitio cumplen todas. Se citan por su número al revisar.

**Seguridad**

1. **Solo OpenPGP.** Prohibido el envelope encryption: ninguna clave propia, ni al azar ni derivada
   con hash, HMAC o HKDF, aunque se guarde dentro de un mensaje OpenPGP. SHA-256 es el nombre de un
   contenido, nunca una clave.
2. **El disco no delata sitios.** Host, SHA-256 y fechas van cifrados. En claro solo hay un UUID al
   azar, la clave y un tamaño redondeado.
3. **Los registros tampoco.** Ni host, ni SHA-256, ni ruta: etapa, duración, cantidad y tipo de error.
4. **Todo lo de fuera es hostil:** la página, la imagen y lo que llega de otro equipo. Cada lectura
   tiene un tope y nada se guarda sin rehacerlo o validarlo.
5. **La red no nos identifica** ni llega a la red local de la persona.
6. **Al bloquear no queda nada en RAM.**

**Diseño**

7. **Una parte, una responsabilidad.** `fetch` no sabe que existe un disco; `storage` no sabe que
   existe una red. Solo `service` los junta.
8. **No importa ninguna otra crate de KryptoPass.** La base de datos y el cifrado entran como
   traits. Por eso sirve igual en Desktop y en Android. Qt solo entra con la feature `qt`.
9. **Un solo dueño de lo que cambia.** Lo demás que comparten los hilos es inmutable.
10. **Nunca bloquear a quien pide.** `get` solo mira la RAM.
11. **Errores con tipo**, sin textos para personas.
12. **Sin compatibilidad con lo anterior.** No hay migraciones ni formatos viejos.
13. **Configuración, no constantes.** Cada parte recibe un struct con sus opciones y un `Default`
    sensato. Una constante solo vale para lo que nadie puede cambiar sin romper algo, como el formato.
14. **Reutilizar no es copiar.** Lo que venga de otro sitio entra solo si cumple estas normas y queda
    más simple que donde estaba.

## Partes

```text
kp-icons/
├── src/
│   ├── lib.rs          API pública
│   ├── icon.rs         los tipos
│   ├── config.rs       las opciones y sus valores por defecto
│   ├── fetch.rs        obtener el icono crudo de Internet
│   │   ├── client.rs     HTTP con límites
│   │   ├── address.rs    a qué direcciones se puede ir
│   │   ├── page.rs       leer el HTML
│   │   └── choose.rs     elegir entre los iconos que ofrece
│   ├── clean.rs        de una imagen cualquiera a una limpia, SVG o PNG
│   ├── draw.rs         de una imagen limpia a píxeles
│   ├── memory.rs       los iconos en RAM, y cómo se juntan dos grupos
│   ├── freshness.rs    caducidad y reintentos
│   ├── storage.rs      lo que se le pide a la base de datos y a OpenPGP
│   │   └── message.rs    el contenido de un blob
│   ├── exchange.rs     los mensajes para pedir y responder a otro equipo
│   ├── service.rs      el hilo que lo coordina todo
│   │   └── queue.rs      qué se descarga y en qué orden
│   └── qt.rs           lado Rust del puente con Qt
└── native/             lado C++ del puente con Qt
```

## Los datos

```rust
enum Icon {
    Site(SiteIcon),
    Custom(CustomIcon),      // cualquier imagen que entró como archivo: no caduca
}

struct SiteIcon {
    host: Host,
    normal: Option<Image>,
    touch: Option<Image>,    // el de Apple: grande y con fondo
    fetched_at: Timestamp,
    ttl: Duration,
}

struct Image {
    id: ImageId,             // SHA-256 del contenido: dos iguales son la misma
    content: CleanImage,     // SVG o PNG; solo lo construye `clean`
}

enum Kind { Normal, Touch }  // cuál se pide; por defecto, `Normal`

enum Format {                // interno: la app no lo ve
    Png,
    Svg { follows_text: bool },
}
```

- `Kind` es qué versión se quiere y `Format` cómo está hecha: cualquiera de las dos puede ser SVG.
- El elemento solo guarda una referencia: «el de este host» o «esta imagen». Diez cuentas del mismo
  sitio usan un icono, y renovarlo no toca ningún elemento.
- Las dos versiones de un sitio van y caducan juntas. Si falta la que se pide, se entrega la otra.
- Un sitio sin icono también se recuerda, con las dos vacías. Si no, se le preguntaría siempre.
- **`Custom` es cualquier imagen que entró como archivo.** Sigue el mismo camino, sin `fetch`:
  `clean`, RAM y blob. De dónde salió el archivo no importa: lo subió la persona o lo leyó la app.

## fetch: el icono crudo

Entra un `Host` y sale lo que ofrece el sitio, del mejor al peor; luego se baja uno tal como viene. No
sabe de elementos, caché ni disco.
`Fetcher` no guarda nada que cambie: se clona y se comparte entre tareas y conexiones.

1. Pide la portada y lee hasta `</head>` o hasta el tope.
2. Busca `<link rel="icon">`, `apple-touch-icon` y `<base>`.
3. Los ordena: **primero el SVG,** luego el más pequeño de 128 px o más, y luego el resto de mayor a
   menor. Si la página no declara ninguno, `/favicon.ico`.
4. Apple: solo si la página lo declara, para no hacer pedidos a ciegas.
5. Si `clean` rechaza uno, se prueba el siguiente, hasta tres.

Responde **lo que ofrece**, **no tiene**, **no responde** o **no permitido**. Cada caso se reintenta
distinto.

| Pieza | Con qué | Por qué |
|---|---|---|
| HTTP | `reqwest` 0.12 con `rustls` | Ya está en el proyecto y se puede compartir entre tareas |
| HTML | `html5gum` | Lee por trozos según el estándar y sin construir la página |
| Direcciones | Resolutor DNS propio dentro de `reqwest` | Se conecta a la misma IP que se comprobó |

- Prueba `https` y, si no responde, `http`: un icono es público. Lo que venga por `http` puede haber
  sido cambiado en el camino, y por eso `clean` no se fía de nada.
- Solo nombres públicos. La IP también se comprueba, para que un nombre público no lleve a la red
  local. Cada redirección cumple lo mismo.
- Sin cookies, sin `Referer` y sin `ETag`. El `User-Agent` se configura.

## clean: la imagen limpia

Entra una imagen desconocida y sale una `CleanImage`, pequeña y sin metadatos. Siempre la lee y la
vuelve a escribir; nunca guarda los bytes originales. Nadie más construye una `CleanImage`, así que
tener una demuestra que está limpia. Sus bytes no salen de esta crate.

**Un SVG sigue siendo SVG.** Todo lo demás acaba en PNG.

| Entra | Con qué | Por qué esa versión |
|---|---|---|
| SVG | `resvg`, fija en `=0.50.0` | La 0.51 pide Rust 1.89 y el proyecto usa 1.85 |
| PNG, JPEG, WebP, ICO | `image`, fija en `=0.25.6` | La 0.25.10 pide Rust 1.88 |

Un SVG es un documento, no una imagen, y por eso tiene más reglas:

- **No abre nada de fuera.** Por defecto la librería lee del disco los archivos que el SVG nombre. Se
  apaga, también para lo incrustado.
- **Al reescribirlo solo quedan formas y colores.** Desaparecen scripts, metadatos y rutas del equipo
  de quien lo dibujó.
- **Con texto o imágenes dentro se rechaza.** El texto depende de las fuentes de cada equipo, y la
  librería lo quita sin avisar: quedaría un icono vacío. En un sitio se prueba el siguiente icono.
- **Tiene un máximo de elementos,** para que uno hecho a mala idea no ocupe el procesador.
- **Si es de un solo color y pide el del texto** (`currentColor`), se recuerda, para pintarlo con el
  color del tema.

De las demás: de un ICO se toma la imagen más grande, y de una foto se respeta el giro antes de quitar
los metadatos.

Lo que llega de otro equipo se valida con las mismas reglas, sin reescribirlo: si cambiara un byte,
cambiaría su `ImageId`.

## draw: los píxeles

Entra una `CleanImage`, el tamaño y el color del texto; salen los píxeles listos para Qt o Android. Un
SVG se dibuja a ese tamaño exacto, así que siempre se ve nítido.

- **La app no sabe si es SVG o PNG.** Android no trae lector de SVG: con esto no lo necesita, y se ve
  igual en los dos.
- **Nadie más interpreta un SVG.** Solo se usa un lector, ya con lo peligroso apagado.
- **`resvg` solo se usa en `clean` y en `draw`.** Si algún día falla, se cambia ahí. Si ninguno
  sirviera, se quita `draw` y se entrega el archivo, para que lo dibuje cada app.

Probado con 605 SVG del sistema a 128 px, comparados con Chromium:

| Lector | Iguales | Se nota la diferencia |
|---|---|---|
| `resvg` | 603 | 2, y en los dos el distinto es Chromium: `resvg` y Qt coinciden |
| `librsvg` | 597 | 3 |
| El de Qt | 590 | 10: fondos negros, recortes y piezas de más |

`resvg` tarda 0,22 ms en la mitad de ellos y 38 ms en el peor, y suma 1,2 MB al programa. Son iconos de
aplicaciones y del escritorio: falta probarlo con los de sitios web.

## memory: la RAM

Todos los iconos, en SVG o PNG. `get` devuelve una referencia compartida, sin copiar. Los píxeles se
hacen con `draw` al pintar, y solo de lo visible.

**Juntar dos grupos** es una sola operación. Se usa al recibir de otro equipo y al recoger lo suelto:

- De un sitio, gana el más reciente. Una fecha futura cuenta como ahora, para que un reloj mal
  puesto no gane siempre.
- «No tiene» no borra una imagen que ya hay.
- De los `Custom` se quedan todos: si son iguales, son el mismo.

## storage: guardar

Con OpenPGP, lo que se guarda junto se abre junto, y cada mensaje cuesta lo mismo sea grande o
pequeño. Medido con una clave con contraseña: un icono, 141 ms; un blob con 172, 143 ms; 60 por
separado, 8,4 s, también en paralelo.

Por eso hay **una sola tabla, `icons`, con un blob por clave**. Es uno por clave, como el índice de
nombres, para que abrir una no revele los sitios de otra.

- El blob nuevo reemplaza al viejo en una transacción: siempre hay uno completo en disco.
- **A veces hay blobs sueltos y pequeños**, con el mismo formato: un `Custom` recién añadido, o lo
  que llegó con la bóveda bloqueada. Se juntan con el grande la próxima vez que se abre.
- El contenido es una cabecera y las imágenes seguidas. Al final, un relleno de bytes al azar hasta
  la siguiente potencia de dos, porque el tamaño exacto de una imagen delata el sitio. Son al azar porque
  OpenPGP comprime los ceros.

**Dos traits, los dos pequeños.** Esta crate dice qué necesita y cada app lo cumple a su manera:

| Trait | Operaciones | Desktop | Android |
|---|---|---|---|
| `Storage` | Leer los blobs de una clave, añadir uno suelto, reemplazar | `kp-store` | Su base de datos |
| `Seal` | Cifrar para una clave, abrir | `kp-openpgp` (GnuPG) | Su OpenPGP |

Con `Storage` el compilador solo le deja tocar iconos. Si importara la base de datos, tendría también
los elementos, las carpetas y los dispositivos.

## exchange: entre equipos

Solo arma y entiende los mensajes. **No sabe de conexiones:** llevarlos por la LAN o por Internet es de
Sync, un nivel más arriba. Son dos mensajes:

1. **Pedido:** «me faltan estos», con la fecha del que ya tiene si caducó. Sale de comparar lo que
   usan los elementos con lo que hay en la RAM.
2. **Respuesta:** un blob con los que el otro tiene, o más nuevos.

Los dos van cifrados para la clave, porque un dispositivo sin ella no debe saber qué sitios hay.

- **Primero los equipos propios, luego Internet.** Si un teléfono no llega a un sitio, le basta con
  que el PC tenga el icono. Y el sitio no ve al teléfono.
- **Si no hay ningún equipo conectado,** se descarga. Si tampoco se puede, queda pendiente hasta que
  uno se conecte o toque reintentar.
- **Se pide todo junto:** al conectar y después de cada ronda de Sync. Si falta uno, el pedido lleva
  uno; si faltan 172, los lleva todos en un mensaje.
- **Los `Custom` van igual,** por su `ImageId`. Para ellos es el único camino, porque no se pueden
  descargar.
- Quien responde tiene la bóveda abierta. Si quien pidió la bloquea antes de que llegue, el blob queda
  suelto y se junta al desbloquear.
- Sin versiones, firmas ni marcas de borrado: gana el más reciente. Llega por la sesión autenticada
  de un dispositivo de confianza.
- Nada resucita: solo se pide lo que usa algún elemento.

## freshness: caducar y renovar

- Un icono caduca a los 90 días y se renueva **cuando se va a mostrar**, no todos de golpe.
- Mientras tanto, y si el sitio falla, se ve el que hay.
- La renovación cuenta aunque la imagen sea la misma: así los demás equipos no la repiten.
- «No tiene» caduca a los 7 días.
- «No responde» se reintenta en una hora, y el doble cada vez hasta un día.
- Un `Custom` que no usa ningún elemento se borra a los 30 días. Uno de sitio, al caducar.

## service: el hilo

Un hilo con un runtime de Tokio. **Vive lo que dura la bóveda abierta** y no se crea uno por
operación. Sin bóveda abierta no hay servicio, así que no existe un estado «bloqueado» que se pueda
comprobar mal.

- **Nadie tiene que avisarle que termine.** Quien abre la bóveda es dueño de un `Icons`; al bloquear
  lo suelta y con eso se apaga. Los demás tienen un `IconsHandle`, que no lo mantiene vivo: después
  de bloquear, su `get` no devuelve nada.
- **Él avisa a los demás** con un callback, `Observer`: dice qué iconos llegaron o cambiaron.
- **La app le dice qué se usa,** no qué hacer. Con `set_used`, que recibe todos los iconos en uso y sus
  claves, él solo decide qué traer, qué pedir, para qué claves cifrar y qué borrar.
- **Primero la RAM, luego los otros equipos y al final Internet.** Nada se pide antes de terminar la
  carga, así que un icono guardado nunca se baja otra vez.
- **Cada sitio es una tarea** que nace y muere. Un `HashSet` con los sitios en curso hace que veinte
  pedidos iguales sean una descarga.
- **Lo visible va primero.** Tras importar 172 sitios hay una cola larga; si se abre uno que está al
  final, ese salta al principio.
- **Lo pesado va aparte** (`spawn_blocking`): decodificar fotos y OpenPGP. GnuPG, de uno en uno,
  porque su agente no hace dos a la vez.
- **Las escrituras se juntan:** se guarda tras un momento de calma, y al cerrar.
- **Cerrar una sola clave** (`close_key`) saca de la RAM los iconos que solo ella puede abrir.

## API pública

`Icons` es el dueño y solo lo tiene quien abre la bóveda. Los demás usan `IconsHandle`.

| | |
|---|---|
| `Icons::open` | Al desbloquear. Soltarlo es bloquear |
| `open_key`, `close_key` | Se abrió o se cerró una clave |
| `get` | La imagen del `Kind` pedido, al instante. Si falta o caducó, lo trae por detrás y antes que los demás |
| `CleanImage::draw` | Los píxeles, al tamaño pedido y con el color del texto |
| `set_used` | Todos los iconos que usan los elementos, al abrir y cuando cambien |
| `add` | Una imagen que entró como archivo |
| `Observer` | El aviso de que un icono llegó o cambió |
| `request`, `answer`, `accept` | Pedir a otro equipo, responderle y recibir |

## native: el puente con Qt

Pintar en QML una imagen que está en la RAM exige una clase de C++ (`QQuickAsyncImageProvider`), que
CXX-Qt no deja escribir en Rust. Eso es lo único que hay aquí: recibe el pedido de QML, llama a `get`
y a `draw`, y devuelve la imagen.

Va detrás de la feature `qt`, apagada por defecto, para que Core y Android compilen sin Qt. Android
no necesita puente propio: recibe los píxeles por `kp-ffi`.

## Configuración

`IconsConfig` junta la de cada parte:

| Parte | Opción | Por defecto |
|---|---|---|
| `fetch` | `User-Agent` | El de un navegador común |
| | Permitir `http` | Sí |
| | Página HTML | 256 KB |
| | Icono descargado | 1 MB y 1 megapíxel |
| | Tamaño buscado, si no hay SVG | 128 px |
| | Iconos que se prueban por sitio | 3 |
| | Tiempo por sitio | 5 s en total |
| | Redirecciones | 5 |
| `clean` | Imagen de un archivo | 10 MB y 50 megapíxeles |
| | PNG guardado | 256 px |
| | SVG guardado | 5.000 elementos |
| | Cualquiera de los dos | 512 KB |
| `freshness` | Caduca un icono | 90 días |
| | Caduca «no tiene» | 7 días |
| | Reintento | 1 hora, hasta 1 día |
| | `Custom` sin uso | 30 días |
| `service` | Descargas a la vez | 6 |
| | Calma antes de guardar | 2 s |
| `memory` | Iconos en RAM | 64 MB comprimidos |

Lo único constante es lo más grande que admite el formato: PNG de 512 px, SVG de 10.000 elementos y
1 MB. Si cada equipo tuviera el suyo, uno rechazaría los iconos del otro. Lo de `clean` puede ser
menor, no mayor.

## Lo que se acepta a cambio

- Para responder con iconos hay que tener la bóveda abierta.
- Los `Custom` viven solo dentro del blob. Si se dañara, los iconos de sitios se bajan otra vez y los
  `Custom` vuelven de otro equipo o de una copia de seguridad.

## Fuera de esta crate: los iconos de Plasma

Hoy la ventana de iconos de Desktop ofrece 43 nombres fijos del tema de Plasma
(`EntryIconWindow.qml`) y el elemento guarda **el nombre**. Está mal desde el principio: en un equipo
sin ese tema, el nombre no significa nada.

Se corrige en Desktop al conectar: la ventana lee el SVG del sistema y lo entrega con `add` tal cual,
como cualquier archivo. Aquí no cambia nada ni se sabe que Plasma existe.

- Probado con los de Breeze: 42 se leen y se dibujan bien, y 40 siguen el color del texto como hoy.
- `security-high` tiene tres colores y `emblem-important` es rojo: esos dos conservan los suyos.
- `shopping-cart` está en la lista, pero Breeze no lo tiene.
- El icono por defecto de cada tipo (login, tarjeta) no se guarda: lo sigue poniendo la interfaz.

## Mediciones

Son la razón de las decisiones de arriba. Hechas el 30 de diciembre de 2026 en el PC de desarrollo.

**Abrir con GnuPG,** con una clave cv25519 protegida con contraseña y ya desbloqueada en el agente. Con
rsa2048 sale parecido.

| Qué | Tiempo |
|---|---|
| Un mensaje con un icono | 141 ms |
| Un mensaje con 172 iconos | 143 a 145 ms |
| 20 mensajes seguidos | 2,8 s |
| 60 mensajes, 8 a la vez | 8,4 s: el agente los atiende de uno en uno |

Una clave sin contraseña da unos 5 ms y engaña: no sirve para medir. Cifrar 2 MB tarda unos 10 ms.

**Un blob en SQLite:**

| Tamaño | Escribir | Leer |
|---|---|---|
| 2 MB | 15 ms | 3 ms |
| 10 MB | 88 ms | 12 ms |
| 50 MB | 393 ms | 64 ms |

**Dibujar SVG:** 656 archivos distintos de `/usr/share` y `/opt`, a 128 px y ya reescritos por `resvg`.
Se dibujaron 606 y se rechazaron 50 por llevar texto o imágenes: 34 eran esquemas de tabletas y 11,
iconos de aplicaciones. Uno no se pudo comparar. Dos imágenes cuentan como iguales si menos del 1 % de
los píxeles cambia de forma visible; la diferencia se nota si pasa del 5 %.

## Pasos

Cuál va hecho está en [AVANCE.md](AVANCE.md).

1. **Crate vacía y normas.**
2. **Interfaces vacías:** tipos, traits y funciones sin cuerpo.
3. **Comparar con lo que hay hoy:** qué ya estaba resuelto, qué mejora y qué se pierde. El
   diseño no cambia por eso.
4. **Escribir cada parte,** en este orden: `icon`, `config`, `clean`, `draw`, `fetch`, `memory`, `storage`,
   `freshness`, `exchange`, `service`, `native`. Lo que se copie lo revisa un subagente contra las
   normas, parte por parte.
5. **Conectar Desktop:** la tabla en `kp-store`, los mensajes en el contrato de Sync y la pantalla.
6. **Borrar lo viejo:** `kp-icon-cache`, los iconos de `kp-backend`, los enganches de `main.rs` y el
   C++ de descarga y conversión.
7. **Conectar Android** por `kp-ffi`.
