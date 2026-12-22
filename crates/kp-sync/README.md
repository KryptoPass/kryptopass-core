# kp-sync

Intercambio de versiones firmadas de elementos y carpetas, marcas de borrado y
blobs cifrados entre dispositivos autorizados. Sin UI, sockets, OpenPGP ni base
de datos: quien lo usa aporta un `SyncStore`, las identidades autorizadas por el
trust store y las claves que sincroniza cada peer. El contrato está en
[contrato.md](../../../kryptopass-desktop/docs/sin-revisar/sync/contrato.md).

`verify_batch` comprueba lo que no necesita datos guardados (campos, firmas,
autores y hashes) y `plan_apply` decide qué añade un lote; el almacén lo ejecuta
dentro de la misma transacción que escribe. `SyncSession` corre las rondas sobre
una sesión Noise autenticada de `kp-devices`.

El contenido llega ya cifrado: el crate no detecta que unos bytes arbitrarios
sean OpenPGP válido. La transferencia de claves privadas es otro flujo.
