# Especificación de la sustitución de anclas

Lo que `RamaxEncoder::encode` garantiza, escrito para poder demostrarlo en
[Rattle](https://github.com/anthropics/rattle). Las pruebas de `src/encoder.rs`
comprueban cada propiedad con ejemplos y con una prueba aleatoria; una versión en
Rattle las demostraría para cualquier entrada.

## Modelo

- Un texto es una lista de bytes UTF-8.
- Un ancla tiene una lista de patrones y una referencia.
- Los candidatos son todos los pares (ancla, patrón) con patrón no vacío,
  ordenados por longitud descendente. A igual longitud, va antes el ancla
  añadida antes y, dentro de ella, el patrón que aparece antes.
- El mensaje se representa como una lista de segmentos: `Original(t)`, un trozo
  del texto original intacto, o `Ancla(a)`, un ancla que ya se ha disparado.

`encode` empieza con `[Original(texto)]`. Para cada candidato, en orden,
sustituye dentro de cada `Original` todas sus apariciones, de izquierda a
derecha y sin solapes, por `Ancla(a)`. La salida concatena los trozos
originales y las referencias de las anclas disparadas.

## Propiedades

1. **Las referencias no se reescriben.** Un patrón solo se busca dentro de
   segmentos `Original`. Ninguna referencia insertada vuelve a sustituirse, ni
   entera ni en parte.
2. **No hay coincidencias a través del borde.** Una coincidencia está entera
   dentro de un único segmento `Original`; nunca empieza en texto original y
   acaba en una referencia, ni al revés.
3. **Se puede invertir.** Si se recuerda qué patrón sustituyó cada segmento
   `Ancla`, cambiar cada uno por su patrón devuelve exactamente el texto
   original. Si un ancla tiene un solo patrón, basta con conocer el ancla.
4. **Las métricas cuadran.** `anchors_fired` es el número de segmentos `Ancla`,
   y `prior_bits_activated` es la suma de sus `prior_bits`.
5. **Prioridad.** Gana el patrón más largo, aunque empiece más a la derecha. A
   igual longitud, gana el que va antes en el orden de candidatos.
6. **Longitud.** Si cada referencia es más corta que todos sus patrones, la
   salida no es más larga que la entrada.
7. **Patrones vacíos.** Se ignoran; no disparan nada.
8. **Texto multibyte.** Como patrones y texto son UTF-8 válidos, una
   coincidencia nunca corta un carácter por la mitad.

## Fallos que esta especificación detectó

La versión anterior aplicaba `str::replace` sobre el texto ya modificado.
Rompía las propiedades 1, 2 y 7:

| Entrada | Anclas | Salida antigua | Salida correcta |
|---|---|---|---|
| `runc container escape overwrite binary exploit` | patrón largo → `CVE-2019-5736`; `CVE-2019-5736 exploit` → `CDK` | `CDK` | `CVE-2019-5736 exploit` |
| `escape del contenedor al host y nada más` | patrón → `T1611`; `T1611 y` → `X` | `X nada más` | `T1611 y nada más` |
| `abc` | `""` → `X` | `XaXbXcX` | `abc` |

## Pasar a Rattle

Plan del crate:

- `specs/Lib.antt`: los segmentos, una ronda de sustitución sobre un `Original`
  y `encode` como recursión sobre la lista de candidatos.
- `src/lib.rt`: la misma función sobre `&[u8]` y `Vec<u8>`, con
  `ensures { result ≡ specs.encode anchors.now text.now }`.
- Lemas: las propiedades 1 a 4 sobre la especificación, por inducción en los
  candidatos y en la longitud del texto.

Qué hace falta: construir el compilador de Rattle, que según su README necesita
x86-64 Linux con AVX2, unas 4–6 horas con 12 núcleos y 32 GiB de memoria. Las
pruebas se escriben en bucle con el compilador, que dice qué metas quedan
abiertas, así que no tiene sentido escribirlas sin él. Rattle es una
*research preview* sin mantenimiento: sirve para demostrar la especificación,
no para sustituir el código en Rust.
