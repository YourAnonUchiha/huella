# huella

**Descubre qué datos tuyos se han filtrado y consigue que los borren.**

huella busca en qué filtraciones aparece tu correo, marca los datos que ya están
**en circulación** (registros de malware, contraseñas en texto plano, volcados
públicos) y genera —y envía— las solicitudes de borrado **RGPD** a las empresas
que comercian con tus datos. Un solo archivo de Python, **sin dependencias**, y
todo se queda en tu equipo.

![Python](https://img.shields.io/badge/Python-3.9%2B-3776ab)
![Dependencias](https://img.shields.io/badge/dependencias-0-success)
![Local](https://img.shields.io/badge/datos-100%25%20local-success)
![Licencia](https://img.shields.io/badge/licencia-MIT-green)
![Pruebas](https://img.shields.io/badge/tests-33-success)

![Informe de huella](docs/informe.png)

## Qué hace

- **Mapa de filtraciones.** Cruza tus correos con catálogos públicos y lista en
  qué brechas apareces, con qué datos y qué riesgo.
- **Datos en circulación.** Detecta lo que con más probabilidad ya está en manos
  de terceros: registros de malware (infostealers), contraseñas en texto plano,
  listas de spam y volcados públicos (pastes).
- **Borrado RGPD.** Prepara cartas legales (acceso, oposición y supresión) para
  188 empresas de datos y publicidad, y te deja enviarlas con tu confirmación.
- **Seguimiento.** Controla el plazo de un mes, manda recordatorios y redacta el
  borrador de reclamación para la AEPD.
- **Contraseñas.** Comprueba si una está filtrada sin que salga de tu equipo.
- **Privacidad.** Sin dependencias, sin nube: tus datos viven solo en `~/.huella`.

## Empezar

```
python huella.py            # menú guiado
```

O por órdenes:

```
python huella.py perfil                         # tu nombre y tus correos
python huella.py filtraciones                   # en qué filtraciones apareces
python huella.py clave                          # ¿está filtrada esta contraseña?
python huella.py solicitar brokers              # 50 brokers de nivel 1 (los que venden datos)
python huella.py solicitar brokers --nivel 2    # las 188 empresas (nivel 1 + publicidad/seguimiento)
python huella.py solicitar filtradas --id dropbox.com   # borrar cuenta en una empresa filtrada
python huella.py informe                        # informe HTML con mapa, consejos y cartas
python huella.py enviar                         # simulación
python huella.py enviar --enviar                # envío real, pide confirmación
```

`solicitar filtradas` pide **cerrar tu cuenta** en esa empresa. Úsalo solo donde ya no la quieras.

![huella en la terminal](docs/terminal.png)

## Enviar

- **A mano:** abre el informe, pulsa «Abrir en mi correo» y luego `marcar REF enviada`.
- **Automático:** usa una contraseña de aplicación de tu correo. No se guarda. Gmail, Yahoo e iCloud ya están
  configurados; para otros, `--servidor smtp.ejemplo.com --puerto 465` (o 587). Máximo 25 al día.

## Seguimiento

```
python huella.py estado
python huella.py marcar H-1A2B3C4D borrado      # o sin_datos, rechazada, pide_id, prorroga, rebotada
python huella.py borrar H-1A2B3C4D              # eliminar una solicitud pendiente
python huella.py enviar --recordatorios --enviar
python huella.py reclamar H-1A2B3C4D            # borrador para la AEPD si vence el plazo
```

La herramienta no lee tu buzón: las respuestas y los rebotes los anotas tú.

## Fuentes

- **XposedOrNot**: gratis y sin clave (25 consultas/hora, 100/día).
- **Have I Been Pwned**: opcional y de pago. Define `HIBP_API_KEY` para sumarla.
- **Pwned Passwords**: solo se envían 5 caracteres del hash de la contraseña.
- **Contactos**: datenanfragen.de (CC0). La división en niveles 1 y 2 es criterio de esta herramienta.

## Qué sale de tu equipo

- Tu correo, hacia XposedOrNot (y HIBP si lo activas), al buscar filtraciones.
- Tu nombre, país y correos, hacia cada empresa a la que decidas escribir. Algunas quizá no los tenían.

`~/.huella` no está cifrado. `python huella.py olvidar` lo borra.

## Límites

- No entra en foros ni mercados criminales ni descarga bases robadas: usa catálogos legítimos, así que solo
  ve filtraciones ya conocidas.
- Lo que ya tienen los delincuentes no se puede borrar. Se reduce lo que se filtre o venda después.
- «Borrado» significa que la empresa lo afirma. No hay forma externa de comprobarlo.
- Algunas empresas pueden haber cambiado de contacto o haber cerrado, y alguna exigirá su formulario.
- No es asesoramiento jurídico.

## rastro: triaje de IPs (herramienta compañera)

`rastro.py` investiga una IP sospechosa (de tus logs, de las cabeceras de un
correo, de un intento de ataque): red/ASN, país, DNS inverso, reputación de
abuso y si es Tor, VPN o hosting. **Una IP lleva a una red o un proveedor, no a
una persona ni a su casa**; sirve para investigar y reportar infraestructura
abusiva, no para localizar a nadie.

```
python rastro.py 185.220.101.4
python rastro.py --archivo auth.log --top 10      # extrae las IPs del log
python rastro.py --archivo correo.eml --tor       # IPs de un email + check Tor
```

![rastro en la terminal](docs/rastro.png)

- Geolocalización y ASN: ipwho.is (gratis, sin clave). `--proveedor ip-api`
  marca VPN/proxy/hosting (va por HTTP).
- Reputación y Tor: define `ABUSEIPDB_API_KEY` (gratis) para añadir el score de
  abuso, los reportes y la detección de Tor.
- Caché local en `~/.rastro` (1 día) para no repetir consultas.

Límites: la geolocalización es aproximada y a nivel de proveedor; muchas IPs son
VPN, proxy o Tor; identificar a una persona exige una orden judicial al ISP.

## Pruebas

`python -m unittest` (sin red). 33 pruebas, también para huella y para rastro.

## Novedades

Historial completo en [`CHANGELOG.md`](CHANGELOG.md).

- **v1.1** — Detección de datos **en circulación** (infostealers por nombre,
  texto plano, listas de spam y pastes), aviso de limpiar el equipo, informe con
  sección «En manos de terceros», orden `borrar`, licencia MIT y cabecera de
  autoría. Más las correcciones de pruebas reales: clases de datos mejor
  traducidas y clasificadas, totales sin duplicar y cartas de brecha que no se
  reasignan a otro correo.
- **v1.0** — Mapa de filtraciones, cartas RGPD a 188 empresas, envío con
  confirmación y seguimiento de plazos.

## Autoría

Hecho por **YourAnonUchiha** · [github.com/YourAnonUchiha](https://github.com/YourAnonUchiha)

## Colaboradores

- **YourAnonUchiha** — autor y mantenedor.

¿Quieres aparecer aquí? Las aportaciones son bienvenidas por *pull request*.
Los colaboradores del repositorio se gestionan en *Settings → Collaborators* y
el historial de contribuciones en *Insights → Contributors*.

## Créditos

- [datenanfragen.de](https://www.datenanfragen.de) — base de contactos de empresas (CC0).
- [XposedOrNot](https://xposedornot.com) y [Have I Been Pwned](https://haveibeenpwned.com) — datos de filtraciones.
- [AbuseIPDB](https://www.abuseipdb.com), [ipwho.is](https://ipwho.is), [ip-api.com](https://ip-api.com) — enriquecimiento de IPs en `rastro`.

## Uso comercial

El código es MIT, tuyo para vender. Pero los **servicios de datos tienen sus
propios términos**: revisa los de XposedOrNot, Have I Been Pwned y AbuseIPDB
antes de un uso comercial, y ten en cuenta que la capa gratuita de **ip-api.com
es solo para uso no comercial**.

## Licencia

MIT (ver [`LICENSE`](LICENSE)). Puedes usarla y modificarla libremente citando la autoría.
