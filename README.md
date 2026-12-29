# huella

Mapa de tus datos filtrados y solicitudes RGPD para que las empresas que comercian con ellos los borren.
Un archivo de Python, sin dependencias (Python 3.9 o superior). Tus datos se guardan solo en `~/.huella`.

Además de listar en qué filtraciones apareces, marca las que están **en circulación activa**
(registros de malware, contraseñas en texto plano, listas de spam o volcados públicos/pastes):
los datos que con más probabilidad ya están en manos de terceros.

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

## Enviar

- **A mano:** abre el informe, pulsa «Abrir en mi correo» y luego `marcar REF enviada`.
- **Automático:** usa una contraseña de aplicación de tu correo. No se guarda. Gmail, Yahoo e iCloud ya están
  configurados; para otros, `--servidor smtp.ejemplo.com --puerto 465` (o 587). Máximo 25 al día.

## Seguimiento

```
python huella.py estado
python huella.py marcar H-1A2B3C4D borrado      # o sin_datos, rechazada, pide_id, prorroga, rebotada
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

## Pruebas

`python -m unittest` (sin red)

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

- Geolocalización y ASN: ipwho.is (gratis, sin clave). `--proveedor ip-api`
  marca VPN/proxy/hosting (va por HTTP).
- Reputación y Tor: define `ABUSEIPDB_API_KEY` (gratis) para añadir el score de
  abuso, los reportes y la detección de Tor.
- Caché local en `~/.rastro` (1 día) para no repetir consultas.

Límites: la geolocalización es aproximada y a nivel de proveedor; muchas IPs son
VPN, proxy o Tor; identificar a una persona exige una orden judicial al ISP.

## Licencia

MIT (ver `LICENSE`). Puedes usarla y modificarla libremente citando la autoría.
