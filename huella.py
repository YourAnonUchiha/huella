#!/usr/bin/env python3
"""huella: mapa de tus datos filtrados + solicitudes RGPD de borrado.

Solo biblioteca estándar (Python 3.9+). Todo se guarda en local (~/.huella).
Úsala con TUS direcciones, o con las de quien te lo haya autorizado.

Autor:       YourAnonUchiha  ·  Licencia: MIT
Repositorio: https://github.com/YourAnonUchiha/huella
"""
__author__ = "YourAnonUchiha"
__license__ = "MIT"

import argparse, calendar, getpass, hashlib, html, json, os, re, secrets, smtplib
import ssl, sys, tempfile, time, webbrowser
import urllib.error, urllib.parse, urllib.request
from datetime import date, datetime
from email.message import EmailMessage
from pathlib import Path

VERSION = "1.1"
CASA = Path(os.environ.get("HUELLA_DIR") or Path.home() / ".huella")
AGENTE = f"huella-rgpd/{VERSION}"
XON = "https://api.xposedornot.com/v1"
HIBP = "https://haveibeenpwned.com/api/v3"
PWNED = "https://api.pwnedpasswords.com/range/"
AEPD = ("https://www.aepd.es/preguntas-frecuentes/13-reclamaciones/"
        "FAQ-1301-como-puedo-interponer-una-reclamacion-si-han-vulnerado-mis-datos-de-caracter-personal")
MAX_CORREOS = 5       # herramienta personal, no de búsqueda masiva
MAX_DIA = 25          # envíos/día: evita que tu proveedor te marque como spam
PAUSA_ENVIO = 8       # segundos entre correos
PAUSA_API = 7
RE_CORREO = re.compile(r"[^@\s<>,;:\"]+@[^@\s<>,;:\"]+\.[^@\s<>,;:\".]+")
# Nombres de brecha típicos de registros de malware ladrón de credenciales.
RE_STEALER = re.compile(r"stealer|infostealer|naz\.?api|redline|raccoon|lumma|vidar|stealc|combo\s?list", re.I)

ESTADOS = {
    "pendiente": "Preparada, sin enviar", "enviada": "Enviada, esperando respuesta",
    "borrado": "Dicen que han borrado", "sin_datos": "Dicen que no tienen datos",
    "rechazada": "Rechazada", "pide_id": "Piden identificación",
    "prorroga": "Prórroga comunicada (+2 meses)", "rebotada": "El correo rebotó",
}

# clase de dato: (patrón, etiqueta, peso 0-4)
# Orden por prioridad: lo específico antes que lo genérico. La búsqueda para en
# la primera coincidencia, así que "Email messages" debe ir antes que "email", y
# "email"/"ip address" antes que el "address" genérico.
CLASES = [
    (r"password hint|security question", "Pistas o preguntas de seguridad", 3),
    (r"password", "Contraseñas", 3),
    (r"auth tokens|session|cookies", "Tokens de sesión", 4),
    (r"credit card|bank account|cvv|payment|financial", "Datos bancarios o de pago", 4),
    (r"government|passport|social security|national id|driver|identity doc|tax id", "Documentos de identidad", 4),
    (r"health|medical|sexual|religio|political|ethnic", "Datos especialmente sensibles", 4),
    (r"email messages|private messages?|direct messages|chat logs|instant messages|\bsms\b", "Mensajes privados", 3),
    (r"ip address", "Dirección IP", 1),
    (r"email", "Correo electrónico", 1),
    (r"phone", "Teléfono", 3),
    (r"mac address", "Dirección MAC", 1),
    (r"physical address|home address|street address|address|physical", "Dirección postal", 3),
    (r"date.? of birth|dates of birth|birth", "Fecha de nacimiento", 3),
    (r"geo|location|coordinates", "Ubicación", 2),
    (r"username|nickname", "Nombre de usuario", 1),
    (r"browser user agent|user agent", "Navegador (user agent)", 1),
    (r"device information|device usage|imei|operating system", "Información del dispositivo", 1),
    (r"gender", "Género", 1),
    (r"spoken language|languages", "Idiomas", 1),
    (r"nationalit", "Nacionalidad", 1),
    (r"age group|ages", "Franja de edad", 1),
    (r"education level", "Nivel de estudios", 1),
    (r"employ|job title|job|occupation", "Datos laborales", 1),
    (r"website activity|browsing histor", "Actividad web", 1),
    (r"social media|social connections|profile", "Perfiles sociales", 1),
    (r"purchase|order", "Compras", 2),
    (r"time zone", "Zona horaria", 1),
    (r"avatar|\bbio\b|biograph", "Perfil público", 1),
    (r"name", "Nombre", 1),
]
RIESGO = {0: "Sin detalle", 1: "Bajo", 2: "Medio", 3: "Alto", 4: "Crítico"}
CONSEJOS = {
    "Contraseñas": "Cambia la contraseña en ese servicio y en cualquier otro donde la repitieras. Usa un gestor y activa la verificación en dos pasos.",
    "Pistas o preguntas de seguridad": "Cambia las preguntas de seguridad y no reutilices las respuestas.",
    "Tokens de sesión": "Cierra todas las sesiones abiertas de ese servicio y revoca las aplicaciones conectadas.",
    "Datos bancarios o de pago": "Avisa a tu banco, valora sustituir la tarjeta y activa los avisos de cada movimiento.",
    "Documentos de identidad": "Vigila posibles altas o contratos a tu nombre. Si detectas alguno, denúncialo y avisa a la entidad.",
    "Teléfono": "Desconfía de SMS y llamadas «del banco». Pide a tu operadora protección contra duplicados de SIM y evita el SMS como segundo factor.",
    "Dirección postal": "Cuidado con cartas y avisos de paquetería que usen tu dirección para parecer reales.",
    "Fecha de nacimiento": "No la uses como PIN ni como respuesta de seguridad.",
    "Mensajes privados": "Asume que pueden usarse para extorsión o suplantación. No pagues; guarda las pruebas.",
}


class Fallo(Exception):
    """Error que se enseña al usuario sin traza."""


# ───────────────────────── utilidades ─────────────────────────
def limpio(x, n=300):
    """Quita caracteres de control de textos externos (terminal, cabeceras)."""
    return re.sub(r"[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]+", " ", str(x or "")).strip()[:n]


def hoy():
    return date.today()


def mas_meses(d, n):
    m = d.month - 1 + n
    a, m = d.year + m // 12, m % 12 + 1
    return date(a, m, min(d.day, calendar.monthrange(a, m)[1]))


def escribir(ruta, texto):
    """Escritura atómica y privada (0600 en Linux/macOS)."""
    ruta.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, tmp = tempfile.mkstemp(dir=ruta.parent, prefix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(texto)
        os.replace(tmp, ruta)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def cargar():
    f = CASA / "datos.json"
    if not f.exists():
        return {"perfil": None, "filtraciones": {}, "solicitudes": {}}
    try:
        return json.loads(f.read_text(encoding="utf-8"))
    except ValueError:
        raise Fallo(f"{f} está dañado. Restáuralo de una copia o bórralo para empezar de cero.")


def guardar(db):
    escribir(CASA / "datos.json", json.dumps(db, ensure_ascii=False, indent=1))


def contactos():
    f = Path(__file__).resolve().parent / "contactos.json"
    if not f.exists():
        raise Fallo("Falta contactos.json: debe estar en la misma carpeta que huella.py.")
    return json.loads(f.read_text(encoding="utf-8"))


def perfil(db):
    if not db["perfil"]:
        raise Fallo("Primero crea tu perfil:  python huella.py perfil")
    return db["perfil"]


def preguntar(t):
    try:
        return input(t).strip()
    except EOFError:
        raise Fallo("Hace falta responder por teclado.")


# ───────────────────────── red ─────────────────────────
class SinRedireccion(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None  # no reenviar nunca la clave o tu correo a otro host


def http(url, cabeceras=None):
    """GET. Devuelve (código, texto). Espera una vez si hay límite corto."""
    abridor = urllib.request.build_opener(SinRedireccion)
    for intento in (0, 1):
        pet = urllib.request.Request(url, headers={"User-Agent": AGENTE, **(cabeceras or {})})
        try:
            with abridor.open(pet, timeout=25) as r:
                return r.status, r.read(20_000_000).decode("utf-8")
        except urllib.error.HTTPError as e:
            espera = e.headers.get("Retry-After", "")
            if e.code == 429 and intento == 0 and espera.isdigit() and int(espera) <= 60:
                time.sleep(int(espera) + 1)
                continue
            return e.code, ""
        except (urllib.error.URLError, OSError, ValueError) as e:
            raise Fallo(f"sin conexión con {urllib.parse.urlsplit(url).hostname}: {limpio(getattr(e, 'reason', e), 120)}")


def clasificar(tipos):
    etiquetas, peso = [], 0
    for t in tipos:
        t = limpio(t, 80)
        for patron, etiqueta, p in CLASES:
            if re.search(patron, t, re.I):
                break
        else:
            etiqueta, p = t, 1
        if etiqueta and etiqueta not in etiquetas:
            etiquetas.append(etiqueta)
        peso = max(peso, p)
    return etiquetas, peso


def brecha(nombre, dominio, fecha, tipos, **extra):
    etiquetas, peso = clasificar(tipos)
    if RE_STEALER.search(nombre or "") and not extra.get("lista_spam"):
        extra["infostealer"] = True
    if extra.get("texto_plano") or extra.get("infostealer"):
        peso = 4
    return {"nombre": limpio(nombre, 120), "dominio": limpio(dominio, 120).lower(),
            "fecha": limpio(fecha, 10), "datos": etiquetas, "peso": peso, **extra}


def en_circulacion(b):
    """Señales de que el dato ya está en manos de terceros, no solo expuesto."""
    return bool(b.get("infostealer") or b.get("texto_plano") or b.get("lista_spam"))


def pastes_de(fuentes):
    """Nº de volcados públicos (pastes) en que aparece el correo."""
    n = 0
    for r in fuentes.values():
        p = r.get("pastes", 0)
        n = max(n, len(p) if isinstance(p, list) else int(p or 0))
    return n


def veredicto_circula(brechas, pastes):
    """Frase que resume por qué los datos están en circulación, o '' si no lo están."""
    s = []
    if any(b.get("infostealer") for b in brechas):
        s.append("registros de malware (infostealer)")
    if any(b.get("texto_plano") for b in brechas):
        s.append("contraseñas en texto plano")
    if any(b.get("lista_spam") for b in brechas):
        s.append("listas de spam")
    if pastes:
        s.append(f"{pastes} volcados públicos")
    return "EN CIRCULACIÓN: tus datos ya están probablemente en manos de terceros (" + ", ".join(s) + ")." if s else ""


def consultar_xon(correo):
    cod, txt = http(f"{XON}/breach-analytics?email={urllib.parse.quote(correo, safe='')}")
    if cod == 404:
        return {"brechas": [], "pastes": 0}
    if cod == 429:
        raise Fallo("límite de consultas alcanzado (25/hora, 100/día); prueba más tarde")
    if cod != 200:
        raise Fallo(f"respuesta HTTP {cod}")
    try:
        d = json.loads(txt)
        if "ExposedBreaches" not in d:
            if str(d.get("Error", "")).lower() == "not found":
                return {"brechas": [], "pastes": 0}
            raise KeyError
        filas = (d["ExposedBreaches"] or {}).get("breaches_details") or []
        bs = [brecha(b["breach"], b.get("domain"), b.get("xposed_date"),
                     [t for t in str(b.get("xposed_data") or "").split(";") if t.strip()],
                     texto_plano="plain" in str(b.get("password_risk", "")).lower())
              for b in filas]
        cnt = (d.get("PastesSummary") or {}).get("cnt") or 0
        return {"brechas": bs, "pastes": int(cnt) if str(cnt).isdigit() else 0}
    except (ValueError, KeyError, TypeError, AttributeError):
        # Nunca interpretar un formato desconocido como "sin filtraciones".
        raise Fallo("el servicio ha cambiado su formato de respuesta")


def consultar_hibp(correo, clave):
    cab = {"hibp-api-key": clave}
    url = f"{HIBP}/breachedaccount/{urllib.parse.quote(correo, safe='')}?truncateResponse=false"
    cod, txt = http(url, cab)
    if cod not in (200, 404):
        raise Fallo({401: "clave de API no válida", 429: "límite de consultas alcanzado"}.get(cod, f"respuesta HTTP {cod}"))
    try:
        bs = [] if cod == 404 else [
            brecha(b.get("Title") or b["Name"], b.get("Domain"), b.get("BreachDate"),
                   b.get("DataClasses") or [], infostealer=bool(b.get("IsStealerLog")),
                   lista_spam=bool(b.get("IsSpamList")))
            for b in json.loads(txt)]
    except (ValueError, KeyError, TypeError, AttributeError):
        raise Fallo("el servicio ha cambiado su formato de respuesta")
    # Pastes: volcados públicos (Pastebin y similares), donde suele acabar lo robado.
    cod, txt = http(f"{HIBP}/pasteaccount/{urllib.parse.quote(correo, safe='')}", cab)
    try:
        pastes = len(json.loads(txt)) if cod == 200 else 0
    except ValueError:
        pastes = 0
    return {"brechas": bs, "pastes": pastes}


def fusionar(fuentes):
    """Une la misma brecha vista por varias fuentes."""
    salida = []
    for fuente, r in fuentes.items():
        for b in r["brechas"]:
            clave = re.sub(r"\W|\d{4}$", "", b["nombre"].lower())
            for s in salida:
                mismo_anio = s["fecha"][:4] == b["fecha"][:4]
                if mismo_anio and (s["_k"] == clave or (b["dominio"] and s["dominio"] == b["dominio"])):
                    s["datos"] += [x for x in b["datos"] if x not in s["datos"]]
                    s["peso"] = max(s["peso"], b["peso"])
                    s["dominio"] = s["dominio"] or b["dominio"]
                    for k in ("texto_plano", "infostealer", "lista_spam"):
                        s[k] = s.get(k) or b.get(k)
                    if fuente not in s["fuentes"]:
                        s["fuentes"].append(fuente)
                    break
            else:
                salida.append({**b, "datos": list(b["datos"]), "_k": clave, "fuentes": [fuente]})
    return sorted(salida, key=lambda b: (-b["peso"], b["nombre"].lower()))


def unir_brechas(mapa):
    """Combina la misma brecha vista en varios correos, para no contarla dos veces."""
    out = []
    for bs in mapa.values():
        for b in bs:
            k = (re.sub(r"\W|\d{4}$", "", b["nombre"].lower()), b["fecha"][:4])
            for s in out:
                if s["_k"] == k or (b["dominio"] and s["dominio"] == b["dominio"] and s["fecha"][:4] == b["fecha"][:4]):
                    s["datos"] += [x for x in b["datos"] if x not in s["datos"]]
                    s["peso"] = max(s["peso"], b["peso"])
                    for f in ("texto_plano", "infostealer", "lista_spam"):
                        s[f] = s.get(f) or b.get(f)
                    break
            else:
                out.append({**b, "datos": list(b["datos"]), "_k": k})
    return out


def contacto_de(dominio, empresas):
    """Contacto RGPD de la empresa filtrada, probando también dominios padre."""
    p = dominio.lower().removeprefix("www.").split(".") if dominio else []
    for i in range(max(0, len(p) - 1)):
        d = ".".join(p[i:])
        if d in empresas:
            return d, empresas[d]
    return None, None


# ───────────────────────── cartas ─────────────────────────
CARTAS = {
"es": {"asunto": "Ejercicio de derechos RGPD (acceso, oposición y supresión) - Ref. {ref}",
"broker": """A la atención del responsable de protección de datos de {empresa}:

Me llamo {nombre}, resido en {pais} y ejerzo mis derechos conforme al Reglamento (UE) 2016/679 (RGPD) respecto de los datos asociados a:
{ids}

1. Acceso (art. 15): confirmadme si tratáis datos míos y, en tal caso, indicadme cuáles, su origen y los destinatarios a los que se han comunicado o vendido.
2. Oposición (art. 21): me opongo al tratamiento con fines de mercadotecnia directa, incluida la elaboración de perfiles, y a cualquier otro basado en el interés legítimo. Retiro todo consentimiento que pudiera haber dado.
3. Supresión (art. 17): una vez atendido el punto 1, suprimid todos mis datos personales.
4. Comunicad la supresión a cada destinatario (art. 19).

Podéis conservar únicamente lo imprescindible para no volver a incorporarme a vuestras bases de datos.
""",
"brecha": """A la atención del responsable de protección de datos de {empresa}:

Me llamo {nombre}, resido en {pais}. Según un servicio público de notificación de filtraciones, mis datos figuran en el incidente «{brecha}», atribuido a vuestro servicio. Conforme al Reglamento (UE) 2016/679 (RGPD), y respecto de los datos asociados a:
{ids}

1. Acceso (art. 15): confirmadme si tratáis datos míos, cuáles son y si se vieron afectados por ese incidente.
2. Supresión (art. 17): una vez atendido el punto 1, eliminad mi cuenta y todos mis datos personales. Retiro todo consentimiento que pudiera haber dado.
3. Comunicad la supresión a cada destinatario (art. 19).
""",
"fin": """
Os pido respuesta por escrito en el plazo de un mes (art. 12.3). Si debéis conservar algún dato por obligación legal, indicad cuál, la norma y el plazo. Escribo desde la propia dirección de contacto; si tuvierais dudas razonables sobre mi identidad, explicadlas y pedid solo la información mínima necesaria (arts. 5.1.c y 12.6).

Si no atendéis la solicitud, podré reclamar ante la autoridad de control.

Referencia: {ref}
Fecha: {fecha}

{nombre}
""",
"recordatorio": """A la atención del responsable de protección de datos de {empresa}:

El {enviada} os envié una solicitud de derechos RGPD con referencia {ref}, respecto de los datos asociados a:
{ids}

El plazo de respuesta terminó el {plazo} y no consta que la hayáis atendido. Os pido que lo hagáis sin más demora. De lo contrario podré presentar una reclamación ante la autoridad de control.

{nombre}
"""},
"en": {"asunto": "GDPR request (access, objection and erasure) - Ref. {ref}",
"broker": """To the data protection officer of {empresa}:

My name is {nombre}, I live in {pais} and I am exercising my rights under Regulation (EU) 2016/679 (GDPR) regarding the data associated with:
{ids}

1. Access (Art. 15): confirm whether you process my personal data and, if so, tell me which data, its source and the recipients it has been disclosed or sold to.
2. Objection (Art. 21): I object to processing for direct marketing, including profiling, and to any other processing based on legitimate interests. I withdraw any consent I may have given.
3. Erasure (Art. 17): once point 1 has been answered, erase all my personal data.
4. Notify each recipient of the erasure (Art. 19).

You may keep only the minimum needed to avoid adding me to your databases again. If you are established outside the EU, note that Art. 3(2) GDPR may apply to you.
""",
"brecha": """To the data protection officer of {empresa}:

My name is {nombre} and I live in {pais}. According to a public breach notification service, my data appears in the incident "{brecha}", attributed to your service. Under Regulation (EU) 2016/679 (GDPR), regarding the data associated with:
{ids}

1. Access (Art. 15): confirm whether you process my personal data, which data, and whether it was affected by that incident.
2. Erasure (Art. 17): once point 1 has been answered, delete my account and all my personal data. I withdraw any consent I may have given.
3. Notify each recipient of the erasure (Art. 19).
""",
"fin": """
Please reply in writing within one month (Art. 12(3)). If you must retain any data by law, state which data, the legal basis and the period. I am writing from the contact address itself; if you have reasonable doubts about my identity, explain them and ask only for the minimum information necessary (Arts. 5(1)(c) and 12(6)).

If you do not comply, I may lodge a complaint with the supervisory authority.

Reference: {ref}
Date: {fecha}

{nombre}
""",
"recordatorio": """To the data protection officer of {empresa}:

On {enviada} I sent you a GDPR request with reference {ref}, regarding the data associated with:
{ids}

The deadline to respond was {plazo} and I have no record of your reply. Please handle it without further delay. Otherwise I may lodge a complaint with the supervisory authority.

{nombre}
"""}}
PAIS_EN = {"españa": "Spain", "francia": "France", "italia": "Italy", "alemania": "Germany", "portugal": "Portugal"}


def rellenar(plantilla, s, p, **mas):
    pais = p["pais"] if s["idioma"] == "es" else PAIS_EN.get(p["pais"].lower(), p["pais"])
    return plantilla.format(empresa=s["empresa"], nombre=p["nombre"], pais=pais, ref=s["ref"],
                            brecha=s.get("brecha", ""), ids="\n".join("  - " + c for c in s["correos"]), **mas)


def crear(db, tipo, ident, empresa, correo, formulario, idioma, correos, brecha_n="", dominio=""):
    """Crea una solicitud. None si ya existe una para la misma empresa y dirección."""
    destino = (correo or formulario or empresa).lower()
    for s in db["solicitudes"].values():
        if (s["correo"] or s["formulario"] or s["empresa"]).lower() == destino \
                and set(correos) <= set(s["correos"]) and s["estado"] != "rebotada":
            return None
    ref = "H-" + secrets.token_hex(4).upper()
    s = {"ref": ref, "tipo": tipo, "id": ident, "empresa": limpio(empresa, 120), "correo": correo,
         "formulario": formulario if formulario.startswith("https://") else "", "idioma": idioma,
         "correos": list(correos), "brecha": brecha_n, "dominio": dominio, "estado": "pendiente",
         "creada": hoy().isoformat(), "enviada": "", "plazo": "", "historial": []}
    c, p = CARTAS[idioma], perfil(db)
    s["asunto"] = c["asunto"].format(ref=ref)
    s["texto"] = rellenar(c[tipo] + c["fin"], s, p, fecha=hoy().isoformat())
    db["solicitudes"][ref] = s
    return s


def anotar(s, texto):
    s["historial"].append([hoy().isoformat(), limpio(texto, 500)])


def marcar_enviada(s, via):
    s.update(estado="enviada", enviada=hoy().isoformat(), plazo=mas_meses(hoy(), 1).isoformat())
    anotar(s, f"Solicitud enviada ({via})")


def vencida(s):
    return s["estado"] in ("enviada", "prorroga", "pide_id") and s["plazo"] and s["plazo"] < hoy().isoformat()


def buscar(db, ref):
    s = db["solicitudes"].get(ref.upper())
    if not s:
        raise Fallo(f"No existe la referencia {limpio(ref, 20)}. Mira «estado».")
    return s


# ───────────────────────── órdenes ─────────────────────────
def o_perfil(db, a):
    print("Se guarda solo en tu equipo:", CASA)
    nombre = a.nombre or preguntar("Nombre y apellidos: ")
    correos = a.correo or preguntar(f"Tus correos, separados por comas (máx. {MAX_CORREOS}): ").split(",")
    correos = list(dict.fromkeys(c.strip().lower() for c in correos if c.strip()))
    pais = a.pais or preguntar("País de residencia [España]: ") or "España"
    if not limpio(nombre):
        raise Fallo("El nombre no puede quedar vacío.")
    if not correos or len(correos) > MAX_CORREOS:
        raise Fallo(f"Indica entre 1 y {MAX_CORREOS} correos.")
    malos = [c for c in correos if not RE_CORREO.fullmatch(c)]
    if malos:
        raise Fallo("Correo no válido: " + limpio(malos[0]))
    if not a.son_mios and preguntar("¿Son tuyos, o tienes autorización de su titular? (si/no): ").lower() not in ("si", "sí", "s"):
        raise Fallo("Solo se pueden usar direcciones propias o autorizadas.")
    db["perfil"] = {"nombre": limpio(nombre, 120), "correos": correos, "pais": limpio(pais, 60)}
    db["filtraciones"] = {c: v for c, v in db["filtraciones"].items() if c in correos}
    descartadas = []
    for ref, s in list(db["solicitudes"].items()):
        if s["estado"] != "pendiente":  # las enviadas no se tocan
            continue
        if s["tipo"] == "broker":
            s["correos"] = correos
        else:  # carta de brecha: va ligada a un correo concreto. Si se quita, NO se reasigna a otro
            quedan = [c for c in s["correos"] if c in correos]
            if not quedan:
                del db["solicitudes"][ref]
                descartadas.append(s["empresa"])
                continue
            s["correos"] = quedan
        plant = CARTAS[s["idioma"]]
        s["texto"] = rellenar(plant[s["tipo"]] + plant["fin"], s, db["perfil"], fecha=hoy().isoformat())
    guardar(db)
    print("Perfil guardado." + (" Cartas pendientes actualizadas." if db["solicitudes"] else ""))
    if descartadas:
        print("Cartas de brecha descartadas (su correo ya no está en el perfil): " + ", ".join(descartadas))


def o_filtraciones(db, a):
    p = perfil(db)
    clave = os.environ.get("HIBP_API_KEY", "").strip()
    fallos = 0
    print("Fuentes: XposedOrNot" + (" + Have I Been Pwned" if clave else " (define HIBP_API_KEY para añadir Have I Been Pwned)"))
    for i, correo in enumerate(p["correos"]):
        if i:
            time.sleep(PAUSA_API)
        res = db["filtraciones"].setdefault(correo, {})
        fuentes = {"XposedOrNot": lambda: consultar_xon(correo)}
        if clave:
            fuentes["Have I Been Pwned"] = lambda: consultar_hibp(correo, clave)
        for nombre, fn in fuentes.items():
            try:
                res[nombre] = {"fecha": hoy().isoformat(), **fn()}
            except Fallo as e:
                fallos += 1
                print(f"  AVISO {correo}: {nombre} no se pudo consultar ({e}).")
        guardar(db)
        if not res:
            print(f"\n{correo}: SIN COMPROBAR, no hay resultado.")
            continue
        bs = fusionar(res)
        np = pastes_de(res)
        print(f"\n{correo}: {len(bs)} filtraciones conocidas" + (f" + {np} volcados públicos (pastes)" if np else ""))
        for b in bs:
            print(f"  [{RIESGO[b['peso']]:<11}] {b['nombre']} ({b['fecha'][:4] or '?'}): {', '.join(b['datos']) or 'sin detalle'}" + ("  <<EN CIRCULACION" if en_circulacion(b) else ""))
        aviso = veredicto_circula(bs, np)
        if aviso:
            print("  >> " + aviso)
    if any(b.get("infostealer") for fs in db["filtraciones"].values() for b in fusionar(fs)):
        print("\nURGENTE: apareces en registros de malware ladrón de credenciales. Limpia el equipo ANTES de\n"
              "cambiar contraseñas y cámbialas desde un equipo limpio.")
    print("\nUn resultado vacío no demuestra que no haya filtraciones: solo se ven las ya catalogadas.")
    return 1 if fallos else 0


def o_clave(db, a):
    clave = getpass.getpass("Contraseña a comprobar (no se ve, no se guarda, no sale del equipo): ")
    if not clave:
        raise Fallo("No has escrito nada.")
    n = veces_filtrada(clave)
    print(f"FILTRADA: aparece {n:,} veces. No la uses en ningún sitio.".replace(",", ".") if n
          else "No aparece en la base de Pwned Passwords. Eso no garantiza que sea segura.")


def veces_filtrada(clave):
    h = hashlib.sha1(clave.encode("utf-8")).hexdigest().upper()
    cod, txt = http(PWNED + h[:5], {"Add-Padding": "true"})  # solo salen 5 caracteres del hash
    if cod != 200 or ":" not in txt:
        raise Fallo(f"Pwned Passwords no ha respondido bien (HTTP {cod}); no se ha comprobado nada.")
    for linea in txt.splitlines():
        suf, _, n = linea.partition(":")
        if suf.strip().upper() == h[5:]:
            return int(n)
    return 0


def o_brokers(db, a):
    c = contactos()
    bs = [b for b in c["brokers"] if a.todos or b["nivel"] == 1]
    for b in bs:
        print(f"{b['nivel']}  {b['id']:<28} {b['nombre'][:38]:<39} {b['correo'] or 'formulario web'}")
    print(f"\n{len(bs)} empresas. Nivel 1: venden contactos, audiencias o ubicación. Nivel 2: publicidad y seguimiento.")
    print(f"Contactos: {c['fuente']} ({c['licencia']}, {c['fecha']})")


def o_solicitar(db, a):
    p, c, nuevas, sin = perfil(db), contactos(), [], []
    if a.que == "brokers":
        ids = set(a.id or [])
        lista = [b for b in c["brokers"] if (b["id"] in ids if ids else b["nivel"] <= a.nivel)]
        if ids - {b["id"] for b in lista}:
            raise Fallo("Id desconocido: " + ", ".join(sorted(ids - {b["id"] for b in lista})) + ". Mira «brokers --todos».")
        for b in lista:
            if a.limite and len(nuevas) >= a.limite:
                break
            s = crear(db, "broker", b["id"], b["nombre"], b["correo"], b["formulario"], b["idioma"], p["correos"], dominio=b["web"])
            if s:
                nuevas.append(s)
    elif a.que == "filtradas":
        filtro = [x.lower() for x in a.id or []]
        if not filtro and not a.todas:
            raise Fallo("Esta carta pide CERRAR tu cuenta. Elige empresas con --id dominio.com, o usa --todas.")
        vistas = set()
        for correo, fuentes in db["filtraciones"].items():
            for b in fusionar(fuentes):
                if not b["dominio"] or (filtro and b["dominio"] not in filtro):
                    continue
                vistas.add(b["dominio"])
                dom, e = contacto_de(b["dominio"], c["empresas"])
                if not e:
                    sin.append(f"{b['nombre']} ({b['dominio']})")
                    continue
                s = crear(db, "brecha", dom, e[0], e[1], e[2], e[3], [correo], b["nombre"], dom)
                if s:
                    nuevas.append(s)
        if set(filtro) - vistas:
            print("AVISO: no están en tu mapa de filtraciones:", ", ".join(sorted(set(filtro) - vistas)))
    else:
        if not a.empresa or not RE_CORREO.fullmatch(a.para or ""):
            raise Fallo("Uso: solicitar otra --empresa \"Nombre\" --para privacidad@empresa.com")
        s = crear(db, "broker", "manual", a.empresa, a.para, "", a.idioma, p["correos"])
        if s:
            nuevas.append(s)
    guardar(db)
    print(f"{len(nuevas)} cartas nuevas preparadas (nada enviado todavía).")
    for s in nuevas:
        print(f"  {s['ref']}  {s['empresa'][:40]:<41} {s['correo'] or 'solo formulario: ' + s['formulario']}")
    if sin:
        print("\nSin contacto en la base; búscalo en su política de privacidad y usa «solicitar otra»:")
        for x in dict.fromkeys(sin):
            print("  -", x)
    if nuevas:
        print("\nRevísalas con «informe» y envíalas con «enviar».")


SERVIDORES = {"gmail.com": "smtp.gmail.com", "googlemail.com": "smtp.gmail.com", "yahoo.com": "smtp.mail.yahoo.com",
              "yahoo.es": "smtp.mail.yahoo.com", "icloud.com": "smtp.mail.me.com", "me.com": "smtp.mail.me.com"}


def mensaje(s, de, nombre, texto=None, asunto=None):
    m = EmailMessage()
    m["From"] = f'"{re.sub(chr(34) + "|" + chr(92) * 2, "", nombre)}" <{de}>'
    m["To"], m["Subject"] = s["correo"], asunto or s["asunto"]
    m.set_content(texto or s["texto"])
    return m


def conectar(host, puerto, usuario, clave):
    ctx = ssl.create_default_context()
    if puerto == 465:
        c = smtplib.SMTP_SSL(host, puerto, timeout=30, context=ctx)
    else:
        c = smtplib.SMTP(host, puerto, timeout=30)
        c.starttls(context=ctx)
    c.login(usuario, clave)
    return c


def o_enviar(db, a):
    p = perfil(db)
    de = (a.desde or p["correos"][0]).lower()
    if de not in p["correos"]:
        raise Fallo("Solo puedes enviar desde un correo de tu perfil.")
    ya = sum(1 for s in db["solicitudes"].values() for h in s["historial"]
             if h[0] == hoy().isoformat() and "(correo)" in h[1])
    cupo = max(0, MAX_DIA - ya)
    if a.recordatorios:
        cola = [s for s in db["solicitudes"].values() if vencida(s) and s["correo"]
                and not any("Recordatorio" in h[1] for h in s["historial"])]
    else:
        cola = [s for s in db["solicitudes"].values() if s["estado"] == "pendiente" and s["correo"]]
    if a.ref:
        refs = {r.upper() for r in a.ref}
        cola = [s for s in cola if s["ref"] in refs]
    # Una empresa solo reconoce la dirección desde la que escribes.
    otras = [s for s in cola if de not in s["correos"]]
    cola = [s for s in cola if de in s["correos"]]
    if otras:
        print(f"{len(otras)} cartas son de otra de tus direcciones: repite con --desde.")
    total, cola = len(cola), cola[:min(cupo, a.limite)]
    if not cola:
        print("Nada que enviar." if not total else f"Cupo de hoy agotado ({MAX_DIA}). Sigue mañana.")
        return
    print(f"Desde {de} se enviarían {len(cola)} de {total}:")
    for s in cola:
        print(f"  {s['ref']}  {s['empresa'][:36]:<37} {s['correo']}")
    if not a.enviar:
        print("\nSimulación: no se ha enviado nada. Añade --enviar para hacerlo de verdad.")
        return
    host = a.servidor or SERVIDORES.get(de.split("@")[1])
    if not host:
        raise Fallo("No conozco el servidor SMTP de tu correo: indícalo con --servidor y --puerto.")
    print("\nCada empresa recibirá tu nombre y los correos que figuran en la carta.")
    if preguntar(f"Escribe ENVIAR para mandar {len(cola)} correos: ") != "ENVIAR":
        print("Cancelado.")
        return
    clave = os.environ.get("HUELLA_SMTP_PASS") or getpass.getpass(f"Contraseña de aplicación de {de} (no se guarda): ")
    try:
        c = conectar(host, a.puerto, de, clave)
    except smtplib.SMTPAuthenticationError:
        raise Fallo("El servidor rechazó el acceso. Usa una contraseña de aplicación, no la normal.")
    except (OSError, smtplib.SMTPException) as e:
        raise Fallo(f"No se pudo conectar con {host}: {limpio(e)}")
    hechas = 0
    try:
        for i, s in enumerate(cola):
            if i:
                time.sleep(PAUSA_ENVIO)
            texto = asunto = None
            if a.recordatorios:
                texto = rellenar(CARTAS[s["idioma"]]["recordatorio"], s, p, enviada=s["enviada"], plazo=s["plazo"])
                asunto = ("Recordatorio: " if s["idioma"] == "es" else "Reminder: ") + s["asunto"]
            try:
                c.send_message(mensaje(s, de, p["nombre"], texto, asunto))
            except smtplib.SMTPRecipientsRefused:
                s["estado"] = s["estado"] if a.recordatorios else "rebotada"
                anotar(s, "El servidor rechazó la dirección de destino")
                guardar(db)
                print(f"  RECHAZADA {s['ref']} {s['correo']}")
                continue
            if a.recordatorios:
                anotar(s, "Recordatorio enviado (correo)")
            else:
                marcar_enviada(s, "correo")
            guardar(db)  # tras cada envío: si se corta, no se repite ninguno
            hechas += 1
            print(f"  enviada {s['ref']} {s['empresa']}")
    except (OSError, smtplib.SMTPException) as e:
        raise Fallo(f"Envío interrumpido tras {hechas}: {limpio(e)}. Las enviadas ya constan; repite la orden para seguir.")
    finally:
        try:
            c.quit()
        except (OSError, smtplib.SMTPException):
            pass
    print(f"{hechas} enviadas.")


def o_marcar(db, a):
    s = buscar(db, a.ref)
    if a.estado == "enviada":
        if s["estado"] not in ("pendiente", "rebotada"):
            raise Fallo("Esa solicitud ya constaba como enviada.")
        marcar_enviada(s, "a mano")
    else:
        if not s["enviada"]:
            raise Fallo("Esa solicitud aún no consta como enviada.")
        s["estado"] = a.estado
        if a.estado == "prorroga":
            s["plazo"] = mas_meses(date.fromisoformat(s["enviada"]), 3).isoformat()
        anotar(s, ESTADOS[a.estado] + (f": {a.nota}" if a.nota else ""))
    guardar(db)
    print(f"{s['ref']} {s['empresa']}: {ESTADOS[s['estado']]}" + (f" (plazo {s['plazo']})" if s["plazo"] else ""))
    if a.estado == "pide_id":
        print("\nNo mandes el DNI completo de entrada. Contesta preguntando qué duda razonable tienen sobre tu identidad\n"
              "(art. 12.6 RGPD) y ofrece confirmar respondiendo desde el propio correo. Si es imprescindible, tapa foto,\n"
              "firma, número de soporte y todo lo que no necesiten, y escribe encima el destinatario y la fecha.")


def o_estado(db, a):
    ss = sorted(db["solicitudes"].values(), key=lambda s: (not vencida(s), s["estado"], s["empresa"].lower()))
    if not ss:
        print("No hay solicitudes. Empieza con:  python huella.py solicitar brokers")
    for s in ss:
        print(f"{s['ref']}  {s['empresa'][:34]:<35} {ESTADOS[s['estado']]:<33} {s['plazo']}{'  VENCIDA' if vencida(s) else ''}")
    v = sum(map(vencida, ss))
    if v:
        print(f"\n{v} con el plazo vencido: «enviar --recordatorios» o «reclamar REF».")


def o_reclamar(db, a):
    s, p = buscar(db, a.ref), perfil(db)
    if not (vencida(s) or s["estado"] == "rechazada"):
        raise Fallo("Todavía no procede: ni ha vencido el plazo ni consta como rechazada."
                    + (f" Plazo: {s['plazo']}." if s["plazo"] else ""))
    hechos = "\n".join(f"  {f}: {t}" for f, t in s["historial"])
    txt = f"""BORRADOR DE RECLAMACIÓN - derechos RGPD no atendidos
Revísalo y complétalo. No es asesoramiento jurídico.

Reclamante: {p['nombre']}
Reclamado: {s['empresa']} ({s['dominio'] or 'web por completar'}), contacto: {s['correo'] or s['formulario']}

HECHOS
{hechos}
El plazo para responder terminaba el {s['plazo']}.

SOLICITO
Que se tramite la reclamación por falta de atención de los derechos de acceso, oposición y supresión
(arts. 12, 15, 17 y 21 RGPD) y se ordene al responsable atenderlos.

ADJUNTAR
  1. La solicitud enviada (texto abajo) y el correo original con sus cabeceras.
  2. Prueba de envío y, si la tienes, de recepción (respuesta automática, acuse, etc.).
  3. Cualquier respuesta recibida.

DÓNDE (España): AEPD, «Solicitudes de derechos no atendidas»
{AEPD}

----- SOLICITUD ORIGINAL -----
Asunto: {s['asunto']}

{s['texto']}"""
    f = CASA / f"reclamacion_{s['ref']}.txt"
    escribir(f, txt)
    print("Borrador guardado en", f)


def o_informe(db, a):
    perfil(db)
    f = CASA / "informe.html"
    escribir(f, pagina(db))
    n = 0
    for s in db["solicitudes"].values():
        if s["estado"] == "pendiente" and s["correo"]:
            m = mensaje(s, s["correos"][0], db["perfil"]["nombre"])
            m["X-Unsent"] = "1"  # Outlook lo abre como borrador
            escribir(CASA / "cartas" / f"{s['ref']}.eml", m.as_string())
            n += 1
    print("Informe:", f, f"\nCartas .eml: {n} en {CASA / 'cartas'}")
    if not a.no_abrir:
        webbrowser.open(f.resolve().as_uri())


def o_borrar(db, a):
    borradas, ignoradas = [], []
    for ref in a.ref:
        s = db["solicitudes"].get(ref.upper())
        if not s:
            ignoradas.append(f"{limpio(ref, 20)} (no existe)")
        elif s["enviada"] and not a.enviadas:
            ignoradas.append(f"{s['ref']} (ya enviada; usa --enviadas para borrarla igualmente)")
        else:
            del db["solicitudes"][s["ref"]]
            borradas.append(s["ref"])
    guardar(db)
    print(f"{len(borradas)} solicitudes borradas" + (": " + ", ".join(borradas) if borradas else "."))
    for x in ignoradas:
        print("  omitida:", x)


def o_olvidar(db, a):
    if preguntar(f"Se borrará todo lo guardado por huella en {CASA}. Escribe BORRAR: ") != "BORRAR":
        print("Cancelado.")
        return
    for f in [CASA / "datos.json", CASA / "informe.html", *CASA.glob("reclamacion_H-*.txt"), *CASA.glob("cartas/H-*.eml")]:
        f.unlink(missing_ok=True)
    print("Borrado.")


# ───────────────────────── informe HTML ─────────────────────────
CSS = """
:root{--f:#f4f5f1;--c:#fff;--t:#1d2420;--s:#5d6861;--l:#d9ddd5;--a:#0b6b53;--r4:#a3172a;--r3:#b4490c;--r2:#7d6200;--r1:#4a5a66;--r0:#4a5a66}
@media(prefers-color-scheme:dark){:root{--f:#131714;--c:#1c221e;--t:#e8ece7;--s:#a0aba3;--l:#343c36;--a:#6fd0b3;--r4:#ff8b98;--r3:#ffac7a;--r2:#e6c74f;--r1:#a9bac7;--r0:#a9bac7}}
*{box-sizing:border-box}body{margin:0;background:var(--f);color:var(--t);font:16px/1.5 system-ui,sans-serif}
main{max-width:860px;margin:auto;padding:28px 18px 60px}h1{font-size:1.7rem;margin:0}h2{font-size:1.2rem;margin:40px 0 10px}
p{margin:6px 0}.s{color:var(--s);font-size:.92rem}.n{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:16px;margin:24px 0;border-block:1px solid var(--l);padding:16px 0}
.n b{display:block;font-size:1.9rem;line-height:1.1;font-variant-numeric:tabular-nums}
.k{background:var(--c);border:1px solid var(--l);border-radius:8px;padding:14px 16px;margin:10px 0;overflow-wrap:anywhere}
.k header{display:flex;gap:12px;justify-content:space-between;align-items:baseline}.e{font-weight:650;white-space:nowrap}
.r4{color:var(--r4)}.r3{color:var(--r3)}.r2{color:var(--r2)}.r1{color:var(--r1)}.r0{color:var(--r0)}
.m{display:grid;grid-template-columns:minmax(0,1fr) 2fr 2.5em;gap:6px 12px;align-items:center;margin:0}.m i{display:block;height:12px;border-radius:0 4px 4px 0;background:currentColor}
a{color:var(--a)}pre{white-space:pre-wrap;font:.88rem/1.5 ui-monospace,monospace;margin:10px 0 0}summary{cursor:pointer;color:var(--a);padding:6px 0}
.d{border:2px dashed var(--r3);padding:10px 14px;margin-bottom:20px;border-radius:8px}li{margin:8px 0}
"""


def pagina(db, demo=False):
    e = lambda x: html.escape(str(x), quote=True)
    empresas = contactos()["empresas"]
    mapa = {c: fusionar(f) for c, f in db["filtraciones"].items() if f}
    todas = unir_brechas(mapa)  # únicas entre correos: los totales no cuentan dos veces la misma
    unicas = {(b["nombre"], b["fecha"]) for b in todas}
    circ = [b for b in todas if en_circulacion(b)]
    pastes_tot = sum(pastes_de(f) for f in db["filtraciones"].values() if f)
    ss = list(db["solicitudes"].values())
    cuenta = {}
    for b in todas:
        for d in b["datos"]:
            cuenta[d] = cuenta.get(d, 0) + 1
    pesos = {et: w for _, et, w in CLASES}
    o = ["<!doctype html><html lang=es><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'>"
         "<meta http-equiv=Content-Security-Policy content=\"default-src 'none';style-src 'unsafe-inline'\">"
         f"<meta name=referrer content=no-referrer><title>Huella: informe</title><style>{CSS}</style><main>"]
    if demo:
        o.append("<p class=d><b>Ejemplo con datos inventados.</b> Persona, empresas y filtraciones ficticias.</p>")
    o.append(f"<h1>Mapa de datos filtrados</h1><p class=s>{e(db['perfil']['nombre'])}, {hoy():%d/%m/%Y}. Contiene datos personales: no lo compartas.</p>")
    o.append(f"<div class=n><div><b>{len(unicas) if mapa else '?'}</b>filtraciones</div><div><b class=r4>{sum(b['peso'] >= 3 for b in todas) if mapa else '?'}</b>de riesgo alto o crítico</div>"
             f"<div><b class=r4>{(len(circ) + bool(pastes_tot)) if mapa else '?'}</b>en circulación</div>"
             f"<div><b>{sum(bool(s['enviada']) for s in ss)}</b>solicitudes enviadas</div><div><b>{sum(map(vencida, ss))}</b>con plazo vencido</div></div>")
    if cuenta:
        tope = max(cuenta.values())
        o.append("<h2>Qué circula sobre ti</h2><p class=s>Número de filtraciones que incluyen cada tipo de dato.</p><div class=m>")
        for d, n in sorted(cuenta.items(), key=lambda x: (-pesos.get(x[0], 1), -x[1])):
            o.append(f"<span>{e(d)}</span><i class=r{pesos.get(d, 1)} style='width:{100 * n / tope:.0f}%'></i><span>{n}</span>")
        o.append("</div>")
        if circ or pastes_tot:
            det = []
            if any(b.get("infostealer") for b in circ): det.append("registros de malware (infostealer)")
            if any(b.get("texto_plano") for b in circ): det.append("contraseñas en texto plano")
            if any(b.get("lista_spam") for b in circ): det.append("listas de spam")
            if pastes_tot: det.append(f"{pastes_tot} volcados públicos (pastes)")
            o.append("<h2>En manos de terceros</h2><p>Más allá de estar expuestos, estos datos están <b>en circulación</b>: "
                     + e(", ".join(det)) + ". Se deduce de dónde aparecen; no es una prueba, pero conviene darlos por conocidos por terceros.</p>")
        cons = [d for d in CONSEJOS if d in cuenta]
        if any(b.get("infostealer") for b in todas):
            o.append("<h2>Urgente</h2><p>Apareces en registros de malware ladrón de credenciales. Analiza y limpia tus equipos <b>antes</b> de cambiar contraseñas, y cámbialas desde un equipo limpio.</p>")
        if cons:
            o.append("<h2>Qué hacer ahora</h2><ul>" + "".join(f"<li><b>{e(d)}.</b> {e(CONSEJOS[d])}</li>" for d in cons) + "</ul>")
    o.append("<h2>Filtraciones por dirección</h2>")
    for c in db["perfil"]["correos"]:
        o.append(f"<h3>{e(c)}</h3>")
        if c not in mapa:
            o.append("<p>Sin comprobar todavía.</p>")
            continue
        o.append("<p class=s>" + "; ".join(f"{e(k)}: consultado el {e(v['fecha'])}" for k, v in db["filtraciones"][c].items()) + "</p>")
        npc = pastes_de(db["filtraciones"][c])
        if npc:
            o.append(f"<p>Aparece en <b>{npc}</b> volcados públicos (pastes): texto copiado en webs públicas, a menudo por atacantes.</p>")
        if not mapa[c]:
            o.append("<p>Ninguna filtración catalogada. No garantiza que no exista alguna sin publicar.</p>")
        for b in mapa[c]:
            _, em = contacto_de(b["dominio"], empresas)
            extra = " Contraseñas en texto plano." if b.get("texto_plano") else ""
            extra += " Lista de spam." if b.get("lista_spam") else ""
            extra += " Registro de malware (infostealer)." if b.get("infostealer") else ""
            via = f"Contacto para pedir el borrado: {e(em[1] or em[2])}" if em else "Contacto RGPD no localizado: míralo en su política de privacidad."
            o.append(f"<div class=k><header><b>{e(b['nombre'])}</b><span class='e r{b['peso']}'>{RIESGO[b['peso']]}</span></header>"
                     f"<p>{e(', '.join(b['datos']) or 'Sin detalle')}.{extra}</p><p class=s>{e(b['dominio'] or 'sin dominio')}, {e(b['fecha'] or 'fecha desconocida')}. {via}</p></div>")
    o.append("<h2>Solicitudes de borrado</h2>")
    if not ss:
        o.append("<p>Todavía no has preparado ninguna.</p>")
    for s in sorted(ss, key=lambda s: (not vencida(s), s["estado"] != "pendiente", s["empresa"].lower())):
        est = "Plazo vencido" if vencida(s) else ESTADOS[s["estado"]]
        o.append(f"<div class=k><header><b>{e(s['empresa'])}</b><span class='e {'r4' if vencida(s) else 'r1'}'>{e(est)}</span></header>"
                 f"<p class=s>{s['ref']}" + (f", enviada el {s['enviada']}, plazo {s['plazo']}" if s["enviada"] else "") + "</p>")
        if s["estado"] == "pendiente":
            if s["correo"]:
                q = urllib.parse.urlencode({"subject": s["asunto"], "body": s["texto"]}, quote_via=urllib.parse.quote)
                o.append(f"<p><a href='{e('mailto:' + urllib.parse.quote(s['correo'], safe='@') + '?' + q)}'>Abrir en mi correo</a></p>")
            if s["formulario"]:
                o.append(f"<p><a href='{e(s['formulario'])}' rel='noopener noreferrer'>Formulario web de la empresa</a></p>")
        o.append(f"<details><summary>Ver carta</summary><pre>{e(s['texto'])}</pre></details></div>")
    o.append("<p class=s>Datos de filtraciones: XposedOrNot y, si se usa, <a href='https://haveibeenpwned.com'>Have I Been Pwned</a> (CC BY 4.0). "
             "Contactos: datenanfragen.de (CC0). Lo ya filtrado no se puede retirar de manos de terceros; el borrado reduce lo que se pueda filtrar o vender en adelante.</p></main></html>")
    return "".join(o)


def o_demo(db, a):
    """Informe con datos ficticios: sin red y sin tocar tus datos."""
    d = {"perfil": {"nombre": "Lucía Ejemplo", "correos": ["lucia@example.com"], "pais": "España"}, "solicitudes": {}, "filtraciones": {"lucia@example.com": {"Ejemplo": {"fecha": hoy().isoformat(), "pastes": 2, "brechas": [
        brecha("TiendaFicticia", "tienda.example", "2024-03-11", ["Email addresses", "Passwords", "Phone numbers", "Physical addresses"]),
        brecha("ForoInventado", "foro.example", "2019-07-02", ["Email addresses", "Usernames", "Passwords", "IP addresses"], texto_plano=True),
        brecha("MalwareDemo", "", "2023-05-01", ["Email addresses", "Passwords", "Auth tokens"], infostealer=True),
        brecha("BoletinDemo", "boletin.example", "2022-10-20", ["Email addresses", "Names"])]}}}}
    x = crear(d, "broker", "demo", "Broker Ficticio S.L.", "privacidad@broker.example", "", "es", ["lucia@example.com"])
    y = crear(d, "broker", "demo2", "Example Audiences Ltd.", "privacy@audiences.example", "", "en", ["lucia@example.com"])
    marcar_enviada(y, "ejemplo")
    y["enviada"], y["plazo"] = mas_meses(hoy(), -2).isoformat(), mas_meses(hoy(), -1).isoformat()
    f = Path(a.salida)
    escribir(f, pagina(d, demo=True))
    print("Informe de ejemplo:", f.resolve())


# ───────────────────────── interfaz ─────────────────────────
def analizador():
    p = argparse.ArgumentParser(prog="huella.py", description="Mapa de tus datos filtrados y solicitudes RGPD de borrado.")
    p.add_argument("--version", action="version", version=VERSION)
    sp = p.add_subparsers(dest="orden", metavar="orden")

    def n(nombre, fn, ayuda):
        x = sp.add_parser(nombre, help=ayuda)
        x.set_defaults(fn=fn)
        return x
    x = n("perfil", o_perfil, "crear o cambiar tu perfil")
    x.add_argument("--nombre"); x.add_argument("--correo", action="append"); x.add_argument("--pais")
    x.add_argument("--son-mios", action="store_true", help="declaro que son míos o tengo autorización")
    n("filtraciones", o_filtraciones, "mapear en qué filtraciones apareces")
    n("clave", o_clave, "comprobar una contraseña sin revelarla")
    x = n("brokers", o_brokers, "ver la lista de brokers"); x.add_argument("--todos", action="store_true")
    x = n("solicitar", o_solicitar, "preparar cartas de borrado")
    x.add_argument("que", choices=["brokers", "filtradas", "otra"])
    x.add_argument("--nivel", type=int, choices=[1, 2], default=1); x.add_argument("--id", action="append")
    x.add_argument("--limite", type=int, default=0); x.add_argument("--todas", action="store_true")
    x.add_argument("--empresa"); x.add_argument("--para"); x.add_argument("--idioma", choices=["es", "en"], default="es")
    x = n("enviar", o_enviar, "enviar las cartas (simula salvo --enviar)")
    x.add_argument("--enviar", action="store_true"); x.add_argument("--recordatorios", action="store_true")
    x.add_argument("--desde"); x.add_argument("--ref", action="append"); x.add_argument("--limite", type=int, default=MAX_DIA)
    x.add_argument("--servidor"); x.add_argument("--puerto", type=int, default=465)
    x = n("marcar", o_marcar, "anotar un envío a mano o una respuesta")
    x.add_argument("ref"); x.add_argument("estado", choices=[e for e in ESTADOS if e != "pendiente"]); x.add_argument("--nota")
    n("estado", o_estado, "ver plazos y respuestas")
    x = n("reclamar", o_reclamar, "borrador de reclamación ante la AEPD"); x.add_argument("ref")
    x = n("informe", o_informe, "generar y abrir el informe HTML"); x.add_argument("--no-abrir", action="store_true")
    x = n("demo", o_demo, "informe de ejemplo con datos ficticios"); x.add_argument("--salida", default="informe_demo.html")
    x = n("borrar", o_borrar, "borrar una o varias solicitudes por referencia")
    x.add_argument("ref", nargs="+"); x.add_argument("--enviadas", action="store_true", help="permitir borrar también las ya enviadas")
    n("olvidar", o_olvidar, "borrar todo lo guardado en este equipo")
    return p


MENU = [("Crear o cambiar mi perfil", ["perfil"]), ("Buscar mis filtraciones", ["filtraciones"]),
        ("Comprobar una contraseña", ["clave"]), ("Preparar cartas a brokers (nivel 1)", ["solicitar", "brokers"]),
        ("Ver informe y cartas", ["informe"]), ("Simular el envío", ["enviar"]),
        ("Enviar de verdad", ["enviar", "--enviar"]), ("Estado y plazos", ["estado"])]


def ejecutar(args):
    a = analizador().parse_args(args)
    try:
        return a.fn(cargar(), a) or 0
    except Fallo as e:
        print("ERROR:", e, file=sys.stderr)
        return 1


def main(argv=None):
    for f in (sys.stdout, sys.stderr):
        if hasattr(f, "reconfigure"):
            f.reconfigure(encoding="utf-8", errors="replace")
    argv = sys.argv[1:] if argv is None else argv
    try:
        if argv:
            return ejecutar(argv)
        while True:
            print("\nHUELLA")
            for i, (t, _) in enumerate(MENU, 1):
                print(f"  {i}. {t}")
            r = preguntar("  0. Salir\n> ")
            if r in ("0", ""):
                return 0
            if r.isdigit() and 1 <= int(r) <= len(MENU):
                ejecutar(MENU[int(r) - 1][1])
    except KeyboardInterrupt:
        print("\nInterrumpido.")
        return 130
    except Fallo as e:
        print("ERROR:", e, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
