#!/usr/bin/env python3
"""rastro: triaje OSINT de direcciones IP para respuesta a incidentes.

Dada una IP (de tus logs de acceso, de las cabeceras de un correo, de un intento
de ataque), reúne de dónde viene y cómo de hostil parece: red/ASN, país, DNS
inverso, reputación de abuso y si es un nodo Tor, VPN o hosting.

Una IP identifica una RED o un proveedor, NO a una persona ni su domicilio. Úsalo
para investigar y reportar infraestructura abusiva, no para localizar a nadie.

Solo biblioteca estándar (Python 3.9+). Caché local en ~/.rastro.

Autor:       YourAnonUchiha  ·  Licencia: MIT
Repositorio: https://github.com/YourAnonUchiha/huella
"""
__author__ = "YourAnonUchiha"
__license__ = "MIT"

import argparse, ipaddress, json, os, re, socket, sys, tempfile, time
import urllib.error, urllib.parse, urllib.request
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

VERSION = "1.0"
CASA = Path(os.environ.get("RASTRO_DIR") or Path.home() / ".rastro")
AGENTE = f"rastro-osint/{VERSION}"
TTL_CACHE = 86400          # 1 día: la reputación cambia
TTL_TOR = 43200            # 12 h para la lista de salidas Tor
TOR_URL = "https://check.torproject.org/torbulkexitlist"
PAUSA = 1.5                # entre IP e IP, por cortesía con las API gratuitas
RE_V4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
RE_V6 = re.compile(r"(?<![0-9A-Fa-f:.])(?:[0-9A-Fa-f]{0,4}:){2,}[0-9A-Fa-f]{0,4}(?![0-9A-Fa-f:.])")


class Fallo(Exception):
    """Error que se enseña sin traza."""


def limpio(x, n=200):
    return re.sub(r"[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]+", " ", str(x or "")).strip()[:n]


# ───────────────────────── red ─────────────────────────
class SinRedireccion(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def http(url, cabeceras=None):
    abridor = urllib.request.build_opener(SinRedireccion)
    for intento in (0, 1):
        pet = urllib.request.Request(url, headers={"User-Agent": AGENTE, "Accept": "application/json", **(cabeceras or {})})
        try:
            with abridor.open(pet, timeout=20) as r:
                return r.status, r.read(5_000_000).decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            espera = e.headers.get("Retry-After", "")
            if e.code == 429 and intento == 0 and espera.isdigit() and int(espera) <= 30:
                time.sleep(int(espera) + 1)
                continue
            return e.code, ""
        except (urllib.error.URLError, OSError, ValueError) as e:
            raise Fallo(f"sin conexión con {urllib.parse.urlsplit(url).hostname}: {limpio(getattr(e, 'reason', e), 100)}")


# ───────────────────────── análisis por IP ─────────────────────────
def clasificar(ip):
    """Versión y alcance de la IP. 'bogon' = no debería verse en Internet."""
    o = ipaddress.ip_address(ip)
    if o.is_loopback:
        alcance = "loopback"
    elif o.is_private:
        alcance = "privada"
    elif o.is_link_local:
        alcance = "enlace-local"
    elif o.is_multicast:
        alcance = "multicast"
    elif o.is_reserved or o.is_unspecified:
        alcance = "reservada"
    elif o.is_global:
        alcance = "pública"
    else:
        alcance = "bogon"
    return o.version, alcance, o.is_global


def ptr(ip):
    """DNS inverso (nombre de host). Con timeout para no colgarse."""
    prev = socket.getdefaulttimeout()
    socket.setdefaulttimeout(5)
    try:
        return limpio(socket.gethostbyaddr(ip)[0], 150)
    except (socket.herror, socket.gaierror, OSError):
        return ""
    finally:
        socket.setdefaulttimeout(prev)


def geo_ipwhois(ip):
    cod, txt = http(f"https://ipwho.is/{urllib.parse.quote(ip)}")
    if cod != 200:
        raise Fallo(f"ipwho.is respondió HTTP {cod}")
    try:
        d = json.loads(txt)
        if not d.get("success", False):
            raise Fallo(limpio(d.get("message", "consulta rechazada")))
        c = d.get("connection") or {}
        asn = c.get("asn")
        return {"geo": {"pais": d.get("country"), "cc": d.get("country_code"),
                        "region": d.get("region"), "ciudad": d.get("city")},
                "red": {"asn": f"AS{asn}" if asn else "", "org": c.get("org"),
                        "isp": c.get("isp"), "dominio": c.get("domain"), "tipo": ""},
                "fuente": "ipwho.is"}
    except (ValueError, KeyError, TypeError, AttributeError):
        raise Fallo("ipwho.is cambió su formato de respuesta")


def geo_ipapi(ip):
    campos = "status,message,country,countryCode,regionName,city,isp,org,as,asname,reverse,proxy,hosting,mobile,query"
    cod, txt = http(f"http://ip-api.com/json/{urllib.parse.quote(ip)}?fields={campos}")
    if cod != 200:
        raise Fallo(f"ip-api respondió HTTP {cod}")
    try:
        d = json.loads(txt)
        if d.get("status") != "success":
            raise Fallo(limpio(d.get("message", "consulta rechazada")))
        tipo = ", ".join(t for t, v in (("VPN/proxy", d.get("proxy")), ("hosting/datacenter", d.get("hosting")), ("móvil", d.get("mobile"))) if v)
        return {"geo": {"pais": d.get("country"), "cc": d.get("countryCode"),
                        "region": d.get("regionName"), "ciudad": d.get("city")},
                "red": {"asn": (d.get("as") or "").split(" ")[0], "org": d.get("org"),
                        "isp": d.get("isp"), "dominio": d.get("asname"), "tipo": tipo},
                "fuente": "ip-api.com"}
    except (ValueError, KeyError, TypeError, AttributeError):
        raise Fallo("ip-api cambió su formato de respuesta")


def abuseipdb(ip, clave):
    cab = {"Key": clave}
    cod, txt = http(f"https://api.abuseipdb.com/api/v2/check?ipAddress={urllib.parse.quote(ip)}&maxAgeInDays=90", cab)
    if cod in (401, 403):
        raise Fallo("clave de AbuseIPDB no válida")
    if cod != 200:
        raise Fallo(f"AbuseIPDB respondió HTTP {cod}")
    try:
        d = json.loads(txt)["data"]
        return {"score": int(d.get("abuseConfidenceScore") or 0), "reportes": int(d.get("totalReports") or 0),
                "ultimo": limpio(d.get("lastReportedAt") or "", 30), "tor": bool(d.get("isTor")),
                "uso": limpio(d.get("usageType") or "", 60)}
    except (ValueError, KeyError, TypeError):
        raise Fallo("AbuseIPDB cambió su formato de respuesta")


def lista_tor():
    """Lista de nodos de salida Tor, cacheada en local."""
    f = CASA / "tor-exits.txt"
    if f.exists() and time.time() - f.stat().st_mtime < TTL_TOR:
        return set(f.read_text("utf-8").split())
    cod, txt = http(TOR_URL)
    if cod != 200:
        raise Fallo(f"no se pudo descargar la lista Tor (HTTP {cod})")
    ips = {l.strip() for l in txt.split() if l.strip() and not l.startswith("#")}
    escribir(f, "\n".join(sorted(ips)))
    return ips


def nivel(info):
    """Heurística de amenaza a partir de las señales reunidas."""
    r = info.get("rep") or {}
    red = info.get("red") or {}
    if r.get("score", 0) >= 50 or r.get("tor") or info.get("tor"):
        return "ALTA", "reputación de abuso alta o nodo de anonimato"
    señal_red = "hosting" in (red.get("tipo") or "").lower() or "vpn" in (red.get("tipo") or "").lower()
    if r.get("score", 0) >= 10 or r.get("reportes", 0) > 0 or señal_red:
        return "MEDIA", "con reportes o infraestructura de hosting/VPN"
    return "BAJA", "sin señales claras (no prueba que sea legítima)"


# ───────────────────────── caché ─────────────────────────
def escribir(ruta, texto):
    ruta.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, tmp = tempfile.mkstemp(dir=ruta.parent, prefix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(texto)
        os.replace(tmp, ruta)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def cache_lee(ip):
    f = CASA / "cache.json"
    if not f.exists():
        return None
    try:
        d = json.loads(f.read_text("utf-8")).get(ip)
    except ValueError:
        return None
    return d["info"] if d and time.time() - d["t"] < TTL_CACHE else None


def cache_guarda(ip, info):
    f = CASA / "cache.json"
    try:
        d = json.loads(f.read_text("utf-8")) if f.exists() else {}
    except ValueError:
        d = {}
    d[ip] = {"t": time.time(), "info": info}
    escribir(f, json.dumps(d, ensure_ascii=False))


# ───────────────────────── investigación ─────────────────────────
def investigar(ip, proveedor="ipwho.is", usar_cache=True, tor=None):
    if usar_cache:
        c = cache_lee(ip)
        if c:
            c = {**c, "cache": True}
            if tor is not None and c.get("alcance") == "pública":
                c["tor"] = ip in tor  # el check Tor no se cachea: se recalcula si se pide --tor
            return c
    ver, alcance, global_ = clasificar(ip)
    info = {"ip": ip, "version": ver, "alcance": alcance, "ptr": "", "geo": {}, "red": {},
            "rep": {}, "tor": None, "notas": [], "cache": False}
    if not global_:
        info["notas"].append({"privada": "IP de red local o reservada: no se rastrea en Internet.",
                              "loopback": "Es tu propia máquina (loopback).",
                              "bogon": "Dirección que no debería circular por Internet (posible falsificación)."}.get(alcance, "No es una IP pública enrutable."))
        return info
    info["ptr"] = ptr(ip)
    geo = (geo_ipapi if proveedor == "ip-api" else geo_ipwhois)(ip)
    info.update(geo=geo["geo"], red=geo["red"], fuente=geo["fuente"])
    clave = os.environ.get("ABUSEIPDB_API_KEY", "").strip()
    if clave:
        info["rep"] = abuseipdb(ip, clave)
    if tor is not None:
        info["tor"] = ip in tor
    if usar_cache:
        cache_guarda(ip, info)
    return info


def extraer_ips(texto):
    """IPs públicas de un texto/log, ordenadas por nº de apariciones."""
    c = Counter()
    for m in RE_V4.findall(texto) + RE_V6.findall(texto):
        try:
            o = ipaddress.ip_address(m)
        except ValueError:
            continue
        if o.is_global:
            c[o.compressed] += 1
    return c


# ───────────────────────── informe ─────────────────────────
def linea(k, v):
    return f"  {k:<14} {v}" if v else ""


def informe_txt(info):
    o = [f"── {info['ip']}  ({'IPv' + str(info['version'])}, {info['alcance']}){'  [caché]' if info.get('cache') else ''}"]
    if info["notas"]:
        o += ["  " + n for n in info["notas"]]
    if not info.get("fuente"):
        return "\n".join(x for x in o if x)
    g, r, rep = info["geo"], info["red"], info["rep"]
    niv, por = nivel(info)
    o.append(linea("Amenaza", f"{niv}  ({por})"))
    o.append(linea("DNS inverso", info["ptr"] or "—"))
    o.append(linea("Ubicación", ", ".join(x for x in (g.get("ciudad"), g.get("region"), g.get("pais")) if x) or "desconocida"))
    o.append(linea("Red", " · ".join(x for x in (r.get("asn"), r.get("org") or r.get("isp")) if x)))
    o.append(linea("Tipo de red", r.get("tipo") or "—"))
    if rep:
        o.append(linea("Abuso", f"score {rep['score']}/100 · {rep['reportes']} reportes" + (f" · último {rep['ultimo'][:10]}" if rep.get("ultimo") else "")))
        o.append(linea("Uso", rep.get("uso") or "—"))
    if info.get("tor") or rep.get("tor"):
        o.append(linea("Tor", "SÍ, nodo de salida Tor"))
    o.append(linea("Pivotes", f"abuseipdb.com/check/{info['ip']}  ·  bgp.he.net/ip/{info['ip']}"))
    o.append(f"  Fuente: {info.get('fuente')}" + (" + AbuseIPDB" if rep else ""))
    return "\n".join(x for x in o if x)


def o_investigar(a):
    textos = []
    for f in a.archivo or []:
        p = Path(f)
        if not p.exists():
            raise Fallo(f"no existe el archivo {limpio(f)}")
        textos.append(p.read_text("utf-8", "replace"))
    cuenta = Counter()
    for t in textos:
        cuenta.update(extraer_ips(t))
    objetivos = []
    for ip in a.ip or []:
        try:
            objetivos.append((ipaddress.ip_address(ip).compressed, 0))
        except ValueError:
            print(f"IP no válida, se omite: {limpio(ip)}", file=sys.stderr)
    objetivos += cuenta.most_common(a.top)
    if not objetivos:
        raise Fallo("No hay IPs. Pasa una IP, o un archivo con --archivo registro.log")
    if a.proveedor == "ip-api":
        print("AVISO: ip-api.com va por HTTP (sin cifrar); la IP consultada viaja en claro por la red.", file=sys.stderr)
    tor = None
    if a.tor:
        try:
            tor = lista_tor()
        except Fallo as e:
            print(f"AVISO: {e}", file=sys.stderr)
    salida = []
    for i, (ip, n) in enumerate(dict(objetivos).items()):
        if i:
            time.sleep(PAUSA)
        try:
            info = investigar(ip, a.proveedor, not a.sin_cache, tor)
        except Fallo as e:
            print(f"── {ip}: {e}", file=sys.stderr)
            continue
        if n > 1:
            info["notas"].insert(0, f"Aparece {n} veces en los archivos analizados.")
        salida.append(info)
        txt = informe_txt(info)
        if n > 1 and "veces" not in txt:
            txt += f"\n  (aparece {n} veces)"
        print(txt + "\n")
    if a.json:
        escribir(Path(a.json), json.dumps(salida, ensure_ascii=False, indent=1))
        print(f"JSON guardado en {a.json}")
    if not os.environ.get("ABUSEIPDB_API_KEY"):
        print("Sugerencia: define ABUSEIPDB_API_KEY (gratis) para añadir reputación de abuso y detección de Tor.", file=sys.stderr)


def analizador():
    p = argparse.ArgumentParser(prog="rastro.py", description="Triaje OSINT de IPs para respuesta a incidentes. Una IP es una red, no una persona.")
    p.add_argument("--version", action="version", version=VERSION)
    p.add_argument("ip", nargs="*", help="una o varias IPs")
    p.add_argument("--archivo", "-a", action="append", help="log o correo del que extraer IPs")
    p.add_argument("--top", type=int, default=10, help="cuántas IPs de los archivos investigar (por frecuencia)")
    p.add_argument("--proveedor", choices=["ipwho.is", "ip-api"], default="ipwho.is", help="ip-api marca VPN/proxy/hosting (va por HTTP)")
    p.add_argument("--tor", action="store_true", help="comprobar contra la lista pública de nodos de salida Tor")
    p.add_argument("--json", help="guardar los resultados en un archivo JSON")
    p.add_argument("--sin-cache", action="store_true", help="no usar ni escribir la caché local")
    return p


def main(argv=None):
    for f in (sys.stdout, sys.stderr):
        if hasattr(f, "reconfigure"):
            f.reconfigure(encoding="utf-8", errors="replace")
    try:
        o_investigar(analizador().parse_args(argv))
        return 0
    except KeyboardInterrupt:
        return 130
    except Fallo as e:
        print("ERROR:", e, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
