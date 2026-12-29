"""Pruebas sin red:  python -m unittest"""
import contextlib, io, json, os, tempfile, unittest
from datetime import date
from pathlib import Path
from unittest import mock
import huella as h

XON = {"PastesSummary": {"cnt": 2}, "ExposedBreaches": {"breaches_details": [
    {"breach": "Dropbox", "domain": "dropbox.com", "xposed_date": "2012", "password_risk": "hardtocrack", "xposed_data": "Email addresses;Passwords"},
    {"breach": "Malo<script>alert(1)</script>\x1b[31m", "domain": "", "xposed_date": "2020", "password_risk": "plaintext", "xposed_data": "IP addresses;Phone numbers;Physical addresses"}]}}
HIBP = [{"Name": "Dropbox", "Title": "Dropbox", "Domain": "dropbox.com", "BreachDate": "2012-07-01", "DataClasses": ["Email addresses", "Passwords", "Names"], "IsStealerLog": True}]


class SMTP:
    def __init__(self, romper=None): self.m, self.romper = [], romper
    def send_message(self, m):
        if self.romper and len(self.m) == self.romper: raise h.smtplib.SMTPServerDisconnected("corte")
        self.m.append(m)
    def quit(self): pass


class T(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.TemporaryDirectory(); self.addCleanup(self.t.cleanup)
        for p in (mock.patch.object(h, "CASA", Path(self.t.name) / "d"), mock.patch.object(h.time, "sleep"),
                  mock.patch.dict(os.environ, {"HIBP_API_KEY": "", "HUELLA_SMTP_PASS": "x"})):
            p.start(); self.addCleanup(p.stop)
        self.run_("perfil", "--nombre", "Ana Pérez", "--correo", "ana@gmail.com", "--pais", "España", "--son-mios")

    def run_(self, *a):
        self.out = io.StringIO()
        with contextlib.redirect_stdout(self.out), contextlib.redirect_stderr(self.out):
            r = h.main(list(a))
        self.out = self.out.getvalue()
        return r

    def http(self, *r): return mock.patch.object(h, "http", side_effect=list(r))

    def test_mapa_y_carta_a_empresa_filtrada(self):
        with self.http((200, json.dumps(XON))): self.assertEqual(self.run_("filtraciones"), 0)
        self.assertIn("2 filtraciones", self.out); self.assertNotIn("\x1b", self.out)
        b = h.fusionar(h.cargar()["filtraciones"]["ana@gmail.com"])
        self.assertEqual(b[0]["datos"], ["Dirección IP", "Teléfono", "Dirección postal"]); self.assertEqual(b[0]["peso"], 4)
        self.assertEqual(self.run_("solicitar", "filtradas"), 1)
        self.run_("solicitar", "filtradas", "--id", "dropbox.com")
        s = list(h.cargar()["solicitudes"].values()); self.assertEqual(len(s), 1); self.assertIn("Dropbox", s[0]["texto"])
        self.run_("informe", "--no-abrir"); t = (h.CASA / "informe.html").read_text("utf-8")
        self.assertNotIn("<script", t); self.assertIn("&lt;script", t)

    def test_circulacion_y_pastes(self):
        with self.http((200, json.dumps(XON))): self.run_("filtraciones")
        self.assertIn("volcados públicos", self.out); self.assertIn("EN CIRCULACIÓN", self.out)
        f = h.cargar()["filtraciones"]["ana@gmail.com"]
        self.assertEqual(h.pastes_de(f), 2)
        bs = h.fusionar(f)
        self.assertTrue(any(h.en_circulacion(b) for b in bs))
        self.run_("informe", "--no-abrir")
        self.assertIn("En manos de terceros", (h.CASA / "informe.html").read_text("utf-8"))

    def test_fusion_dos_fuentes_e_infostealer(self):
        with mock.patch.dict(os.environ, {"HIBP_API_KEY": "k"}), self.http((200, json.dumps(XON)), (200, json.dumps(HIBP)), (200, "[]")):
            self.run_("filtraciones")
        self.assertIn("filtraciones", self.out); self.assertIn("Nombre", self.out)
        bs = h.fusionar(h.cargar()["filtraciones"]["ana@gmail.com"])
        self.assertTrue(any(b.get("infostealer") for b in bs))

    def test_fallo_no_es_limpio(self):
        for r in ((500, ""), (200, "{}"), (200, "<html>"), (429, "")):
            with self.http(r): self.assertEqual(self.run_("filtraciones"), 1)
            self.assertIn("SIN COMPROBAR", self.out)
        self.run_("informe", "--no-abrir"); self.assertIn("Sin comprobar", (h.CASA / "informe.html").read_text("utf-8"))

    def test_fallo_conserva_resultado_previo(self):
        with self.http((200, json.dumps(XON))): self.run_("filtraciones")
        with self.http((500, "")): self.run_("filtraciones")
        self.assertIn("2 filtraciones", self.out)

    def test_sin_resultados(self):
        for r in ((404, ""), (200, '{"Error":"Not found","email":null}'), (200, '{"ExposedBreaches":null,"BreachesSummary":{"site":""}}')):
            with self.http(r): self.assertEqual(self.run_("filtraciones"), 0)
            self.assertIn("0 filtraciones", self.out)

    def test_clave_anonima(self):
        suf = h.hashlib.sha1(b"password").hexdigest().upper()
        with mock.patch.object(h, "http", return_value=(200, f"{'0'*35}:0\r\n{suf[5:]}:42")) as m:
            self.assertEqual(h.veces_filtrada("password"), 42); self.assertEqual(h.veces_filtrada("otra"), 0)
            self.assertTrue(m.call_args_list[0][0][0].endswith("/" + suf[:5]))
        with self.http((503, "")), self.assertRaises(h.Fallo): h.veces_filtrada("password")

    def test_simulacion_no_envia(self):
        self.run_("solicitar", "brokers", "--limite", "3")
        with mock.patch.object(h, "conectar") as c: self.run_("enviar"); c.assert_not_called()
        with mock.patch.object(h, "conectar") as c, mock.patch("builtins.input", return_value="si"): self.run_("enviar", "--enviar"); c.assert_not_called()

    def test_envio_corte_y_reanudacion_sin_duplicar(self):
        self.run_("solicitar", "brokers", "--limite", "5")
        a, b = SMTP(romper=2), SMTP()
        with mock.patch("builtins.input", return_value="ENVIAR"), mock.patch.object(h, "conectar", side_effect=[a, b]):
            self.assertEqual(self.run_("enviar", "--enviar"), 1); self.assertEqual(self.run_("enviar", "--enviar"), 0)
        d = [m["To"] for m in a.m + b.m]; self.assertEqual(len(d), 5); self.assertEqual(len(set(d)), 5)

    def test_cupo_diario(self):
        self.run_("solicitar", "brokers"); x = SMTP()
        with mock.patch("builtins.input", return_value="ENVIAR"), mock.patch.object(h, "conectar", return_value=x):
            self.run_("enviar", "--enviar", "--limite", "999"); self.run_("enviar", "--enviar")
        self.assertEqual(len(x.m), h.MAX_DIA); self.assertIn("agotado", self.out)

    def test_sin_duplicados_y_plazos(self):
        self.run_("solicitar", "brokers", "--limite", "1"); self.run_("solicitar", "brokers", "--id", h.contactos()["brokers"][0]["id"])
        s = list(h.cargar()["solicitudes"]); self.assertEqual(len(s), 1)
        self.assertEqual(self.run_("marcar", s[0], "borrado"), 1)
        self.run_("marcar", s[0], "enviada"); self.assertEqual(self.run_("reclamar", s[0]), 1)
        futuro = h.mas_meses(date.today(), 2)
        with mock.patch.object(h, "hoy", return_value=futuro):
            self.assertEqual(self.run_("reclamar", s[0]), 0); self.run_("estado"); self.assertIn("VENCIDA", self.out)
            x = SMTP()
            with mock.patch("builtins.input", return_value="ENVIAR"), mock.patch.object(h, "conectar", return_value=x):
                self.run_("enviar", "--recordatorios", "--enviar"); self.run_("enviar", "--recordatorios", "--enviar")
            self.assertEqual(len(x.m), 1)

    def test_mes_natural(self):
        self.assertEqual(h.mas_meses(date(2027, 1, 31), 1), date(2027, 2, 28)); self.assertEqual(h.mas_meses(date(2026, 12, 28), 1), date(2027, 1, 28))

    def test_demo_sin_red(self):
        out = Path(self.t.name) / "demo.html"
        self.run_("demo", "--salida", str(out)); t = out.read_text("utf-8")
        self.assertIn("En manos de terceros", t); self.assertIn("infostealer", t); self.assertIn("volcados públicos", t)

    def test_clasificacion_tipos(self):
        casos = {"Email messages": "Mensajes privados", "Genders": "Género",
                 "Browser user agents": "Navegador (user agent)", "Email addresses": "Correo electrónico",
                 "IP addresses": "Dirección IP", "Physical addresses": "Dirección postal",
                 "Usernames": "Nombre de usuario", "Names": "Nombre", "Phone numbers": "Teléfono"}
        for crudo, esp in casos.items():
            self.assertEqual(h.clasificar([crudo])[0], [esp], crudo)

    def test_infostealer_por_nombre(self):
        self.assertTrue(h.brecha("AlienStealerLogs", "", "2024", ["Email addresses", "Passwords"])["infostealer"])
        self.assertTrue(h.brecha("Naz.API", "", "2024", ["Email addresses"])["infostealer"])
        self.assertFalse(h.brecha("Dropbox", "d.com", "2016", ["Email addresses"]).get("infostealer"))

    def test_totales_informe_no_duplican(self):
        g = {"fecha": h.hoy().isoformat(), "pastes": 0, "brechas": [
            h.brecha("Collection1", "", "2019", ["Email addresses", "Passwords"], texto_plano=True),
            h.brecha("Dropbox", "dropbox.com", "2016", ["Email addresses"])]}
        tb = h.unir_brechas({"a@x.com": h.fusionar({"X": g}), "b@x.com": h.fusionar({"X": g})})
        self.assertEqual(len(tb), 2)
        self.assertEqual(sum(h.en_circulacion(b) for b in tb), 1)
        self.assertEqual(sum(b["peso"] >= 3 for b in tb), 1)

    def test_cambio_perfil_actualiza_pendientes_y_borrar(self):
        self.run_("solicitar", "brokers", "--limite", "2")
        refs = list(h.cargar()["solicitudes"]); self.assertEqual(len(refs), 2)
        self.run_("perfil", "--nombre", "Beatriz Nueva", "--correo", "ana@gmail.com", "--pais", "Francia", "--son-mios")
        s = h.cargar()["solicitudes"][refs[0]]
        self.assertIn("Beatriz Nueva", s["texto"])
        self.assertTrue("Francia" in s["texto"] or "France" in s["texto"])
        self.run_("borrar", refs[0]); self.assertNotIn(refs[0], h.cargar()["solicitudes"])
        self.run_("marcar", refs[1], "enviada"); self.run_("borrar", refs[1])
        self.assertIn(refs[1], h.cargar()["solicitudes"])
        self.run_("borrar", refs[1], "--enviadas"); self.assertNotIn(refs[1], h.cargar()["solicitudes"])

    def test_mac_no_es_direccion_postal(self):
        self.assertEqual(h.clasificar(["MAC addresses"]), (["Dirección MAC"], 1))
        self.assertEqual(h.clasificar(["Physical addresses"])[0], ["Dirección postal"])

    def test_quitar_correo_filtrado_descarta_carta_brecha(self):
        self.run_("perfil", "--nombre", "Ana Pérez", "--correo", "ana@gmail.com", "--correo", "viejo@gmail.com", "--pais", "España", "--son-mios")
        db = h.cargar()
        db["filtraciones"] = {"viejo@gmail.com": {"X": {"fecha": h.hoy().isoformat(), "pastes": 0,
            "brechas": [h.brecha("Dropbox", "dropbox.com", "2016", ["Email addresses"])]}}}
        h.guardar(db)
        self.run_("solicitar", "filtradas", "--id", "dropbox.com")
        s = list(h.cargar()["solicitudes"].values())
        self.assertEqual(len(s), 1); self.assertEqual(s[0]["correos"], ["viejo@gmail.com"])
        self.run_("perfil", "--nombre", "Ana Pérez", "--correo", "ana@gmail.com", "--pais", "España", "--son-mios")
        self.assertEqual(len(h.cargar()["solicitudes"]), 0)  # se descarta, no se reasigna a ana@gmail.com
        self.assertIn("descartadas", self.out)

    def test_todas_las_cartas_validas(self):
        c = h.contactos(); self.run_("solicitar", "brokers", "--nivel", "2"); db = h.cargar()
        self.assertEqual(len(db["solicitudes"]), len(c["brokers"]))
        for s in db["solicitudes"].values():
            self.assertNotRegex(s["texto"], r"\{\w+\}")
            if s["correo"]: self.assertRegex(s["correo"], h.RE_CORREO); h.mensaje(s, "ana@gmail.com", 'A "x" Pérez').as_bytes()

    def test_permisos(self):
        if os.name == "posix": self.assertEqual((h.CASA / "datos.json").stat().st_mode & 0o777, 0o600)


if __name__ == "__main__":
    unittest.main()
