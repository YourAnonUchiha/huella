"""Pruebas sin red:  python -m unittest test_rastro"""
import contextlib, io, json, os, tempfile, unittest
from pathlib import Path
from unittest import mock
import rastro as r

IPWHOIS = {"success": True, "country": "Netherlands", "country_code": "NL", "region": "North Holland",
           "city": "Amsterdam", "connection": {"asn": 60781, "org": "LeaseWeb", "isp": "LeaseWeb B.V.", "domain": "leaseweb.com"}}
IPAPI = {"status": "success", "country": "Netherlands", "countryCode": "NL", "regionName": "NH", "city": "Amsterdam",
         "isp": "LeaseWeb", "org": "LeaseWeb", "as": "AS60781 LeaseWeb", "asname": "LEASEWEB", "proxy": False, "hosting": True, "mobile": False}
ABUSE = {"data": {"abuseConfidenceScore": 100, "totalReports": 820, "lastReportedAt": "2026-12-20T10:00:00+00:00", "isTor": False, "usageType": "Data Center/Web Hosting/Transit"}}


class T(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.TemporaryDirectory(); self.addCleanup(self.t.cleanup)
        for p in (mock.patch.object(r, "CASA", Path(self.t.name)), mock.patch.object(r.time, "sleep"),
                  mock.patch.object(r, "ptr", return_value="host.leaseweb.com"),
                  mock.patch.dict(os.environ, {"ABUSEIPDB_API_KEY": ""}, clear=False)):
            p.start(); self.addCleanup(p.stop)

    def run_(self, *a):
        self.out = io.StringIO()
        with contextlib.redirect_stdout(self.out), contextlib.redirect_stderr(self.out):
            rc = r.main(list(a))
        self.out = self.out.getvalue()
        return rc

    def test_clasificar(self):
        self.assertEqual(r.clasificar("8.8.8.8")[1:], ("pública", True))
        self.assertEqual(r.clasificar("10.0.0.5")[1:], ("privada", False))
        self.assertEqual(r.clasificar("127.0.0.1")[1], "loopback")
        self.assertEqual(r.clasificar("2606:4700:4700::1111")[0], 6)

    def test_privada_no_consulta(self):
        with mock.patch.object(r, "http") as h:
            self.assertEqual(self.run_("192.168.1.1"), 0); h.assert_not_called()
        self.assertIn("red local", self.out)

    def test_ip_publica_informe(self):
        with mock.patch.object(r, "http", return_value=(200, json.dumps(IPWHOIS))):
            self.assertEqual(self.run_("8.8.8.8"), 0)
        for t in ("Amsterdam", "AS60781", "LeaseWeb", "Amenaza", "abuseipdb.com/check/8.8.8.8"):
            self.assertIn(t, self.out)

    def test_abuse_y_amenaza_alta(self):
        with mock.patch.dict(os.environ, {"ABUSEIPDB_API_KEY": "k"}), mock.patch.object(r, "http", side_effect=[(200, json.dumps(IPWHOIS)), (200, json.dumps(ABUSE))]):
            self.run_("45.1.2.3")
        self.assertIn("ALTA", self.out); self.assertIn("score 100", self.out); self.assertIn("820 reportes", self.out)

    def test_proveedor_ipapi_marca_hosting(self):
        with mock.patch.object(r, "http", return_value=(200, json.dumps(IPAPI))):
            self.run_("45.9.9.9", "--proveedor", "ip-api")
        self.assertIn("hosting", self.out); self.assertIn("MEDIA", self.out)

    def test_extraer_ips_de_log(self):
        log = "fail 45.33.32.156 ok 8.8.8.8 priv 10.0.0.1 malo 999.1.1.1 8.8.8.8 again\n2606:4700::1 x"
        f = Path(self.t.name) / "a.log"; f.write_text(log)
        with mock.patch.object(r, "http", return_value=(200, json.dumps(IPWHOIS))) as h:
            self.run_("--archivo", str(f), "--top", "5")
        c = r.extraer_ips(log)
        self.assertEqual(c["8.8.8.8"], 2); self.assertNotIn("10.0.0.1", c); self.assertNotIn("999.1.1.1", c)
        self.assertIn("2606:4700::1", c)
        self.assertEqual(h.call_count, 3)  # 8.8.8.8, 45.33.32.156, 2606:4700::1
        self.assertIn("2 veces", self.out)

    def test_cache(self):
        with mock.patch.object(r, "http", return_value=(200, json.dumps(IPWHOIS))) as h:
            self.run_("8.8.8.8"); self.run_("8.8.8.8")
            self.assertEqual(h.call_count, 1)  # la segunda sale de caché
        self.assertIn("caché", self.out)

    def test_tor(self):
        (Path(self.t.name) / "tor-exits.txt").write_text("185.1.2.3\n9.9.9.9\n")
        import time as _t; os.utime(Path(self.t.name) / "tor-exits.txt", (_t.time(), _t.time()))
        with mock.patch.object(r, "http", return_value=(200, json.dumps(IPWHOIS))):
            self.run_("9.9.9.9", "--tor")
        self.assertIn("nodo de salida Tor", self.out); self.assertIn("ALTA", self.out)

    def test_fallo_formato(self):
        with mock.patch.object(r, "http", return_value=(200, "<html>")):
            self.assertEqual(self.run_("8.8.8.8"), 0)  # un fallo por IP no aborta el lote
        self.assertIn("formato", self.out)

    def test_tor_desde_cache_se_recalcula(self):
        import time as _t
        with mock.patch.object(r, "http", return_value=(200, json.dumps(IPWHOIS))) as h_:
            self.run_("185.220.101.4")
            tf = Path(self.t.name) / "tor-exits.txt"; tf.write_text("185.220.101.4\n"); _t_ = _t.time(); os.utime(tf, (_t_, _t_))
            self.run_("185.220.101.4", "--tor")
            self.assertEqual(h_.call_count, 1)  # la segunda sale de caché, pero Tor se recalcula
        self.assertIn("nodo de salida Tor", self.out); self.assertIn("ALTA", self.out)

    def test_aviso_ipapi_va_por_http(self):
        with mock.patch.object(r, "http", return_value=(200, json.dumps(IPAPI))):
            self.run_("8.8.8.8", "--proveedor", "ip-api")
        self.assertIn("HTTP", self.out)

    def test_sin_objetivos(self):
        self.assertEqual(self.run_(), 1); self.assertIn("No hay IPs", self.out)


if __name__ == "__main__":
    unittest.main()
