"""Sprawdzarka dnia 1: środowisko, baza, role i Rejestr IP."""
import subprocess
import unittest

from _common import ROOT, api, find_host, login_admin, login_analyst

TEST_IP = "203.0.113.250"  # adres z puli do dokumentacji, nie należy do nikogo


class TestSrodowisko(unittest.TestCase):
    def test_serwer_dziala(self):
        code, data = api("GET", "/")
        self.assertEqual(code, 200)
        self.assertEqual(data["status"], "online")

    def test_role_kont(self):
        for token, role in ((login_admin(), "ADMIN"), (login_analyst(), "ANALYST")):
            code, user = api("GET", "/api/auth/me", token)
            self.assertEqual(code, 200)
            self.assertEqual(user["role"], role)

    def test_host_windows(self):
        self.assertIsNotNone(find_host(login_admin(), "WINDOWS", "LOCAL"), "Brak hosta WINDOWS/LOCAL")

    def test_polaczenie_ssh(self):
        from app.core import config
        from app.services.remote_client import RemoteClient

        host = find_host(login_admin(), "LINUX", "SSH")
        self.assertIsNotNone(host, "Brak hosta LINUX/SSH")
        with RemoteClient(
            host=host["ip_address"],
            user=host["ssh_user"] or config.SSH_DEFAULT_USER,
            port=host["ssh_port"],
            password=config.SSH_PASSWORD,
            key_file=config.SSH_KEY_FILE,
            timeout=config.SSH_TIMEOUT,
        ) as ssh:
            self.assertTrue(ssh.is_connected, ssh.last_error)

    def test_brak_sekretow_w_gicie(self):
        result = subprocess.run(
            ["git", "ls-files"], cwd=ROOT, capture_output=True, text=True, encoding="utf-8", check=True
        )
        for name in result.stdout.splitlines():
            bad = name.endswith((".db", ".parquet")) or name.split("/")[-1] == ".env" or ".venv/" in name
            self.assertFalse(bad, f"Ten plik nie może być w repo: {name}")


class TestBaza(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from sqlalchemy import inspect
        from app.database import engine

        cls.engine = engine
        cls.db = inspect(engine)

    @classmethod
    def tearDownClass(cls):
        cls.engine.dispose()

    def test_tabele(self):
        expected = {"hosts", "log_sources", "log_archives", "ip_registry", "alerts"}
        self.assertEqual(expected - set(self.db.get_table_names()), set())

    def test_kolumny_opcjonalne(self):
        expected = {
            "log_sources": {"last_fetch"},
            "log_archives": set(),
            "ip_registry": {"notes"},
            "alerts": set(),
        }
        for table, optional in expected.items():
            nullable = {column["name"] for column in self.db.get_columns(table) if column["nullable"]}
            self.assertEqual(nullable, optional, table)

    def test_unikalnosc(self):
        from app.models import IPRegistry, LogSource

        self.assertTrue(IPRegistry.__table__.c.ip_address.unique)
        self.assertTrue(LogSource.__table__.c.host_id.unique)


class TestRole(unittest.TestCase):
    def test_bez_logowania_401(self):
        body = {"ip_address": TEST_IP}
        routes = [
            ("GET", "/api/iocs", None),
            ("POST", "/api/iocs", body),
            ("PUT", "/api/iocs/999999", {"status": "TRUSTED"}),
            ("DELETE", "/api/iocs/999999", None),
            ("GET", "/api/alerts", None),
            ("GET", "/api/hosts/999999/telemetry", None),
            ("POST", "/api/hosts/999999/logs", None),
        ]
        for method, path, data in routes:
            with self.subTest(f"{method} {path}"):
                self.assertEqual(api(method, path, body=data)[0], 401)

    def test_analyst_tylko_czyta(self):
        token = login_analyst()
        self.assertEqual(api("GET", "/api/iocs", token)[0], 200)
        self.assertEqual(api("POST", "/api/iocs", token, {"ip_address": TEST_IP})[0], 403)
        self.assertEqual(api("PUT", "/api/iocs/999999", token, {"status": "TRUSTED"})[0], 403)
        self.assertEqual(api("DELETE", "/api/iocs/999999", token)[0], 403)


class TestRejestrIP(unittest.TestCase):
    def setUp(self):
        self.token = login_admin()
        self.usun_testowy_wpis()
        self.addCleanup(self.usun_testowy_wpis)

    def usun_testowy_wpis(self):
        for ioc in api("GET", "/api/iocs", self.token)[1]:
            if ioc["ip_address"] == TEST_IP:
                api("DELETE", f"/api/iocs/{ioc['id']}", self.token)

    def test_pelny_cykl(self):
        body = {"ip_address": TEST_IP, "status": "BANNED", "notes": "test"}
        code, ioc = api("POST", "/api/iocs", self.token, body)
        self.assertEqual(code, 201)
        path = f"/api/iocs/{ioc['id']}"

        self.assertEqual(api("POST", "/api/iocs", self.token, body)[0], 400, "duplikat")

        code, changed = api("PUT", path, self.token, {"status": "TRUSTED"})
        self.assertEqual(code, 200)
        self.assertEqual(changed["status"], "TRUSTED")
        self.assertEqual(changed["notes"], "test")
        self.assertGreater(changed["last_seen"], ioc["last_seen"])

        self.assertEqual(api("GET", "/api/iocs", self.token)[1][0]["ip_address"], TEST_IP, "sortowanie")

        self.assertEqual(api("DELETE", path, self.token)[0], 204)
        self.assertEqual(api("DELETE", path, self.token)[0], 404)

    def test_zle_dane_422(self):
        for body in (
            {"ip_address": "127.0.0.1 & whoami"},
            {"ip_address": TEST_IP, "status": "ZLY"},
            {"ip_address": TEST_IP, "notes": "x" * 256},
        ):
            with self.subTest(body=body):
                self.assertEqual(api("POST", "/api/iocs", self.token, body)[0], 422)


if __name__ == "__main__":
    unittest.main(verbosity=2)