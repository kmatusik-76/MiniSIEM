"""Sprawdzarka dnia 2: komendy systemowe, telemetria, Parquet i parser Linuksa."""
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from _common import BACKEND, api, find_host, login_admin, login_analyst

from app.services import log_analyzer
from app.services.log_analyzer import EXPECTED_COLUMNS, LogAnalyzer
from app.services.log_collector import LogCollector

NOW = datetime.now(timezone.utc)


class TestKomendy(unittest.TestCase):
    def test_poprawna_komenda(self):
        stdout, stderr = LogCollector.run_local_command([sys.executable, "-c", "print('ok')"])
        self.assertEqual((stdout, stderr), ("ok", ""))

    def test_bledy_nie_rzucaja_wyjatku(self):
        stdout, stderr = LogCollector.run_local_command(["nie-ma-takiej-komendy"])
        self.assertEqual(stdout, "")
        self.assertTrue(stderr)

        stdout, stderr = LogCollector.run_local_command(
            [sys.executable, "-c", "import time; time.sleep(10)"], timeout=1
        )
        self.assertEqual(stdout, "")
        self.assertTrue(stderr)

    def test_brak_wstrzykniecia_komendy(self):
        code = "import sys; print(sys.argv[1])"
        stdout, _ = LogCollector.run_local_command([sys.executable, "-c", code, "a & whoami"])
        self.assertEqual(stdout, "a & whoami")

    @unittest.skipUnless(sys.platform == "win32", "tylko Windows")
    def test_powershell_polskie_znaki(self):
        stdout, _ = LogCollector.run_local_powershell("Write-Output 'zażółć'")
        self.assertEqual(stdout, "zażółć")

    def test_brak_powloki_w_kodzie(self):
        source = (BACKEND / "app/services/log_collector.py").read_text(encoding="utf-8")
        self.assertNotIn("shell=True", source)
        self.assertNotIn("os.system", source)


class TestTelemetria(unittest.TestCase):
    def setUp(self):
        self.admin = login_admin()
        self.analyst = login_analyst()

    def telemetria(self, host_id):
        return api("GET", f"/api/hosts/{host_id}/telemetry", self.analyst, timeout=60)

    def dodaj_testowy_host(self, port, active):
        """Dodaje host z adresem, pod którym nie działa SSH, i usuwa go po teście."""
        body = {
            "hostname": "test-sprawdzarki",
            "ip_address": "127.0.0.1",
            "os_type": "LINUX",
            "connection_mode": "SSH",
            "ssh_port": port,
            "is_active": active,
        }
        code, host = api("POST", "/api/hosts", self.admin, body)
        self.assertEqual(code, 201, host)
        self.addCleanup(api, "DELETE", f"/api/hosts/{host['id']}", self.admin)
        return host["id"]

    def test_metryki_obu_maszyn(self):
        for os_type, mode in (("WINDOWS", "LOCAL"), ("LINUX", "SSH")):
            with self.subTest(f"{os_type}/{mode}"):
                host = find_host(self.admin, os_type, mode)
                self.assertIsNotNone(host, "Brak hosta w panelu")
                code, data = self.telemetria(host["id"])
                self.assertEqual(code, 200, data)
                self.assertEqual(data["host_id"], host["id"])
                self.assertIn(data["status"], ("OK", "WARNING"))
                self.assertTrue(data["uptime"])
                for key in ("cpu_percent", "ram_percent", "disk_percent"):
                    self.assertTrue(0 <= data[key] <= 100, f"{key}={data[key]}")
                self.assertGreater(data["ram_percent"], 0)

    def test_nieistniejacy_host(self):
        self.assertEqual(self.telemetria(999999)[0], 404)

    def test_nieaktywny_host(self):
        code, data = self.telemetria(self.dodaj_testowy_host(port=1, active=False))
        self.assertEqual(code, 200)
        self.assertEqual(data["status"], "OFFLINE")

    def test_niedostepna_maszyna(self):
        code, data = self.telemetria(self.dodaj_testowy_host(port=2, active=True))
        self.assertIn(code, (502, 503), data)
        self.assertEqual(api("GET", "/")[0], 200, "serwer musi działać dalej")


class TestParquet(unittest.TestCase):
    def setUp(self):
        # Testy zapisują do folderu tymczasowego, a nie do backend/storage
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.addCleanup(setattr, log_analyzer, "STORAGE_DIR", log_analyzer.STORAGE_DIR)
        log_analyzer.STORAGE_DIR = Path(folder.name)

    def test_niedozwolone_sciezki(self):
        for name in ("", " ", ".", "../x.parquet", "a/../../x.parquet", str(BACKEND / "siem.db")):
            with self.subTest(name=name):
                self.assertRaises(ValueError, LogAnalyzer.resolve_safe_storage_path, name)
                self.assertRaises(ValueError, LogAnalyzer.load_logs_from_parquet, name)

    def test_zapis_i_odczyt(self):
        import pyarrow.parquet as pq

        record = {
            "timestamp": NOW,
            "source_ip": "192.168.56.1",
            "alert_type": "FAILED_LOGIN",
            "target_user": "zażółć",
            "message": "opis",
            "raw_log": "oryginał",
        }
        filename, count = LogAnalyzer.save_logs_to_parquet([record, record], 7)
        self.assertRegex(filename, r"^logs_host7_.+\.parquet$")
        self.assertEqual(count, 2)

        frame = LogAnalyzer.load_logs_from_parquet(filename)
        self.assertEqual(list(frame.columns), EXPECTED_COLUMNS)
        self.assertEqual(frame.to_dict("records"), [record, record])

        with pq.ParquetFile(log_analyzer.STORAGE_DIR / filename) as file:
            self.assertEqual(file.metadata.row_group(0).column(0).compression, "SNAPPY")

    def test_pusta_lista(self):
        self.assertEqual(LogAnalyzer.save_logs_to_parquet([], 7), ("", 0))
        self.assertEqual(list(log_analyzer.STORAGE_DIR.iterdir()), [])


class TestParserLinux(unittest.TestCase):
    def sprawdz(self, message, alert_type, user, ip):
        record = LogCollector.parse_ssh_message(message, NOW, "oryginalny wpis")
        self.assertIsNotNone(record, message)
        self.assertEqual(set(record), set(EXPECTED_COLUMNS))
        self.assertEqual(
            (record["alert_type"], record["target_user"], record["source_ip"]), (alert_type, user, ip)
        )
        self.assertEqual(record["raw_log"], "oryginalny wpis")

    def test_ssh(self):
        ip = "192.168.56.1"
        self.sprawdz(f"Failed password for root from {ip} port 5 ssh2", "FAILED_LOGIN", "root", ip)
        self.sprawdz(f"Failed password for invalid user jan from {ip} port 5 ssh2", "FAILED_LOGIN", "jan", ip)
        self.sprawdz(f"Invalid user jan from {ip} port 5", "INVALID_USER", "jan", ip)

    def test_zlosliwe_loginy(self):
        ip = "192.168.56.1"
        for user in ("<img_src=x_onerror=alert(1)>", "a from 9.9.9.9 port 1"):
            self.sprawdz(f"Failed password for invalid user {user} from {ip} port 5 ssh2", "FAILED_LOGIN", user, ip)
            self.sprawdz(f"Invalid user {user} from {ip} port 5", "INVALID_USER", user, ip)

    def test_sudo(self):
        failure = "pam_unix(sudo:auth): authentication failure; logname=jan uid=1000 euid=0 ruser=jan rhost=  user=jan"
        self.sprawdz(failure, "SUDO_USAGE", "jan", "LOCAL")
        command = "  jan : TTY=pts/0 ; PWD=/home/jan ; USER=root ; COMMAND=/usr/bin/id"
        self.sprawdz(command, "SUDO_USAGE", "jan", "LOCAL")

    def test_pomijane_wpisy(self):
        for message in (
            "Accepted password for siem from 192.168.56.1 port 5 ssh2",
            "pam_unix(sshd:session): session opened for user siem(uid=1001) by siem(uid=0)",
        ):
            self.assertIsNone(LogCollector.parse_ssh_message(message, NOW))


if __name__ == "__main__":
    unittest.main(verbosity=2)