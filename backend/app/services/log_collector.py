"""
Serwis lokalnego i zdalnego odczytu telemetrii oraz dzienników zdarzeń (`LogCollector`).

Szczegółowe kontrakty metod, formaty zapytań systemowych oraz struktura zwracanych rekordów
znajdują się w dokumencie `miniSIEM_specyfikacja.md` (Sekcja 3.3 oraz Etapy 2–3).
"""
import json
import os
import re
import subprocess
import time
from datetime import datetime, timezone  # noqa: F401

import psutil  # noqa: F401

from app.core.config import (  # noqa: F401
    SSH_DEFAULT_USER,
    SSH_KEY_FILE,
    SSH_PASSWORD,
    SSH_TIMEOUT,
    TELEMETRY_WARN_CPU,
    TELEMETRY_WARN_DISK,
    TELEMETRY_WARN_RAM,
)
from app.models.siem import Host
from app.services.remote_client import RemoteClient


class LogCollector:
    """Obsługuje bezpieczne komendy lokalne, odczyt telemetrii (LOCAL/SSH) oraz pobieranie i normalizację logów."""

    # TODO (Etap 3): Zdefiniuj skompilowane wyrażenia regularne dla komunikatów SSH oraz sudo
    # zgodnie z wymaganiami w `miniSIEM_specyfikacja.md` (Sekcja 3.3 i Etap 3).
    LINUX_PATTERNS: dict[str, re.Pattern[str]] = {}

    # =========================================================================
    # ETAP 2: BEZPIECZNE URUCHAMIANIE PROCESÓW LOKALNYCH I TELEMETRIA (LOCAL/SSH)
    # =========================================================================

    @staticmethod
    def run_local_command(args: list[str], timeout: int = 15) -> tuple[str, str]:
        """Uruchamia proces lokalny bez powłoki systemowej i zwraca krotkę `(stdout, stderr)`."""
        try:
            result = subprocess.run(
                args,
                shell=False,
                capture_output=True,
                timeout=timeout,
                encoding="utf-8",
                errors="replace",
            )
        except subprocess.TimeoutExpired:
            return "", f"Przekroczono limit czasu ({timeout} s): {args[0]}"
        except OSError as exc:
            return "", f"Nie udało się uruchomić polecenia {args[0]}: {exc}"

        stdout = result.stdout.strip()
        stderr = result.stderr.strip()
        if result.returncode != 0 and not stderr:
            stderr = f"Polecenie {args[0]} zakończyło się kodem {result.returncode}."
        return stdout, stderr

    @staticmethod
    def run_local_powershell(ps_script: str, timeout: int = 15) -> tuple[str, str]:
        """Uruchamia skrypt PowerShell na lokalnym Windowsie z wyjściem w UTF-8."""
        full_script = (
            "$ProgressPreference = 'SilentlyContinue'; "
            "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
            f"{ps_script}"
        )
        return LogCollector.run_local_command(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", full_script],
            timeout=timeout,
        )

    LINUX_TELEMETRY_COMMAND = (
            "head -n 1 /proc/stat; sleep 1; head -n 1 /proc/stat; "
            "grep -E '^(MemTotal|MemAvailable):' /proc/meminfo; "
            "df -P / | tail -n 1; cat /proc/uptime"
        )
    

    @staticmethod
    def format_uptime(seconds: float) -> str:
        """Zamienia liczbę sekund na czytelny tekst, np. `1 d 3 h 12 min`."""
        minutes = int(seconds) // 60
        days, minutes = divmod(minutes, 24 * 60)
        hours, minutes = divmod(minutes, 60)
        return f"{days} d {hours} h {minutes} min"

    @staticmethod
    def read_local_metrics() -> tuple[float, float, float, float]:
        """Zwraca (CPU %, RAM %, dysk %, uptime w sekundach) maszyny lokalnej."""
        system_disk = os.getenv("SystemDrive", "") + os.sep
        return (
            psutil.cpu_percent(interval=0.5),
            psutil.virtual_memory().percent,
            psutil.disk_usage(system_disk).percent,
            time.time() - psutil.boot_time(),
        )

    @staticmethod
    def parse_linux_metrics(output: str) -> tuple[float, float, float, float]:
        """Zamienia wynik `LINUX_TELEMETRY_COMMAND` na te same cztery wartości."""
        cpu_first, cpu_second, mem_total, mem_available, disk, uptime = output.splitlines()

        first = [int(value) for value in cpu_first.split()[1:9]]
        second = [int(value) for value in cpu_second.split()[1:9]]
        total = sum(second) - sum(first)
        idle = (second[3] + second[4]) - (first[3] + first[4])  # idle + iowait
        cpu = 100 * (total - idle) / total if total > 0 else 0.0

        ram = 100 * (1 - int(mem_available.split()[1]) / int(mem_total.split()[1]))
        disk_used = float(disk.split()[4].rstrip("%"))
        return cpu, ram, disk_used, float(uptime.split()[0])

    @staticmethod
    def read_ssh_metrics(host: Host) -> tuple[float, float, float, float]:
        """Odczytuje metryki maszyny Linux przez SSH."""
        if host.os_type != "LINUX":
            raise RuntimeError(f"Telemetria przez SSH nie obsługuje systemu {host.os_type}.")

        with RemoteClient(
            host=host.ip_address,
            user=host.ssh_user or SSH_DEFAULT_USER,
            port=host.ssh_port,
            password=SSH_PASSWORD,
            key_file=SSH_KEY_FILE,
            timeout=SSH_TIMEOUT,
        ) as ssh:
            if not ssh.is_connected:
                raise ConnectionError(ssh.last_error)
            stdout, stderr = ssh.run(LogCollector.LINUX_TELEMETRY_COMMAND)

        if stdout is None:
            raise RuntimeError(stderr)
        try:
            return LogCollector.parse_linux_metrics(stdout)
        except (ValueError, IndexError) as exc:
            raise RuntimeError("Maszyna zwróciła niezrozumiałe dane telemetrii.") from exc

    @staticmethod
    def collect_host_telemetry(host: Host) -> dict:
        """Pobiera metryki maszyny i zwraca słownik zgodny z `TelemetryResponse`."""
        if not host.is_active:
            cpu, ram, disk = 0.0, 0.0, 0.0
            uptime, status = "--", "OFFLINE"
        else:
            if host.connection_mode == "SSH":
                cpu, ram, disk, seconds = LogCollector.read_ssh_metrics(host)
            else:
                cpu, ram, disk, seconds = LogCollector.read_local_metrics()
            uptime = LogCollector.format_uptime(seconds)
            too_high = cpu > TELEMETRY_WARN_CPU or ram > TELEMETRY_WARN_RAM or disk > TELEMETRY_WARN_DISK
            status = "WARNING" if too_high else "OK"

        return {
            "host_id": host.id,
            "hostname": host.hostname,
            "os_type": host.os_type,
            "connection_mode": host.connection_mode,
            "cpu_percent": round(cpu, 1),
            "ram_percent": round(ram, 1),
            "disk_percent": round(disk, 1),
            "uptime": uptime,
            "status": status,
            "checked_at": datetime.now(timezone.utc),
        }

    # =========================================================================
    # ETAP 3: BUDOWANIE ZAPYTAŃ DO DZIENNIKÓW SYSTEMOWYCH
    # =========================================================================

    @staticmethod
    def build_windows_4625_ps_query(last_fetch: datetime | None = None, max_initial: int = 30) -> str:
        """
        TODO (Etap 3):
        Zwraca zapytanie PowerShell pobierające zdarzenia `Event ID 4625` z dziennika `Security`
        (niezależnie od wersji językowej Windows) i serializujące wynik do JSON zgodnie
        z kontraktem w `miniSIEM_specyfikacja.md` (Sekcja 3.3).
        """
        _ = (last_fetch, max_initial)
        raise NotImplementedError("TODO (Etap 3): Zaimplementuj LogCollector.build_windows_4625_ps_query.")

    @staticmethod
    def build_linux_journalctl_args(last_fetch: datetime | None = None, use_sudo: bool = False) -> list[str]:
        """
        TODO (Etap 3):
        Zwraca listę argumentów wywołania `journalctl` dla usług SSH w formacie JSON Lines
        z filtrem czasu od `last_fetch` (UTC) zgodnie z kontraktem w Sekcji 3.3 specyfikacji.
        """
        _ = (last_fetch, use_sudo)
        raise NotImplementedError("TODO (Etap 3): Zaimplementuj LogCollector.build_linux_journalctl_args.")

    @staticmethod
    def build_macos_log_args(last_fetch: datetime | None = None) -> list[str]:
        """
        TODO (Etap 3 — wymagane w przypadku monitorowania maszyny MACOS):
        Zwraca listę argumentów wywołania systemowego narzędzia dziennika zdarzeń macOS
        dla usług uwierzytelniania (SSH / sudo) z filtrem czasu od `last_fetch`
        zgodnie z kontraktem w Sekcji 3.3 specyfikacji.
        """
        _ = last_fetch
        return []

    # =========================================================================
    # ETAP 3: PARSOWANIE I PRZYROSTOWE POBIERANIE LOGÓW
    # =========================================================================

    @staticmethod
    def parse_ssh_message(message: str, timestamp: datetime, raw_entry: str | None = None) -> dict | None:
        """
        TODO (Etap 3):
        Rozpoznaje incydent uwierzytelnienia SSH / sudo na podstawie `LINUX_PATTERNS`
        i zwraca znormalizowany słownik 6 pól (Sekcja 3.3 specyfikacji) lub `None`.
        """
        _ = (message, timestamp, raw_entry)
        return None

    @staticmethod
    def parse_windows_json_output(stdout: str) -> list[dict]:
        """
        TODO (Etap 3):
        Przetwarza wyjście JSON z `build_windows_4625_ps_query` na listę znormalizowanych
        słowników 6 pól zgodnie z kontraktem w Sekcji 3.3 specyfikacji.
        """
        if not stdout or not stdout.strip():
            return []
        _ = json
        return []

    @staticmethod
    def collect_host_logs(
        host: Host,
        last_fetch: datetime | None = None,
        ssh_client: RemoteClient | None = None,
    ) -> list[dict]:
        """
        TODO (Etap 3):
        Pobiera przyrostowo zdarzenia bezpieczeństwa z maszyny `host` (`LOCAL` lub `SSH`,
        odpowiednio dla `WINDOWS`, `LINUX`, `MACOS`) od czasu `last_fetch` i zwraca
        znormalizowaną listę słowników zgodną z Sekcją 3.3 specyfikacji.
        Wskazówka: przy wywołaniu zdalnym `RemoteClient.run(...)` łącz listę argumentów
        za pomocą `shlex.join(args)`, aby bezpiecznie zachować argumenty ze spacjami.
        """
        _ = (host, last_fetch, ssh_client)
        return []
