"""
Serwis lokalnego i zdalnego odczytu telemetrii oraz dzienników zdarzeń (`LogCollector`).

Szczegółowe kontrakty metod, formaty zapytań systemowych oraz struktura zwracanych rekordów
znajdują się w dokumencie `miniSIEM_specyfikacja.md` (Sekcja 3.3 oraz Etapy 2–3).
"""
import json
import os
import re
import shlex
import subprocess
import time
from datetime import datetime, timedelta, timezone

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

    # Kolejność ma znaczenie: błędne hasło sudo sprawdzamy przed zwykłym COMMAND=
    LINUX_PATTERNS: dict[str, re.Pattern[str]] = {
        "FAILED_LOGIN": re.compile(
            r"^Failed password for (?:invalid user )?(?P<user>.*) from (?P<ip>\S+) port \d+"
        ),
        "INVALID_USER": re.compile(r"^Invalid user (?P<user>.*) from (?P<ip>\S+)"),
        "SUDO_FAILURE": re.compile(r"^pam_unix\(sudo.*authentication failure;.*\suser=(?P<user>\S+)"),
        "SUDO_COMMAND": re.compile(r"^\s*(?P<user>\S+) : .*COMMAND=(?P<command>.*)"),
    }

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
        Zwraca jednoliniowe zapytanie PowerShell pobierające zdarzenia `Event ID 4625`
        z dziennika `Security` (niezależnie od wersji językowej Windows) i serializujące
        wynik do JSON zgodnie z kontraktem w `miniSIEM_specyfikacja.md` (Sekcja 3.3).
        """
        if last_fetch is not None:
            since = last_fetch if last_fetch.tzinfo is not None else last_fetch.replace(tzinfo=timezone.utc)
            since_iso = since.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
            filter_expr = (
                "@{ LogName = 'Security'; Id = 4625; "
                f"StartTime = [datetimeoffset]::Parse('{since_iso}', $ci).UtcDateTime }}"
            )
            get_events_cmd = f"Get-WinEvent -FilterHashtable {filter_expr} -ErrorAction Stop"
        else:
            limit = max(1, int(max_initial))
            filter_expr = "@{ LogName = 'Security'; Id = 4625 }"
            get_events_cmd = f"Get-WinEvent -FilterHashtable {filter_expr} -MaxEvents {limit} -ErrorAction Stop"

        return (
            "$ProgressPreference = 'SilentlyContinue'; "
            "$ci = [System.Globalization.CultureInfo]::InvariantCulture; "
            f"try {{ $events = @({get_events_cmd}) }} "
            "catch { "
            "if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { exit 0 }; "
            "[Console]::Error.WriteLine($_.Exception.Message); exit 1 "
            "}; "
            "if ($events.Count -eq 0) { exit 0 }; "
            "$out = $events | ForEach-Object { "
            "[xml]$xml = $_.ToXml(); "
            "$d = @{}; "
            "foreach ($n in $xml.Event.EventData.Data) { if ($null -ne $n.Name) { $d[$n.Name] = $n.'#text' } }; "
            "[PSCustomObject]@{ "
            "TimeCreated = $_.TimeCreated.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ', $ci); "
            "EventId = $_.Id; "
            "TargetUserName = $d['TargetUserName']; "
            "TargetDomainName = $d['TargetDomainName']; "
            "IpAddress = $d['IpAddress']; "
            "WorkstationName = $d['WorkstationName']; "
            "LogonType = $d['LogonType']; "
            "Status = $d['Status']; "
            "SubStatus = $d['SubStatus']; "
            "FailureReason = $d['FailureReason'] "
            "} "
            "}; "
            "$out | ConvertTo-Json -Compress -Depth 3"
        )

    @staticmethod
    def build_linux_journalctl_args(last_fetch: datetime | None = None, use_sudo: bool = False) -> list[str]:
        """Zwraca argumenty `journalctl` dla SSH i sudo od `last_fetch` (domyślnie ostatnie 24 godziny)."""
        since = last_fetch or datetime.now(timezone.utc) - timedelta(hours=24)
        args = [
            "journalctl",
            "-t", "sshd",
            "-t", "sshd-session",
            "-t", "sudo",
            "-o", "json",
            "--no-pager",
            "--since", since.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        ]
        return ["sudo", "-n", *args] if use_sudo else args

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
        """Zamienia komunikat SSH / sudo na słownik 6 pól albo zwraca `None` dla innych wpisów."""
        for name, pattern in LogCollector.LINUX_PATTERNS.items():
            match = pattern.search(message)
            if match:
                break
        else:
            return None

        user = match["user"].strip() or "(pusty)"
        if name == "FAILED_LOGIN":
            alert_type, source_ip = "FAILED_LOGIN", match["ip"]
            summary = f"Nieudane logowanie SSH na konto {user} z adresu {source_ip}"
        elif name == "INVALID_USER":
            alert_type, source_ip = "INVALID_USER", match["ip"]
            summary = f"Próba logowania SSH na nieistniejące konto {user} z adresu {source_ip}"
        elif name == "SUDO_FAILURE":
            alert_type, source_ip = "SUDO_USAGE", "LOCAL"
            summary = f"Błędne hasło sudo użytkownika {user}"
        else:
            alert_type, source_ip = "SUDO_USAGE", "LOCAL"
            summary = f"Wywołanie sudo przez {user}: {match['command']}"

        return {
            "timestamp": timestamp.astimezone(timezone.utc),
            "source_ip": source_ip,
            "alert_type": alert_type,
            "target_user": user[:100],
            "message": summary[:500],
            "raw_log": raw_entry or message,
        }
    
    @staticmethod
    def parse_windows_json_output(stdout: str) -> list[dict]:
        """
        Przetwarza wyjście JSON z `build_windows_4625_ps_query` na listę znormalizowanych
        słowników 6 pól zgodnie z kontraktem w Sekcji 3.3 specyfikacji.
        """
        if not stdout or not stdout.strip():
            return []

        try:
            payload = json.loads(stdout)
        except ValueError:
            return []

        if isinstance(payload, dict):
            entries = [payload]
        elif isinstance(payload, list):
            entries = payload
        else:
            return []

        records: list[dict] = []
        for entry in entries:
            if not isinstance(entry, dict):
                continue

            raw_time = entry.get("TimeCreated")
            if not isinstance(raw_time, str) or not raw_time.strip():
                continue
            iso_time = raw_time.strip()
            if iso_time.endswith("Z"):
                iso_time = f"{iso_time[:-1]}+00:00"
            try:
                timestamp = datetime.fromisoformat(iso_time)
            except ValueError:
                continue
            if timestamp.tzinfo is None:
                timestamp = timestamp.replace(tzinfo=timezone.utc)
            else:
                timestamp = timestamp.astimezone(timezone.utc)

            raw_ip = entry.get("IpAddress")
            ip_text = str(raw_ip).strip() if raw_ip is not None else ""
            source_ip = "LOCAL_CONSOLE" if not ip_text or ip_text == "-" else ip_text

            raw_user = entry.get("TargetUserName")
            user_text = str(raw_user).strip() if raw_user is not None else ""
            target_user = (user_text or "(pusty)")[:100]

            raw_logon_type = entry.get("LogonType")
            logon_type = str(raw_logon_type).strip() if raw_logon_type is not None else ""
            if logon_type:
                message = (
                    f"Nieudane logowanie Windows (4625, typ {logon_type}) "
                    f"na konto {target_user} z adresu {source_ip}"
                )
            else:
                message = f"Nieudane logowanie Windows (4625) na konto {target_user} z adresu {source_ip}"

            records.append(
                {
                    "timestamp": timestamp,
                    "source_ip": source_ip,
                    "alert_type": "WIN_FAILED_LOGIN",
                    "target_user": target_user,
                    "message": message[:500],
                    "raw_log": json.dumps(entry, ensure_ascii=False),
                }
            )

        return records

    @staticmethod
    def parse_linux_json_output(stdout: str) -> list[dict]:
        """Zamienia wynik `journalctl -o json` (jeden JSON w wierszu) na listę słowników 6 pól."""
        records = []
        for line in stdout.splitlines():
            try:
                entry = json.loads(line)
                timestamp = datetime.fromtimestamp(int(entry["__REALTIME_TIMESTAMP"]) / 1_000_000, timezone.utc)
                message = entry["MESSAGE"]
            except (ValueError, KeyError, TypeError):
                continue  # np. wiersz "-- No entries --"

            if isinstance(message, list):  # journald zapisuje tak tekst z nietypowymi bajtami
                message = bytes(message).decode("utf-8", errors="replace")
            if not isinstance(message, str):
                continue

            record = LogCollector.parse_ssh_message(message, timestamp, line)
            if record:
                records.append(record)
        return records

    @staticmethod
    def collect_host_logs(
        host: Host,
        last_fetch: datetime | None = None,
        ssh_client: RemoteClient | None = None,
    ) -> list[dict]:
        """Pobiera zdarzenia bezpieczeństwa nowsze niż `last_fetch` i zwraca listę słowników 6 pól."""
        remote = host.connection_mode == "SSH"

        if remote and ssh_client is None:
            with RemoteClient(
                host=host.ip_address,
                user=host.ssh_user or SSH_DEFAULT_USER,
                port=host.ssh_port,
                password=SSH_PASSWORD,
                key_file=SSH_KEY_FILE,
                timeout=SSH_TIMEOUT,
            ) as ssh:
                return LogCollector.collect_host_logs(host, last_fetch, ssh)

        if remote and not ssh_client.is_connected:
            raise ConnectionError(ssh_client.last_error)

        if host.os_type == "LINUX":
            args = LogCollector.build_linux_journalctl_args(last_fetch)
            if remote:
                stdout, stderr = ssh_client.run(shlex.join(args))
            else:
                stdout, stderr = LogCollector.run_local_command(args, timeout=30)
            parse = LogCollector.parse_linux_json_output
        elif host.os_type == "WINDOWS":
            query = LogCollector.build_windows_4625_ps_query(last_fetch)
            if remote:
                stdout, stderr = ssh_client.run_ps(query)
            else:
                stdout, stderr = LogCollector.run_local_powershell(query, timeout=30)
            parse = LogCollector.parse_windows_json_output
        else:
            raise RuntimeError(f"Pobieranie logów nie obsługuje systemu {host.os_type}.")

        if stdout is None:
            raise RuntimeError(stderr)
        records = parse(stdout)
        if not records and stderr:  
            raise RuntimeError(stderr)

        if last_fetch is not None:
            records = [record for record in records if record["timestamp"] > last_fetch]
        return sorted(records, key=lambda record: record["timestamp"])
