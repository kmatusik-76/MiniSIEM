"""
Serwis archiwizacji dowodowej Apache Parquet oraz wielowarstwowej korelacji SOC w `pandas` (`LogAnalyzer`).

Szczegółowe wymagania bezpieczeństwa i reguły detekcji incydentów znajdują się w dokumencie
`miniSIEM_specyfikacja.md` (Sekcja 3.3, Etap 3 oraz Etap 4).
"""
from datetime import datetime, timezone
from pathlib import Path
import pandas as pd
from sqlalchemy.orm import Session

from app.core.config import STORAGE_DIR

EXPECTED_COLUMNS: list[str] = [
    "timestamp",
    "source_ip",
    "alert_type",
    "target_user",
    "message",
    "raw_log",
]

BRUTE_FORCE_THRESHOLD: int = 5
BRUTE_FORCE_WINDOW_MINUTES: int = 5
PRIVILEGED_USERS: set[str] = {"root", "admin", "administrator"}
PRIVILEGED_ATTEMPT_THRESHOLD: int = 3
CROSS_HOST_WINDOW_MINUTES: int = 30
IGNORED_LOCAL_SOURCES: set[str] = {"", "-", "LOCAL", "LOCAL_CONSOLE"}


class LogAnalyzer:
    """Zarządza archiwami Apache Parquet w `STORAGE_DIR` oraz korelacją incydentów w `pandas`."""

    @staticmethod
    def resolve_safe_storage_path(filename: str) -> Path:
        """Zwraca ścieżkę pliku w `STORAGE_DIR` albo zgłasza `ValueError` (ochrona przed Path Traversal)."""
        if not filename or not filename.strip():
            raise ValueError("Nazwa pliku archiwum nie może być pusta.")

        storage_dir = STORAGE_DIR.resolve()
        path = (storage_dir / filename).resolve()
        if path == storage_dir or not path.is_relative_to(storage_dir):
            raise ValueError("Niedozwolona ścieżka pliku archiwum.")
        return path

    @staticmethod
    def save_logs_to_parquet(records: list[dict], host_id: int) -> tuple[str, int]:
        """Zapisuje zdarzenia do pliku Parquet i zwraca `(filename, record_count)`."""
        if not records:
            return "", 0

        created = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        filename = f"logs_host{host_id}_{created}.parquet"
        path = LogAnalyzer.resolve_safe_storage_path(filename)

        frame = pd.DataFrame(records, columns=EXPECTED_COLUMNS)
        frame["timestamp"] = pd.to_datetime(frame["timestamp"], utc=True)
        frame.to_parquet(path, engine="pyarrow", compression="snappy", index=False)
        return filename, len(frame)

    @staticmethod
    def load_logs_from_parquet(filename: str) -> pd.DataFrame:
        """Wczytuje plik Parquet z `STORAGE_DIR` po sprawdzeniu ścieżki."""
        path = LogAnalyzer.resolve_safe_storage_path(filename)
        return pd.read_parquet(path, engine="pyarrow")
    
    @staticmethod
    def analyze_parquet(db: Session, host_id: int, filename: str) -> list:
        """
        TODO (Etap 4 — Wielowarstwowa korelacja SOC w `pandas`):
        Analizuje zapisany plik `.parquet` zgodnie z regułami Etapu 4 w `miniSIEM_specyfikacja.md`:
        - filtrowanie `IGNORED_LOCAL_SOURCES` i korelacja reputacji IP z `IPRegistry`,
        - detekcja `BRUTE_FORCE` w ruchomym oknie czasowym (`BRUTE_FORCE_WINDOW_MINUTES`, `BRUTE_FORCE_THRESHOLD`),
        - ochrona kont uprzywilejowanych (`PRIVILEGED_USERS`, `PRIVILEGED_ATTEMPT_THRESHOLD`),
        - korelacja międzyhostowa (`CROSS_HOST_WINDOW_MINUTES`) z automatyczną blokadą IP (`BANNED`).
        Zwraca listę obiektów ORM `Alert` gotowych do zapisu w bazie danych.
        """
        _ = (
            db,
            host_id,
            filename,
            BRUTE_FORCE_THRESHOLD,
            BRUTE_FORCE_WINDOW_MINUTES,
            PRIVILEGED_USERS,
            PRIVILEGED_ATTEMPT_THRESHOLD,
            CROSS_HOST_WINDOW_MINUTES,
            IGNORED_LOCAL_SOURCES,
        )
        return []
