"""
Główny router domenowy systemu miniSIEM (`app/routers/siem.py`).

Kontrakty tras, schematów wejścia/wyjścia, kodów HTTP oraz autoryzacji znajdują się
w dokumencie `miniSIEM_specyfikacja.md` (Sekcja 3.4 oraz Etapy 1–4).
"""
from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from datetime import timezone
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.dependencies import get_current_user, get_db
from app.models.siem import Host, IPRegistry, LogArchive, LogSource, utc_now
from app.models.user import User
from app.schemas.siem import (
    HostCreate,
    HostResponse,
    HostUpdate,
    IOCCreate,
    IOCResponse,
    IOCUpdate,
    TelemetryResponse,
    LogFetchResponse,
)
from app.services.log_analyzer import LogAnalyzer
from app.services.log_collector import LogCollector

router = APIRouter(prefix="/api")


# =====================================================================
# 1. WZORZEC GOTOWY: Zarządzanie monitorowanymi maszynami (/api/hosts)
#    Zwróć uwagę na kontrolę dostępu (wzorzec z Wykładu 03):
#    - każda trasa wymaga aktywnej sesji: Depends(get_current_user) -> 401
#    - operacje POST / PUT / DELETE dodatkowo weryfikują rolę:
#      if current_user.role != "ADMIN": raise HTTPException(403, ...)
#    Zastosuj ten sam wzorzec w pozostałych endpointach poniżej!
# =====================================================================

@router.get(
    "/hosts",
    response_model=list[HostResponse],
    status_code=status.HTTP_200_OK,
    tags=["Hosts"],
    summary="Pobranie listy monitorowanych maszyn",
)
def list_hosts(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> list[Host]:
    stmt = select(Host).order_by(Host.id.asc())
    return list(db.scalars(stmt).all())


@router.post(
    "/hosts",
    response_model=HostResponse,
    status_code=status.HTTP_201_CREATED,
    tags=["Hosts"],
    summary="Dodanie nowej maszyny do monitorowania",
)
def create_host(
    payload: HostCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Host:
    if current_user.role != "ADMIN":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Brak uprawnień administratora (wymagana rola ADMIN).",
        )

    duplicate_stmt = select(Host).where(
        Host.ip_address == payload.ip_address,
        Host.ssh_port == payload.ssh_port,
        Host.connection_mode == payload.connection_mode,
    )
    if db.scalars(duplicate_stmt).first():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Maszyna o podanym adresie IP, porcie i trybie połączenia już istnieje.",
        )

    host = Host(
        hostname=payload.hostname.strip(),
        ip_address=payload.ip_address.strip(),
        os_type=payload.os_type.upper(),
        connection_mode=payload.connection_mode.upper(),
        ssh_user=payload.ssh_user.strip() if payload.ssh_user else None,
        ssh_port=payload.ssh_port,
        is_active=payload.is_active,
    )
    db.add(host)
    db.commit()
    db.refresh(host)
    return host


@router.put(
    "/hosts/{host_id}",
    response_model=HostResponse,
    status_code=status.HTTP_200_OK,
    tags=["Hosts"],
    summary="Aktualizacja parametrów monitorowanej maszyny",
)
def update_host(
    host_id: int,
    payload: HostUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Host:
    if current_user.role != "ADMIN":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Brak uprawnień administratora (wymagana rola ADMIN).",
        )

    host = db.get(Host, host_id)
    if not host:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Nie znaleziono maszyny o ID={host_id}.",
        )

    if payload.hostname is not None:
        host.hostname = payload.hostname.strip()
    if payload.ip_address is not None:
        host.ip_address = payload.ip_address.strip()
    if payload.os_type is not None:
        host.os_type = payload.os_type.upper()
    if payload.connection_mode is not None:
        host.connection_mode = payload.connection_mode.upper()
    if payload.ssh_user is not None:
        host.ssh_user = payload.ssh_user.strip() or None
    if payload.ssh_port is not None:
        host.ssh_port = payload.ssh_port
    if payload.is_active is not None:
        host.is_active = payload.is_active

    db.commit()
    db.refresh(host)
    return host


@router.delete(
    "/hosts/{host_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    tags=["Hosts"],
    summary="Usunięcie maszyny wraz z powiązanymi źródłami, archiwami i alertami",
)
def delete_host(
    host_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Response:
    if current_user.role != "ADMIN":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Brak uprawnień administratora (wymagana rola ADMIN).",
        )

    host = db.get(Host, host_id)
    if not host:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Nie znaleziono maszyny o ID={host_id}.",
        )

    db.delete(host)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


# =====================================================================
# 2. Rejestr reputacji adresów IP (/api/iocs)
# =====================================================================

@router.get(
    "/iocs",
    response_model=list[IOCResponse],
    status_code=status.HTTP_200_OK,
    tags=["IP Registry (IoC)"],
    summary="Pobranie listy wpisów z rejestru adresów IP",
)
def list_iocs(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> list[IPRegistry]:
    stmt = select(IPRegistry).order_by(IPRegistry.last_seen.desc())
    return list(db.scalars(stmt).all())


@router.post(
    "/iocs",
    response_model=IOCResponse,
    status_code=status.HTTP_201_CREATED,
    tags=["IP Registry (IoC)"],
    summary="Dodanie nowego adresu IP do rejestru (TRUSTED / BANNED / UNKNOWN)",
)
def create_ioc(
    payload: IOCCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> IPRegistry:
    if current_user.role != "ADMIN":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Brak uprawnień administratora (wymagana rola ADMIN).",
        )

    duplicate_stmt = select(IPRegistry).where(IPRegistry.ip_address == payload.ip_address)
    if db.scalars(duplicate_stmt).first():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Podany adres IP już istnieje w rejestrze.",
        )

    ioc = IPRegistry(
        ip_address=payload.ip_address,
        status=payload.status,
        notes=payload.notes,
    )
    db.add(ioc)
    db.commit()
    db.refresh(ioc)
    return ioc


@router.put(
    "/iocs/{ioc_id}",
    response_model=IOCResponse,
    status_code=status.HTTP_200_OK,
    tags=["IP Registry (IoC)"],
    summary="Aktualizacja statusu lub notatki dla adresu IP",
)
def update_ioc(
    ioc_id: int,
    payload: IOCUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> IPRegistry:
    if current_user.role != "ADMIN":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Brak uprawnień administratora (wymagana rola ADMIN).",
        )

    ioc = db.get(IPRegistry, ioc_id)
    if not ioc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Nie znaleziono wpisu o ID={ioc_id}.",
        )

    if payload.status is not None:
        ioc.status = payload.status
    if "notes" in payload.model_fields_set:
        ioc.notes = payload.notes
    ioc.last_seen = utc_now()

    db.commit()
    db.refresh(ioc)
    return ioc


@router.delete(
    "/iocs/{ioc_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    tags=["IP Registry (IoC)"],
    summary="Usunięcie wpisu z rejestru adresów IP",
)
def delete_ioc(
    ioc_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Response:
    if current_user.role != "ADMIN":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Brak uprawnień administratora (wymagana rola ADMIN).",
        )

    ioc = db.get(IPRegistry, ioc_id)
    if not ioc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Nie znaleziono wpisu o ID={ioc_id}.",
        )

    db.delete(ioc)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)

# =====================================================================
# 3. TODO (Etapy 2–4): Telemetria, 6-etapowy potok ETL logów oraz odczyt alertów
#    Pamiętaj o egzekwowaniu autoryzacji Depends(get_current_user) na każdej trasie!
# =====================================================================

@router.get(
    "/hosts/{host_id}/telemetry",
    response_model=TelemetryResponse,
    status_code=status.HTTP_200_OK,
    tags=["Telemetry, Logs & Alerts"],
    summary="Pobranie bieżących metryk zasobów maszyny (CPU, RAM, Dysk, Uptime)",
)
def get_host_telemetry(
    host_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> dict:
    host = db.get(Host, host_id)
    if not host:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Nie znaleziono maszyny o ID={host_id}.",
        )

    try:
        return LogCollector.collect_host_telemetry(host)
    except (ConnectionError, TimeoutError) as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Maszyna {host.hostname} jest niedostępna: {exc}",
        ) from exc
    except RuntimeError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Nie udało się odczytać metryk z {host.hostname}: {exc}",
        ) from exc

@router.post(
    "/hosts/{host_id}/logs",
    response_model=LogFetchResponse,
    status_code=status.HTTP_200_OK,
    tags=["Telemetry, Logs & Alerts"],
    summary="Uruchomienie przyrostowego pobrania logów, archiwizacji Parquet i korelacji pandas",
)
def collect_and_analyze_logs(
    host_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> LogFetchResponse:
    # Krok 1: maszyna i znacznik ostatniego pobrania
    host = db.get(Host, host_id)
    if not host:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Nie znaleziono maszyny o ID={host_id}.",
        )

    source = db.scalars(select(LogSource).where(LogSource.host_id == host.id)).first()
    if not source:
        source = LogSource(host_id=host.id)
        db.add(source)

    last_fetch = source.last_fetch
    if last_fetch is not None:
        last_fetch = last_fetch.replace(tzinfo=timezone.utc)  # SQLite oddaje datę bez strefy

    # Krok 2: pobranie nowych zdarzeń
    started_at = utc_now()
    try:
        records = LogCollector.collect_host_logs(host, last_fetch)
    except (ConnectionError, TimeoutError) as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Maszyna {host.hostname} jest niedostępna: {exc}",
        ) from exc
    except RuntimeError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Nie udało się pobrać logów z {host.hostname}: {exc}",
        ) from exc

    if not records:
        db.commit()
        return LogFetchResponse(host_id=host.id, fetched_records=0, archive_file=None, alerts_created=0)

    # Krok 3: najpierw dowód na dysku, potem wpis w bazie i nowy znacznik czasu
    filename, record_count = LogAnalyzer.save_logs_to_parquet(records, host.id)
    db.add(LogArchive(host_id=host.id, filename=filename, record_count=record_count))
    source.last_fetch = max(started_at, records[-1]["timestamp"])
    db.commit()

    # TODO (Etap 4): kroki 4-6, czyli analiza pliku i zapis alertów
    return LogFetchResponse(
        host_id=host.id,
        fetched_records=record_count,
        archive_file=filename,
        alerts_created=0,
    )

@router.get(
    "/alerts",
    status_code=status.HTTP_200_OK,
    tags=["Telemetry, Logs & Alerts"],
    summary="Pobranie listy alertów bezpieczeństwa z opcjonalnym filtrowaniem",
)
def list_alerts(
    severity: str | None = Query(default=None, description="Filtr poziomu: INFO, WARNING lub CRITICAL"),
    host_id: int | None = Query(default=None, description="Filtr identyfikatora maszyny"),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """
    TODO (Etap 4):
    Zwróć listę alertów (`list[AlertResponse]`) posortowaną od najnowszych,
    z uwzględnieniem opcjonalnych filtrów `severity` oraz `host_id`.
    """
    _ = (severity, host_id, db)
    return []
