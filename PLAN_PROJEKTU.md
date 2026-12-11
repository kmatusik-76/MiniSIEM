# Plan realizacji MiniSIEM: etapy, branche, sprawdzarki

Plan powstał na podstawie `miniSIEM_specyfikacja.md` i komentarzy `TODO` w kodzie `starter/`.
Numery etapów są zgodne ze specyfikacją (sekcja 4). Wszystkie ścieżki są względem folderu `starter/`.

---

## Zasady na cały projekt

### Podział ról (według plików, żeby nie było konfliktów)

| | **Osoba A: „API i analiza”** | **Osoba B: „System i frontend”** |
|---|---|---|
| Pliki | `backend/app/models/siem.py`<br>`backend/app/schemas/siem.py`<br>`backend/app/routers/siem.py`<br>`backend/app/services/log_analyzer.py` | `backend/app/services/log_collector.py`<br>`frontend/index.html`<br>`frontend/js/api.js`<br>`frontend/js/app.js`<br>`frontend/style.css` |

### Sprawdzarki

- Leżą w osobnym folderze **`checks/`** (obok `backend/` i `frontend/`): jeden plik na etap, `check_etap0.py` … `check_etap5.py`, plus `check_all.py`, który odpala wszystkie po kolei.
- Pisane **tylko w czystym Pythonie** (`unittest`, `urllib.request`, `json`, `re`, `pathlib`) i pakietach z `requirements.txt`. **Nie instalujemy nic nowego** (np. pytest, requests), bo specyfikacja tego zabrania.
- **Sprawdzarkę do kodu pisze ta osoba, która go NIE pisała**, na podstawie specyfikacji. Dzięki temu każdy zna cały kod (na obronie pytają oboje z całości), a testy sprawdzają zgodność ze specyfikacją, a nie z tym, co autor „miał na myśli”.
- Sprawdzarki szukają hostów przez `GET /api/hosts` po `os_type` i `connection_mode`, **bez wpisywania na sztywno `id`**.
- Testy, które same tworzą dane (hosty, IoC), **sprzątają po sobie**.
- Testy jednostkowe na bazie ustawiają `os.environ["DATABASE_URL"] = "sqlite:///./checks_tmp.db"` **przed** importem `app`, żeby nie psuć waszej `siem.db`. Po teście plik usuwają.

Jak uruchamiać (w `backend/` z aktywnym `.venv`; do testów API serwer musi działać w drugim terminalu):

```powershell
python ..\checks\check_etap1.py
python ..\checks\check_all.py
```

### Bramka na koniec etapu

Etap jest skończony dopiero wtedy, gdy:
1. wszystkie PR-y etapu są zmergowane do `main`,
2. `check_all.py` przechodzi na świeżo pobranym `main` **u obu osób**,
3. przeszliście ręczną weryfikację z listy etapu.

Wtedy oznaczacie stan tagiem, żeby w razie katastrofy mieć punkt powrotu:

```powershell
git tag etap1-ok
git push origin etap1-ok
```

**Przed każdym merge'em PR-a odpalacie `check_all.py`.** Jeśli coś, co działało w poprzednim etapie, nagle się wysypie, od razu wiadomo, który PR to zepsuł.

### Nazwy branchy

Schemat: `etapN/krotki-opis`, np. `etap1/modele-schematy`. Jeden branch = jedna spójna rzecz = jeden PR.

---

## Etap 0: start i środowisko (obaj)

**Cel:** obaj macie działającego startera, jest maszyna Linux z SSH i pierwsza sprawdzarka.

**Branche:** `etap0/checks-podstawa`

### Osoba A, po kolei
1. Sklonuj repo i uruchom startera według `README.md`: `.venv`, `pip install -r requirements.txt`, skopiuj `.env.example` do `.env` (własny `SECRET_KEY` ≥ 32 znaki), `python seed.py`, `python run.py` (Windows: terminal **jako Administrator**).
2. Uruchom frontend: `python -m http.server 5500 --bind 127.0.0.1` w `frontend/` i otwórz `http://127.0.0.1:5500`.
3. Zaloguj się jako `admin` i `analyst`, przeklikaj UI, obejrzyj Swaggera (`http://127.0.0.1:8000/docs`).
4. Przeczytaj specyfikację (sekcje 1–3) i diagramy.

### Osoba B, po kolei
1. To samo co A w punktach 1–4.
2. Postaw **VM z Linuxem** (np. Ubuntu w VirtualBox lub Vagrant) z serwerem SSH. Dodaj użytkownika VM do grupy `adm` lub `systemd-journal`.
3. Sprawdź `ssh uzytkownik@ip-vm` z Windowsa i wpisz dane SSH do **swojego** `.env`.
4. W UI dodaj hosta Linux (tryb `SSH`, IP maszyny VM). Host Windows `LOCAL` tworzy już `seed.py`.

### Sprawdzarka: `checks/_common.py` + `checks/check_etap0.py` (pisze A, branch `etap0/checks-podstawa`)

`_common.py` to wspólne funkcje dla wszystkich sprawdzarek:
- `api(method, path, token=None, json=None)`: żądanie przez `urllib.request`, zwraca `(status, body)`, a błędy HTTP nie wywalają skryptu, tylko zwracają kod
- `login(user, password)`: `POST /api/auth/login` jako formularz, zwraca token (używany potem jako `Authorization: Bearer ...`)
- `find_host(os_type, mode)`: szuka hosta przez `GET /api/hosts`

`check_etap0.py` sprawdza:
- [ ] `GET /` zwraca `"status": "online"`
- [ ] logowanie `admin` i `analyst` daje token, a `/api/auth/me` zwraca poprawne role
- [ ] istnieje host `WINDOWS`/`LOCAL` i host `LINUX`/`SSH`
- [ ] połączenie SSH do VM działa (`paramiko` z danymi z `.env`)
- [ ] `git ls-files` **nie zawiera** `.env`, `siem.db`, `.venv`, `*.parquet`

### Weryfikacja ręczna
- [ ] obaj odpalili `check_etap0.py` u siebie i przeszedł

---

## Etap 1: modele, schematy, RBAC, Rejestr IP

**Cel:** baza ma wszystkie tabele, API jest zabezpieczone (401/403), działa CRUD Rejestru IP w API i w UI.

**Branche:**
- `etap1/modele-schematy` (A): **mergujecie jak najszybciej**, bo wszystko inne od tego zależy
- `etap1/iocs-rbac` (A)
- `etap1/frontend-iocs` (B)
- `etap1/checks` (B i A, każdy swoją część)

### Osoba A, po kolei
1. `models/siem.py`: modele `LogSource`, `LogArchive`, `IPRegistry`, `Alert` (kolumny z sekcji 3.1 specyfikacji) i relacje `cascade="all, delete-orphan"` w `Host`.
2. `schemas/siem.py`: `IOCCreate`, `IOCUpdate`, `IOCResponse`, `TelemetryResponse`, `LogFetchResponse`, `AlertResponse` (sekcja 3.2), wzorowane na gotowych `Host*`.
3. Usuń `siem.db`, uruchom `python seed.py` i sprawdź, że serwer startuje. **PR → review B → merge.**
4. `routers/siem.py`: `Depends(get_current_user)` na **każdej** trasie. W `POST`/`PUT`/`DELETE` `/api/iocs` dodaj warunek `current_user.role != "ADMIN"`, który zwraca `403`.
5. CRUD `/api/iocs`: lista (malejąco po `last_seen`), dodawanie (`400` przy duplikacie), edycja (aktualizuje `last_seen`), usuwanie (`404` gdy brak, `204` gdy OK). **PR.**

### Osoba B, po kolei
1. Zrób review PR-a A z modelami (to twoja wiedza na obronę).
2. `frontend/index.html`: meta-tag **Content-Security-Policy** (gotowy tekst w specyfikacji, Etap 1 pkt 4).
3. `js/api.js`: `iocsApi.list`, `create`, `update`, `remove`.
4. `js/app.js`: ukryj `#navConfig` dla roli innej niż `ADMIN` w `onLoginSuccess` i napisz `renderIocsAdminTable(iocs)` na wzór `renderHostsAdminTable` (tylko `createEl`, usuwanie przez `<dialog id="confirmDeleteDialog">`). **PR.**
5. Pisz sprawdzarkę (niżej).

### Sprawdzarka: `checks/check_etap1.py`

**Część backendowa (pisze B):**
- [ ] w `Base.metadata.tables` jest 5 tabel SIEM (`hosts`, `log_sources`, `log_archives`, `ip_registry`, `alerts`), a kluczowe kolumny mają poprawne `nullable` i `unique`
- [ ] `IOCCreate(ip_address="127.0.0.1 & whoami")` rzuca błąd walidacji, tak samo `status="FOO"` i `notes` dłuższe niż 255 znaków
- [ ] **bez tokena** `401` na: `GET /api/iocs`, `GET /api/alerts`, `GET /api/hosts/{id}/telemetry`, `POST /api/hosts/{id}/logs`
- [ ] **jako `analyst`**: `GET /api/iocs` zwraca `200`, ale `POST`, `PUT`, `DELETE` `/api/iocs` zwracają `403`
- [ ] **jako `admin`**: dodanie IoC zwraca `201`, duplikat `400`, błędne IP `422`, edycja zmienia `last_seen`, usunięcie `204`, a drugie usunięcie `404`
- [ ] po teście w bazie nie zostają testowe wpisy

**Część frontendowa, statyczna (pisze A):**
- [ ] `index.html` zawiera meta-tag CSP z `script-src 'self'`
- [ ] `api.js` i `app.js` nie zawierają `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `eval(`, `alert(`, `confirm(` (to sprawdzanie zostaje do końca projektu)

### Weryfikacja ręczna
- [ ] jako `analyst`: zakładka Konfiguracja niewidoczna
- [ ] jako `admin`: dodanie, edycja i usunięcie IoC w UI działa, a usuwanie pyta przez `<dialog>`
- [ ] konsola DevTools bez błędów
- [ ] `check_all.py` przechodzi u obu → tag `etap1-ok`

---

## Etap 2: bezpieczne wywołania systemowe i telemetria

**Cel:** „Odśwież metryki” pokazuje prawdziwe dane z Windows (`LOCAL`) i Linuxa (`SSH`).

**Branche:**
- `etap2/subprocess-telemetria` (B): kolektor
- `etap2/endpoint-telemetria` (A)
- `etap2/frontend-telemetria` (B)
- `etap2/checks` (A)

### Osoba B, po kolei
1. `log_collector.py` → `run_local_command`: `subprocess.run(args, shell=False, timeout=..., capture_output=True, encoding="utf-8", errors="replace")`, z obsługą `TimeoutExpired`, `FileNotFoundError` i `OSError` (bez wywalania serwera).
2. `run_local_powershell`: `powershell` wywołany bezpośrednio (bez `cmd.exe`), z `-NoProfile -NonInteractive` i wyjściem w UTF-8.
3. `collect_host_telemetry(host)`:
   - `LOCAL`: `psutil` (CPU, RAM, dysk systemowy, uptime)
   - `SSH`: `with RemoteClient(...)` i polecenia Linuksa (np. `/proc/stat`, `/proc/meminfo`, `df`, `/proc/uptime`)
   - status: `OFFLINE` gdy `is_active` jest wyłączone, `WARNING` po przekroczeniu `TELEMETRY_WARN_*`, w przeciwnym razie `OK`. **PR.**
4. `js/api.js`: `logsApi.getTelemetry(hostId)`. `js/app.js`: `handleFetchTelemetry` wypisuje metryki i odznakę statusu przez `createEl`. **PR.**

### Osoba A, po kolei
1. `routers/siem.py` → `GET /api/hosts/{host_id}/telemetry`: `404` gdy brak hosta, wywołanie kolektora, wyjątki SSH (`ConnectionError`, `TimeoutError`, `RuntimeError`, `paramiko`) w `try ... except` zamienione na `502`/`503`. **PR.**
2. Review PR-ów B (cały `subprocess` i SSH, bo będą o to pytać).
3. Sprawdzarka (niżej).

### Sprawdzarka: `checks/check_etap2.py` (pisze A)
- [ ] `run_local_command(["python", "--version"])` zwraca wersję
- [ ] `run_local_command(["nie_istnieje_xyz"])` **nie rzuca wyjątku**, tylko zwraca błąd w stderr
- [ ] `run_local_command(["powershell", "-Command", "Start-Sleep 5"], timeout=1)` kończy się po ~1 s bez wyjątku
- [ ] `run_local_powershell("Write-Output 'zażółć'")` zwraca poprawne polskie znaki
- [ ] w `log_collector.py` **nie ma** `shell=True` ani `os.system`
- [ ] telemetria hosta `LOCAL`: są wszystkie pola `TelemetryResponse`, procenty mieszczą się w 0–100, `status` należy do `{OK, WARNING, OFFLINE}`
- [ ] telemetria hosta `SSH` (VM włączona): to samo
- [ ] host nieistniejący zwraca `404`
- [ ] tymczasowy host `SSH` z martwym IP (np. `10.255.255.1`) zwraca `502` lub `503`, **nigdy `500`**; po teście jest usuwany
- [ ] tymczasowy host z `is_active=False` daje `OFFLINE`

### Weryfikacja ręczna
- [ ] w UI metryki pokazują się dla obu maszyn
- [ ] po wyłączeniu VM w `#dashboardStatus` pojawia się czytelny błąd, a serwer dalej działa
- [ ] `check_all.py` przechodzi u obu → tag `etap2-ok`

---

## Etap 3: pobieranie logów i archiwum Parquet

**Cel:** przycisk „Pobierz logi” zapisuje plik `.parquet` z nowymi zdarzeniami. Drugie kliknięcie nie pobiera duplikatów.

**Branche:**
- `etap3/parsery-linux` (B)
- `etap3/windows-4625` (B)
- `etap3/parquet-storage` (A)
- `etap3/potok-krok1-3` (A): wymaga zmergowanych obu gałęzi B
- `etap3/checks` (A pisze testy kolektora, B pisze testy Parquet)

### Osoba B, po kolei
1. `LINUX_PATTERNS`: regexy dla `Failed password ... from <IP>`, `Invalid user <USER> from <IP>` i wpisów `sudo`.
2. `parse_ssh_message(...)`: zwraca słownik z **dokładnie 6 kluczami** albo `None` dla nieistotnych wpisów.
3. `build_linux_journalctl_args(last_fetch, use_sudo)`: usługi `ssh`/`sshd`/`sudo`, `--no-pager`, start od `last_fetch` (albo z ostatnich 24 h), wyjście w formacie z pełną treścią i dokładnym czasem. **PR `etap3/parsery-linux`.**
4. `build_windows_4625_ps_query(last_fetch, max_initial)`: Event ID `4625` z dziennika `Security`, wynik w JSON, niezależny od języka Windowsa (dane brane z pól zdarzenia, nie z przetłumaczonego tekstu).
5. `parse_windows_json_output(stdout)`: obsługuje pusty wynik, pojedynczy obiekt i listę. **PR `etap3/windows-4625`.**
6. `collect_host_logs(host, last_fetch, ssh_client)`: wybiera ścieżkę według `os_type` i `connection_mode`. Przy SSH łączy argumenty przez `shlex.join(args)`.

### Osoba A, po kolei
1. `log_analyzer.py` → `resolve_safe_storage_path`: `Path.resolve()` i `is_relative_to(STORAGE_DIR)`, w przeciwnym razie `ValueError`.
2. `save_logs_to_parquet`: plik `logs_host{host_id}_{UTC}.parquet`, `pyarrow`, kompresja `snappy`, bez indeksu. `load_logs_from_parquet` odczytuje go przez bezpieczną ścieżkę. **PR `etap3/parquet-storage`.**
3. Gdy B zmerguje kolektor: `POST /api/hosts/{host_id}/logs`, kroki 1–3:
   - pobierz albo utwórz `LogSource` i weź `last_fetch`
   - zbierz logi (wyjątki SSH zamieniaj na `502`/`503`)
   - przy ≥ 1 rekordzie: **najpierw** plik `.parquet`, potem wpis w `LogArchive`, potem `last_fetch = teraz (UTC)`
   - na razie zwracaj `LogFetchResponse` z `alerts_created = 0`. **PR `etap3/potok-krok1-3`.**

### Sprawdzarka: `checks/check_etap3.py`

**Kolektor (pisze A):**
- [ ] `parse_ssh_message` na przykładowych liniach:
  - `Failed password for root from 10.0.0.5 port 22 ssh2` → `FAILED_LOGIN`, IP `10.0.0.5`, użytkownik `root`
  - `Failed password for invalid user bob from 10.0.0.5 ...` → poprawny użytkownik `bob`
  - `Invalid user test from 10.0.0.5` → `INVALID_USER`
  - wpis `sudo` z `COMMAND=` → `SUDO_USAGE`, a przy braku IP `source_ip` to `LOCAL` lub `LOCAL_CONSOLE`
  - `Accepted password for ...` → `None`
  - login `<img_src=x_onerror=alert(1)>` zostaje zachowany **bez zmian**
- [ ] każdy wynik ma dokładnie klucze `timestamp, source_ip, alert_type, target_user, message, raw_log`, a `timestamp` jest w UTC (ma `tzinfo`)
- [ ] `parse_windows_json_output`: `""` → `[]`, pojedynczy obiekt → lista z 1 elementem, lista → tyle samo elementów, typ `WIN_FAILED_LOGIN`, adres `-` → `LOCAL_CONSOLE`
- [ ] `build_linux_journalctl_args(...)` zwraca listę stringów zawierającą `--no-pager`. Z `use_sudo=True` zaczyna się od `sudo -n`

**Parquet i potok (pisze B):**
- [ ] `resolve_safe_storage_path`: `"../x.parquet"`, `"..\\..\\x"`, `""` i ścieżka absolutna dają `ValueError`, a `"ok.parquet"` leży wewnątrz `STORAGE_DIR`
- [ ] zapis i odczyt 3 rekordów daje te same dane, kolumny są równe `EXPECTED_COLUMNS`, a kompresja to `SNAPPY` (`pyarrow.parquet.ParquetFile(...).metadata`)
- [ ] API: po uruchomieniu `tools/trigger_ssh_events.py --count 3` `POST /logs` dla hosta Linux ma `fetched_records > 0`, a plik `archive_file` istnieje w `backend/storage/`
- [ ] **natychmiastowe drugie** `POST /logs` zwraca `fetched_records = 0` i `archive_file = null`

### Weryfikacja ręczna
- [ ] to samo dla Windows: `tools/trigger_win_events.ps1`, potem `POST /logs` dla hosta `LOCAL`
- [ ] w `log_archives` widać wpisy (np. przez DB Browser for SQLite)
- [ ] `check_all.py` przechodzi u obu → tag `etap3-ok`

---

## Etap 4: korelacja incydentów i lista alertów

**Cel:** z logów powstają alerty o właściwych poziomach. Działają reguły `BRUTE_FORCE`, `PRIVILEGED_ACCOUNT_ATTACK` i `CROSS_HOST_ATTACK`.

**Branche:**
- `etap4/korelacja-pandas` (A)
- `etap4/alerts-endpoint` (A)
- `etap4/checks` (B)
- `etap4/frontend-api` (B): przygotowanie pod Etap 5

### Osoba A, po kolei
1. `analyze_parquet(db, host_id, filename)`:
   1. wczytaj plik, zamień `timestamp` na UTC i posortuj
   2. odrzuć `source_ip` z `IGNORED_LOCAL_SOURCES`
   3. **Rejestr IP**: nowy IP dostaje `UNKNOWN`, znany ma aktualizowane `last_seen`. Poziomy: `TRUSTED` → brak alertu (albo `INFO`), `UNKNOWN` → `WARNING`, `BANNED` → `CRITICAL`
   4. **BRUTE_FORCE**: `groupby("source_ip").rolling("5min", on="timestamp")`; przy ≥ 5 próbach `CRITICAL`
   5. **PRIVILEGED_ACCOUNT_ATTACK**: konta `root`, `admin`, `administrator` bez względu na wielkość liter; 1 próba → `WARNING`, ≥ 3 w 5 min albo IP `BANNED` → `CRITICAL`
   6. **CROSS_HOST_ATTACK**: alert z tego IP na **innym** hoście w ciągu 30 min daje `BANNED` w rejestrze i alert `CRITICAL`. **PR.**
2. Potok, kroki 4–6: wywołaj `analyze_parquet`, zapisz alerty, zwróć `alerts_created`.
3. `GET /api/alerts`: od najnowszych, opcjonalne filtry `severity` i `host_id`. **PR.**

### Osoba B, po kolei
1. Review PR-a z korelacją (to najtrudniejszy kawałek, więc trzeba go zrozumieć).
2. Sprawdzarka (niżej).
3. `js/api.js`: `logsApi.fetchHostLogs(hostId)` i `logsApi.getAlerts(filters)` (niepuste parametry przez `URLSearchParams`). **PR `etap4/frontend-api`.**

### Sprawdzarka: `checks/check_etap4.py` (pisze B)

Testy jednostkowe na **tymczasowej bazie**: tworzą 2 hosty testowe i pliki Parquet ze sztucznymi zdarzeniami (przez `save_logs_to_parquet`), potem wywołują `analyze_parquet`.
- [ ] 6 nieudanych prób z `10.0.0.5` w ciągu 3 minut → alert `BRUTE_FORCE` `CRITICAL` i wpis `10.0.0.5` w `ip_registry` ze statusem `UNKNOWN`
- [ ] 6 prób z tego samego IP **rozłożonych na 30 minut** (co 6 min) → **brak** `BRUTE_FORCE` (test, że okno czasowe naprawdę działa)
- [ ] 1 próba na `admin` → `PRIVILEGED_ACCOUNT_ATTACK` `WARNING`; 3 próby na `Root` w 5 min → `CRITICAL`
- [ ] pojedyncza próba z nowego IP → alert `WARNING` z zachowanym `target_user` i `raw_log`
- [ ] IP ustawione wcześniej jako `TRUSTED` → brak alertów (albo tylko `INFO`)
- [ ] IP ustawione jako `BANNED` → nawet 1 próba daje `CRITICAL`
- [ ] zdarzenia z `LOCAL` i `LOCAL_CONSOLE` **nie trafiają** do `ip_registry`
- [ ] atak z `10.0.0.9` na host 1, a potem na host 2 → `CROSS_HOST_ATTACK` `CRITICAL` i status `BANNED`

Testy API:
- [ ] `GET /api/alerts` jest posortowane malejąco po `timestamp`
- [ ] `?severity=CRITICAL` zwraca tylko `CRITICAL`, a `?host_id=X` tylko alerty tego hosta

### Weryfikacja ręczna (prawdziwe maszyny)
- [ ] `trigger_ssh_events.py --count 6` → w Swaggerze widać `BRUTE_FORCE`
- [ ] 3 próby na `root` lub `Administrator` → `PRIVILEGED_ACCOUNT_ATTACK`
- [ ] atak z tego samego IP na **obie** maszyny → `CROSS_HOST_ATTACK`, a IP ma status `BANNED`
- [ ] `check_all.py` przechodzi u obu → tag `etap4-ok`

---

## Etap 5: interfejs, KPI, modal `raw_log`, Dark Mode

**Cel:** cały panel działa w przeglądarce, jest bezpieczny (zero XSS) i ma własny wygląd.

**Branche:**
- `etap5/alerty-modal-kpi` (B)
- `etap5/dark-mode-style` (B)
- `etap5/checks` (A)

> `style.css` B może rozwijać **już od Etapu 1** na osobnym branchu, bo ten plik nie koliduje z niczym.

### Osoba B, po kolei
1. `js/app.js` → `handleCollectLogs`: wywołuje potok, pokazuje podsumowanie w `#dashboardStatus`, odświeża alerty i Rejestr IP.
2. `renderAlertsTable`: **najpierw** KPI (`#kpiAlertsTotal`, `#kpiCriticalCount`, również `0` przy pustej liście), potem wiersze przez `createEl`.
3. `openRawLogModal`: wypełnia `#rawLogMeta` i `#rawLogContent` przez `textContent`, potem `showModal()`.
4. `clearSensitiveDOM`: czyści `#hostsContainer`, `#alertsBody`, `#hostsListAdmin`, `#iocListAdmin` i zeruje KPI. **PR.**
5. `initThemeToggle` z `localStorage` i pełny `style.css` (`:root` i `body.dark`: `--bg`, `--card-bg`, `--text`, `--muted`, `--primary`, `--border`, `--radius`; do tego `:focus-visible`), bez `style="..."` w HTML. **PR.**

### Osoba A, po kolei
1. Review PR-ów B.
2. Sprawdzarka (niżej).
3. Przegląd całego backendu pod kątem nieobsłużonych wyjątków (żadnych tracebacków w terminalu).

### Sprawdzarka: `checks/check_etap5.py` (pisze A)
Testy statyczne (czytają pliki jako tekst):
- [ ] w `frontend/js/*.js` nie ma `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval(`, `alert(`, `confirm(`
- [ ] w `index.html` nie ma atrybutów `style="` ani `<script>` bez `src`, ani linków do CDN (`http://` lub `https://` w `src`/`href`)
- [ ] `style.css` ma blok `:root` i blok `body.dark`, oba z 7 wymaganymi zmiennymi
- [ ] `app.js` używa `localStorage` i `showModal`

Test API:
- [ ] po `trigger_ssh_events.py --test-html-login` i pobraniu logów w `GET /api/alerts` jest alert z `target_user` równym dokładnie `<img_src=x_onerror=alert(1)>` (backend niczego nie wycina ani nie psuje)

### Weryfikacja ręczna (w przeglądarce)
- [ ] motyw zmienia cały UI i zostaje po `F5`
- [ ] login z HTML widać jako **zwykły tekst** w tabeli i w modalu, nie wyskakuje żaden `alert`
- [ ] w konsoli brak błędów, również CSP
- [ ] filtry severity i host zmieniają tabelę i KPI (przy pustym wyniku KPI pokazują `0`)
- [ ] po wylogowaniu w DOM (zakładka Elements) nie zostają żadne dane
- [ ] `check_all.py` przechodzi u obu → tag `etap5-ok`

---

## Etap 6: dokumentacja i próba obrony (obaj)

**Branche:** `etap6/readme`, ewentualnie `etap6/poprawki`

### Osoba A, po kolei
1. `README.md`, sekcje: opis i stos, Przegląd REST API (tabela endpointów), Reguły SOC i OWASP.
2. Tłumaczy B cały backend (modele, router, `log_analyzer.py`); B zadaje pytania.

### Osoba B, po kolei
1. `README.md`, sekcje: wymagania i środowisko (maszyny, uprawnienia), Quick Start, Weryfikacja i testy (polecenia z `tools/`).
2. Tłumaczy A kolektor i frontend; A zadaje pytania.

### Obaj
- Sekcja „Autorzy” w README.

### Sprawdzarka: `checks/check_all.py` w wersji ostatecznej (obaj)
- [ ] odpala `check_etap0` … `check_etap5` i wypisuje podsumowanie typu `ETAP 3: OK` / `ETAP 4: BŁĄD (2 testy)`
- [ ] `README.md` zawiera nagłówki wszystkich 7 sekcji z punktu 5.2 specyfikacji
- [ ] `git ls-files` nie zawiera `.env`, `*.db`, `*.parquet`, `.venv`

### Weryfikacja końcowa
- [ ] **świeży klon** repo w nowym folderze, setup od zera według README (sprawdza, czy README naprawdę działa)
- [ ] `check_all.py` przechodzi na świeżym klonie
- [ ] Definition of Done (sekcja 5.3 specyfikacji) odhaczone punkt po punkcie
- [ ] tag `final`

---

## Kolejność w skrócie

```text
Etap 0 ─ obaj: starter działa, VM Linux + SSH         → check_etap0 (A)
Etap 1 ─ A: modele/schematy (MERGE NAJPIERW) → RBAC + /iocs
         B: CSP + iocsApi + tabela IoC                  → check_etap1 (B: backend, A: frontend)
Etap 2 ─ B: subprocess + telemetria + UI metryk
         A: endpoint telemetrii                         → check_etap2 (A)
Etap 3 ─ B: parsery Linux + Windows 4625
         A: Parquet + potok kroki 1–3                   → check_etap3 (A: kolektor, B: Parquet)
Etap 4 ─ A: korelacja pandas + /alerts
         B: api.js pod Etap 5                           → check_etap4 (B)
Etap 5 ─ B: tabela, KPI, modal, Dark Mode, style.css    → check_etap5 (A)
Etap 6 ─ obaj: README, wzajemne tłumaczenie kodu, świeży klon → check_all
```
