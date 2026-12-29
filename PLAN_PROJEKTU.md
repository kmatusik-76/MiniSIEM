# Plan realizacji MiniSIEM: 5 dni

Podstawa: `miniSIEM_specyfikacja.md`, komentarze `TODO` w `starter/` oraz wykłady 1–8.
Ścieżki są podane względem folderu `starter/`. W razie sprzeczności wykładu ze specyfikacją wygrywa specyfikacja.

**Osoba A pracuje 5 dni (dni 1–5). Osoba B pracuje 3 dni i zaczyna w dniu 3.**

| Dzień | Osoba A: backend | Osoba B: frontend i logi Windows | Na koniec dnia działa |
|---|---|---|---|
| **1** | baza, role, Rejestr IP | – | API z rolami 401/403 i CRUD IP (Swagger) |
| **2** | telemetria, Parquet, parser Linuksa | – | metryki z Windows i Linuxa (Swagger) |
| **3** | logi z Linuxa, potok pobierania | start, logi z Windows, Rejestr IP w UI | logi z obu maszyn w Parquet, Rejestr IP w UI |
| **4** | wykrywanie ataków, alerty | metryki w UI, tabela alertów, KPI, okno logu | trzy ataki widoczne w UI |
| **5** | połowa README, przegląd backendu | motywy i wygląd, połowa README | całość gotowa do oddania |

---

## Zasady na cały projekt

### Podział plików

| Osoba A | Osoba B |
|---|---|
| `backend/app/models/siem.py` | `frontend/index.html` |
| `backend/app/schemas/siem.py` | `frontend/js/api.js` |
| `backend/app/routers/siem.py` | `frontend/js/app.js` |
| `backend/app/services/log_collector.py` (bez Windows 4625) | `frontend/style.css` |
| `backend/app/services/log_analyzer.py` | `log_collector.py`: tylko `build_windows_4625_ps_query` i `parse_windows_json_output` |

Jedyny wspólny plik to `log_collector.py` w dniu 3. Każdy zmienia w nim tylko swoje funkcje, a importy na górze uzgadniacie. Na obronie każdy odpowiada z całego kodu, dlatego na koniec dni 3 i 4 tłumaczycie sobie nawzajem to, co powstało.

### Rytm dnia
1. **Start:** `git switch main`, `git pull`.
2. **Praca:** jeden branch = jedna rzecz = jeden PR. Nazwy: `dzienN/opis`.
3. **Przed merge:** `check_all.py` musi przejść.
   - dni 1–2: A merguje sam, bo B jeszcze nie pracuje
   - dni 3–5: każdy PR czyta druga osoba
4. **Koniec dnia:** weryfikacja z listy danego dnia na aktualnym `main`. W dniach 1–2 robi ją A, od dnia 3 obie osoby.
5. **Wszystko przeszło:** tag jako punkt powrotu.

```powershell
git tag dzien1-ok
git push origin dzien1-ok
```

**Jeśli weryfikacja nie przechodzi, nie ma tagu.** Następny dzień zaczyna się od naprawy, a dopiero potem są nowe zadania.

### Sprawdzarki (folder `checks/`)
- `_common.py`, `check_dzien1.py` … `check_dzien5.py` i `check_all.py`.
- Tylko biblioteka standardowa (`unittest`, `urllib.request`, `re`, `pathlib`) i pakiety z `requirements.txt`. Bez pytest, requests i httpx.
- Dni 1–2: pisze A. Dzień 3: A testy parsera Windows i UI, B testy potoku. Dzień 4: B. Dzień 5: A testy wyglądu, B testy README, loginu HTML i `requirements.txt`.
- `check_all.py` odpala każdy plik w **osobnym procesie** (`subprocess.run([sys.executable, plik])`), bo testy używają różnych baz.
- Testy jednostkowe z bazą ustawiają `DATABASE_URL` na `sqlite:///./checks_tmp.db` **przed** importem `app`. Na koniec wołają `engine.dispose()` i usuwają plik (bez `dispose` Windows go nie skasuje).
- Pliki testowe Parquet zapisujecie w folderze tymczasowym, podmieniając `log_analyzer.STORAGE_DIR`.
- Testy API sprzątają po sobie i szukają hostów przez `GET /api/hosts`, bez wpisanego na sztywno `id`.

Uruchamianie z folderu `backend/` przy aktywnym `.venv`. Serwer działa w drugim terminalu:

```powershell
python ..\checks\check_all.py
```

---

## Dzień 1: środowisko, baza, role, Rejestr IP (tylko A)

**Branche:** `dzien1/checks-podstawa`, `dzien1/modele-schematy`, `dzien1/iocs-rbac`

### Osoba A, po kolei
1. **Zdecyduj o układzie repo.** Specyfikacja chce zawartości `starter/` w katalogu głównym, a teraz jest to podfolder. Jeśli przenosisz, zrób to teraz, zanim powstaną branche.
2. Uruchom startera w `backend/`: `.venv`, `pip install -r requirements.txt`, `.env` z `.env.example` (własny `SECRET_KEY`, min. 32 znaki), `python seed.py`, `python run.py` w terminalu Administratora.
3. Uruchom frontend w `frontend/`: `python -m http.server 5500 --bind 127.0.0.1`, potem `http://127.0.0.1:5500`.
4. Postaw **VM z Linuxem**:
   - serwer SSH i użytkownik w grupie `adm` lub `systemd-journal`
   - druga karta sieciowa **Host-Only** (np. Windows `192.168.56.1`, VM `192.168.56.101`); sam NAT nie wystarczy do testu `CROSS_HOST_ATTACK`
   - dane SSH tylko w `.env`
5. Dodaj VM w UI jako host `LINUX` / `SSH` z adresem Host-Only.
6. `checks/_common.py`: funkcje `api()`, `login()`, `find_host()`, oraz `check_all.py`.
7. `models/siem.py`: `LogSource`, `LogArchive`, `IPRegistry`, `Alert` i relacje kaskadowe w `Host` (sekcja 3.1).
8. `schemas/siem.py`: `IOCCreate`, `IOCUpdate`, `IOCResponse`, `TelemetryResponse`, `LogFetchResponse`, `AlertResponse` (sekcja 3.2). **PR.**
9. `routers/siem.py`: `Depends(get_current_user)` na **wszystkich** trasach, także telemetrii, logów i alertów. Zmiany w `/api/iocs` tylko dla `ADMIN` (`403`).
10. CRUD `/api/iocs`: sortowanie malejąco po `last_seen`, duplikat `400`, brak wpisu `404`, edycja odświeża `last_seen`. **PR.**

### Weryfikacja dnia 1 (A)

**Automatyczna (`check_dzien1.py`):**
- [ ] `GET /` zwraca `online`, logowanie `admin` i `analyst` działa, role się zgadzają
- [ ] istnieje host `WINDOWS`/`LOCAL` i `LINUX`/`SSH`, a połączenie SSH działa
- [ ] w bazie jest 5 tabel SIEM z właściwymi `unique` i `nullable`
- [ ] bez tokena jest `401` na IoC, alertach, telemetrii i logach
- [ ] `analyst`: `GET /api/iocs` daje `200`, a `POST`, `PUT`, `DELETE` z **poprawnymi danymi** dają `403`
- [ ] `admin`: `201`, duplikat `400`, `"127.0.0.1 & whoami"` `422`, usunięcie `204`, ponowne `404`
- [ ] zły `status` i `notes` dłuższe niż 255 znaków dają `422`
- [ ] `git ls-files` nie zawiera `.env`, `*.db`, `*.parquet` ani `.venv`

**Ręczna:**
- [ ] CRUD Rejestru IP działa w Swaggerze (`http://127.0.0.1:8000/docs`)
- [ ] dodawanie i edycja hostów w UI dalej działa
- [ ] `check_all.py` przeszedł → tag `dzien1-ok`

---

## Dzień 2: telemetria, Parquet, parser Linuksa (tylko A)

**Branche:** `dzien2/telemetria`, `dzien2/parquet`, `dzien2/parser-linux`

### Osoba A, po kolei
1. `run_local_command`: `shell=False`, `timeout`, UTF-8 z `errors="replace"`. Błędy uruchomienia i timeout zwraca w `stderr`, bez wyjątku.
2. `run_local_powershell`: `powershell -NoProfile -NonInteractive -Command`, wyjście UTF-8.
3. `collect_host_telemetry`:
   - `LOCAL` przez `psutil`, `SSH` przez `RemoteClient`
   - progi z `config.py` (nie z lab7, gdzie RAM miał 80%), nieaktywny host to `OFFLINE`
   - **`RemoteClient` nie rzuca wyjątków.** Po wejściu w `with` sprawdź `is_connected`; gdy `False`, rzuć `ConnectionError(ssh.last_error)`. Gdy `run()` zwróci `None`, rzuć `RuntimeError`.
4. `GET /api/hosts/{host_id}/telemetry`: brak hosta `404`, błędy SSH w `try ... except` jako `502`/`503`. **PR.**
5. `resolve_safe_storage_path`: `resolve()` i `is_relative_to(STORAGE_DIR)`, zła lub pusta nazwa to `ValueError`.
6. `save_logs_to_parquet` i `load_logs_from_parquet`: `pyarrow`, `snappy`, `index=False`, nazwa `logs_host{host_id}_{UTC}.parquet`. **PR.**
7. `LINUX_PATTERNS` i `parse_ssh_message` (baza: twój lab7 zad1):
   - login łap przez `\S+`; wzorzec z wykładu 6 nie złapie loginu z HTML
   - dla `sudo` **najpierw** błędne hasło (`pam_unix ... authentication failure`), potem `COMMAND=`. **PR.**

> Punkt 7 jest tu po to, żeby odciążyć dzień 3. Jeśli się nie zmieści, przechodzi na początek dnia 3.

### Weryfikacja dnia 2 (A)

**Automatyczna (`check_dzien2.py`):**
- [ ] `run_local_command`: poprawna komenda działa; nieistniejąca i przekroczony timeout nie rzucają wyjątku
- [ ] PowerShell zwraca poprawnie `zażółć`
- [ ] w `log_collector.py` nie ma `shell=True` ani `os.system`
- [ ] telemetria `LOCAL` i `SSH`: komplet pól, procenty 0–100, poprawny `status`
- [ ] nieistniejący host `404`, nieaktywny `OFFLINE`, martwy adres SSH `502`/`503`, **nigdy `500`** (timeout testu dłuższy niż `SSH_TIMEOUT`)
- [ ] `../x.parquet`, `..\..\x`, pusta nazwa i ścieżka spoza `STORAGE_DIR` dają `ValueError`
- [ ] zapis i odczyt Parquet dają te same dane, 6 kolumn, kompresję `SNAPPY`
- [ ] `Failed password`, `Failed password for invalid user`, `Invalid user`, `sudo COMMAND=` i błąd hasła `sudo` są rozpoznane
- [ ] `Accepted password` daje `None`, a login `<img_src=x_onerror=alert(1)>` zostaje bez zmian

**Ręczna:**
- [ ] Swagger pokazuje prawdziwe metryki obu maszyn
- [ ] po wyłączeniu VM jest `502`/`503` z czytelnym opisem, a serwer działa dalej
- [ ] `check_all.py` przeszedł → tag `dzien2-ok`

### Przygotowanie na wejście B
- [ ] wszystko z dni 1–2 jest zmergowane do `main` i wypchnięte
- [ ] B ma zaakceptowane zaproszenie do repo (**Settings → Collaborators**)
- [ ] dobrze, żeby B przed dniem 3 zainstalował Pythona, Gita i postawił VM

---

## Dzień 3: pobieranie logów (A), wejście B i podłączenie UI

**Branche:** `dzien3/logi-linux` (A), `dzien3/potok-etl` (A), `dzien3/windows-4625` (B), `dzien3/frontend-iocs` (B), `dzien3/checks` (A i B)

### Osoba A, po kolei
1. `build_linux_journalctl_args`:
   - `-t sshd -t sshd-session -t sudo`, `-o json`, `--no-pager`
   - nie łącz `-u ssh` z `-t sudo`, bo to warunek „i” i zgubi wpisy
   - czas w `--since` podaj jawnie w UTC
2. `collect_host_logs`:
   - dla Windows wywołuje funkcje B; do ich zmergowania testuj na Linuksie
   - przy SSH `shlex.join(args)` i sprawdzenie `is_connected` jak w dniu 2
   - brak uprawnień to `RuntimeError`, a nie ciche 0 zdarzeń
   - na końcu odrzuć rekordy z `timestamp <= last_fetch`, bo filtr czasu w dzienniku może być mniej dokładny. **PR.**
3. `POST /api/hosts/{host_id}/logs`, kroki 1–3:
   - odczytaj lub utwórz `LogSource`
   - **SQLite oddaje daty bez strefy**, więc do `last_fetch` dopisz UTC przez `replace(tzinfo=timezone.utc)`
   - błędy kolektora zamień na `502`/`503`
   - przy co najmniej 1 rekordzie kolejność: plik Parquet, wpis `LogArchive`, `last_fetch`
   - na razie `alerts_created = 0`. **PR.**
4. Testy parsera Windows i UI w `check_dzien3.py`.
5. Po merge'u kodu B sprawdź całość na obu maszynach.

> Jeśli zamiast Linuxa używacie macOS, dochodzi `build_macos_log_args`.

### Osoba B, po kolei
1. Sklonuj repo i uruchom projekt u siebie (jak A w dniu 1, punkty 2–3). VM postaw najpóźniej do końca dnia 4. Do pracy nad UI wystarczy host `LOCAL`.
2. Przeczytaj specyfikację i kod z dni 1–2. Zapisz pytania do A.
3. `build_windows_4625_ps_query`: `FilterHashtable`, pola z XML `EventData` (baza: lab6 zad6 od A), czas w UTC, `ConvertTo-Json`. W `try/catch` odróżnij **brak zdarzeń** (pusty wynik) od **braku uprawnień** (błąd).
4. `parse_windows_json_output`: pusty wynik, pojedynczy obiekt i lista; adres `-` to `LOCAL_CONSOLE`. **PR jak najszybciej, bo A czeka z potokiem dla Windows.**
5. `index.html`: meta-tag CSP **skopiowany ze specyfikacji**. Wersja z wykładu 8 zablokuje połączenie z portem 8000.
6. `api.js`: `iocsApi.getAll`, `create`, `update`, `remove`.
7. `app.js`: ukrycie `#navConfig` dla roli innej niż `ADMIN` i `renderIocsAdminTable` (tylko `createEl`, usuwanie przez `<dialog>`). **PR.**
8. Testy potoku w `check_dzien3.py`.

### Na koniec dnia razem
A tłumaczy B backend z dni 1–2, B tłumaczy A parser Windows i pokazuje zmiany w UI.

### Weryfikacja dnia 3 (A i B)

**Automatyczna (`check_dzien3.py`):** B bez VM pomija testy SSH.
- [ ] każdy rekord kolektora ma dokładnie 6 kluczy i czas UTC
- [ ] JSON z Windows: pusty, jeden obiekt, lista
- [ ] po wygenerowaniu prób SSH `fetched_records > 0`, plik istnieje, jest wpis w `log_archives`
- [ ] natychmiastowe drugie pobranie daje `fetched_records = 0`
- [ ] martwy host SSH daje `502`/`503`, a nie „0 zdarzeń”
- [ ] jest meta-tag CSP; w JS nie ma `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval(`, `alert(`, `confirm(`. **Przed szukaniem usuńcie komentarze**, bo starter ma w nich słowo `innerHTML`

**Ręczna, logi (przez Swaggera, przycisk w UI powstaje w dniu 4):**

```powershell
python ..\tools\trigger_ssh_events.py --host 192.168.56.101 --count 3
```
```powershell
powershell -ExecutionPolicy Bypass -File ..\tools\trigger_win_events.ps1 -Count 3
```

- [ ] oba hosty zwracają zdarzenia
- [ ] serwer uruchomiony **bez** Administratora zwraca czytelny błąd dla Windows

**Ręczna, UI:**
- [ ] `analyst` nie widzi zakładki Konfiguracja
- [ ] `admin` dodaje, zmienia i usuwa IP, konsola DevTools bez błędów
- [ ] `check_all.py` przeszedł → tag `dzien3-ok`

---

## Dzień 4: wykrywanie ataków (A) i tabela alertów (B)

**Branche:** `dzien4/korelacja` (A), `dzien4/alerts-endpoint` (A), `dzien4/ui-metryki` (B), `dzien4/ui-alerty` (B), `dzien4/checks` (B)

### Do ustalenia przed dniem 4
Przy nieistniejącym koncie `sshd` zwykle zapisuje dwa wpisy na jedną próbę: `Invalid user` i `Failed password`. Specyfikacja nie mówi, jak to liczyć. **Zapytajcie prowadzącego.** Do czasu odpowiedzi: gdy dla tego samego IP i konta są wpisy `FAILED_LOGIN`, nie doliczajcie `INVALID_USER` do progów. `SUDO_USAGE` nigdy nie liczy się jako próba logowania.

### Osoba A, po kolei
1. `GET /api/alerts`: od najnowszych, filtry `severity` i `host_id`. **PR jako pierwszy, bo B potrzebuje go do tabeli.**
2. `analyze_parquet`:
   1. wczytaj, ustaw UTC, posortuj, odrzuć `IGNORED_LOCAL_SOURCES`
   2. Rejestr IP: nowy adres `UNKNOWN`, znany dostaje nowe `last_seen`; `TRUSTED` pomija alert, `UNKNOWN` daje `WARNING`, `BANNED` daje `CRITICAL`
   3. `BRUTE_FORCE`: co najmniej 5 prób w `groupby("source_ip").rolling("5min", on="timestamp")`
   4. `PRIVILEGED_ACCOUNT_ATTACK`: 1 próba `WARNING`, od 3 w 5 minut `CRITICAL`; wielkość liter bez znaczenia
   5. `CROSS_HOST_ATTACK`: alert z tego IP na innym hoście w ostatnich 30 minutach daje `CRITICAL` i `BANNED`. Adresów `TRUSTED` nie banuj.
3. Kroki 4–6 potoku: analiza, zapis alertów, `alerts_created`. **PR.**

### Osoba B, po kolei
1. `checks/check_dzien4.py`, od razu ze specyfikacji. A testuje nią korelację. **PR.**
2. `logsApi.getTelemetry` i `handleFetchTelemetry`. **PR.**
3. `logsApi.fetchHostLogs` i `logsApi.getAlerts`.
4. `handleCollectLogs`, `renderAlertsTable` (**najpierw** liczniki KPI, potem wiersze), `openRawLogModal` przez `textContent`.
5. `clearSensitiveDOM`: wszystkie 4 kontenery i 3 liczniki. **PR.**
6. Dokończ VM, jeśli jeszcze jej nie masz.

### Na koniec dnia razem
A tłumaczy B kolektor i korelację, B tłumaczy A tabelę alertów i okno logu.

### Weryfikacja dnia 4 (A i B)

**Automatyczna (`check_dzien4.py`, sztuczne dane):**
- [ ] 6 prób w 3 minuty daje `BRUTE_FORCE`, a 6 prób co 6 minut **nie daje**
- [ ] 3 próby na nieistniejące konto (6 wpisów) nie dają `BRUTE_FORCE`; zmieńcie ten test, jeśli prowadzący zdecyduje inaczej
- [ ] 1 próba na `admin` daje `WARNING`, 3 na `Root` dają `CRITICAL`
- [ ] pojedyncza próba daje `WARNING` z zachowanym `target_user` i `raw_log`
- [ ] `TRUSTED` bez alertów (lub `INFO`), `BANNED` od razu `CRITICAL`
- [ ] `LOCAL` i `LOCAL_CONSOLE` nie trafiają do `ip_registry`
- [ ] to samo IP na dwóch hostach daje `CROSS_HOST_ATTACK` i `BANNED`; po ponad 30 minutach nie daje
- [ ] `GET /api/alerts` sortuje i filtruje poprawnie

**Ręczna (prawdziwe maszyny), po każdym ataku „Pobierz i analizuj logi”:**

1. Atak na Linuxa: oczekiwane `BRUTE_FORCE`.
```powershell
python ..\tools\trigger_ssh_events.py --host 192.168.56.101 --count 6
```
2. Konto uprzywilejowane: oczekiwane `PRIVILEGED_ACCOUNT_ATTACK`.
```powershell
python ..\tools\trigger_ssh_events.py --host 192.168.56.101 --user root --count 3
```
3. Ten sam adres na Windowsie, do 30 minut po Linuxie: oczekiwane `CROSS_HOST_ATTACK` i `BANNED`.
```powershell
powershell -ExecutionPolicy Bypass -File ..\tools\trigger_win_events.ps1 -Count 6 -TargetIp 192.168.56.1
```

- [ ] wszystkie trzy reguły zadziałały i widać je w tabeli
- [ ] „Pokaż log” otwiera oryginalny wpis, filtry zmieniają tabelę i KPI
- [ ] „Odśwież metryki” działa dla obu maszyn, a przy wyłączonej VM widać czytelny błąd
- [ ] po testach zdjęty ban z `192.168.56.1`, inaczej zafałszuje kolejne próby
- [ ] `check_all.py` przeszedł u obu → tag `dzien4-ok`

---

## Dzień 5: wygląd, dokumentacja, oddanie

**Branche:** `dzien5/readme` (A i B), `dzien5/checks` (A i B), `dzien5/motyw-style` (B), `dzien5/poprawki` (obaj)

**Do południa kończycie nowy kod. Potem tylko poprawki, README i obrona.**

### Osoba A, po kolei
1. `check_dzien5.py`: testy `style.css` i `index.html`.
2. `README.md` (sekcje z punktu 5.2 specyfikacji): opis i stos, REST API, reguły SOC i bezpieczeństwo. **PR.**
3. Przegląd backendu: brak tracebacków, brak sekretów w kodzie.

### Osoba B, po kolei
1. `initThemeToggle` z zapisem w `localStorage`.
2. `style.css`: `:root` i `body.dark` z `--bg`, `--card-bg`, `--text`, `--muted`, `--primary`, `--border`, `--radius`; do tego `:focus-visible`, karty, formularze, nawigacja, stopka. Bez `style="..."`. **PR.**
3. `README.md`, po merge'u części A: środowisko, instalacja i uruchomienie, testy, autorzy. **PR.**
4. `check_dzien5.py`: testy README, loginu HTML i `requirements.txt`.

### Potem razem
1. Świeży klon w nowym folderze i uruchomienie **tylko według README**. Robi to A, bo instrukcję uruchomienia pisał B.
2. Definition of Done (sekcja 5.3), punkt po punkcie.
3. Próba obrony: A tłumaczy frontend, B tłumaczy backend. Tłumaczycie głównie **cudzy** kod, bo z niego też będą pytania.

### Weryfikacja dnia 5 (końcowa, A i B)

**Automatyczna (`check_dzien5.py`):**
- [ ] `style.css` ma `:root` i `body.dark` z kompletem 7 zmiennych
- [ ] `index.html` bez `style="`, skryptów inline i zasobów z CDN
- [ ] `README.md` ma wszystkie 7 sekcji
- [ ] po próbie z loginem HTML w `GET /api/alerts` jest dokładnie `<img_src=x_onerror=alert(1)>`
- [ ] `requirements.txt` bez zmian względem startera

**Ręczna:**

```powershell
python ..\tools\trigger_ssh_events.py --host 192.168.56.101 --test-html-login --count 1
```
```powershell
powershell -ExecutionPolicy Bypass -File ..\tools\trigger_win_events.ps1 -Count 1 -TestHtmlLogin
```

- [ ] login z HTML widać jako zwykły tekst w tabeli i w oknie szczegółów, bez błędów CSP
- [ ] motyw zmienia cały interfejs i zostaje po `F5`
- [ ] pusty filtr daje KPI równe 0
- [ ] po wylogowaniu w DOM nie ma danych, a liczniki są wyzerowane
- [ ] `check_all.py` przeszedł na świeżym klonie
- [ ] całe Definition of Done odhaczone → tag `final`
