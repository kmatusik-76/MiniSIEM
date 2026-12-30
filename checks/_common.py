"""Wspólne funkcje sprawdzarek miniSIEM."""
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BACKEND = ROOT / "backend"
BASE_URL = os.getenv("MINISIEM_URL", "http://127.0.0.1:8000")

# Dzięki temu działa `import app` oraz odczyt pliku .env i bazy siem.db
sys.path.insert(0, str(BACKEND))
os.chdir(BACKEND)


def api(method, path, token=None, body=None, form=None, timeout=30):
    """Wysyła żądanie do API i zwraca krotkę (kod HTTP, dane)."""
    headers = {}
    data = None
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if form is not None:
        data = urllib.parse.urlencode(form).encode("utf-8")

    request = urllib.request.Request(BASE_URL + path, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            code, raw = response.status, response.read()
    except urllib.error.HTTPError as error:
        code, raw = error.code, error.read()

    try:
        return code, json.loads(raw) if raw else None
    except ValueError:
        return code, raw.decode("utf-8", errors="replace")


def login(username, password):
    """Loguje użytkownika i zwraca token."""
    code, data = api("POST", "/api/auth/login", form={"username": username, "password": password})
    if code != 200:
        raise RuntimeError(f"Logowanie {username} nie powiodło się: HTTP {code}")
    return data["access_token"]


def login_admin():
    return login("admin", "Admin123!")


def login_analyst():
    return login("analyst", "Analyst123!")


def find_host(token, os_type, mode):
    """Zwraca pierwszą maszynę o podanym systemie i trybie albo None."""
    _, hosts = api("GET", "/api/hosts", token)
    for host in hosts:
        if host["os_type"] == os_type and host["connection_mode"] == mode:
            return host
    return None