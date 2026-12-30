"""Uruchamia wszystkie sprawdzarki, każdą w osobnym procesie."""
import subprocess
import sys
from pathlib import Path

failed = []
for script in sorted(Path(__file__).parent.glob("check_dzien*.py")):
    print(f"\n=== {script.name} ===", flush=True)
    if subprocess.run([sys.executable, str(script)]).returncode != 0:
        failed.append(script.name)

if failed:
    print(f"\nNIE PRZESZŁO: {', '.join(failed)}")
    sys.exit(1)
print("\nWSZYSTKO OK")