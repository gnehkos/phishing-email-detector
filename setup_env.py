"""
setup_env.py - lets app.py and train.py start with a double-click.

If the script is not running inside this folder's own Python environment (venv),
it creates one, installs requirements.txt once, and restarts the script inside it.
Uses only the standard library, so it works before anything is installed.
"""
import os
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
VENV = HERE / "venv"
VENV_PY = VENV / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
INSTALLED_MARK = VENV / "installed.ok"


def pause_and_exit(code=1):
    try:
        input("\nPress Enter to close this window...")
    except EOFError:
        pass
    sys.exit(code)


def ensure_env(script):
    if Path(sys.prefix).resolve() == VENV.resolve():
        return  # already inside the environment
    if not INSTALLED_MARK.exists():
        print("First run: installing what the detector needs (1-3 minutes, needs internet)...\n")
        try:
            if not VENV_PY.exists():
                subprocess.check_call([sys.executable, "-m", "venv", str(VENV)])
            subprocess.check_call([str(VENV_PY), "-m", "pip", "install", "--disable-pip-version-check",
                                   "-q", "-r", str(HERE / "requirements.txt")])
            INSTALLED_MARK.write_text("ok")
        except (subprocess.CalledProcessError, OSError) as e:
            print(f"\nSetup failed: {e}\nCheck your internet connection and try again.")
            pause_and_exit()
    sys.exit(subprocess.call([str(VENV_PY), str(Path(script).resolve()), *sys.argv[1:]]))
