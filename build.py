from pathlib import Path
import subprocess
import sys


def build(name, script, *options):
    subprocess.run(
        [sys.executable, "-m", "PyInstaller", "--onefile", "--icon", "fault.ico",
         "--name", name, *options, script],
        cwd=Path(__file__).resolve().parent,
        check=True,
    )


if __name__ == "__main__":
    build("fault", "fault_main.py")
    build("fault-gui", "fault_gui.py", "--windowed", "--add-data", "fault.ico:.")
