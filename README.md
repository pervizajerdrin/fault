# fault

On Windows, run `python fault_main.py capture -o good.fault`.
Use `python fault_main.py inspect good.fault` to read it back.

When it breaks, save another capture and run
`python fault_main.py compare good.fault bad.fault`.

Build the exe with `pyinstaller --onefile --name fault fault_main.py`.
