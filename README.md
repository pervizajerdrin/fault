<img src="fault-ethernet.png" width="96" alt="Pixel-art Ethernet plug with a broken cable">

# fault

Windows says I'm connected, but nothing loads. By the time I've checked
the routes and DNS settings, everything works again and I can't remember
what they looked like before.

I keep a capture from a good day. On Windows with Python 3.10 or newer,
run this from the repo while the connection works.

```powershell
python fault_main.py capture -o good.fault
```

Next time it breaks, do this **before reconnecting**.

```powershell
python fault_main.py capture -o bad.fault
python fault_main.py compare good.fault bad.fault
python fault_main.py report bad.fault
```

The diff shows what changed, like a missing default route or a different
DNS server. The report gives you a starting point if you only have one file.
For the same thing in a window, run `python fault_gui.py`.

For short outages, I leave `python fault_main.py watch --for 60` running
for an hour. Every five seconds it checks the router and tries TCP on
`8.8.8.8:443`. It can miss shorter drops and won't catch DNS failures.
It logs no addresses and exits 1 if it saw a drop.

## Before sharing a capture

Run `python fault_main.py inspect bad.fault` first. By default, fault replaces
addresses, MACs, network names and custom adapter names with stable tokens.
Compare files from the same Windows account on the same PC and keep
`%LOCALAPPDATA%\fault\key` private. Capture time, link speed, adapter status,
prefix lengths, metrics and some public DNS addresses stay visible.

Use `capture --no-probes` to skip test traffic. Otherwise fault pings gateways
and 8.8.8.8, checks packet size, looks up example.com through Windows and
individual DNS servers, and tries TCP on 8.8.8.8:443. It skips link-local
IPv6 gateways. See `capture --help` for custom DNS, TCP and trace targets.

## Tests and builds

```powershell
python -m unittest discover -s tests -t .
python -m pip install pyinstaller
pyinstaller --onefile --name fault fault_main.py
pyinstaller --onefile --windowed --name fault-gui fault_gui.py
```

The fixtures are hand-written. The executables are unsigned, so SmartScreen
may ask before running them. For scripts, `compare` exits 0 for no changes,
1 for differences and 2 for errors or skipped checks with no differences.
