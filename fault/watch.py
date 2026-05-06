import threading
import time
from datetime import datetime

from .capture import INTERNET_HOST, connect, run_powershell

DOWN = {
    "no-network": "connection lost: no route to any router (Wi-Fi off, cable out or no address)",
    "router": "internet lost, router not answering",
    "internet": "internet lost, router still answering",
}

# One process per sample. The gateway is looked up each time because it changes with the network.
ROUTER_CHECK = (
    "$r=Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | "
    "Sort-Object RouteMetric | Select-Object -First 1;"
    "if(-not $r){'no-route'}else{(New-Object Net.NetworkInformation.Ping).Send($r.NextHop,1000).Status.ToString()}"
)


def classify(router, internet_ok):
    """router is 'no-route', a ping status, or None if the check itself failed."""
    # Many routers ignore ping, so a working connection settles it.
    if internet_ok:
        return "up"
    if router == "no-route":
        return "no-network"
    if router is None:
        return "unknown"
    return "internet" if router == "Success" else "router"


def sample():
    result = run_powershell(ROUTER_CHECK, timeout=15)
    router = result["data"][0] if result.get("data") else None
    return classify(router, connect(INTERNET_HOST, 443)["ok"])


def watch(emit, stop=None, interval=5, duration=None, sample=sample, clock=time.monotonic):
    stop = stop or threading.Event()

    def say(text):
        emit(f"{datetime.now():%Y-%m-%d %H:%M:%S}  {text}")

    say(f"watching, checking every {interval} s")
    started = clock()
    state, down_since, drops, down_total = None, None, 0, 0.0
    try:
        while not stop.is_set():
            new = sample()
            now = clock()
            # A failed check says nothing about the network, so it changes nothing.
            if new != "unknown" and new != state:
                if new == "up":
                    if down_since is None:
                        say("internet working")
                    else:
                        down_total += now - down_since
                        say(f"internet back after {now - down_since:.0f} s")
                        down_since = None
                else:
                    if down_since is None:
                        down_since = now
                        drops += 1
                    say(DOWN[new])
                state = new
            if duration and clock() - started >= duration:
                break
            stop.wait(interval)
    finally:
        now = clock()
        if down_since is not None:
            down_total += now - down_since
        say(f"stopped after {(now - started) / 60:.1f} min: {drops} drop(s), {down_total:.0f} s without internet")
    return drops
