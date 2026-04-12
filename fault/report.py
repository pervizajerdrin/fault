import ipaddress

from .compare import show
from .redact import KNOWN_PUBLIC


def data(capture, section):
    return capture.sections.get(section, {}).get("data", [])


def problems(capture):
    found = []
    up = {a["name"] for a in data(capture, "adapters") if a.get("status") == "Up"}
    if "data" in capture.sections.get("adapters", {}) and not up:
        found.append("no network adapter is up")
    for a in data(capture, "addresses"):
        address = a["address"]
        if a.get("alias") in up and address.startswith(("169.254.", "ip-linklocal")):
            found.append(f"{a['alias']}: self-assigned address, DHCP gave no lease")
    if "data" in capture.sections.get("routes", {}):
        if not any(r["prefix"] in ("0.0.0.0/0", "::/0") for r in data(capture, "routes")):
            found.append("no default route")
    for p in data(capture, "probes"):
        if not p.get("ok"):
            found.append(f"{p['kind']} {p['target']} failed: {p.get('status')}")
    for name, section in capture.sections.items():
        if "error" in section:
            found.append(f"could not collect {name}: {section['error']}")
    return found


def outside(target):
    host = target.rpartition(":")[0].strip("[]")
    if host in KNOWN_PUBLIC or host.startswith("ip-public-"):
        return True
    try:
        return ipaddress.ip_address(host).is_global
    except ValueError:
        return False


def diagnose(capture):
    missing = [s for s in ("adapters", "addresses", "routes") if "data" not in capture.sections.get(s, {})]
    if missing:
        return f"Not enough was recorded to say what is wrong (missing: {', '.join(missing)})."

    probes = data(capture, "probes")
    results = {kind: [p["ok"] for p in probes if p["kind"] == kind] for kind in ("ping", "dns", "dns-server")}
    internet = [p["ok"] for p in probes if p["kind"] == "tcp" and outside(p["target"])]

    if not any(r["prefix"] in ("0.0.0.0/0", "::/0") for r in data(capture, "routes")):
        up = {a["name"] for a in data(capture, "adapters") if a.get("status") == "Up"}
        if any(
            a.get("alias") in up and a["address"].startswith(("169.254.", "ip-linklocal"))
            for a in data(capture, "addresses")
        ):
            return (
                "Your computer did not get an address from the router.\n"
                "Restart the router, then turn Wi-Fi off and on or replug the cable."
            )
        return (
            "Your computer is not connected to a network that has a router.\n"
            "Check that Wi-Fi is on and joined, or that the cable is plugged in."
        )
    # Many routers ignore ping, so silence only counts if the internet fails too.
    if results["ping"] and not any(results["ping"]) and internet and not any(internet):
        return (
            "Your computer cannot reach the router.\n"
            "Check the cable or Wi-Fi signal, then restart the router."
        )
    lookups_fail = any(results[kind] and not any(results[kind]) for kind in ("dns", "dns-server"))
    if lookups_fail and any(internet):
        return (
            "The internet is reachable, but website names cannot be looked up (DNS).\n"
            "Restart the router, or set the DNS server back to automatic."
        )
    if any(p.get("status") == "Lossy" for p in probes):
        where = "to your router" if any(p["kind"] == "ping" and p["status"] == "Lossy" for p in probes) else "on the internet"
        return f"The connection works but is losing data {where}. Calls and pages may stall."
    if any(p["kind"] == "mtu" and not p["ok"] for p in probes):
        return "Large pieces of data do not get through (MTU). VPNs and some sites may hang."
    if not probes:
        return "No tests were run, so only the settings were checked. They show no obvious fault."
    if all(p["ok"] for p in probes):
        return "No fault found by these tests."
    if any(results["dns-server"]) and all(p["ok"] for p in probes if p["kind"] != "dns-server"):
        return "Everything works, but one of your DNS servers does not answer. Pages may be slow to load."
    return "Something failed, but fault cannot tell the cause. See the details below."


def report(capture):
    lines = [f"captured: {capture.manifest.get('created_at', 'unknown')}", ""]
    lines += [diagnose(capture), "", "problems:"]
    lines += [f"  {p}" for p in problems(capture)] or ["  none detected"]

    up = [a for a in data(capture, "adapters") if a.get("status") == "Up"]
    for adapter in up:
        name = adapter["name"]
        lines += ["", f"adapter: {name}  {show(adapter.get('speed'))}"]
        for a in data(capture, "addresses"):
            if a.get("alias") == name:
                lines.append(f"  address: {a['address']}/{a.get('length')}  {a.get('origin', '')}")
        for r in data(capture, "routes"):
            if r.get("alias") == name and r["prefix"] in ("0.0.0.0/0", "::/0"):
                lines.append(f"  gateway: {r['next_hop']}")
        for d in data(capture, "dns"):
            if d.get("alias") == name and d.get("servers"):
                lines.append(f"  dns:     {show(d['servers'])}")

    if data(capture, "probes"):
        lines += ["", "probes:"]
        for p in data(capture, "probes"):
            line = f"  {p['kind']:<12}{p['target']:<28}{p.get('status')}"
            if "sent" in p:
                line += f"  {p['received']}/{p['sent']} replies"
            if "avg_ms" in p:
                line += f"  {p['avg_ms']} ms"
            lines.append(line)
    for p in data(capture, "proxy"):
        if p.get("enabled") or p.get("pac_url"):
            lines += ["", f"proxy: {p.get('proxy') if p.get('enabled') else 'automatic script ' + p['pac_url']}"]
    if data(capture, "trace"):
        lines += ["", "trace:"]
        lines += [f"  {h['hop']:>2}  {show(h.get('address')):<28}{h.get('status')}" for h in data(capture, "trace")]
    return "\n".join(lines)
