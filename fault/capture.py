import ipaddress
import json
import re
import socket
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

from . import __version__
from .archive import FORMAT_VERSION, Capture

PS_TIMEOUT = 30
NET_TIMEOUT = 3
DNS_DEFAULT = ["example.com"]
# Not 1.1.1.1: some routers and access devices answer for it themselves, which
# makes a dead internet link look healthy.
INTERNET_HOST = "8.8.8.8"
TCP_DEFAULT = [(INTERNET_HOST, 443)]
PING_COUNT = 10
# ICMP payload sizes for path MTUs of 1500, 1492 (PPPoE), 1480, 1400 and 1280.
MTU_PAYLOADS = (1472, 1464, 1452, 1372, 1252)

# Enums are cast to strings: ConvertTo-Json in Windows PowerShell writes them as numbers.
QUERIES = {
    "adapters": "Get-NetAdapter | Select-Object @{n='name';e={$_.Name}},"
    "@{n='status';e={\"$($_.Status)\"}},@{n='mac';e={$_.MacAddress}},"
    "@{n='speed';e={$_.LinkSpeed}}",
    "addresses": "Get-NetIPAddress | Select-Object @{n='alias';e={$_.InterfaceAlias}},"
    "@{n='address';e={$_.IPAddress}},@{n='length';e={[int]$_.PrefixLength}},"
    "@{n='origin';e={\"$($_.PrefixOrigin)\"}},@{n='suffix';e={\"$($_.SuffixOrigin)\"}}",
    "routes": "Get-NetRoute | Select-Object @{n='alias';e={$_.InterfaceAlias}},"
    "@{n='prefix';e={$_.DestinationPrefix}},@{n='next_hop';e={$_.NextHop}},"
    "@{n='metric';e={[int]$_.RouteMetric}}",
    "dns": "Get-DnsClientServerAddress | Select-Object @{n='alias';e={$_.InterfaceAlias}},"
    "@{n='family';e={if($_.AddressFamily -eq 2){'IPv4'}else{'IPv6'}}},"
    "@{n='servers';e={$_.ServerAddresses -join ' '}}",
    "proxy": "Get-ItemProperty 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings' | "
    "Select-Object @{n='scope';e={'user'}},@{n='enabled';e={[bool]$_.ProxyEnable}},"
    "@{n='proxy';e={$_.ProxyServer}},@{n='pac_url';e={$_.AutoConfigURL}}",
    "profiles": "Get-NetConnectionProfile | Select-Object @{n='alias';e={$_.InterfaceAlias}},"
    "@{n='network';e={$_.Name}},@{n='ipv4';e={\"$($_.IPv4Connectivity)\"}}",
}


def run_powershell(script, timeout=PS_TIMEOUT):
    # -InputObject @(...) because a single result would otherwise serialize as a bare
    # object. Progress output is silenced because it lands on stderr as CLIXML.
    command = (
        "$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue';"
        "[Console]::OutputEncoding=[Text.Encoding]::UTF8;"
        f"try{{ConvertTo-Json -InputObject @({script}) -Compress -Depth 4}}"
        "catch{[Console]::Error.Write($_.FullyQualifiedErrorId);exit 1}"
    )
    try:
        result = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command],
            capture_output=True,
            timeout=timeout,
            stdin=subprocess.DEVNULL,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except subprocess.TimeoutExpired:
        return {"error": "timeout"}
    except OSError as error:
        return {"error": f"cannot start powershell: {error.strerror}"}
    if result.returncode != 0:
        return {"error": result.stderr.decode("utf-8", "replace").strip()[:200] or "failed"}
    return parse(result.stdout.decode("utf-8-sig", "replace"))


def parse(text):
    try:
        data = json.loads(text) if text.strip() else []
    except ValueError:
        return {"error": "unreadable output"}
    return {"data": data if isinstance(data, list) else [data]}


def clean_addresses(records):
    kept = []
    for record in records:
        ip = ipaddress.ip_address(record["address"].partition("%")[0])
        if ip.is_loopback or (ip.version == 6 and ip.is_link_local):
            continue
        # Temporary IPv6 addresses rotate by design and would show as changes.
        if ip.version == 6 and record.get("suffix") == "Random" and record.get("origin") == "RouterAdvertisement":
            continue
        kept.append({k: v for k, v in record.items() if k != "suffix"})
    return kept


def clean_dns(records):
    # PowerShell wraps nested arrays in {value, Count}, so the query joins them.
    # Windows lists fec0 placeholders when there is no IPv6 resolver.
    cleaned = []
    for record in records:
        servers = (record.get("servers") or "").split()
        usable = (s for s in servers if not s.startswith("fec0:0:0:ffff::"))
        cleaned.append({**record, "servers": list(dict.fromkeys(usable))})
    return cleaned


def clean_routes(records):
    kept = []
    for record in records:
        network = ipaddress.ip_network(record["prefix"], strict=False)
        # Windows adds these for every interface; they say nothing about reachability.
        if (
            network.is_loopback
            or network.is_multicast
            or network.is_link_local
            or network.prefixlen == network.max_prefixlen
        ):
            continue
        kept.append(record)
    return kept


def gateways(routes):
    found = []
    for record in routes:
        if record["prefix"] not in ("0.0.0.0/0", "::/0"):
            continue
        ip = ipaddress.ip_address(record["next_hop"].partition("%")[0])
        # Link-local IPv6 gateways need a zone id to ping; skipped in this version.
        if not ip.is_unspecified and not ip.is_link_local and str(ip) not in found:
            found.append(str(ip))
    return found


def check_host(value):
    # Hosts are placed inside a PowerShell script, so the character set is strict.
    if not re.fullmatch(r"[A-Za-z0-9._:-]+", value):
        raise ValueError(f"invalid host: {value!r}")
    return value


def summarize_ping(kind, host, times):
    """times holds one round trip in ms per echo sent, -1 for no reply."""
    replies = [t for t in times if t >= 0]
    lost = len(times) - len(replies)
    status = "TimedOut" if not replies else "Lossy" if lost * 5 >= len(times) else "Success"
    result = {"kind": kind, "target": host, "ok": bool(replies), "status": status}
    result.update(sent=len(times), received=len(replies))
    if replies:
        result["avg_ms"] = round(sum(replies) / len(replies))
    return result


def ping(host, kind="ping"):
    result = run_powershell(
        "$p=New-Object Net.NetworkInformation.Ping;"
        f"foreach($i in 1..{PING_COUNT}){{$r=$p.Send('{check_host(host)}',1000);"
        "if($r.Status -eq 'Success'){[int]$r.RoundtripTime}else{-1}}"
    )
    if "data" not in result:
        return {"kind": kind, "target": host, "ok": False, "status": result["error"]}
    return summarize_ping(kind, host, result["data"])


def path_mtu(host):
    sizes = ",".join(map(str, MTU_PAYLOADS))
    result = run_powershell(
        "$p=New-Object Net.NetworkInformation.Ping;$o=New-Object Net.NetworkInformation.PingOptions(64,$true);"
        f"$fit=0;foreach($n in {sizes}){{"
        f"if($p.Send('{check_host(host)}',1000,(New-Object byte[] $n),$o).Status -eq 'Success'){{$fit=$n;break}}}};$fit"
    )
    payload = result["data"][0] if result.get("data") else 0
    # 28 bytes of IP and ICMP headers. Below 1400, VPNs and some sites start to hang.
    status = str(payload + 28) if payload else "Unknown"
    return {"kind": "mtu", "target": host, "ok": payload >= 1372, "status": status}


def resolve(host):
    outcome = []

    def lookup():
        try:
            socket.getaddrinfo(host, None)
            outcome.append("Success")
        except OSError:
            outcome.append("NotResolved")

    # getaddrinfo has no timeout of its own.
    thread = threading.Thread(target=lookup, daemon=True)
    thread.start()
    thread.join(NET_TIMEOUT)
    status = outcome[0] if outcome else "TimedOut"
    return {"kind": "dns", "target": host, "ok": status == "Success", "status": status}


def dns_servers(routes, dns):
    out = {r["alias"] for r in routes if r["prefix"] in ("0.0.0.0/0", "::/0")}
    found = []
    for record in dns:
        for server in record["servers"]:
            if record["alias"] in out and not ipaddress.ip_address(server.partition("%")[0]).is_link_local:
                if server not in found:
                    found.append(server)
    return found[:3]


def query_server(server, name):
    # -Server sends the query to that server, so a cached answer cannot hide a dead one.
    result = run_powershell(
        f"Resolve-DnsName -Name '{check_host(name)}' -Server '{check_host(server)}' -Type A "
        "-DnsOnly -NoHostsFile -QuickTimeout | Out-Null;'Success'"
    )
    status = result["data"][0] if result.get("data") else result.get("error", "failed").split(",")[0]
    return {"kind": "dns-server", "target": server, "ok": status == "Success", "status": status}


def connect(host, port):
    try:
        with socket.create_connection((host, port), timeout=NET_TIMEOUT):
            status = "Success"
    except TimeoutError:
        status = "TimedOut"
    except ConnectionRefusedError:
        status = "Refused"
    except OSError:
        status = "Unreachable"
    shown = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    return {"kind": "tcp", "target": shown, "ok": status == "Success", "status": status}


def trace(host, max_hops=20):
    script = (
        "$p=New-Object Net.NetworkInformation.Ping;$b=[byte[]](0..31);"
        f"foreach($t in 1..{max_hops}){{"
        "$o=New-Object Net.NetworkInformation.PingOptions($t,$true);"
        f"$r=$p.Send('{check_host(host)}',1000,$b,$o);"
        "[pscustomobject]@{hop=$t;address=\"$($r.Address)\";status=\"$($r.Status)\"};"
        "if($r.Status -eq 'Success'){break}}"
    )
    return run_powershell(script, timeout=max_hops * 2 + PS_TIMEOUT)


def collect(dns_hosts, tcp_targets, trace_host=None, probes=True, progress=lambda step: None):
    created = datetime.now(timezone.utc).isoformat(timespec="seconds")
    start = time.monotonic()
    progress("reading network settings")
    with ThreadPoolExecutor() as pool:
        sections = dict(zip(QUERIES, pool.map(run_powershell, QUERIES.values())))
    for name, clean in (("addresses", clean_addresses), ("routes", clean_routes), ("dns", clean_dns)):
        if "data" in sections[name]:
            sections[name] = {"data": clean(sections[name]["data"])}

    if probes:
        progress("pinging the router and the internet")
        results = [ping(g) for g in gateways(sections["routes"].get("data", []))]
        internet = ping(INTERNET_HOST, "ping-net")
        results.append(internet)
        if internet["ok"]:
            progress("checking packet size")
            results.append(path_mtu(INTERNET_HOST))
        progress("looking up names")
        results += [resolve(h) for h in dns_hosts]
        servers = dns_servers(sections["routes"].get("data", []), sections["dns"].get("data", []))
        results += [query_server(s, dns_hosts[0]) for s in servers]
        progress("testing connections")
        results += [connect(h, p) for h, p in tcp_targets]
        sections["probes"] = {"data": results}
    if trace_host:
        sections["trace"] = trace(trace_host)

    manifest = {
        "format_version": FORMAT_VERSION,
        "tool_version": __version__,
        "created_at": created,
        "duration_seconds": round(time.monotonic() - start, 1),
        "redacted": False,
    }
    return Capture(manifest, sections)
