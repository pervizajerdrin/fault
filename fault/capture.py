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
    # Servers arrive space-joined: Windows PowerShell serializes a nested array as
    # {"value": [...], "Count": n}. fec0:0:0:ffff::n are placeholders Windows lists
    # when no IPv6 resolver is configured.
    return [
        {**r, "servers": list(dict.fromkeys(s for s in r["servers"].split() if not s.startswith("fec0:0:0:ffff::")))}
        for r in records
    ]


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


def collect():
    created = datetime.now(timezone.utc).isoformat(timespec="seconds")
    start = time.monotonic()
    with ThreadPoolExecutor() as pool:
        sections = dict(zip(QUERIES, pool.map(run_powershell, QUERIES.values())))
    for name, clean in (("addresses", clean_addresses), ("routes", clean_routes), ("dns", clean_dns)):
        if "data" in sections[name]:
            sections[name] = {"data": clean(sections[name]["data"])}

    manifest = {
        "format_version": FORMAT_VERSION,
        "tool_version": __version__,
        "created_at": created,
        "duration_seconds": round(time.monotonic() - start, 1),
        "redacted": False,
    }
    return Capture(manifest, sections)
