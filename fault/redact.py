import hashlib
import hmac
import ipaddress
import os
import re
import secrets
from pathlib import Path

from .archive import Capture, FaultError

# Public resolvers identify nobody, and seeing them helps diagnosis.
KNOWN_PUBLIC = {"1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9"}
DEFAULT_HOSTS = {"example.com"}
# Windows default adapter names. Anything else may name a company or a person.
STOCK_ALIAS = re.compile(
    r"(Ethernet|Wi-?Fi|WLAN|Local Area Connection\*?|Bluetooth Network Connection"
    r"|Loopback Pseudo-Interface|vEthernet \((Default Switch|WSL( \(Hyper-V firewall\))?)\))( \d+)?"
)


def load_key():
    path = Path(os.environ.get("LOCALAPPDATA", Path.home())) / "fault" / "key"
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        try:
            with path.open("xb") as file:
                file.write(secrets.token_bytes(32))
        except FileExistsError:
            pass
        key = path.read_bytes()
    except OSError as error:
        raise FaultError(f"cannot use redaction key {path}: {error.strerror}")
    if len(key) != 32:
        raise FaultError(f"redaction key {path} is damaged; delete it to make a new one")
    return key


def key_id(key):
    return token(key, "key", "id")


def token(key, kind, value):
    # Keyed, because plain hashes of IPs and MACs can be reversed by guessing.
    digest = hmac.new(key, value.lower().encode(), hashlib.sha256).hexdigest()
    return f"{kind}-{digest[:8]}"


def address(key, value):
    if not value:
        return value
    host, slash, length = value.partition("/")
    host = host.partition("%")[0]
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return value if value.startswith("ip-") else host_name(key, value)
    if ip.is_unspecified or ip.is_loopback or ip.is_multicast or host in KNOWN_PUBLIC:
        return value
    # The class is kept: a 169.254 address means DHCP failed.
    if ip.is_link_local:
        kind = "ip-linklocal"
    elif ip.is_private:
        kind = "ip-private"
    else:
        kind = "ip-public"
    return token(key, kind, ip.compressed) + slash + length


def host_name(key, value):
    if value in DEFAULT_HOSTS or value.startswith("host-"):
        return value
    return token(key, "host", value)


def alias(key, value):
    if not value or STOCK_ALIAS.fullmatch(value) or value.startswith("if-"):
        return value
    return token(key, "if", value)


def target(key, value):
    host, colon, port = value.rpartition(":")
    if colon and port.isdigit() and (host.count(":") == 0 or host.startswith("[")):
        return address(key, host.strip("[]")) + ":" + port
    return address(key, value)


FIELDS = {
    "alias": alias,
    "name": alias,
    "mac": lambda key, v: v if not v or v.startswith("mac-") else token(key, "mac", v),
    "network": lambda key, v: v if not v or v.startswith("net-") else token(key, "net", v),
    "address": address,
    "prefix": address,
    "next_hop": address,
    "servers": lambda key, v: [address(key, item) for item in v or []],
    "target": target,
    "proxy": lambda key, v: v if not v or v.startswith("proxy-") else token(key, "proxy", v),
    "pac_url": lambda key, v: v if not v or v.startswith("pac-") else token(key, "pac", v),
}


def redact(capture, key):
    sections = {}
    for name, section in capture.sections.items():
        if "data" not in section:
            sections[name] = section
            continue
        sections[name] = {
            "data": [
                {field: FIELDS[field](key, v) if field in FIELDS else v for field, v in record.items()}
                for record in section["data"]
            ]
        }
    manifest = {**capture.manifest, "redacted": True, "key_id": key_id(key)}
    return Capture(manifest, sections)
