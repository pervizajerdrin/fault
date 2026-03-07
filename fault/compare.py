# section -> (fields identifying a record, fields compared)
SECTIONS = {
    "probes": (("kind", "target"), ("status",)),
    "adapters": (("name",), ("status", "mac")),
    "addresses": (("alias", "address"), ("length", "origin")),
    "routes": (("prefix", "alias", "next_hop"), ("metric",)),
    "dns": (("alias", "family"), ("servers",)),
    "profiles": (("alias",), ("network", "ipv4")),
    "proxy": (("scope",), ("enabled", "proxy", "pac_url")),
}


def show(value):
    if isinstance(value, list):
        return ",".join(value) or "none"
    return "none" if value in (None, "") else str(value)


def index(records, keys):
    return {tuple(show(r.get(k)) for k in keys): r for r in records}


def compare(old, new):
    changes, skipped = [], []
    for section, (keys, fields) in SECTIONS.items():
        before, after = old.sections.get(section), new.sections.get(section)
        if before is None and after is None:
            continue
        # A failed or absent query must not read as "everything was removed".
        if not before or not after or "data" not in before or "data" not in after:
            skipped.append(section)
            continue
        before, after = index(before["data"], keys), index(after["data"], keys)
        for key in sorted(before.keys() | after.keys()):
            entry = {"section": section, "key": " ".join(key)}
            if key not in after or key not in before:
                record = before.get(key) or after[key]
                values = " ".join(f"{f}={show(record.get(f))}" for f in fields)
                changes.append({**entry, "op": "-" if key not in after else "+", "detail": values})
                continue
            differences = [
                f"{f}: {show(before[key].get(f))} -> {show(after[key].get(f))}"
                for f in fields
                if before[key].get(f) != after[key].get(f)
            ]
            if differences:
                changes.append({**entry, "op": "~", "detail": "; ".join(differences)})
    return changes, skipped


def format_lines(changes, skipped):
    lines = [f"{c['op']} {c['section']:<10}{c['key']}  {c['detail']}" for c in changes]
    return lines + [f"! {s:<10}not compared: missing from one capture" for s in skipped]
