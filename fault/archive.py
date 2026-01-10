import json
import zipfile
from dataclasses import asdict, dataclass

FORMAT_VERSION = 1


class FaultError(Exception):
    pass


@dataclass(frozen=True)
class Capture:
    manifest: dict
    sections: dict  # name -> {"data": [record, ...]} or {"error": str}


def write(path, capture):
    try:
        with zipfile.ZipFile(path, "x", zipfile.ZIP_DEFLATED) as archive:
            for name, content in asdict(capture).items():
                archive.writestr(f"{name}.json", json.dumps(content, indent=1))
    except FileExistsError:
        raise FaultError(f"{path} already exists")
    except OSError as error:
        raise FaultError(f"cannot write {path}: {error.strerror}")


def read(path):
    try:
        with zipfile.ZipFile(path) as archive:
            manifest = json.loads(archive.read("manifest.json"))
            sections = json.loads(archive.read("sections.json"))
    except OSError as error:
        raise FaultError(f"cannot read {path}: {error.strerror}")
    except (zipfile.BadZipFile, KeyError, ValueError):
        raise FaultError(f"{path} is not a .fault file")

    version = manifest.get("format_version")
    if not isinstance(version, int):
        raise FaultError(f"{path} has no format_version")
    if version > FORMAT_VERSION:
        raise FaultError(f"{path} was written by a newer fault (format {version})")
    return Capture(manifest, sections)
