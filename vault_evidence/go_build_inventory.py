"""Record the release-proof binary and selected Go build inputs."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess


FILE_GROUPS = (
    "GoFiles", "CgoFiles", "CFiles", "CXXFiles", "MFiles", "HFiles",
    "FFiles", "SFiles", "SwigFiles", "SwigCXXFiles", "SysoFiles", "EmbedFiles",
)
BUILD_SETTINGS = (
    "GOOS", "GOARCH", "GOAMD64", "CGO_ENABLED", "-trimpath", "vcs", "vcs.revision",
    "vcs.modified",
)
ROOT_PACKAGE = "github.com/edgepillar/zenon-btc-vault/research/authorization-proof"


def file_sha256(path):
    digest = sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(256 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def json_objects(text):
    decoder = json.JSONDecoder()
    offset = 0
    while offset < len(text):
        while offset < len(text) and text[offset].isspace():
            offset += 1
        if offset < len(text):
            record, offset = decoder.raw_decode(text, offset)
            yield record


def package_sources(package):
    directory = Path(package["Dir"]).resolve()
    files = {}
    for group in FILE_GROUPS:
        for name in package.get(group, ()):
            path = (directory / name).resolve()
            if not path.is_relative_to(directory) or Path(name).is_absolute():
                raise ValueError("Go listed a source outside its package directory")
            files[name] = file_sha256(path)
    return files


def inventory(module_directory, binary, revision):
    embedded = json.loads(subprocess.check_output(
        ["go", "version", "-m", "-json", str(binary)], cwd=module_directory, timeout=30))
    settings = {item["Key"]: item["Value"] for item in embedded["Settings"]}
    expected = {"GOOS": "linux", "GOARCH": "amd64", "-trimpath": "true",
                "vcs.revision": revision, "vcs.modified": "false"}
    matches_settings = all(settings.get(key) == value for key, value in expected.items())
    if embedded["GoVersion"] != "go1.26.8" or embedded["Path"] != ROOT_PACKAGE + "/cmd/release-proof" or not matches_settings:
        raise ValueError("The binary differs from the selected Vault build profile")

    modules = {}
    for dependency in embedded["Deps"]:
        if dependency.get("Replace"):
            raise ValueError("The selected build uses a replacement module")
        modules[dependency["Path"]] = {"version": dependency["Version"], "sum": dependency["Sum"]}

    declarations = subprocess.check_output(
        ["go", "list", "-mod=readonly", "-trimpath", "-deps", "-json", "./cmd/release-proof"],
        cwd=module_directory, text=True, timeout=90)
    standard = []
    built = {}
    cgo_packages = []
    for package in json_objects(declarations):
        name = package["ImportPath"]
        if package.get("CgoFiles"):
            cgo_packages.append(name)
        if package.get("Standard"):
            standard.append(name)
        else:
            module = package["Module"]["Path"]
            if module != ROOT_PACKAGE and package["Module"]["Version"] != modules[module]["version"]:
                raise ValueError("Package selection differs from the embedded module version")
            built[name] = {"module": module, "selectedFiles": package_sources(package)}

    return {
        "sourceRevision": revision,
        "toolchain": embedded["GoVersion"],
        "settings": {key: settings[key] for key in BUILD_SETTINGS if key in settings},
        "binary": {"bytes": binary.stat().st_size, "sha256": file_sha256(binary)},
        "modules": modules,
        "cgoPackages": sorted(cgo_packages),
        "standardPackages": sorted(standard),
        "sourcePackages": built,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("module", type=Path)
    parser.add_argument("binary", type=Path)
    parser.add_argument("revision")
    args = parser.parse_args()
    print(json.dumps(inventory(args.module, args.binary.resolve(), args.revision), sort_keys=True))


if __name__ == "__main__":
    main()
