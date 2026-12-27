"""Build local Linux x86-64 artifacts from a populated Cargo cache. Never upload."""
import gzip
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parent.parent
HOST = "x86_64-unknown-linux-gnu"


def cargo(command, *args):
    return subprocess.check_output(
        ["cargo", command, "--locked", "--offline", *args], cwd=ROOT, text=True
    )


def notices(packages, output):
    with output.open("x", encoding="utf-8") as out:
        for package in packages:
            if not package["source"]:
                continue
            path = Path(package["manifest_path"]).parent
            files = sorted(path.glob("LICENSE*")) + sorted(path.glob("NOTICE*"))
            if not files:
                raise RuntimeError(f"Missing license for {package['name']}")
            print(package["name"], package["version"], package["license"], file=out)
            for item in files:
                print(item.name, item.read_text(encoding="utf-8"), sep="\n", file=out)


def archive_entry(entry):
    # Do not distribute the build user's identity, permissions or timestamps.
    entry.uid = entry.gid = entry.mtime = 0
    entry.uname = entry.gname = ""
    entry.mode = 0o755 if entry.isdir() or entry.name.endswith("/nomen") else 0o644
    return entry


def main():
    metadata = json.loads(cargo("metadata", "--format-version=1", "--filter-platform", HOST))
    root = next(p for p in metadata["packages"] if p["id"] == metadata["resolve"]["root"])
    version = root["version"]
    name = f"nomen-{version}"
    target = Path(metadata["target_directory"])
    dest = ROOT / "dist" / version
    if dest.exists():
        raise SystemExit(f"Refusing to overwrite {dest}")
    cargo("build", "--release", "--target", HOST, "--bin", "nomen")
    cargo("package")
    with tempfile.TemporaryDirectory() as tmp:
        stage = Path(tmp) / name
        stage.mkdir()
        shutil.copy(target / HOST / "release/nomen", stage / "nomen")
        for item in ("LICENSE", "README.md", "CHANGELOG.md", "docs/PROTOCOL.md",
                     "docs/SECURITY.md", "docs/VALIDATION.md"):
            (stage / item).parent.mkdir(exist_ok=True)
            shutil.copy(ROOT / item, stage / item)
        notices(metadata["packages"], stage / "THIRD-PARTY.txt")
        subprocess.run([sys.executable, ROOT / "scripts/smoke.py", stage / "nomen"], check=True)
        dest.mkdir(mode=0o755, parents=True)
        binary = dest / f"{name}-linux-x86_64.tar.gz"
        with binary.open("xb") as out, gzip.GzipFile(filename="", fileobj=out, mode="wb", mtime=0) as gz:
            with tarfile.open(fileobj=gz, mode="w") as archive:
                archive.add(stage, arcname=name, filter=archive_entry)
        source = dest / f"{name}.crate"
        with source.open("xb") as out:
            out.write((target / "package" / source.name).read_bytes())
        with (dest / "SHA256SUMS").open("x") as out:
            for item in (binary, source):
                print(hashlib.sha256(item.read_bytes()).hexdigest(), item.name, sep="  ", file=out)
    for item in (binary, source, dest / "SHA256SUMS"):
        item.chmod(0o644)
    print(dest)


if __name__ == "__main__":
    main()
