"""Run complete Linux handoffs against a built or unpacked Nomen CLI."""
import base64
import itertools
import json
from pathlib import Path
import subprocess
import sys
import tempfile


def simulate(binary, root):
    def run(*args, fail=False):
        result = subprocess.run([binary, *args], cwd=root, env={"PATH": ""},
                                capture_output=True, timeout=15)
        if fail:
            assert result.returncode != 0 and not result.stdout, args
        elif result.returncode:
            raise RuntimeError(f"{args}: {result.stderr.decode()}")
        return result.stdout

    def info(*args):
        return json.loads(run(*args, "--json"))

    print(run("--version").decode().strip())
    root.chmod(0o700)
    store = root / "store"
    store.mkdir(mode=0o700)
    for kind in ("signing", "recipient"):
        run("keygen", "--kind", kind, "--secret", kind, "--public", kind + ".pub")
        public = (root / (kind + ".pub")).read_bytes()
        assert run("public-key", kind, "--kind", kind) == run("public-key", kind) == public
    did = info("did", "from-key", "signing.pub")["did"]
    assert json.loads(run("did", "resolve", did))["id"] == did
    data = bytes(range(256)) * 4096
    source = root / "report.pdf"
    source.write_bytes(data)
    inode = source.stat().st_ino
    count = 0
    for signer, encrypted, reference, fmt in itertools.product(
        ("none", "key", "did"), (False, True), (False, True), ("binary", "json")
    ):
        mode = []
        embed = ["embed", source, "metadata", "--format", fmt]
        trust = []
        if signer != "none":
            mode += ["--signed"]
            embed += ["--sign", "signing"]
            if signer == "did":
                mode += ["--did"]
                embed += ["--include-did"] if reference else ["--did", did]
                trust += ["--did", did]
            else:
                trust += ["--key", "signing.pub"]
        if encrypted:
            mode += ["--encrypted"]
            embed += ["--encrypt", "recipient.pub"]
        if reference:
            mode += ["--reference"]
            embed += ["--reference", "--store", store]
            trust += ["--store", store]
        budget = ["budget", "--name", "report", "--extension", "pdf", *mode]
        metadata = root / "metadata"
        if encrypted and signer == "did" and not reference:
            metadata.write_bytes(b"{}")
            run(*budget, fail=True)
            run(*embed, fail=True)
            assert source.stat().st_ino == inode
            continue
        limit = info(*budget)["max_payload_bytes"]
        payload = data[:limit] if fmt == "binary" else b'["x"]' + b" " * (limit - 5)
        metadata.write_bytes(payload + b" ")
        comparison = info("budget", source, "-m", metadata, *mode)
        assert comparison["over_by_bytes"] == 1 and not comparison["fits"]
        run(*embed, fail=True)
        metadata.write_bytes(payload)
        before = set(store.iterdir())
        preview = info(*embed, "--dry-run")
        assert preview["dry_run"] and preview["remaining_bytes"] == 0
        assert before == set(store.iterdir()) and source.stat().st_ino == inode
        actual = info(*embed)
        path = Path(actual["path"])
        assert info("list") == [info("locate", source)]
        assert Path(run("locate", source).decode().strip()) == path
        assert actual["filename_bytes"] == len(path.name)
        assert path.stat().st_ino == inode and len(path.name) <= 255
        inspection = info("inspect", path)
        assert inspection["verification"] == "not-checked"
        assert inspection["version"] == (2 if reference or signer == "did" else 1)
        assert inspection["signer_did"] == (did if signer == "did" else None)
        if reference:
            assert Path(actual["blob_path"]) == store / inspection["blob_name"]
        if encrypted:
            assert info("verify", path, *trust)["encryption"] == "not-checked"
            run("extract", path, *trust, fail=True)
            trust += ["--decrypt", "recipient"]
        verified = info("verify", path, *trust)
        assert verified["signature"] == ("absent" if signer == "none" else "valid")
        assert verified["reference"] == ("valid" if reference else "absent")
        assert verified["encryption"] == ("valid" if encrypted else "absent")
        assert run("extract", path, *trust) == payload
        extracted = info("extract", path, *trust)
        expected = (base64.urlsafe_b64encode(payload).rstrip(b"=") if fmt == "binary" else payload)
        assert extracted["payload"]["data"].encode() == expected
        assert extracted["verification"]["signature"] == verified["signature"]
        stripped = info("strip", path, "--verify", *trust)
        assert stripped["verification"] == extracted["verification"]
        assert Path(stripped["path"]) == source
        assert source.stat().st_ino == inode and source.read_bytes() == data
        count += 1
    print(f"{count} handoffs passed, including exact limits and oversized input rejection")


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Smoke checks require Python assertions")
    with tempfile.TemporaryDirectory() as directory:
        simulate(Path(sys.argv[1]).resolve(strict=True), Path(directory))
