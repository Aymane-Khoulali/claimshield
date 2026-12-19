"""Archive only opaque, registered document files, encrypt and verify the restored bytes."""
import hashlib
import io
import pathlib
import re
import subprocess
import sys
import tarfile

options, database, source_dir, restore_dir, output_dir, key = sys.argv[1:]
source = pathlib.Path(source_dir).resolve()
restore = pathlib.Path(restore_dir)
output = pathlib.Path(output_dir)
keys = subprocess.check_output(
    ["mysql", f"--defaults-extra-file={options}", "-N", "-B", database,
     "-e", "SELECT storage_key FROM claim_documents WHERE deleted_at IS NULL"],
    text=True,
).splitlines()
archive = io.BytesIO()
manifest = {}
with tarfile.open(fileobj=archive, mode="w:gz") as tar:
    for name in keys:
        if not re.fullmatch(r"[a-f0-9]{64}", name):
            continue  # fictional seed metadata, not a runtime upload
        path = source / name
        if not path.is_file() or path.is_symlink():
            raise SystemExit("Registered document file is missing or unsafe.")
        data = path.read_bytes()
        manifest[name] = hashlib.sha256(data).hexdigest()
        info = tarfile.TarInfo(name)
        info.size = len(data)
        info.mode = 0o600
        tar.addfile(info, io.BytesIO(data))
if not manifest:
    raise SystemExit("No registered uploaded document available for backup verification.")
cipher = output / "documents.tar.gz.enc"
args = ["openssl", "enc", "-aes-256-cbc", "-pbkdf2", "-pass", f"file:{key}"]
subprocess.run(args + ["-salt", "-out", str(cipher)], input=archive.getvalue(), check=True)
digest = hashlib.sha256(cipher.read_bytes()).hexdigest()
(output / "documents.sha256").write_text(f"{digest}  {cipher.name}\n")
recovered = subprocess.check_output(args + ["-d", "-in", str(cipher)])
restore.mkdir(mode=0o700, parents=True)
with tarfile.open(fileobj=io.BytesIO(recovered), mode="r:gz") as tar:
    for member in tar.getmembers():
        if not member.isfile() or member.name not in manifest:
            raise SystemExit("Unexpected backup member.")
        data = tar.extractfile(member).read()
        if hashlib.sha256(data).hexdigest() != manifest[member.name]:
            raise SystemExit("Document backup verification failed.")
        path = restore / member.name
        with path.open("xb") as handle:
            handle.write(data)
        path.chmod(0o600)
if {p.name for p in restore.iterdir()} != set(manifest):
    raise SystemExit("Document restore inventory differs.")
print(f"Document restoration verified: {len(manifest)} registered files identical.")
