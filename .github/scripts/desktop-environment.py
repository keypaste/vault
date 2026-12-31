"""Record the build inputs and the filesystem used for temporary vaults."""
import ctypes
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import tempfile


def filesystem():
    path = Path(tempfile.gettempdir()).resolve()
    if os.name == "nt":
        name = ctypes.create_unicode_buffer(256)
        if not ctypes.windll.kernel32.GetVolumeInformationW(
                path.anchor, None, 0, None, None, None, name, len(name)):
            raise ctypes.WinError()
        return name.value
    if platform.system() == "Darwin":
        report = subprocess.check_output(["df", "-P", path], text=True)
        device = report.splitlines()[-1].split()[0]
        mounts = subprocess.check_output(["mount"], text=True)
        entry = next(line for line in mounts.splitlines() if line.startswith(device + " on "))
        return entry.rsplit(" (", 1)[1].split(",")[0].rstrip(")")
    return subprocess.check_output(["findmnt", "-n", "-o", "FSTYPE", "-T", path],
                                   text=True).strip()


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


library = Path(os.environ["SODIUM_LIBRARY"]).resolve(strict=True)
sodium = ctypes.CDLL(str(library))
sodium.sodium_version_string.restype = ctypes.c_char_p
print("Desktop evidence " + json.dumps({
    "os": platform.platform(),
    "python": platform.python_version(),
    "filesystem": filesystem(),
    "libsodium": sodium.sodium_version_string().decode("ascii"),
    "library_sha256": digest(library),
    "lockfile_sha256": digest(Path("Cargo.lock")),
}, sort_keys=True))
