"""Record the build inputs and the filesystem used for temporary vaults."""
import argparse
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


def dependency(binary):
    if os.name == "nt":
        # Record the DLL beside the binary or first on the runner's search path.
        local = binary.with_name("libsodium.dll")
        if local.is_file():
            return local, "adjacent DLL"
        paths = subprocess.check_output(["where.exe", "libsodium.dll"], text=True)
        return Path(paths.splitlines()[0]), "Windows PATH"
    if platform.system() == "Darwin":
        lines = subprocess.check_output(["otool", "-L", binary], text=True).splitlines()
        path, = [line.split(" (compatibility", 1)[0].strip()
                 for line in lines[1:] if "/libsodium." in line]
        return Path(path), "Mach-O install name"
    lines = subprocess.check_output(["ldd", binary], text=True).splitlines()
    path, = [line.split(" => ")[1].rsplit(" (", 1)[0]
             for line in lines if line.strip().startswith("libsodium.so")]
    return Path(path), "Linux loader"


parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("reader", type=Path)
parser.add_argument("--bridge", action="store_true")
args = parser.parse_args()
reader = args.reader.resolve(strict=True)
programs = [reader]
if args.bridge:
    name = {"Windows": "vault_ffi.dll", "Darwin": "libvault_ffi.dylib", "Linux": "libvault_ffi.so"}
    programs.append((reader.parents[1] / name[platform.system()]).resolve(strict=True))

library = Path(os.environ["SODIUM_LIBRARY"]).resolve(strict=True)
for program in programs:
    linked, method = dependency(program)
    if not linked.samefile(library):
        raise ValueError(f"Unexpected libsodium for {program.name} via {method}")
    print(f"{program.name} matched the configured libsodium via {method}.")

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
