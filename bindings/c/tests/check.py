"""Run both ABI probes with cached Rust dependencies, a C11 compiler and .NET 10."""

import argparse
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile


TESTS = Path(__file__).resolve().parent
ROOT = TESTS.parents[2]
inventory = runpy.run_path(str(ROOT / "tools/metrics/stores.py"))["inventory"]


def check_publication(store, original, prefix):
    before, base, _ = original
    packets = {}
    after, head, backup = inventory(store, capture=packets)
    if backup != base or not before.items() <= after.items():
        raise ValueError(f"{store} lost a predecessor or an immutable packet")
    if head in before or not packets[head].startswith(prefix):
        raise ValueError(f"{store} did not publish a new catalog with prefix {prefix!r}")


def build_native(release):
    # Use Cargo's actual outputs even when the target directory or profile changes.
    command = ["cargo", "build", "--frozen", "-p", "vault-ffi", "--lib",
               "--example", "abi_fixture", "--message-format=json-render-diagnostics"]
    if release:
        command.append("--release")
    output = subprocess.check_output(command, cwd=ROOT)
    artifacts = {}
    for line in output.splitlines():
        message = json.loads(line)
        if message["reason"] == "compiler-artifact":
            artifacts[message["target"]["name"]] = message
    library = next(Path(path) for path in artifacts["vault_ffi"]["filenames"]
                   if Path(path).suffix in (".dylib", ".so", ".dll"))
    return library, Path(artifacts["abi_fixture"]["executable"])


def build_c(work, library):
    compiler = os.environ.get("CC") or ("clang" if os.name == "nt" else "cc")
    if os.name == "nt":
        probe = work / "check.exe"
        link = [f"{library}.lib"]
        # Windows loads the imported DLL from the executable's directory first.
        library = shutil.copyfile(library, work / library.name)
    else:
        probe = work / "check"
        link = [library, "-Xlinker", "-rpath", "-Xlinker", library.parent]
    subprocess.run([compiler, "-std=c11", "-Wall", "-Wextra", "-Werror", "-pedantic",
                    "-I", TESTS.parent / "include", TESTS / "probe.c", *link, "-o", probe],
                   cwd=work, check=True)
    return probe, library


def build_dotnet(work, release):
    configuration = "Release" if release else "Debug"
    artifacts = work / "artifacts"
    source = work / "empty"
    source.mkdir()
    subprocess.run(["dotnet", "build", TESTS / "dotnet/Probe.csproj",
                    "--configuration", configuration, "--artifacts-path", artifacts,
                    "--source", source, "-p:NuGetAudit=false", "-p:UseSharedCompilation=false",
                    "--disable-build-servers", "-m:1"], cwd=ROOT, check=True)
    return artifacts / "bin/Probe" / configuration.lower() / "Probe.dll"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--release", action="store_true", help="use release Rust and .NET builds")
    release = parser.parse_args().release
    if os.name == "posix":
        os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="vault-abi-") as temp:
        work = Path(temp).resolve()
        os.environ.update(CARGO_BUILD_JOBS="1", DOTNET_CLI_HOME=str(work / "home"),
                          DOTNET_CLI_TELEMETRY_OPTOUT="1", DOTNET_NOLOGO="1",
                          DOTNET_SKIP_FIRST_TIME_EXPERIENCE="1",
                          DOTNET_GENERATE_ASPNET_CERTIFICATE="false",
                          DOTNET_ADD_GLOBAL_TOOLS_TO_PATH="false",
                          DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE="true")
        library, generator = build_native(release)
        probe, library = build_c(work, library)
        managed = build_dotnet(work, release)

        current = work / "current"
        subprocess.run([generator, current], cwd=work, check=True)
        draft = work / "scoped5"
        subprocess.run([generator, draft, "scoped5"], cwd=work, check=True)
        compact = work / "compact"
        subprocess.run([generator, compact, "compact"], cwd=work, check=True)
        # Let the empty and binary edits publish independently from the same saved root.
        empty = work / "empty-password"
        shutil.copytree(compact, empty)
        # The managed probe saves a new head and writes a journal alongside the store.
        previous = work / "6fb3468"
        shutil.copytree(ROOT / "vectors/scoped/6fb3468", previous)
        if os.name == "posix":
            previous.chmod(0o700)
            (previous / "store").chmod(0o700)
        scoped3 = b"VLTOWN\x01\x01"
        scoped5 = b"VLTOWN\x05\x01"
        login = b"VLTOWN\x85\x01"
        for fixture, mode, prefix in ((current, "", scoped3), (previous, "", scoped3),
                                      (draft, "", scoped5), (compact, "d", login),
                                      (compact, "f", login)):
            store = fixture / ("store.vlt" if mode == "f" else "store")
            options = [mode] if mode else []
            print(f"Testing {store.relative_to(work)} with {library}", flush=True)
            original = inventory(store)
            native = empty / store.name if mode else store
            subprocess.run([probe, native, *options], cwd=native.parent, check=True)
            if mode:
                check_publication(native, original, prefix)
            subprocess.run(["dotnet", managed, fixture, library, *options], cwd=fixture, check=True)
            check_publication(store, original, prefix)


if __name__ == "__main__":
    main()
