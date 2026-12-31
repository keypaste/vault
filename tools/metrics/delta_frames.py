"""Check encrypted frames and external VCDIFF decoding against actual synthetic Rust bodies."""

from pathlib import Path
import runpy
from struct import pack
import subprocess
import tempfile


delta = runpy.run_path(str(Path(__file__).with_name("deltas.py")))
require = delta["require"]


def external(tool, history, bodies):
    patches = [i for i, p in enumerate(history.packets) if p[:1] == delta["DELTA"]]
    if not patches:
        return 0
    # Keep the external check short even for a long history.
    samples = sorted({patches[0], patches[len(patches) // 2], patches[-1]})
    with tempfile.TemporaryDirectory(prefix="vault-delta-") as tmp:
        source = Path(tmp) / "prior"
        for i in samples:
            source.write_bytes(bodies[i-1])
            command = [tool.resolve(strict=True), "-d", "-D", "-R", "-c", "-s", source]
            result = subprocess.run(command, input=history.packets[i][17:], capture_output=True,
                                    timeout=5, check=True, env=dict(HOME=tmp, PATH="/usr/bin:/bin"))
            require(result.stdout == bodies[i], "xdelta3 decoded different bytes")
    return len(samples)


def recover(values):
    """Rebuild the bounded chain from ordered, authenticated field values alone."""
    delta["check_layout"](len(values), 16)
    opened = delta["History"]([], [], 16)
    ids = set()
    total = 0
    for value in values:
        require(21 < len(value) <= 20 + delta["MAX_FRAME"], "invalid signed frame")
        version, size, packet = value[:16], int.from_bytes(value[16:20], "big"), value[20:]
        require(any(version) and version not in ids, "invalid version in signed frame")
        ids.add(version)
        total += size
        require(1 <= size <= delta["MAX_BODY"] and total <= 64 * 1024**2, "bad expanded length")
        base = opened.manifest[-1] if opened.manifest and packet[:1] == delta["DELTA"] else None
        stamp = delta["address"](version, size, packet, base)
        opened.manifest.append(delta["Ticket"](version, size, stamp))
        opened.packets.append(packet)
    return opened


def experiment(historical, xdelta3, rounds, round_trip):
    versions, bodies = zip(*historical)
    study = delta["measure"](bodies, rounds=rounds, versions=versions)
    history = delta["encode_history"](bodies, versions=versions)
    # Give the control and candidate the same signed identity and expanded length inside the field.
    headers = [t.version + pack(">I", t.size) for t in history.manifest]
    full = [h + body for h, body in zip(headers, bodies)]
    full_size, originals = round_trip(full)
    require(originals == full, "signed control changed")
    delta_size, restored = round_trip([h + p for h, p in zip(headers, history.packets)])
    opened = recover(restored)
    require(tuple(delta["restore_all"](opened)) == bodies, "signed prior body changed")
    require(opened.manifest == history.manifest, "changed signed history")
    checked = external(xdelta3, opened, bodies) if xdelta3 else None
    return dict(study, rounds=rounds, independently_decoded=checked,
                signed_control_bytes=full_size, signed_candidate_bytes=delta_size,
                signed_saved_bytes=full_size - delta_size)
