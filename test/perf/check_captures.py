"""Check the flow/p4 and p5 captures against their recorded SHA-256 and each other."""
import argparse
import gzip
import hashlib
import json
from pathlib import Path

import differential as diff


def decode(folder, stage, family):
    digest = stage["sha256"]
    data = gzip.decompress((folder / (digest + ".bin.gz")).read_bytes())
    diff.check(hashlib.sha256(data).hexdigest() == digest, "bad digest " + digest)
    updates, markers = [], []
    offset = 0
    while offset < len(data):
        size = int.from_bytes(data[offset + 16:offset + 18], "big")
        end = offset + size
        diff.check(19 <= size and end <= len(data), "invalid frame at " + str(offset))
        kind = data[offset + 18]
        body = data[offset + 19:end]
        if kind == diff.UPDATE:
            updates.append(diff.update(body, False, family, digest))
        else:
            diff.check(kind == 5 and len(body) == 4, "bad refresh")
            markers.append((body[2], len(updates)))
        offset = end
    expected = [(1, 0), (2, len(updates))] if stage["boundaries"] else []
    diff.check(markers == expected, "bad refresh boundary")
    paths = diff.path_events({"updates": updates})
    diff.check(len(paths) == stage["routes"], "wrong route count")
    return hashlib.sha256(json.dumps(sorted(paths.items())).encode()).hexdigest()


def verify(folder):
    decoded, reference = {}, {}
    for line in (folder / "results.jsonl").read_text().splitlines():
        row = json.loads(line)
        family = diff.IPV6 if row["ipv6"] else diff.IPV4
        for stage in row["stages"]:
            digest = stage["sha256"]
            if digest not in decoded:
                decoded[digest] = decode(folder, stage, family)
            baseline = reference.setdefault(family, decoded[digest])
            diff.check(baseline == decoded[digest], f"path difference in {digest}")
    diff.check(len(decoded) == len(list(folder.glob("*.bin.gz"))) > 0, "missing capture")
    print(json.dumps({"suite": folder.name, "captures": len(decoded), "digests": decoded}))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folders", type=Path, nargs="+")
    for directory in parser.parse_args().folders:
        verify(directory)
