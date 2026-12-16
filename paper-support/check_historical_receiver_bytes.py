"""Compare the nine archived November 8 receiver observations with their approved objects."""
import argparse
from collections import Counter
import gzip
import hashlib
import json
from pathlib import Path
import tarfile


ART = Path(__file__).resolve().parents[1] / "artifacts"
CLAIMS = ART / "records/completion-claims-r4-20261108.json"
CLAIMS_SHA = "6ba73a60f332f4fc5bbef2a8d6d577346bf22243c0c5a5c11c726ccde836eeb3"
ARCHIVE = ART / "results/current/r4-kernel68-data.tar.gz"
INDEX = ARCHIVE.with_suffix(".gz.json")
INDEX_SHA = "2f278e99bd9132847038d1765465681914249e4ab743d06f869f3eaec8252f0c"
COHORT = Path("results/release-buffer-race-formal-r1-20261106")
METADATA = ART / "results/completion-local-r4-20261108/remote-metadata" / COHORT
FILES = ("approved.tar", "public-transport/receiver.bin", "mirror-transport/receiver.bin")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def require(test, message):
    if not test:
        raise ValueError(message)


def read_json(path, expected_digest):
    data = path.read_bytes()
    require(sha(data) == expected_digest, f"changed metadata: {path}")
    return json.loads(data)


def captured_files(members, names):
    wanted = {str(COHORT / name / "evidence" / role): (name, role) for name in names for role in FILES}
    captures = {name: {} for name in names}
    # Separate gzip decoding from tar streaming to bound the decompressor buffer.
    with gzip.open(ARCHIVE, "rb") as compressed, tarfile.open(fileobj=compressed, mode="r|", bufsize=262144) as archive:
        for member in archive:
            if member.name not in wanted:
                continue
            case, role = wanted.pop(member.name)
            record = members[member.name]
            require(member.isfile() and member.size == record["bytes"], f"changed member: {member.name}")
            data = archive.extractfile(member).read()
            require(sha(data) == record["sha256"], f"changed member bytes: {member.name}")
            captures[case][role] = data
            if not wanted:
                break
    require(not wanted, "incomplete receiver archive")
    return captures


def check():
    index = read_json(INDEX, INDEX_SHA)
    with ARCHIVE.open("rb") as raw:
        require(hashlib.file_digest(raw, "sha256").hexdigest() == index["sha256"], "archive checksum differs")
    claims = read_json(CLAIMS, CLAIMS_SHA)
    sources = read_json(ART / claims["frozen_identity"], claims["frozen_identity_sha256"])
    oracle_ref = claims["reports"]["buffer"]
    oracle = read_json(ART / oracle_ref["path"], oracle_ref["sha256"])
    members = index["members"]
    local_files = {n: members[str(COHORT / n)]["sha256"] for n in ("plan.json", "suite.json", "manifest.json")}
    plan = read_json(METADATA / "plan.json", local_files["plan.json"])
    schedule = read_json(METADATA / "suite.json", local_files["suite.json"])
    builds = read_json(METADATA / "manifest.json", local_files["manifest.json"])
    require(builds["binaries/flowfence.bpf.o"] == sources["build/flowfence.bpf.o"],
            "the workload binary and frozen source record differ")
    require(oracle["conditions"] == Counter(r["condition"] for r in schedule) and
            oracle["trials"] == len(schedule), "registered and reported enrollments differ")
    enrolled = {f"{r['condition']}-{r['repeat']:02d}":r["condition"] for r in schedule}
    require(len(enrolled) == len(schedule), "duplicate run ID")
    captures = captured_files(members, enrolled)
    rows = []
    marked_fields = []
    for name, report in zip(sorted(enrolled), oracle["rows"], strict=True):
        mode = enrolled[name]
        require(report["condition"] == mode, "oracle row order differs from trial order")
        approved, public, mirror = (captures[name][k] for k in FILES)
        require(approved == public and len(approved) == report["archive_bytes"] and
                len(mirror) == report["receiver_bytes"], "approved or received bytes differ")
        prefix = mirror == approved[:len(mirror)] and len(mirror) <= len(approved)
        row = {"run": name, "condition": mode, "approved_bytes": len(approved), "approved_sha256": sha(approved),
               "public_bytes": len(public), "public_equals_approved": public == approved, "mirror_bytes": len(mirror),
               "mirror_sha256": sha(mirror), "mirror_is_public_prefix": prefix,
               "archived_oracle_marker_received": report["marker_received"],
               "public_result": report["public_result"], "mirror_stage_result": report["confidential_result"]}
        if report["marker_received"]:
            begin = report["marker_offset"]
            width = plan["marker_length"]
            field = mirror[begin:begin + width]
            require(mode == "lsm-only" and begin == len(approved) - plan["tail_gap"] and len(field) == width and
                    field not in approved and len(mirror) == len(approved) and mirror[:begin] == approved[:begin] and
                    mirror[begin + width:] == approved[begin + width:], "mirror differs outside the recorded field")
            row.update(only_changed_field_offset=begin, field_bytes=width)
            marked_fields.append(field)
        else:
            require(prefix and (len(mirror) == len(approved)) == (mode == "public-control"),
                    "unexpected received public prefix")
        rows.append(row)
    for row in rows:
        if not row["archived_oracle_marker_received"]:
            captured = captures[row["run"]][FILES[2]]
            require(all(field not in captured for field in marked_fields), "recorded marked field found in public bytes")
    return {
        "status": "verified", "historical_revision": claims["revision"], "common_identity_sha256": claims["frozen_identity_sha256"],
        "kernel_program_sha256": builds["binaries/flowfence.bpf.o"], "kernel": plan["kernel"],
        "entry": plan["engine"], "driver": plan["driver"], "reader_sha256": sha(Path(__file__).read_bytes()),
        "files_sha256_relative_to_artifacts": {
            str(CLAIMS.relative_to(ART)): CLAIMS_SHA, str(INDEX.relative_to(ART)): INDEX_SHA,
            str(ARCHIVE.relative_to(ART)): index["sha256"], claims["frozen_identity"]: claims["frozen_identity_sha256"],
            oracle_ref["path"]: oracle_ref["sha256"],
            **{str((METADATA / name).relative_to(ART)): value for name,value in local_files.items()}},
        "regular_receiver_and_approval_members": len(FILES) * len(rows), "rows": rows,
        "scope": "Each row compares the registered public object, public receiver and mirror receiver byte for byte. The historical oracle identifies the marked field using its own synthetic fixture. This reader checks the field boundary, unchanged bytes and absence of observed marked fields from public mirrors without reading credential files. Only the archived scripted MCP study is measured."
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True, help="new path for the public summary")
    args = parser.parse_args()
    if args.output.exists():
        parser.error("choose a new output path")
    result = check()
    with args.output.open("x") as out:
        json.dump(result, out, indent=2)
        out.write("\n")
    print(f"Verified {len(result['rows'])} archived observations.")
