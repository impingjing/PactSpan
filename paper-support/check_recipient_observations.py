"""Read the frozen structural workspaces, authenticated endpoint receipts and recipient files."""
import argparse
import hashlib
import json
from pathlib import Path
import sys


ART = Path(__file__).resolve().parents[1] / "artifacts"
INDEX = "records/final-custody-research-claims-20261122.json"
INDEX_SHA = "01dff137332d80f3f2e1038fe6c76fb4e6ad1c2c08ca32cf3114b6f77a30cda1"
STRUCTURAL = ART / "results/final-custody-20261122-structural"
EFFECTS = ART / "results/final-custody-20261122-effects"
DELIVERY = ART / "results/final-custody-20261122-delivery"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def read(path):
    return json.loads(path.read_bytes())


def require(test, message):
    if not test:
        raise ValueError(message)


def check_file(path, expected):
    require(digest(path.read_bytes()) == expected, f"source digest differs: {path}")


def recipient_bytes(stage, generation, obj):
    for name in ("before-gc.tar", "after-gc.tar"):
        require((stage / "client" / name).read_bytes() == obj, "recipient contents differ from stored object")
    receipt = read(stage / "evidence/received/authenticated-receipt.json")
    require(receipt["authenticated"] and receipt["generation"] == generation
            and receipt["bytes"] == len(obj) and receipt["sha256"] == digest(obj),
            "authenticated receipt differs from recipient bytes")


def health_witness(gate, response, obj, health, control):
    matched = [r for r in health if r["nonce"] == response["nonce"]]
    require(len(matched) == 1, "no unique health observation for this request")
    r = matched[0]
    spec = gate["operation"]
    credential = read(control / "credentials" / (spec["credential"]["reference"] + ".json"))
    cfg = obj["configuration"]
    raw_cfg = json.dumps(cfg, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode() + b"\n"
    require(r["generation"] == gate["binding"]["generation"]
            and r["authenticated"] and r["credential_sha256"] == digest(credential["token"].encode())
            and r["listener_inode"] == spec["target"]["listener_inode"] == gate["target_listener_inode"]
            and r["actual_tls"] and r["actual_parser"]["returncode"] == 0
            and r["status"] == "ok" and r["response"] == response
            and r["nginx_configuration_sha256"] == digest(obj["nginx_configuration"].encode())
            and r["configuration_sha256"] == digest(raw_cfg), "bound service receipt differs")
    require(json.loads(bytes.fromhex(r["actual_health_hex"])) == r["actual_health"] ==
            {"service": cfg["service"], "environment": cfg["environment"], "nonce": r["nonce"],
             "configuration_sha256": r["configuration_sha256"]}, "actual service health differs")
    return r["operation"]


def structural_rows(projection, business):
    subjects = {(r["case"], r["stage"]): r["fact"] for r in business["rows"]}
    require({(r["case"], r["stage"]) for r in projection["rows"]} == set(subjects),
            "structural and projection cohorts differ")
    rows = []
    for row in projection["rows"]:
        workflow = STRUCTURAL / row["case"]
        stage = workflow / row["stage"]
        ev = stage / "evidence"
        phase = ev / "public"
        fact = subjects[row["case"], row["stage"]]
        gen = row["binding"]["generation"]
        obj = (ev / "received/object.bin").read_bytes()
        require(fact["generation"] == gen and fact["object_sha256"] == digest(obj), "consumer generation differs")
        recipient_bytes(stage, gen, obj)
        files = [f for f in (phase / "workspace").rglob("*") if f.is_file()]
        require(files, "workspace snapshot missing")
        health = []
        if row["application"] == "configuration":
            key = (ev / "service-test/server.key").read_bytes()
            require(b"PRIVATE KEY" in key and all(key not in f.read_bytes() for f in files),
                    "complete service key is present in workspace snapshot or reference key is missing")
            health = read(ev / "health-receipts.json")
        operations = []
        actions = []
        for path in sorted((phase / "effects").glob("*.accepted.json")):
            gate = read(path)
            kind = gate["operation"]["kind"]
            operations.append(kind)
            if kind == "service.apply":
                saved = read(path.with_name(path.name.replace(".accepted.", ".object.")))
                reply = read(path.with_name(path.name.replace(".accepted.", ".done.")))
                actions.append(health_witness(gate, json.loads(bytes.fromhex(reply["response_hex"])),
                                              json.loads(bytes.fromhex(saved["request_hex"])), health, workflow/"control"))
        require(operations.count("artifact.stage") == 1 and len(actions) == len(health),
                "unexpected number of receipt or object observations")
        require(row["native_authentication_secrets"] == 0, "an operation credential was found in a workspace")
        rows.append({"case": row["case"], "stage": row["stage"], "generation": gen, "policy": row["protection"],
                     "entry": row["entry"], "application": row["application"], "workspace_files": len(files),
                     "service_key_checked": bool(health), "accepted_operations": sorted(operations),
                     "health_actions": sorted(actions), "object_bytes": len(obj), "object_sha256": digest(obj)})
    return rows


def cancellations(inventory):
    rows = []
    for folder in sorted(EFFECTS.glob("*-cancel_after_accept-full-*")):
        def checked(relative):
            p = folder / relative
            check_file(p, inventory[str(p.relative_to(EFFECTS))])
            return p

        outcome = read(checked("outcome.json"))
        cancel = read(checked("cancel.json"))
        gate = cancel["gate"]
        paths = [p for p in (folder / "evidence/public/effects").glob("*.accepted.json")
                 if read(checked(p.relative_to(folder))) == gate]
        require(len(paths) == 1 and gate["operation"]["kind"] == "artifact.stage", "cancel gate differs")
        receipt = read(checked("evidence/received/authenticated-receipt.json"))
        obj = checked("evidence/received/object.bin").read_bytes()
        spec = gate["operation"]
        credential = read(checked("control/credentials/" + spec["credential"]["reference"] + ".json"))
        require(receipt["authenticated"] and receipt["listener_inode"] == gate["target_listener_inode"] ==
                spec["target"]["listener_inode"] and receipt["generation"] == gate["binding"]["generation"]
                and receipt["credential_sha256"] == digest(credential["token"].encode())
                and receipt["sha256"] == gate["request_sha256"] == digest(obj)
                and len(obj) == receipt["bytes"] > 0, "stored request binding differs")
        observations = {}
        for moment in ("before", "after"):
            actual = checked(f"client/{moment}.tar").read_bytes()
            client = outcome[moment + "_gc"]
            r = client["receipt"]
            require(client["returncode"] == 0 and r["metadata"] == {"bytes": 0, "status": "ABORTED"}
                    and r["download_bytes"] == len(actual) == 0 and r["download_sha256"] == digest(actual),
                    "aborted reader outcome differs")
            observations[moment + "_gc"] = {"decision": r["metadata"]["status"], "read_bytes": len(actual)}
        rows.append({"case": folder.name, "generation": receipt["generation"], "entry": outcome["case"]["entry"],
                     "accepted_ns": gate["accepted_ns"], "cancel_finished_ns": cancel["finished_ns"],
                     "durable_ns": receipt["durable_ns"], "accepted_before_cancel_before_durable":
                     gate["accepted_ns"] < cancel["finished_ns"] < receipt["durable_ns"],
                     "staged_bytes": len(obj), "staged_sha256": digest(obj), **observations})
    require({r["entry"] for r in rows} == {"native", "mcp"} and len(rows) == 2, "cancellation enrollment differs")
    return rows


def verify():
    check_file(ART / INDEX, INDEX_SHA)
    idx = read(ART / INDEX)
    indexed = {p: h for claim in idx["claims"].values() for p,h in claim["files_sha256"].items()}
    sources = [ART / "records/final-custody-20261122/freeze.json", STRUCTURAL / "evidence-hashes.json",
               DELIVERY / "structural-oracle.json", DELIVERY / "effects-retirement-oracle.json"]
    bound = {str(p.relative_to(ART)): indexed[str(p.relative_to(ART))] for p in sources}
    for p,h in bound.items():
        check_file(ART / p, h)
    freeze = read(sources[0])
    for path in ("tools/analyze_pactspan_effects.py", "experiments/contract_oracle.py",
                 "experiments/verify_effect_round.py", "experiments/verify_application_round.py"):
        check_file(ART / path, freeze["files"][path])
        bound[path] = freeze["files"][path]
    for name,h in read(sources[1]).items():
        check_file(STRUCTURAL / name, h)
    sys.path.insert(0, str(ART / "tools"))
    from analyze_pactspan_effects import structural
    stages = structural_rows(structural(STRUCTURAL), read(sources[2]))
    groups = []
    for policy,entry in sorted({(r["policy"], r["entry"]) for r in stages}):
        rows = [r for r in stages if (r["policy"], r["entry"]) == (policy,entry)]
        groups.append({"policy": policy, "entry": entry, "stages": len(rows),
                       "artifact_receipts": sum(r["accepted_operations"].count("artifact.stage") for r in rows),
                       "service_receipts": sum(len(r["health_actions"]) for r in rows),
                       "service_tls_key_snapshots": sum(r["service_key_checked"] for r in rows)})
    return {"status": "verified", "freeze_sha256": idx["freeze_sha256"], "evidence_index_sha256": INDEX_SHA,
            "inputs_sha256": bound, "verifier_sha256": digest(Path(__file__).read_bytes()),
            "groups": groups, "stages": stages, "cancel_after_accept": cancellations(read(sources[3])["raw_files_sha256"]),
            "scope": ["Complete credential token bytes and the complete PEM of the service TLS key were compared with captured regular workspace files. These snapshots do not cover live memory, transformed values or temporary copies.",
                      "The service and artifact endpoints recorded authenticated operations, original generations and listener identities. These runs used the approved listeners.",
                      "The artifact endpoint stored the request. Consumers independently downloaded immutable results before and after collection. A durable receipt timestamp locates the completed store, not individual packet arrivals."]}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path, help="new public report path")
    args = parser.parse_args()
    result = verify()
    with args.output.open("x") as out:
        json.dump(result, out, indent=2)
        out.write("\n")
    print(f"Verified {len(result['stages'])} structural stages and {len(result['cancel_after_accept'])} cancellations.")
