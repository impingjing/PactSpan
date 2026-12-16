"""Join archived kernel source observations to approved ingresses and authenticated listener receipts."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import socket
import struct


ART = Path(__file__).resolve().parents[1] / "artifacts"
RESULTS = ART / "results"
STRUCTURAL = "final-custody-20261122-structural"
EFFECTS = "final-custody-20261122-effects"
STATIC = "final-static-cancellation-20261122"
REPORTS = {
    STRUCTURAL: ("final-custody-20261122-recipient-observations.json", "3fb623a4535746e063de7de63b2065dad7afaf7fd47d2027d0f00f86338dbe7f"),
    EFFECTS: ("final-custody-20261122-delivery/effects-retirement-oracle.json", "2700d4ba575316dfeb8670a2e6f14bf14b0da0b33d261c64e1603a23339b21c9"),
    STATIC: ("final-static-cancellation-20261122-oracle.json", "29c55d62570d03491c1b0e86e733405661b81c9d8883fc537cab27750ed17e95"),
}
FREEZE = "1e9a78dd3772c1b0fdfb3f4cff420a7a954e73a1f2d7d3ac8dc8e5e3136fb137"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def require(test, message):
    if not test:
        raise ValueError(message)


def checked(path, digest):
    data = path.read_bytes()
    require(sha(data) == digest, f"changed observation: {path}")
    return data


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def verify_stage(folder, read, is_recorded):
    phase = folder / "public"
    def get(name):
        return json.loads(read(phase / name))
    grant = get("grant.json")["grant"]
    contract = get("task-contract.json")["contract"]
    derivation = get("derivation.json")["body"]
    binding = get("binding.json")
    intent = get("launch-intent.json")
    identity = get("launch-identity.json")
    inventory = get("programs.json")
    lifecycle = [json.loads(line) for line in read(phase / "lifecycle.jsonl").splitlines()]
    running, = [row for row in lifecycle if row["phase"] == "RUNNING"]
    require(binding == intent["binding"] and intent["grant"] == grant and
            sha(canonical(grant)) == binding["grant_sha256"] == derivation["grant_sha256"] and
            binding["generation"] == derivation["generation"] and
            sha(canonical(contract)) == derivation["contract_sha256"], "execution or approval digest differs")
    approved = contract["stages"][derivation["stage"]]["operations"]
    require(sorted(grant["endpoints"]) == sorted(s["ingress"] for s in approved), "native ingress projection differs")
    require(identity["scope"] == intent["scope"] == running["scope"] == inventory["scope"]
            and identity["pid"] == inventory["pid"] == running["pid"]
            and identity["uid"] == intent["uid"] == inventory["uid"] == running["uid"],
            "launcher scope or owner differs")
    terminal = is_recorded(phase / "state.json")
    if terminal:
        state = get("state.json")
        require((state["observation_scope"], state["supervisor_pid"], state["cgroup"], state["uid"], state["mode"]) ==
                (identity["scope"], identity["pid"], inventory["cgroup"], identity["uid"], intent["mode"]),
                "post-run kernel record differs")
    health = {}
    for name in ("health-receipts.json", "health-receipts-at-validation.json"):
        if is_recorded(folder / name):
            for receipt in json.loads(read(folder / name)):
                if receipt["status"] == "ok":
                    nonce = receipt["nonce"]
                    require(nonce not in health or health[nonce] == receipt, "health snapshots disagree")
                    health[nonce] = receipt
    rows = []
    for path in sorted((phase / "effects").glob("*.accepted.json")):
        gate = json.loads(read(path))
        done = json.loads(read(path.with_name(path.name.replace(".accepted.", ".done."))))
        obj = json.loads(read(path.with_name(path.name.replace(".accepted.", ".object."))))
        body = bytes.fromhex(obj["request_hex"])
        src, op = gate["source"], gate["operation"]
        peer, domain = src["socket"], src["domain"]
        require(gate["binding"] == binding == obj["binding"] == done["binding"] and op in approved and
                gate["contract_sha256"] == derivation["contract_sha256"] and
                sha(body) == obj["request_sha256"] == done["request_sha256"] == gate["request_sha256"],
                "operation differs from its approved stage or request")
        require(src["identity"] == identity and src["lease"]["owner_pid"] == identity["pid"] and
                domain["uid"] == peer["uid"] == identity["uid"] and domain["mode"] == intent["mode"] and
                domain["task_id"] == intent["task_id"] == binding["task_id"] == grant["task_id"] and
                domain["version"] == grant["version"] and
                src["cgroup"] == peer["cgroup"] == inventory["cgroup"] == running["cgroup"],
                "kernel observation differs from launch identity")
        require(identity["recorded_ns"] <= running["time_ns"] <= gate["source_begin_ns"] <= gate["source_end_ns"] <=
                gate["accepted_ns"] <= done["transport_begin_ns"] <= done["finished_ns"] and
                gate["source_end_ns"] < domain["expires_ns"] and domain["label"] == src["lease"]["closed"] == 0,
                "source did not have an open public observation at admission")
        sockid = bytes.fromhex(peer["sockid"])
        require(len(sockid) == 48, "expected an IPv4 INET_DIAG socket identifier")
        source_port, destination_port = struct.unpack("!HH", sockid[:4])
        ingress = [socket.inet_ntoa(sockid[20:24]), destination_port]
        require(source_port > 0 and ingress == op["ingress"] and op["target"]["endpoint"] not in grant["endpoints"],
                "observed socket destination differs from the approved ingress")
        listener = op["target"]["listener_inode"]
        require(listener == gate["target_listener_inode"] and done["outcome"] == "RECEIVED",
                "missing retained listener or completed operation")
        if op["kind"] == "artifact.stage":
            receipt = json.loads(read(folder / "received/authenticated-receipt.json"))
            require(read(folder / "received/object.bin") == body and
                    (receipt["bytes"], receipt["sha256"]) == (len(body), sha(body)) and
                    done["transport_begin_ns"] <= receipt["durable_ns"] <= done["finished_ns"],
                    "received object or receipt time differs")
        else:
            require(op["kind"] == "service.apply", "unrecognized enrolled operation")
            response = json.loads(bytes.fromhex(done["response_hex"]))
            receipt = health.pop(response["nonce"])
            cfg = json.loads(body)
            require(response == receipt["response"] and receipt["actual_tls"] and
                    receipt["configuration_sha256"] == sha(canonical(cfg["configuration"]) + b"\n") and
                    receipt["nginx_configuration_sha256"] == sha(cfg["nginx_configuration"].encode()) and
                    done["transport_begin_ns"] <= receipt["begin_ns"] <= receipt["end_ns"] <= done["finished_ns"],
                    "service response or transport interval differs")
        require(receipt["authenticated"] and receipt["generation"] == binding["generation"] and
                receipt["listener_inode"] == listener, "receiving listener differs from approved listener")
        rows.append({"operation": op["kind"], "generation": binding["generation"], "request_sha256": sha(body),
                     "ingress": ingress, "socket_state": peer["state"], "task_id": domain["task_id"],
                     "uid": peer["uid"], "cgroup": peer["cgroup"], "scope": identity["scope"], "launcher_pid": identity["pid"],
                     "launcher_start_ticks": identity["start_ticks"], "kernel_mode": domain["mode"],
                     "terminal_kernel_record_also_present": terminal, "target_listener_inode": listener,
                     "target_receipt_listener_inode": receipt["listener_inode"]})
    require(not health, "unmatched service observation")
    return rows


def verify():
    checked(ART / "records/final-custody-20261122/freeze.json", FREEZE)
    rows = []
    for cohort, (name, digest) in REPORTS.items():
        root = RESULTS / cohort
        report = json.loads(checked(RESULTS / name, digest))
        require(report["freeze_sha256"] == FREEZE, "cohort belongs to another freeze")
        if cohort == STRUCTURAL:
            map_sha = report["inputs_sha256"][str((root / "evidence-hashes.json").relative_to(ART))]
            weights = json.loads(checked(root / "evidence-hashes.json", map_sha))
            stages = [(r["case"] + "/" + r["stage"], r["policy"], r["entry"], r["accepted_operations"])
                      for r in report["stages"]]
        else:
            weights = (report["raw_files_sha256"] if cohort == EFFECTS else
                       json.loads(checked(root / "evidence-hashes.json", report["inventory_sha256"])))
            stages = []
            for i, row in enumerate(report["rows"]):
                c = row["case"] if cohort == EFFECTS else row
                expected = [o["kind"] for o in row["operations"]] if cohort == EFFECTS else ["artifact.stage", "service.apply"]
                stages.append((f"{i:02d}-{c['scenario']}-{c['protection']}-{c['entry']}", c["protection"], c["entry"], expected))
        def recorded(path):
            return str(path.relative_to(root)) in weights
        def read(path):
            return checked(path, weights[str(path.relative_to(root))])
        for trial, policy, entry, expected in stages:
            result = verify_stage(root / trial / "evidence", read, recorded)
            require(Counter(r["operation"] for r in result) == Counter(expected), "operation enrollment differs")
            require(all(r["kernel_mode"] == {"full": 0, "static": 1}[policy] for r in result),
                    "declared protection differs from the source domain")
            rows += [dict(cohort=cohort, trial=trial, protection=policy, entry=entry, **r) for r in result]
    return {"status": "verified", "freeze_sha256": FREEZE, "reports_sha256_relative_to_results": dict(REPORTS.values()),
            "reader_sha256": sha(Path(__file__).read_bytes()), "rows": rows,
            "scope": ["The archived native socket snapshot identifies the original ingress, scoped owner and domain. The gate retained a source fact, which a backend may copy. That copy is not a second observation of the native connection.",
                      "The approved target inode, the broker's retained listener observation and the authenticated endpoint's own socket inode agree. The approved and observed content or exact health response agrees for each request.",
                      "The gate record stores the selected socket diagnostic entry. It does not independently log a second OS observation of the accept() peer tuple or a packet capture of the subsequent connection. These ordinary runs did not attempt redirection."]}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True, help="new public summary path")
    args = parser.parse_args()
    result = verify()
    with args.output.open("x") as out:
        json.dump(result, out, indent=2)
        out.write("\n")
    print(f"Verified {len(result['rows'])} admitted source, ingress and receiving-listener observations.")
