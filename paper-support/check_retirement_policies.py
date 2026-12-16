"""Explore the frozen two-generation model under every ordered retirement-policy pair."""
import argparse
from collections import deque
from concurrent.futures import ProcessPoolExecutor
from dataclasses import asdict
import hashlib
import itertools
import json
from pathlib import Path
import sys


ART = Path(__file__).resolve().parents[1] / "artifacts"
FREEZE = "1e9a78dd3772c1b0fdfb3f4cff420a7a954e73a1f2d7d3ac8dc8e5e3136fb137"
MODULES = ("protocol/interfaces.py", "protocol/fairness.py", "protocol/obligations.py",
           "services/protocol_rules.py", "flowfence/__init__.py", "flowfence/policy.py")


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def source_identity():
    manifest = ART / "records/final-custody-20261122/freeze.json"
    if digest(manifest) != FREEZE:
        raise ValueError("unexpected freeze")
    registered = json.loads(manifest.read_bytes())["files"]
    actual = {module: digest(ART / module) for module in MODULES}
    if any(registered[name] != value for name, value in actual.items()):
        raise ValueError("model, fairness checker or shared predicate differs from the freeze")
    return actual


source_identity()
sys.path.insert(0, str(ART))
from protocol.fairness import check as fair_suffix
from protocol.interfaces import Product, Summary, obligation_edges, obligation_invariant


def trace(parent, state):
    path = []
    while parent[state] is not None:
        state, action = parent[state]
        path.append(action)
    return list(reversed(path))


def independent_safety(before, action, after, strict):
    holders = {i for i,t in enumerate(after.tasks) if t.bound and t.phase != "RETIRED"}
    expected = {after.uid_owner} if after.uid_owner >= 0 else set()
    if holders != expected or len(holders) > 1:
        raise AssertionError("live bound executions differ from the exclusive UID holder")
    i, kind = action
    if kind == "BindFreshIdentity":
        other = before.tasks[1-i]
        if before.uid_owner != -1 or (other.bound and other.phase != "RETIRED"):
            raise AssertionError("UID assigned while a previous execution is still outstanding")
    for n, t in enumerate(after.tasks):
        if t.exact_before_issue != strict[n]:
            raise AssertionError("an execution changed its original retirement policy")
        if t.reference and (after.uid_owner != n or not t.bound):
            raise AssertionError("held external reference lost its corresponding UID fence")
        if strict[n] and (t.permit or t.result == "COMMITTED") and t.phase != "RETIRED":
            raise AssertionError("strict generation permitted or committed before exact retirement")


def explore(initial, strict, *, faults):
    parent = {initial: None}
    queue = deque([initial])
    witnesses = {}
    first_business_completion = None
    count = 0
    while queue:
        state = queue.popleft()
        if first_business_completion is None and all(t.result == "COMMITTED" for t in state.tasks):
            first_business_completion = trace(parent, state)
        for action, after in obligation_edges(state, faults=faults):
            count += 1
            try:
                obligation_invariant(state, action, after)
                independent_safety(state, action, after, strict)
            except AssertionError as error:
                return parent, {"status": "safety_counterexample", "reason": str(error),
                                "trace": trace(parent, state) + [action], "after": asdict(after)}
            i, kind = action
            if kind == "Commit" and state.tasks[i].reference and i not in witnesses:
                witnesses[i] = trace(parent, state) + [action]
            if after not in parent:
                parent[after] = (state, action)
                queue.append(after)
    return parent, {"status": "verified", "states": len(parent), "edges": count,
                    "commit_with_held_reference": [witnesses.get(i) for i in range(2)],
                    "shortest_both_committed": first_business_completion}


def check_fair(parent, goal):
    states = list(parent)
    result = fair_suffix(states, lambda s: obligation_edges(s, faults=False), goal)
    if result["status"] != "verified":
        state = states[result["entry_state"]]
        result.update(prefix=trace(parent, state), recurrent_entry=asdict(state))
    return result


def disposed(state):
    return (state.uid_owner == -1 and all(t.phase == "RETIRED" and t.result in ("COMMITTED", "ABORTED")
            and t.controller == "DONE" and t.publication == "COLLECTED" for t in state.tasks))


def run_cell(strict):
    initial = Product(tuple(Summary(exact_before_issue=flag) for flag in strict))
    all_states, safety = explore(initial, strict, faults=True)
    cell = {"policies": ["strict" if flag else "handoff" for flag in strict], "safety": safety}
    if safety["status"] != "verified":
        return cell | {"status": "failed"}
    for i, witness in enumerate(safety["commit_with_held_reference"]):
        if (witness is not None) == strict[i]:
            return cell | {"status": "failed", "reason": f"held-reference reachability differs for generation {i}"}
    cell["after_finite_faults"] = check_fair(all_states, disposed)
    del all_states
    healthy, report = explore(initial, strict, faults=False)
    cell["ordinary"] = report
    if report["status"] != "verified":
        return cell | {"status": "failed"}
    cell["ordinary_both_commit"] = check_fair(healthy, lambda s: all(t.result == "COMMITTED" for t in s.tasks))
    ok = (report["shortest_both_committed"] is not None and
          all(cell[k]["status"] == "verified" for k in ("after_finite_faults", "ordinary_both_commit")))
    return cell | {"status": "verified" if ok else "failed"}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path, help="new model report path")
    args = parser.parse_args()
    if not __debug__ or args.output.exists():
        parser.error("assertions must be enabled and output must be a new path")
    pairs = list(itertools.product((True, False), repeat=2))
    with ProcessPoolExecutor(max_workers=2) as pool:
        cells = list(pool.map(run_cell, pairs))
    ok = all(c["status"] == "verified" for c in cells)
    result = {
        "status": "verified" if ok else "failed", "freeze_sha256": FREEZE,
        "frozen_sources_sha256_relative_to_artifacts": source_identity(), "reader_sha256": digest(Path(__file__)),
        "cells": cells, "witnesses": "Breadth-first search from each ordered initial pair. A null held-reference witness follows exhaustive enumeration of that graph. Generation indices designate distinct bindings, not a forced order of first admission.",
        "fairness": "Each reachable state after arbitrary finite modeled faults starts a fault-free suffix. Weak fairness applies to each continuously enabled generation/action pair. The disposal goal requires both execution phases RETIRED (exact disposal for a bound identity, or disposal before binding), both terminal receiver decisions, both controller returns and collections together.",
        "assumptions": ["External references eventually release; storage and the scheduler eventually service their obligations. The same boot and network namespace survive.",
                        "The ordinary subgraph retains valid authority and excludes new faults, cancellations and adverse inputs. Both tasks can carry out the modeled valid work.",
                        "These are bounded ordinary PUBLIC-stage interface proofs. Matching waits, custody, approved policy bits and settled effects are interface facts supplied by the production refinement."]}
    with args.output.open("x") as out:
        json.dump(result, out, indent=2)
        out.write("\n")
    for c in cells:
        print("/".join(c["policies"]), c["status"], c["safety"].get("states"), c["safety"].get("edges"))
    raise SystemExit(0 if ok else 1)
