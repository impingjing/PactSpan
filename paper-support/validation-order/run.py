"""Compare the production serial and parallel finalization schedules on one frozen build."""
import argparse
from datetime import datetime, timezone
import itertools
import os
from pathlib import Path
import random
import shutil
import sys
import traceback

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1] / "artifacts"
sys.path.insert(0, str(ROOT / "experiments"))
import final_service_cost as cost

PLAN = HERE / "plan.json"


class ScheduledService(cost.ExecutionService):
    """Change the frozen cost collector's schedule argument at the production API call."""

    def run(self, *args, **kwargs):
        if kwargs["finalization"] != "parallel" or kwargs["reuse_validation"] is not True:
            raise ValueError("reference collector changed")
        kwargs["finalization"] = self.measured_order
        return super().run(*args, **kwargs)


def schedule(plan, pilot):
    generator = random.Random(plan["seed"])
    cards = list(itertools.product(plan["instances"], plan["temperatures"], plan["orders"]))
    enrollment = []
    for block in ([0] if pilot else range(1, plan["blocks"] + 1)):
        deck = cards.copy()
        generator.shuffle(deck)
        for name, temperature, order in deck:
            enrollment.append(dict(block=block, instance=name, temperature=temperature,
                                   finalization=order, configuration=plan["configuration"]))
    return enrollment


def run(output, pilot):
    plan = cost.read(PLAN)
    version = cost.verify_version()
    if version != plan["freeze_sha256"]:
        raise ValueError("registered freeze differs")
    reference = cost.read(ROOT / plan["reference_plan"])
    if plan["instances"] != reference["instances"] or plan["temperatures"] != reference["temperatures"]:
        raise ValueError("reference dataset or temperature changed")
    bundle = ROOT / reference["bundle"]
    fixture = ROOT / reference["fixture"]
    instances = cost.read(fixture)["instances"]
    deck = schedule(plan, pilot)

    output.mkdir()
    shutil.copyfile(PLAN, output / "plan.json")
    shutil.copyfile(__file__, output / "run.py")
    cost.persist(output / "schedule.json", deck)
    registration = dict(freeze_sha256=version, plan_sha256=cost.digest(output / "plan.json"),
                        schedule_sha256=cost.digest(output / "schedule.json"), driver_sha256=cost.digest(output / "run.py"),
                        fixture_sha256=cost.digest(fixture), registered_utc=datetime.now(timezone.utc).isoformat(), pilot=pilot)
    cost.persist(output / "registration.json", registration)
    cost.persist(output / "host.json", cost.host_facts())
    cost.persist(output / "inputs.json", {name: instances[name] for name in plan["instances"]})
    lock = cost.acquire()
    try:
        with cost.workspace(prefix="pactspan-validation-") as working:
            hot = cost.RuntimeCache(working / "warm")
            for name in plan["instances"]:
                hot.acquire(bundle, cost.tool_paths(instances[name]))
            service = ScheduledService(working / "service", bundle, retirement=plan["retirement"])
            for index, item in enumerate(deck, 1):
                target = output / f"{index:04d}"
                target.mkdir()
                cost.persist(target / "enrolled.json", item | {"freeze_sha256": version})
                with cost.workspace(dir=working, prefix="subject-") as work:
                    client_dir = work / "client"
                    client_dir.mkdir(mode=0o755)
                    os.chown(client_dir, cost.RECIPIENT_UID, cost.RECIPIENT_UID)
                    service.measured_order = item["finalization"]
                    cache = hot if item["temperature"] == "warm" else cost.RuntimeCache(work / "cold-runtime")
                    try:
                        row = cost.managed(item, service, instances[item["instance"]], client_dir, cache, target)
                        observed = cost.read(target / "api.json")
                        if (row["cache_cold"] != (item["temperature"] == "cold")
                                or observed["finalization"] != item["finalization"] or not observed["reuse_validation"]):
                            raise ValueError("production schedule, fact reuse or temperature differs")
                        shutil.copyfile(client_dir / "consumer.tar", target / "consumer.tar")
                    except Exception as exc:
                        if (client_dir / "consumer.tar").is_file():
                            shutil.copyfile(client_dir / "consumer.tar", target / "consumer.tar")
                        cost.persist(target / "outcome.json", item | {"status": "failed", "message": str(exc),
                                                                     "traceback": traceback.format_exc()})
                        print(f"{index}/{len(deck)} FAILED {exc!r}", flush=True)
                        cost.settle_failed_sample(service, target)
                        continue
                    cost.persist(target / "outcome.json", item | row | {"status": "completed"})
                    print(f"{index}/{len(deck)} {item['instance']} {item['temperature']} {item['finalization']} "
                          f"{row['metrics']['service_return_ns']/1e6:.1f} ms", flush=True)
        if cost.verify_version() != version or cost.digest(__file__) != registration["driver_sha256"] or cost.digest(PLAN) != registration["plan_sha256"]:
            raise ValueError("registered subject or driver changed")
    finally:
        os.close(lock)
    cost.persist(output / "evidence-hashes.json", {str(p.relative_to(output)): cost.digest(p)
                                                   for p in sorted(output.rglob("*")) if p.is_file()})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--pilot", action="store_true")
    args = parser.parse_args()
    run(args.output.resolve(), args.pilot)
