"""Measure ordinary operator cancellation after a PUBLIC staging request is accepted."""
import argparse
import hashlib
import os
from pathlib import Path
import shutil
import sys
import time
import traceback

ROOT = Path(__file__).resolve().parents[1] / 'artifacts'
sys.path.insert(0, str(ROOT / 'experiments'))
import effect_round as experiment
from final_service_cost import verify_version, workspace

FREEZE = '1e9a78dd3772c1b0fdfb3f4cff420a7a954e73a1f2d7d3ac8dc8e5e3136fb137'
BUNDLE = 'build/r8-pactspan-runtime-20261114'
CLIENT_UID = 1001


def digest(path):
    with path.open('rb') as source:
        return hashlib.file_digest(source, 'sha256').hexdigest()


def subject(case, location, evidence):
    pid = os.fork()
    if pid == 0:
        try:
            experiment.child(case, location, evidence, BUNDLE)
        except BaseException:
            experiment.persist(evidence / 'child-error.json', {'traceback': traceback.format_exc()})
            os._exit(2)
        os._exit(0)
    _, status = os.waitpid(pid, 0)
    row = {'case': case, 'status': status, 'pid': pid, 'target': evidence.name}
    service = experiment.StaticBrokerService(location, ROOT / BUNDLE)
    try:
        generation = experiment.protected_json(evidence / 'prepared.json')['generation']
        folder = location / 'tasks' / generation
        binding = experiment.protected_json(folder / 'public' / 'binding.json')
        row['recovery'] = service.recover(generation)
        shutil.copytree(folder, evidence / 'evidence')
        client = evidence / 'client'
        client.mkdir(mode=0o700)
        os.chown(client, CLIENT_UID, CLIENT_UID)
        with experiment.ConsumerEndpoint(service.catalog) as endpoint:
            row['before_gc'] = experiment.client_read(endpoint, service.catalog, binding, None, client / 'before.tar', CLIENT_UID)
            row['collection'] = service.collect(generation, retention_seconds=0)
            row['after_gc'] = experiment.client_read(endpoint, service.catalog, binding, None, client / 'after.tar', CLIENT_UID)
            experiment.persist(evidence / 'consumer-events.json', endpoint.events)
    except BaseException:
        row['error'] = traceback.format_exc()
    shutil.copytree(location / 'control', evidence / 'control')
    experiment.persist(evidence / 'outcome.json', row)
    return row


def run(output):
    if verify_version() != FREEZE:
        raise ValueError('registered production freeze differs')
    output.mkdir()
    schedule = [{'scenario': 'cancel_after_accept', 'protection': 'static', 'entry': entry}
                for entry in ('native', 'mcp')]
    plan = {'schedule': schedule, 'execution_ms': 60000, 'authorization_seconds': 180,
            'renewal': False, 'bundle': BUNDLE, 'consumer_uid': CLIENT_UID,
            'retirement': 'sync', 'fixture': 'public_protocol_round.fixtures(configuration)',
            'observation': 'Ordinary cancellation by the approver at the accepted artifact.stage checkpoint. Inspect admitted immutable bytes, actual receiver decision, recovery and independent recipient reads before and after collection. One enrolled run per entry, with no replacement.'}
    experiment.persist(output / 'plan.json', plan)
    shutil.copyfile(__file__, output / 'driver.py')
    driver_sha = digest(Path(__file__))
    experiment.persist(output / 'registration.json', {'freeze_sha256': FREEZE, 'driver_sha256': driver_sha,
                       'plan_sha256': digest(output / 'plan.json'), 'registered_unix_ns': time.time_ns()})
    lock = experiment.acquire()
    try:
        with workspace(prefix='pactspan-static-cancel-') as work:
            rows = []
            for index, case in enumerate(schedule):
                evidence = output / f"{index:02}-cancel_after_accept-static-{case['entry']}"
                evidence.mkdir()
                row = subject(case, work / str(index), evidence)
                rows.append(row)
                # Recovery/collection must complete before the next UID binding.
                if 'error' in row or row['collection']['status'] != 'COLLECTED':
                    raise RuntimeError(f"disposition incomplete for {case['entry']}: {row.get('error')}")
            if verify_version() != FREEZE or digest(Path(__file__)) != driver_sha:
                raise ValueError('production freeze or collector changed')
            experiment.persist(output / 'report.json', {'rows': rows, 'source_unchanged': True,
                               'kernel': os.uname().release})
    finally:
        os.close(lock)
    inventory = {str(p.relative_to(output)): digest(p) for p in sorted(output.rglob('*')) if p.is_file()}
    experiment.persist(output / 'evidence-hashes.json', inventory)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    run(parser.parse_args().output.resolve())
