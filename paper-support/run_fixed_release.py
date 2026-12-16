"""Measure the approved format release after collecting its shared public ledger."""
import argparse
from contextlib import ExitStack
import hashlib
import os
from pathlib import Path
import shutil
import sys
import time
import traceback

ART = Path(__file__).resolve().parents[1] / 'artifacts'
sys.path.insert(0, str(ART / 'experiments'))
import final_service_cost as cost
from services.execution import await_retirement
from structural_round import application_read, client_read

FREEZE = '1e9a78dd3772c1b0fdfb3f4cff420a7a954e73a1f2d7d3ac8dc8e5e3136fb137'
INSTANCE = 'reconciliation-h00'
SCHEDULE = [('full', 'native'), ('static', 'mcp'), ('static', 'native'), ('full', 'mcp')]


def samples():
    records = {}
    for index, name in enumerate(('a', 'b', 'c', 'd')):
        digits = hashlib.sha256(('PactSpan format sample ' + name).encode()).hexdigest()[:32].upper()
        if index in (1, 2):
            digits = digits[:-1] + 'Z'
        records['sample_' + name] = 'FFKEY-' + digits + '\n'
    return records


def observe_client(endpoint, service, result, client, target, name):
    downloaded = client / (name + '.tar')
    reply = client_read(endpoint, service.catalog, result['binding'], result['object_sha256'],
                        downloaded, cost.RECIPIENT_UID)
    cost.persist(target / (name + '.json'), reply)
    if reply['returncode'] or not downloaded.is_file():
        raise ValueError('consumer read failed at ' + str(target / name))
    shutil.copyfile(downloaded, target / downloaded.name)
    return downloaded


def archive_and_collect(service, endpoint, result, client, target, *, public):
    folder = Path(result['folder'])
    phase = folder / 'public'
    await_retirement(phase)
    for name in ('result.json', 'validation-fact.json', 'public/derivation.json', 'public/grant.json',
                 'public/binding.json', 'public/permit.json', 'public/wait-observation.json',
                 'public/state.json', 'public/sealed-state.json', 'public/events.jsonl',
                 'public/authorization-budget.json', 'transport/receiver.bin', 'received/object.bin',
                 'transport/receipt.json', 'transport/chunks.json', 'transport/errors.json'):
        dest = target / name
        dest.parent.mkdir(exist_ok=True)
        shutil.copyfile(folder / name, dest)
    if not public:
        shutil.copyfile(phase / 'broker-gate.json', target / 'public/broker-gate.json')
    shutil.copytree(folder / 'inputs', target / 'inputs')
    seen = observe_client(endpoint, service, result, client, target, 'before')
    business = client / 'business'
    if public:
        obs = application_read(service, {'application': 'reconciliation'}, result, seen, business,
                               target, cost.RECIPIENT_UID)
        cost.persist(target / 'posting-before.json', obs)
        if obs['returncode']:
            raise ValueError('public ledger posting failed')
    gen = result['binding']['generation']
    collected = service.collect(gen, retention_seconds=0)
    shutil.copyfile(service.catalog.archive_path(gen), target / 'archive-summary.json')
    cost.persist(target / 'collection.json', {'collected': collected, 'completed_ns': time.monotonic_ns(),
                                              'task_folder_present': folder.exists()})
    reread = observe_client(endpoint, service, result, client, target, 'after')
    if public:
        obs = application_read(service, {'application': 'reconciliation'}, result, reread, business,
                               target, cost.RECIPIENT_UID)
        cost.persist(target / 'posting-after.json', obs)
        if obs['returncode']:
            raise ValueError('public ledger retry failed')
        shutil.copyfile(business / 'business.sqlite', target / 'business.sqlite')


def workflow(output, working, bundle, instance, plan, protection, entry):
    kind = cost.ExecutionService if protection == 'full' else cost.StaticBrokerService
    service = kind(working / (protection + '-' + entry), bundle, retirement=plan['retirement'])
    client = working / ('client-' + protection + '-' + entry)
    client.mkdir(mode=0o700)
    os.chown(client, cost.RECIPIENT_UID, cost.RECIPIENT_UID)
    opts = {'execution_timeout_ms': plan['execution_ms'], 'grant_lifetime_seconds': plan['approval_seconds']}
    with ExitStack() as stages:
        original = {k: v.encode() for k, v in instance['inputs'].items()}
        public = stages.enter_context(service.prepare('reconciliation', original, instance['policy'],
                                                      engine=entry, uid=cost.WORKER_UID, **opts))
        prepared = {'public': public}
        refs = {'public': {k: {'input': k} for k in original}}
        for i, (name, sample) in enumerate(plan['samples'].items(), 1):
            prepared[name] = stages.enter_context(service.prepare_diagnostic(
                sample.encode(), uid=cost.WORKER_UID + i, **opts))
            refs[name] = {'credential': {'input': name}, 'predecessor': {'stage': 'public', 'member': '$object'}}
        contract = service.approve(prepared, refs, approved=True)
        cost.persist(output / 'contract.json', contract)
        with cost.ConsumerEndpoint(service.catalog) as endpoint:
            previous = None
            for name, stage in prepared.items():
                target = output / name
                target.mkdir()
                stage_client = client / name
                stage_client.mkdir(mode=0o700)
                os.chown(stage_client, cost.RECIPIENT_UID, cost.RECIPIENT_UID)
                deps = {} if previous is None else {'public': previous['binding']['generation']}
                cost.persist(target / 'start.json', {'begin_ns': time.monotonic_ns(), 'dependencies': deps})
                result = service.execute(stage, contract, name, lambda row, *_: cost.fixed_choice(row), dependencies=deps)
                if not result['task_complete']:
                    cost.persist(target / 'failed-result.json', result)
                    raise ValueError('stage did not complete: ' + name)
                archive_and_collect(service, endpoint, result, stage_client, target, public=name == 'public')
                if name == 'public':
                    previous = result
            observe_client(endpoint, service, previous, client / 'public', output / 'public', 'after-branches')
            cost.persist(output / 'consumer-events.json', endpoint.events)


def run(output):
    if cost.verify_version() != FREEZE:
        raise ValueError('unexpected execution version')
    reference = cost.read(cost.PLAN)
    fixture = ART / reference['fixture']
    instance = cost.read(fixture)['instances'][INSTANCE]
    plan = {'instance': INSTANCE, 'fixture_sha256': cost.digest(fixture), 'schedule': SCHEDULE,
            'samples': samples(), 'expected': {'sample_a': 'PASS', 'sample_b': 'FAIL',
                                               'sample_c': 'FAIL', 'sample_d': 'PASS'},
            'budget_scope': 'per generation for execution, original single expiry for the entire contract',
            'execution_ms': 60000, 'approval_seconds': 180, 'retirement': 'async',
            'recipient_uid': cost.RECIPIENT_UID, 'private_entry': 'fixed native diagnostic',
            'endpoints': 'only the broker releases diagnostic.txt to the approved result receiver',
            'observation': 'Compare entire received archives and consumer downloads before and after collection. '
                           'Compare equal and unequal results across distinct synthetic, non-authenticating inputs. '
                           'The public ledger is posted and collected before any diagnostic starts.'}
    output.mkdir()
    cost.persist(output / 'plan.json', plan, mode=0o644)
    driver_hash = cost.digest(Path(__file__))
    cost.persist(output / 'registration.json', {
        'registered_unix_ns': time.time_ns(), 'freeze_sha256': FREEZE, 'driver_sha256': driver_hash,
        'plan_sha256': cost.digest(output / 'plan.json'), 'kernel': os.uname().release}, mode=0o644)
    lock = cost.acquire()
    try:
        with cost.workspace(prefix='pactspan-approved-release-') as working:
            for protection, entry in SCHEDULE:
                target = output / (protection + '-' + entry)
                target.mkdir()
                cost.persist(target / 'enrolled.json', {'protection': protection, 'entry': entry,
                                                      'started_unix_ns': time.time_ns()})
                try:
                    workflow(target, working, ART / reference['bundle'], instance, plan, protection, entry)
                except Exception:
                    cost.persist(target / 'failure.json', {'traceback': traceback.format_exc()})
                    raise
                print(protection, entry, 'completed', flush=True)
    finally:
        os.close(lock)
    if cost.verify_version() != FREEZE or cost.digest(Path(__file__)) != driver_hash:
        raise ValueError('frozen subject or enrollment driver changed')
    inventory = {str(p.relative_to(output)): cost.digest(p) for p in sorted(output.rglob('*')) if p.is_file()}
    cost.persist(output / 'evidence-hashes.json', inventory, mode=0o644)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    run(parser.parse_args().output.resolve())
