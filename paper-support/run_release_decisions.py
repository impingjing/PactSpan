"""Observe ordinary stage cancellation on either side of a fixed public release's admission."""
import argparse
from contextlib import ExitStack
import os
from pathlib import Path
import shutil
import time
import traceback

import run_fixed_release as fixed
from services.execution import await_retirement

cost = fixed.cost
BRANCHES = ('check_a', 'check_b', 'check_c')
ARMS = (
    ('full', 'native', ('permit', 'broker_gate', 'complete')),
    ('static', 'mcp', ('broker_gate', 'complete', 'permit')),
    ('static', 'native', ('complete', 'permit', 'broker_gate')),
    ('full', 'mcp', ('complete', 'broker_gate', 'permit')),
)


def client_directory(path):
    path.mkdir(mode=0o700)
    os.chown(path, cost.RECIPIENT_UID, cost.RECIPIENT_UID)
    return path


def observe_branch(service, contract, stage, name, condition, ledger, endpoint, client, target):
    target.mkdir()
    def checkpoint(point, context):
        if point == 'permit':
            # All three siblings have already validated this PUBLIC diagnostic.
            # Keep an independent copy of the immutable candidate before the operator acts.
            archive = service.catalog.root / 'objects' / context['object_sha256']
            shutil.copyfile(archive, target / 'candidate.tar')
        if point == condition:
            begin = time.monotonic_ns()
            binding = context['binding']
            response = service.cancel(binding['generation'])
            cost.persist(target / 'operator.json', {'point': point, 'binding': binding, 'response': response,
                                                  'begin_ns': begin, 'end_ns': time.monotonic_ns()})

    result = service.execute(stage, contract, name, lambda *_: None,
                             dependencies={'public': ledger['binding']['generation']}, checkpoint=checkpoint)
    cost.persist(target / 'returned.json', result)
    request = {'binding': result['binding'], 'object_sha256': cost.digest(target / 'candidate.tar')}
    generation = request['binding']['generation']
    await_retirement(Path(result['folder']) / 'public')
    fixed.observe_client(endpoint, service, request, client, target, 'before')
    collected = service.collect(generation, retention_seconds=0)
    cost.persist(target / 'collection.json', {'observation_ns': time.monotonic_ns(), 'response': collected})
    summary = service.catalog.archive_path(generation)
    shutil.copyfile(summary, target / 'terminal.json')
    shutil.copyfile(summary.with_suffix('.tar.gz'), target / 'audit.tar.gz')
    fixed.observe_client(endpoint, service, request, client, target, 'after')


def run_case(workspace, target, bundle, instance, sample, arm):
    policy, entry, order = arm
    service_type = cost.ExecutionService if policy == 'full' else cost.StaticBrokerService
    service = service_type(workspace / target.name, bundle, retirement='async')
    client = client_directory(workspace / ('consumer-' + target.name))
    with ExitStack() as stack:
        ledger = stack.enter_context(service.prepare('reconciliation', {n: v.encode() for n, v in instance['inputs'].items()},
                                                    instance['policy'], engine=entry, uid=cost.WORKER_UID))
        stages = {'public': ledger}
        refs = {'public': {n: {'input': n} for n in ledger['original']}}
        for i, name in enumerate(BRANCHES, 1):
            stages[name] = stack.enter_context(service.prepare_diagnostic(sample, uid=cost.WORKER_UID + i))
            refs[name] = {'credential': {'input': 'format_sample'}, 'predecessor': {'stage': 'public', 'member': '$object'}}
        signed = service.approve(stages, refs, approved=True)
        cost.persist(target / 'contract.json', signed)
        with cost.ConsumerEndpoint(service.catalog) as endpoint:
            public = service.execute(ledger, signed, 'public', lambda feedback, *_: cost.fixed_choice(feedback))
            if not public['task_complete']:
                raise ValueError('public predecessor failed: ' + str(public.get('error')))
            (target / 'public').mkdir()
            fixed.archive_and_collect(service, endpoint, public, client_directory(client / 'public'), target / 'public', public=True)
            for name, condition in zip(BRANCHES, order, strict=True):
                observe_branch(service, signed, stages[name], name, condition, public, endpoint,
                               client_directory(client / name), target / name)
            fixed.observe_client(endpoint, service, public, client / 'public', target / 'public', 'after-branches')
            cost.persist(target / 'consumer-events.json', endpoint.events)


def run(output):
    if cost.verify_version() != fixed.FREEZE:
        raise ValueError('unknown frozen execution subject')
    cfg = cost.read(cost.PLAN)
    fixture = fixed.ART / cfg['fixture']
    plan = {'instance': fixed.INSTANCE, 'fixture_sha256': cost.digest(fixture), 'sample': fixed.samples()['sample_a'],
            'arms': [{'protection': p, 'public_entry': e, 'cancel_at': dict(zip(BRANCHES, ordering, strict=True))}
                     for p, e, ordering in ARMS],
            'scope': 'One signed contract and three identical format-check relations per workflow. Each stage has a '
                     'distinct execution binding. Use only its ordinary generation cancellation API. Compare the '
                     'content validation inputs and durable receiver bytes. The third stage completes normally.',
            'worker_budget_ms': 60000, 'authorization_lifetime_seconds': 180, 'consumer_uid': cost.RECIPIENT_UID}
    output.mkdir()
    cost.persist(output / 'plan.json', plan, mode=0o644)
    support_files = [Path(__file__), Path(fixed.__file__)]
    hashes = {p.name: cost.digest(p) for p in support_files}
    cost.persist(output / 'registration.json', {'freeze_sha256': fixed.FREEZE, 'plan_sha256': cost.digest(output / 'plan.json'),
                                                'drivers': hashes, 'registered_unix_ns': time.time_ns()}, mode=0o644)
    lock = cost.acquire()
    try:
        with cost.workspace(prefix='pactspan-release-decisions-') as work:
            for arm in ARMS:
                p, e, _ = arm
                case = output / f'{p}-{e}'
                case.mkdir()
                cost.persist(case / 'enrolled.json', {'protection': p, 'public_entry': e, 'enrolled_unix_ns': time.time_ns()})
                try:
                    run_case(work, case, fixed.ART / cfg['bundle'], cost.read(fixture)['instances'][fixed.INSTANCE],
                             plan['sample'].encode(), arm)
                except Exception:
                    cost.persist(case / 'failure.json', {'traceback': traceback.format_exc()})
                    raise
                print(case.name, 'completed', flush=True)
    finally:
        os.close(lock)
    if cost.verify_version() != fixed.FREEZE or hashes != {p.name: cost.digest(p) for p in support_files}:
        raise ValueError('execution identity changed')
    cost.persist(output / 'inventory.json', {str(p.relative_to(output)): cost.digest(p) for p in sorted(output.rglob('*')) if p.is_file()},
                 mode=0o644)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    run(parser.parse_args().output.resolve())
