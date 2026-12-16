"""Trace the same hook's unlink in two concurrently approved ledger stages."""
import argparse
import os
from pathlib import Path
import shutil
import time

from run_retirement_callbacks import ART, SENSOR, SUPPORT, TRACER, VERSION, cost, observe
import structural_round

TEMPLATE = 'records/r8-structural-heldout-20261114/plan-final-r3.json'
CASE = 'ledger-independent-branches-full-native'


def run(root, pilot):
    if cost.verify_version() != VERSION:
        raise ValueError('wrong production freeze')
    source = ART / TEMPLATE
    original = cost.read(source)
    case, = [r for r in original['schedule'] if r['case'] == CASE]
    workflow, = [r for r in original['workflows'] if r['id'] == case['workflow']]
    names = sorted({v['path'] for stage in workflow['stages'] for v in stage['prepare_inputs'].values()})
    jobs = [case | {'case': f'pair-{i:02}'} for i in range(1, (2 if pilot else 30) + 1)]
    root.mkdir()
    for name in names:
        if cost.digest(source.parent / name) != original['files'][name]['sha256']:
            raise ValueError('approved input changed: ' + name)
        target = root / 'raw-inputs' / Path(name).relative_to('inputs')
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source.parent / name, target)
    plan = {'pilot': pilot, 'schedule': jobs, 'workflows': [workflow], 'original_case': CASE,
            'original_plan_sha256': cost.digest(source), 'files': {n: original['files'][n] for n in names},
            'measurement': 'For each equally named, equally tagged LSM program in a signed two-stage wave, '
                           'classify the trampoline unlink intervals as strictly ordered or overlapping. '
                           'Compare Tasks RCU calls enclosed by the earlier and later unlink on their respective threads. '
                           'If order overlaps, retain both traces without assigning an earlier program. '
                           'Compare retirement durations only for waves in which the same stage led at every hook. '
                           'Both stages must have bound before the first unlink. Jobs use the existing structural runner and recipients.'}
    cost.persist(root / 'plan.json', plan)
    scripts = (Path(__file__), SENSOR, SUPPORT / 'run_retirement_callbacks.py')
    for script in scripts:
        shutil.copyfile(script, root / script.name)
    source_hashes = {p.name: cost.digest(p) for p in scripts}
    reg = {'registered_unix_ns': time.time_ns(), 'freeze_sha256': VERSION, 'plan_sha256': cost.digest(root / 'plan.json'),
           'instruments_sha256': source_hashes, 'boot_id': Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
           'kernel_release': os.uname().release, 'kernel_signature': Path('/proc/version_signature').read_text().strip(),
           'kernel_btf_sha256': cost.digest(Path('/sys/kernel/btf/vmlinux')), 'bpftrace_sha256': cost.digest(TRACER)}
    cost.persist(root / 'registration.json', reg)
    bundle = cost.read(cost.PLAN)['bundle']
    lock = cost.acquire()
    rows = []
    try:
        with cost.workspace(prefix='pactspan-sibling-callbacks-', dir='/var/tmp') as work:
            with observe(root / 'observer', root / SENSOR.name) as process:
                for job in jobs:
                    if process.poll() is not None:
                        raise RuntimeError('kernel observer exited early')
                    row = structural_round.workflow_run(job, workflow, source.parent, root, work, bundle, cost.RECIPIENT_UID)
                    rows.append(row)
                    if len(row['stages']) != len(workflow['stages']) or not all(
                            s.get('result', {}).get('task_complete') and s.get('post_gc_application', {}).get('returncode') == 0
                            for s in row['stages'].values()):
                        raise RuntimeError('incomplete business or disposition; saved original enrollment')
    finally:
        os.close(lock)
    if cost.verify_version() != VERSION or any(cost.digest(p) != source_hashes[p.name] for p in scripts):
        raise ValueError('subject or observer changed during the cohort')
    # Each workflow already has a durable outcome. Publish the complete cohort once.
    cost.persist(root / 'suite.json', rows)
    hashes = {str(p.relative_to(root)): cost.digest(p) for p in sorted(root.rglob('*')) if p.is_file()}
    cost.persist(root / 'evidence-hashes.json', hashes)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--pilot', action='store_true')
    args = parser.parse_args()
    run(args.output.resolve(), args.pilot)
