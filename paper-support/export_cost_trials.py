"""Reconstruct the public per-trial endpoints and phases from the registered cost run."""
import argparse
import csv
import hashlib
import io
import sys
from pathlib import Path

from paper_evidence import ART, FREEZE, MANIFEST, checked_json, report, require


ENDPOINTS = ('service_return_ns', 'read_completion_ns', 'business_completion_ns', 'retirement_ns')


def extract(root):
    frozen = checked_json(MANIFEST, FREEZE)['files']
    plan_path = 'records/final-service-cost-plan.json'
    plan = checked_json(ART / plan_path, frozen[plan_path])
    fixture_path = plan['fixture']
    fixture = checked_json(ART / fixture_path, frozen[fixture_path])
    raw = checked_json(root / 'evidence-hashes.json', report('profile')['input_inventory_sha256'])
    archived_plan = checked_json(root / 'plan.json', raw['plan.json'])
    inputs = checked_json(root / 'inputs.json', raw['inputs.json'])
    require(archived_plan == plan and inputs['dataset_sha256'] == frozen[fixture_path]
            and inputs['instances'] == {name: fixture['instances'][name] for name in plan['instances']},
            'cost workload differs from the frozen inputs')

    for name in ('verify_final_service_cost.py', 'verify_application_round.py'):
        relative = 'experiments/' + name
        require(hashlib.sha256((ART / relative).read_bytes()).hexdigest() == frozen[relative],
                'cost oracle differs from the freeze: ' + name)
    sys.path.insert(0, str(ART / 'experiments'))
    from verify_final_service_cost import inspect, verify

    # verify checks every archived file, rebuilds enrollment, and reads the consumer's output.
    require(verify(root) == report('cost'), 'cost cohort differs from the registered results')
    schedule = checked_json(root / 'schedule.json', raw['schedule.json'])
    seen = set()
    rows = []
    metrics = set()
    for index, scheduled in enumerate(schedule, 1):
        cell = f'{index:04d}'
        outcome_path = cell + '/outcome.json'
        outcome = checked_json(root / outcome_path, raw[outcome_path])
        status, measured, _ = inspect(root / cell, scheduled, inputs['instances'][scheduled['instance']],
                                      seen, FREEZE)
        require(all(type(value) is int for value in measured.values()), 'nonintegral raw counter at ' + cell)
        metrics.update(measured)
        rows.append(dict(scheduled, cell=cell, status=status, generation=outcome.get('generation'),
                         outcome_sha256=raw[outcome_path], **measured))

    columns = ['cell', 'block', 'instance', 'configuration', 'temperature', 'status', 'generation',
               *ENDPOINTS, 'outcome_sha256', *sorted(metrics.difference(ENDPOINTS))]
    buf = io.StringIO(newline='')
    writer = csv.DictWriter(buf, fieldnames=columns, lineterminator='\n')
    writer.writeheader()
    writer.writerows(rows)
    return buf.getvalue()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('run', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    result = extract(args.run)
    if args.output.exists():
        require(args.output.read_bytes() == result.encode(), 'existing export differs')
    else:
        with args.output.open('x', newline='') as output:
            output.write(result)
