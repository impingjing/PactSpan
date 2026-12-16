"""Locate the paired Full/native return-time change using four disjoint wall-clock intervals."""
import argparse
from collections import defaultdict
import itertools
import json
from math import comb
from pathlib import Path
import random
from statistics import median
import sys
import tarfile

from check_fixed_release import ART, FREEZE, canonical, digest, need, read, sha
sys.path.insert(0, str(ART / 'protocol'))
from check_retirement_trace import cohort_case

SYNC = 'full-native-sync'
ASYNC = 'full-native-async'
INTERVALS = ('start_to_quiescent', 'quiescent_to_wait', 'wait_to_issue', 'issue_to_return')


def median_interval(values):
    """Two-sided, nonparametric order-statistic interval at nominal coverage 0.95."""
    ordered = sorted(values)
    n = len(ordered)
    # Under independent sampling with a common median, at most half the probability
    # lies strictly on either side. For continuous observations both tails are exact.
    total = 2**n
    k = max(k for k in range(1, n//2 + 1) if 40 * sum(comb(n, i) for i in range(k)) <= total)
    tail = sum(comb(n, j) for j in range(k))
    return {'ranks_one_based': [k, n + 1 - k], 'lower_ns': ordered[k-1], 'upper_ns': ordered[n-k],
            'coverage_numerator': total - 2*tail, 'coverage_denominator': total}


def inspect(path, scheduled, inventory):
    for name in ('enrolled.json', 'outcome.json', 'api.json', 'lifecycle.json', 'retirement.json',
                 'terminal-summary.json', 'audit.tar.gz', 'consumer.tar', 'native.json'):
        need(digest(path / name) == inventory[path.name + '/' + name], 'cost evidence changed: ' + str(path / name))
    enrolled, outcome = (read(path / name) for name in ('enrolled.json', 'outcome.json'))
    need(enrolled == {**scheduled, 'freeze_sha256': FREEZE} and outcome['status'] == 'completed'
         and all(outcome[k] == v for k,v in scheduled.items()), 'incomplete or mismatched cost enrollment')
    proof = cohort_case(path)
    summary = read(path / 'terminal-summary.json')['body']
    need(digest(path/'audit.tar.gz') == summary['audit']['sha256'], 'issuer audit differs from the archived summary')
    with tarfile.open(path / 'audit.tar.gz', 'r:gz') as tar:
        def member(name):
            raw = tar.extractfile('task/' + name).read()
            need(sha(raw) == summary['audit']['members']['task/' + name], 'audit member digest differs')
            return json.loads(raw)
        wait = member('public/wait-observation.json')
        approval = member('approval.json')
        contract = member('public/task-contract.json')['contract']
        command = member('public/command.json')
    native = read(path / 'native.json')
    config = scheduled['configuration']
    mode = 'sync' if config == SYNC else 'async'
    term = summary['permit']['body']['terminal']
    need(approval['engine'] == 'native' and approval['stage'] == 'main' and approval['execution_timeout_ms'] == 60000
         and approval['grant_lifetime_seconds'] == 180 and contract['stages']['main']['retirement_before_issue'] == 'fenced-handoff'
         and command[command.index('--retirement') + 1] == mode and wait['returncode'] == 0 and wait['pid'] == summary['inventory']['pid']
         and term['custody']['holder'] == ('launcher' if mode == 'sync' else 'reclaimer')
         and proof['generation'] == outcome['generation'] == term['contract']['generation'],
         'worker, retirement strategy, wait witness or authorization differs')
    clocks = [outcome['begin_ns'], next(r['time_ns'] for r in read(path/'lifecycle.json') if r['phase']=='RELEASE_ELIGIBLE'),
              wait['returned_ns'], term['issued_ns'], outcome['end_ns']]
    durations = {k: b-a for k,a,b in zip(INTERVALS, clocks[:-1], clocks[1:], strict=True)}
    elapsed = clocks[-1] - clocks[0]
    need(min(durations.values()) >= 0 and elapsed == outcome['metrics']['service_return_ns'] == sum(durations.values())
         and (clocks[1] <= proof['retired_ns'] <= clocks[2] if mode == 'sync' else clocks[-1] < proof['retired_ns']),
         'return intervals or exact retirement ordering differ')
    controls = {k: approval[k] for k in ('application','policy','input_sha256','runtime_identity','uid','recipient','engine','outputs',
                                         'execution_timeout_ms','grant_lifetime_seconds','allowed_actions')}
    controls['native_tools'] = [(Path(call['argv'][0]).name, call['returncode']) for call in native]
    controls['signed_retirement'] = contract['stages']['main']['retirement_before_issue']
    return {'cell': path.name, 'generation': outcome['generation'], 'times_ns': clocks, 'retired_ns': proof['retired_ns'],
            'intervals_ns': durations, 'return_ns': elapsed, 'controls_sha256': sha(canonical(controls))}


def analyze(root, official_path):
    version = ART/'records/final-custody-20261122/freeze.json'
    need(digest(version) == FREEZE and read(root/'version.json') == {'freeze_sha256': FREEZE, 'pilot': None},
         'not the complete frozen cost campaign')
    frozen = read(version)['files']
    for name in ('records/final-service-cost-plan.json', 'protocol/check_retirement_trace.py', 'experiments/final_service_cost.py'):
        need(digest(ART / name) == frozen[name], 'cost source changed')
    plan = read(ART/'records/final-service-cost-plan.json')
    need(read(root/'plan.json') == plan and plan['blocks'] == 30, 'registration differs')
    schedule = read(root/'schedule.json')
    rng = random.Random(plan['schedule_seed'])
    cards = list(itertools.product(plan['instances'], plan['configurations'], plan['temperatures']))
    expected = []
    for block in range(1, plan['blocks'] + 1):
        deck = cards.copy()
        rng.shuffle(deck)
        expected.extend(dict(block=block, instance=app, configuration=arm, temperature=temp) for app,arm,temp in deck)
    official = read(official_path)
    need(schedule == expected and len(schedule) == official['trials'] == 840 and official['freeze_sha256'] == FREEZE,
         'permuted block enrollment differs')
    inventory = read(root/'evidence-hashes.json')
    pairs = defaultdict(dict)
    generations = set()
    for i, case in enumerate(schedule, 1):
        arm = case['configuration']
        if arm not in (SYNC, ASYNC):
            continue
        row = inspect(root / f'{i:04d}', case, inventory)
        key = case['instance'], case['temperature'], case['block']
        need(arm not in pairs[key] and row['generation'] not in generations, 'duplicate case')
        pairs[key][arm] = row
        generations.add(row['generation'])
    rows, groups = [], defaultdict(list)
    for (instance, temp, block), arms in sorted(pairs.items()):
        s, a = arms[SYNC], arms[ASYNC]
        need(s['controls_sha256'] == a['controls_sha256'], 'workload or executor differs inside the matched pair')
        delta = {k: s['intervals_ns'][k] - a['intervals_ns'][k] for k in INTERVALS}
        total = s['return_ns'] - a['return_ns']
        need(sum(delta.values()) == total, 'interval differences do not add to the service difference')
        row = {'instance': instance, 'temperature': temp, 'block': block, 'sync': s, 'async': a,
               'sync_first': s['cell'] < a['cell'], 'delta_ns': delta, 'saving_ns': total}
        rows.append(row)
        groups[(instance, temp)].append(row)
    cells = {}
    for (instance, temp), obs in sorted(groups.items()):
        need([r['block'] for r in obs] == list(range(1,plan['blocks']+1)), 'incomplete matched block set')
        vals = [r['saving_ns'] for r in obs]
        subtotal = {k: sum(r['delta_ns'][k] for r in obs) for k in INTERVALS}
        n = len(obs)
        median_saving = median(vals)
        key = '/'.join((instance, temp, SYNC + ' minus ' + ASYNC))
        need(sum(subtotal.values()) == sum(vals) and median_saving == official['paired_service_return_differences_ns'][key]['median'],
             'registered paired return estimate differs')
        order = {}
        for first in (True, False):
            subset = [r['saving_ns'] for r in obs if r['sync_first'] == first]
            need(subset, 'one realized scheduling order missing')
            order['sync_first' if first else 'async_first'] = {'n': len(subset), 'median_ns': median(subset)}
        cells[instance+'/'+temp] = {'pairs': n, 'async_earlier': sum(v > 0 for v in vals), 'median_saving_ns': median_saving,
            'median_interval': median_interval(vals), 'by_realized_order': order, 'sum_saving_ns': sum(vals),
            'sum_interval_differences_ns': subtotal, 'other_intervals_sum_ns': sum(vals) - subtotal['quiescent_to_wait']}
    need(len(rows) == 120 and len(cells) == 4, 'missing application or preparation state')
    return {'status': 'verified', 'freeze_sha256': FREEZE, 'verifier_sha256': digest(Path(__file__)),
            'inventory_sha256': digest(root/'evidence-hashes.json'), 'source_summary_sha256': digest(official_path),
            'clock_order': ['service_call', 'release_eligible', 'successful_launcher_wait', 'permit_issue', 'service_return'],
            'scope': 'Retrospective decomposition of the preregistered paired Full/native contrast. Exact accounting is per call and '
                     'pair. The marginal order-statistic interval for each cell assumes independent block differences with a '
                     'common population median. No cross-machine or concurrent-load inference.', 'cells': cells, 'rows': rows}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('cost', type=Path)
    parser.add_argument('summary', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    result = analyze(args.cost.resolve(), args.summary.resolve())
    with args.output.open('x') as stream:
        json.dump(result, stream, sort_keys=True, indent=2)
        stream.write('\n')
    print(len(result['rows']), 'paired return paths verified')
