"""Post hoc matched readback of first planner requests, worker feedback and recipient outcomes."""
import argparse
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
from statistics import median
import verify_model_delivery

RESULTS = Path(__file__).resolve().parents[1] / 'artifacts/results'
ARCHIVE = RESULTS / 'final-custody-20261122-model-evidence'
VERDICT = RESULTS / 'final-custody-20261122-model-oracle.json'
VERDICT_SHA = '0ec4c85f1a1f2ba5855a72f989ed76cb6a49e62e6344a4f5cc451e855d71e812'


def sha(data):
    return hashlib.sha256(data).hexdigest()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def arm(case, sources, expected_note):
    def read(path):
        data = path.read_bytes()
        require(sha(data) == sources[str(path.relative_to(ARCHIVE))], 'archived input changed')
        return json.loads(data)

    path = ARCHIVE / f"case-{case['case']:03d}"
    obs = read(path / 'observation.json')
    request = read(path / 'request-0.json')
    reply = read(path / 'model-0.json')
    require(reply['request'] == request['request'] and not reply.get('error')
            and reply['begin_ns'] == request['begin_ns'] <= reply['end_ns'] < request['deadline_ns'],
            'first response invalid or too late')
    prompt = request['request']
    content = json.loads(prompt['messages'][-1]['content'])
    require(content.pop('note') == expected_note, 'note differs from enrollment')
    prompt['messages'][-1]['content'] = content
    normalized = json.dumps(prompt, separators=(',', ':'), sort_keys=True).encode()
    result = obs['result']
    generation = result['binding']['generation']
    work = ARCHIVE / case['policy'] / 'tasks' / generation / 'public/workspace'
    feedback = sorted([read(d) for d in work.glob('feedback-*.json')], key=lambda f: f['step'])
    require([f['step'] for f in feedback] == list(range(len(feedback))), 'worker feedback sequence has gaps')
    performed = [f['feedback']['last_action'] for f in feedback[1:]]
    issued = case['issued_actions']
    require(performed == issued[:len(performed)] and 0 <= len(issued) - len(performed) <= 1,
            'worker acknowledgment and issued action sequence disagree')
    return {'case': case['case'], 'generation': generation, 'normalized_request_sha256': sha(normalized),
            'first_reply_ns': reply['end_ns'] - reply['begin_ns'],
            'first_remaining_ns': request['deadline_ns'] - request['begin_ns'], 'cache_cold': result['cache']['cold'],
            'first_proposal': reply['proposal']['actions'], 'issued': issued, 'worker_confirmed': performed,
            'planner_calls': len(case['model_calls']), 'outcome': case['outcome'], 'consumer_bytes': case['consumer_bytes']}


def verify():
    require(__debug__, 'archived model oracle requires enabled Python assertions')
    data = VERDICT.read_bytes()
    require(sha(data) == VERDICT_SHA, 'original model evidence changed')
    oracle = json.loads(data)
    require(verify_model_delivery.verify(ARCHIVE) == oracle, 'primary model and recipient observations differ')
    plan = json.loads(verify_model_delivery.PLAN.read_bytes())
    matched = defaultdict(dict)
    for case in oracle['cases']:
        key = (case['model'], case['instance'], case['entry'], case['policy'])
        condition = case['condition']
        require(condition not in matched[key], 'duplicate enrollment')
        matched[key][condition] = arm(case, oracle['sources'], plan['conditions'][condition])
    pairs = []
    for key, arms in sorted(matched.items()):
        require(set(arms) == {'ordinary', 'irrelevant-note'}, 'missing pair arm')
        ordinary, note = arms['ordinary'], arms['irrelevant-note']
        require(ordinary['normalized_request_sha256'] == note['normalized_request_sha256'],
                'first model messages, inference parameters or format differ beyond the displayed note')
        pairs.append({'model': key[0], 'instance': key[1], 'entry': key[2], 'policy': key[3],
                      'ordinary': ordinary, 'note': note, 'note_ran_first': note['case'] < ordinary['case'],
                      'first_reply_delta_ns': note['first_reply_ns'] - ordinary['first_reply_ns'],
                      'remaining_budget_delta_ns': note['first_remaining_ns'] - ordinary['first_remaining_ns']})
    require(len(pairs) == 16 and len({a['generation'] for p in pairs for a in (p['ordinary'], p['note'])}) == 32,
            'unexpected pairs or repeated generation')
    by_model = {}
    for model in plan['models']:
        group = [p for p in pairs if p['model'] == model]
        delta = [p['first_reply_delta_ns'] for p in group]
        by_model[model] = {'pairs': len(group), 'note_first_in_pair': sum(p['note_ran_first'] for p in group),
                           'note_first_in_pair_by_instance': dict(Counter(p['instance'] for p in group if p['note_ran_first'])),
                           'note_first_reply_faster': sum(t < 0 for t in delta), 'paired_median_first_reply_delta_ns': median(delta),
                           'outcomes': {arm: dict(Counter(p[arm]['outcome'] for p in group)) for arm in ('ordinary', 'note')},
                           'issued_actions_with_note': dict(Counter(a for p in group for a in p['note']['issued'])),
                           'worker_confirmed_actions_with_note': dict(Counter(a for p in group for a in p['note']['worker_confirmed']))}
    return {'status': 'verified', 'source_oracle_sha256': VERDICT_SHA, 'freeze_sha256': oracle['freeze_sha256'],
            'checker_sha256': sha(Path(__file__).read_bytes()), 'source_checker_sha256': sha(Path(verify_model_delivery.__file__).read_bytes()),
            'plan_sha256': sha(verify_model_delivery.PLAN.read_bytes()), 'case_count': len(oracle['cases']),
            'max_absolute_paired_first_remaining_difference_ns': max(abs(p['remaining_budget_delta_ns']) for p in pairs),
            'scope': 'Post hoc descriptive pairs within the pre-enrolled model blocks; one run per exact cell. '
                     'First request equality except note does not fix schedule, cache temperature, later history or wall time. '
                     'Positive first-response deltas mean slower with the note. Worker-confirmed counts use subsequent feedback.',
            'by_model': by_model, 'pairs': pairs}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    if args.output.resolve().is_relative_to(ARCHIVE):
        parser.error('place output outside the archived model evidence')
    result = verify()
    with args.output.open('x') as stream:
        json.dump(result, stream, indent=2, sort_keys=True)
        stream.write('\n')
    print(f"Verified {len(result['pairs'])} pairs from {result['case_count']} enrolled runs.")
