"""Locate ordinary recipient reads relative to collection in an existing subscription cohort."""
import argparse
import json
from pathlib import Path
from statistics import median

from check_recipient_timeline import digest, need, read, verify as verify_subscriptions


def analyze(root, subscriptions):
    timeline = verify_subscriptions(root)
    need(timeline == read(subscriptions), 'subscription report differs from the raw evidence')
    cases = []
    for row in timeline['rows']:
        case = root / row['case']
        server = read(case/'endpoint-events.json')
        client = [json.loads(line)['receipt'] for line in (case/'customer/reads.jsonl').read_bytes().splitlines()]
        clock = row['clocks']
        start, end = clock['collection_start_ns'], clock['collected_ns']
        baseline = []
        during_collection = []
        for index, (reply, event) in enumerate(zip(client, server, strict=True)):
            started, finished = reply['begin_ns'], reply['end_ns']
            status = reply['metadata']['status']
            if clock['terminal_recorded_ns'] < started and finished < clock['recovery_start_ns']:
                need(status == row['state'], 'pre-recovery terminal observation differs')
                baseline.append(finished - started)
            if start < event['begin_ns'] < end:
                during_collection.append(dict(index=index, client_begin_ns=started, client_end_ns=finished,
                    server_begin_ns=event['begin_ns'], server_end_ns=event['end_ns'],
                    status=status, source=reply['metadata'].get('source'), size=reply['download_bytes']))
        cases.append(dict(case=row['case'], generation=row['generation'], state=row['state'],
                          collection_begin_ns=start, collection_end_ns=end, baseline_reads=len(baseline),
                          baseline_client_median_ns=median(baseline) if baseline else None,
                          during_collection=during_collection))
    return dict(status='verified', freeze_sha256=timeline['freeze_sha256'], subscriptions_sha256=digest(subscriptions),
                verifier_sha256=digest(Path(__file__)), pilot=timeline['pilot'], rows=cases,
                selection='Include every handler starting inside collect(), independent of its finish time and status. '
                          'Baseline includes complete terminal reads after the durable decision and before recover(). '
                          'These end-to-end intervals include scheduling and service work.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('root', type=Path)
    parser.add_argument('subscriptions', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    result = analyze(args.root.resolve(), args.subscriptions)
    with args.output.open('x') as stream:
        json.dump(result, stream, sort_keys=True, indent=2)
        stream.write('\n')
    count = sum(len(row['during_collection']) for row in result['rows'])
    print(f"Located {count} recipient calls beginning at the service during collection in {len(result['rows'])} tasks")
