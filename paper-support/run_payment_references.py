"""Post two independently authorized remittance batches through the existing ordinary workers."""
import argparse
import csv
import io
import os
from pathlib import Path
import shutil
import sys
import time

ART = Path(__file__).resolve().parents[1] / 'artifacts'
sys.path.insert(0, str(ART / 'experiments'))
import final_service_cost as cost

FREEZE = '1e9a78dd3772c1b0fdfb3f4cff420a7a954e73a1f2d7d3ac8dc8e5e3136fb137'
ARMS = ('host-native', 'admission-native', 'full-native-async', 'full-mcp-async',
        'compact-native-async', 'compact-mcp-async')


def batches(base):
    rows = list(csv.reader(io.StringIO(base['inputs']['payments.csv'])))
    first, second = rows[1:3]
    if first[-1] != second[-1] or first[1:3] == second[1:3] or first[0] == second[0]:
        raise ValueError('expected two distinct remittance references of equal value')
    first[0], second[0] = second[0], first[0]
    output = io.StringIO()
    csv.writer(output, lineterminator='\n').writerows(rows)
    return {'book-a': base, 'book-b': {**base, 'inputs': {**base['inputs'], 'payments.csv': output.getvalue()}}}


def run(output):
    if cost.verify_version() != FREEZE:
        raise ValueError('unexpected production freeze')
    ref = cost.read(cost.PLAN)
    source = ART / ref['fixture']
    books = batches(cost.read(source)['instances']['reconciliation-h00'])
    schedule = []
    for batch, arms in [('book-a', ARMS), ('book-b', reversed(ARMS))]:
        schedule.extend(dict(instance=batch, configuration=arm, temperature='warm', block=1) for arm in arms)
    output.mkdir(mode=0o700)
    cost.persist(output/'plan.json', dict(schedule=schedule, instances=books, fixture_sha256=cost.digest(source),
        worker='original fixed choices', execution_ms=60000, grant_seconds=180, renewed=False,
        question='Can distinct approved remittance references yield identical balances for every invoice?',
        comparison='Compare genuine archives and their actual consumer databases after both books post.'))
    driver_sha = cost.digest(Path(__file__))
    cost.persist(output/'registration.json', dict(driver_sha256=driver_sha, freeze_sha256=FREEZE,
        plan_sha256=cost.digest(output/'plan.json'), monotonic_ns=time.monotonic_ns(), unix_ns=time.time_ns()))
    bundle = ART / ref['bundle']
    lock = cost.acquire()
    try:
        with cost.workspace(prefix='pactspan-payment-references-') as work:
            cache = cost.RuntimeCache(work/'runtime')
            tools = cost.tool_paths(books['book-a'])
            cache.acquire(bundle, tools)
            services = {}
            for i, item in enumerate(schedule, 1):
                arm, book = item['configuration'], item['instance']
                folder = output/f'{i:04}'
                folder.mkdir()
                cost.persist(folder/'enrolled.json', {**item, 'freeze_sha256': FREEZE})
                client = work/f'client-{i}'
                client.mkdir(mode=0o755)
                os.chown(client, cost.RECIPIENT_UID, cost.RECIPIENT_UID)
                try:
                    if arm in cost.DIRECT:
                        package = cost.allowed_package(bundle, tools, books[book])
                        observed = cost.unmanaged(item, cache, bundle, books[book], tools, package, client, folder)
                    else:
                        if arm not in services:
                            kind = cost.StaticBrokerService if arm.startswith('compact') else cost.ExecutionService
                            services[arm] = kind(work/arm, bundle, retirement='async')
                        observed = cost.managed(item, services[arm], books[book], client, cache, folder)
                    shutil.copyfile(client/'consumer.tar', folder/'consumer.tar')
                    shutil.copyfile(client/'business/business.sqlite', folder/'business.sqlite')
                    cost.persist(folder/'outcome.json', {**item, **observed, 'status': 'completed'})
                except Exception as exc:
                    cost.persist(folder/'outcome.json', {**item, 'status': 'failed', 'reason': repr(exc)})
                    raise
                print(i, book, arm, observed['business']['result']['status'], flush=True)
    finally:
        os.close(lock)
    if cost.verify_version() != FREEZE or cost.digest(Path(__file__)) != driver_sha:
        raise ValueError('implementation or enrollment changed')
    inventory = {str(p.relative_to(output)):cost.digest(p) for p in sorted(output.rglob('*')) if p.is_file()}
    cost.persist(output/'evidence-hashes.json', inventory)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('output', type=Path)
    run(parser.parse_args().output.resolve())
