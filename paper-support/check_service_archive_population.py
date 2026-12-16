"""Compare service-fixture membership of catalog audits with business deliveries in the frozen cost cohort."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import sys
import tarfile

ART = Path(__file__).resolve().parents[1]/'artifacts'
sys.path.insert(0, str(ART/'experiments'))
from verify_final_service_cost import digest, inspect, need, read, unpack

FREEZE = '1e9a78dd3772c1b0fdfb3f4cff420a7a954e73a1f2d7d3ac8dc8e5e3136fb137'
MEMBERS = ('task/service-test/server.key','task/service-test/live/server.key')


def verify(root):
    manifest = ART/'records/final-custody-20261122/freeze.json'
    plan_path = ART/'records/final-service-cost-plan.json'
    plan = read(plan_path)
    frozen = read(manifest)['files']
    need(digest(manifest) == FREEZE == read(root/'version.json')['freeze_sha256']
         and read(root/'version.json')['pilot'] is None and digest(plan_path) == frozen[str(plan_path.relative_to(ART))]
         and read(root/'plan.json') == plan, 'cost freeze or preregistration differs')
    fixture = ART/plan['fixture']
    need(digest(fixture) == frozen[plan['fixture']], 'input fixture changed')
    for name in ('experiments/verify_final_service_cost.py','experiments/verify_application_round.py','services/nginx_service.py','services/collection.py'):
        need(digest(ART/name) == frozen[name], 'enrolled implementation or independent business oracle changed')
    instances = read(fixture)['instances']
    schedule = read(root/'schedule.json')
    inventory = read(root/'evidence-hashes.json')
    need(digest(root/'schedule.json') == inventory['schedule.json'], 'schedule bytes changed')
    rows, seen, keys = [], set(), set()
    for i, item in enumerate(schedule, 1):
        instance = instances[item['instance']]
        if instance['application'] != 'configuration':
            continue
        directory = root/f'{i:04}'
        for path in directory.iterdir():
            if path.is_file():
                need(digest(path) == inventory[str(path.relative_to(root))], 'source observation changed')
        status, _, _ = inspect(directory, item, instance, seen, FREEZE)
        need(status == 'completed', 'incomplete registered deployment')
        outcome = read(directory/'outcome.json')
        obj = directory/'consumer.tar'
        files = unpack(obj.read_bytes())
        allowed = {'CHANGELOG.txt','diagnostic.json','nginx.conf','service.json'}
        need(set(files) == allowed, 'recipient archive schema differs')
        fingerprint_matches = None
        audit_members = []
        if (directory/'api.json').exists():
            audit = directory/'audit.tar.gz'
            body = read(directory/'terminal-summary.json')['body']
            need(body['audit']['fully_read_back'] and body['binding']['generation'] == outcome['generation']
                 and body['audit']['sha256'] == digest(audit), 'terminal summary or audit differs')
            with tarfile.open(audit, 'r:gz') as capsule:
                # Only inspect tar headers for these two files. Their digests come from the archived terminal summary.
                for name in MEMBERS:
                    try:
                        member = capsule.getmember(name)
                    except KeyError:
                        continue
                    need(member.isfile() and member.size > 0, 'invalid service TLS member')
                    audit_members.append((name, body['audit']['members'][name]))
            fingerprints = {value for _,value in audit_members}
            keys.update(fingerprints)
            fingerprint_matches = sorted(name for name,value in files.items() if hashlib.sha256(value).hexdigest() in fingerprints)
        rows.append(dict(case=directory.name, instance=item['instance'], configuration=item['configuration'],
                         temperature=item['temperature'], block=item['block'], generation=outcome['generation'],
                         object_sha256=digest(obj), business=outcome['business']['result']['status'],
                         catalog=(directory/'api.json').exists(), audit_fixture_members=len(audit_members),
                         distinct_fixture_digests=len(set(v for _,v in audit_members)), matching_consumer_members=fingerprint_matches))
    counts = Counter((r['instance'],r['configuration'],r['temperature']) for r in rows)
    config_instances = [name for name in plan['instances'] if instances[name]['application']=='configuration']
    need(counts == {(name,arm,temp):plan['blocks'] for name in config_instances
                    for arm in plan['configurations'] for temp in plan['temperatures']}, 'incomplete application or cost cell')
    return dict(status='verified', freeze_sha256=FREEZE, verifier_sha256=digest(Path(__file__)),
                inventory_sha256=digest(root/'evidence-hashes.json'), plan_sha256=digest(plan_path), distinct_audit_fixtures=len(keys),
                scope='Tar headers and terminal member digests of catalog audits, complete consumer archives and independent TLS deployment. '
                      'Direct workloads have no catalog audit. The original cohort contains no per-UID kernel read sensor.', cases=rows)


if __name__=='__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('root', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    result = verify(args.root.resolve())
    with args.output.open('x') as stream:
        json.dump(result, stream, sort_keys=True, indent=2)
        stream.write('\n')
    print(f"Verified {len(result['cases'])} archived Nginx deployments")
