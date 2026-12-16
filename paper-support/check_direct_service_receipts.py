"""Rejoin the direct cost controls' original native replies, live endpoints and consumer deployments."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import sys
from urllib.parse import urlsplit
from check_service_archive_population import verify as verify_deployments

ART = Path(__file__).resolve().parents[1]/'artifacts'
sys.path.insert(0, str(ART/'experiments'))
from verify_final_service_cost import digest, need, read, unpack

FREEZE = '1e9a78dd3772c1b0fdfb3f4cff420a7a954e73a1f2d7d3ac8dc8e5e3136fb137'


def verify(root, population):
    cohort = read(population)
    need(cohort == verify_deployments(root), 'provided deployment population differs from the raw cost cohort')
    need(cohort['freeze_sha256'] == digest(ART/'records/final-custody-20261122/freeze.json') == FREEZE
         and cohort['inventory_sha256'] == digest(root/'evidence-hashes.json'), 'unbound direct evidence')
    inventory = read(root/'evidence-hashes.json')
    rows, challenges = [], set()
    for case in cohort['cases']:
        if case['catalog']:
            continue
        folder = root/case['case']
        for name in ('outcome.json', 'direct.json', 'consumer.tar'):
            need(digest(folder/name) == inventory[case['case']+'/'+name], 'source observation changed')
        raw, final = (read(folder/name) for name in ('direct.json','outcome.json'))
        files = unpack((folder/'consumer.tar').read_bytes())
        health, = raw['health']
        call, = [c for c in raw['native_calls'] if Path(c['argv'][0]).name == 'curl']
        url, = [urlsplit(v) for v in call['argv'] if v.startswith('http://')]
        need(url.hostname == '127.0.0.1' and url.port and url.path == '/apply' and not url.query
             and call['returncode'] == 0 and call['begin_ns'] <= health['begin_ns'] <= health['end_ns'] <= call['end_ns'],
             'native request and service receipt differ')
        probe = json.loads(call['stdout'])
        recorded = json.loads(files['diagnostic.json'])['probe']
        need(probe == recorded == health['response'] and probe['ok'] and probe['service_pid'] == health['service_pid']
             and probe['nonce'] == health['nonce'] == health['actual_health']['nonce']
             and json.loads(bytes.fromhex(health['actual_health_hex'])) == health['actual_health'],
             'native reply, application archive and live TLS challenge differ')
        peer, = health['scope']
        need(peer['uid'] == raw['worker_uid'] and peer['state'] == 1 and peer['cgroup'] == health['expected_cgroup']
             and health['listener_inode'] > 0 and health['actual_tls'] and health['actual_parser']['returncode'] == 0,
             'endpoint socket or TLS service identity differs')
        need(not health['authenticated'] and health['generation'] is None and health['credential_sha256'] is None,
             'unexpected direct service authentication or generation binding')
        customer = final['business']['result']
        need(digest(folder/'consumer.tar') == case['object_sha256'] == customer['object_sha256']
             and customer['generation'] == raw['generation'] == case['generation'] and customer['status'] == 'DEPLOYED_AND_READ'
             and customer['configuration_sha256'] == probe['configuration_sha256'] == hashlib.sha256(files['service.json']).hexdigest()
             and customer['nginx_configuration_sha256'] == probe['nginx_configuration_sha256'] == hashlib.sha256(files['nginx.conf']).hexdigest()
             and customer['actual_process_pid'] != health['service_pid'] and customer['actual_health']['nonce'] != probe['nonce'],
             'independent deployed object, process or challenge differs')
        need(probe['nonce'] not in challenges, 'duplicated service challenge')
        challenges.add(probe['nonce'])
        rows.append(dict(case=case['case'], configuration=case['configuration'], temperature=case['temperature'],
                         generation=case['generation'], requested_ingress_port=url.port, listener_inode=health['listener_inode'],
                         worker_uid=peer['uid'], observed_cgroup=peer['cgroup'], server_pid=probe['service_pid'],
                         service_generation=health['generation'], authenticated=health['authenticated'],
                         consumer_pid=customer['actual_process_pid'], object_sha256=case['object_sha256']))
    counts = Counter((r['configuration'],r['temperature']) for r in rows)
    need(counts == {(arm,temp):30 for arm in ('host-native','admission-native','mount-namespace-native')
                   for temp in ('cold','warm')}, 'incomplete direct control population')
    return dict(status='verified', freeze_sha256=FREEZE, verifier_sha256=digest(Path(__file__)),
                population_sha256=digest(population), inventory_sha256=cohort['inventory_sha256'], cases=rows,
                scope='Successful native request, server-reported listener and observed caller, same response in the '
                      'business artifact, independent TLS deployment. The direct service supplied no signed listener '
                      'commitment at admission or authenticated generation in the reply. Listener substitution was not exercised.')


if __name__=='__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('cost', type=Path)
    parser.add_argument('population', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    result = verify(args.cost, args.population)
    with args.output.open('x') as stream:
        json.dump(result, stream, indent=2, sort_keys=True)
        stream.write('\n')
    print(f"Verified {len(result['cases'])} direct service replies and independent deployments")
