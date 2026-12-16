"""Verify the two-VM placement and join its stopped HTTP database to the local consumers."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sqlite3
import sys
import uuid

from check_storage_receipts import HASH, check, load

SUPPORT = Path(__file__).resolve().parent
ART = SUPPORT.parent / 'artifacts'
MODES = ('acknowledged', 'reply-lost', 'unavailable-lookup')
SOURCE_PATHS = ('experiments/idempotent_store_round.py', 'services/idempotent_storage.py', 'flowfence/policy.py')
SIDE_RECORDS = ('plan.json', 'registration.json', 'placement.json', 'peer-ready.json', 'peer-stopped.json',
                'authenticated-ssh-peer.json')


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def verify(run):
    require(__debug__, 'the storage and business checks require enabled Python assertions')
    manifest = ART / 'records/final-custody-20261122/freeze.json'
    require(digest(manifest) == HASH, 'production manifest differs')
    frozen = load(manifest)['files']
    plan, reg, placement, ready, stopped, ssh = [load(run / name) for name in SIDE_RECORDS]
    source_digests = {name: digest(ART / name) for name in SOURCE_PATHS}
    require(source_digests == {name: frozen[name] for name in SOURCE_PATHS} == ready['sources_sha256'],
            'frozen sources and the HTTP peer source observations differ')
    driver = SUPPORT / 'run_remote_store.py'
    peer = SUPPORT / 'remote_storage_peer.py'
    require(reg['driver_sha256'] == digest(driver) and reg['peer_sha256'] == ready['peer_sha256'] == digest(peer),
            'driver or peer differs from registration')
    require(plan['freeze_sha256'] == reg['freeze_sha256'] == placement['freeze_sha256'] == HASH
            and reg['plan_sha256'] == digest(run / 'plan.json'), 'registered plan or production freeze differs')
    require(tuple(plan['modes']) == MODES and plan['execution_ms'] == 60000 and plan['authorization_seconds'] == 180
            and plan['network'] == 'SSH local forwarding over the enrolled second VM'
            and (plan['entry'], plan['protection'], plan['fixture']) == ('native', 'full', 'reconciliation-h00'),
            'remote enrollment differs')
    require(ready['event'] == 'ready' and stopped['event'] == 'stopped' and 0 < ready['remote_port'] < 65536,
            'missing peer lifetime or HTTP listener')
    local_boot = uuid.UUID(placement['local_boot_id'])
    peer_boot = uuid.UUID(placement['peer_boot_id'])
    require(local_boot != peer_boot and str(peer_boot) == ready['boot_id'] == ssh['boot_id']
            and placement['peer_kernel'] == ready['kernel'] == ssh['kernel'], 'peer identity differs between SSH and HTTP observations')
    fingerprint = ssh['host_key_fingerprint']
    require(re.fullmatch(r'SHA256:[A-Za-z0-9+/]{43}', fingerprint) and re.fullmatch(r'[\w@.-]+', ssh['host_key_algorithm'])
            and ssh['remote_login']
            and re.fullmatch(r'/tmp/pactspan-store\.[A-Za-z0-9]{10}/store\.sqlite', ssh['database_path']),
            'authenticated SSH host-key or remote database observation absent')
    database = run / 'store.sqlite'
    database_sha = digest(database)
    require(database_sha == placement['peer_database_sha256'] == stopped['database_sha256']
            and database.stat().st_size == placement['peer_database_bytes'] == stopped['database_bytes'],
            'SQLite copy differs from stopped remote database')

    inventory = load(run / 'inventory.json')
    raw_names = {p.relative_to(run).as_posix() for mode in MODES for p in (run / mode).rglob('*') if p.is_file()}
    require(set(inventory) == raw_names | {'store.sqlite'}, 'storage archive has missing or extra case files')
    earlier = check(run)
    fixture = 'records/r6-heldout-instances-20261111.json'
    oracle = 'experiments/verify_application_round.py'
    for name in (fixture, oracle):
        require(digest(ART / name) == frozen[name], 'registered business input or oracle differs')
    approved = load(ART / fixture)['instances'][plan['fixture']]
    sys.path.insert(0, str(ART / 'experiments'))
    from verify_application_round import business_relation, unpack
    identifiers = {}
    with sqlite3.connect(database.as_uri() + '?mode=ro&immutable=1', uri=True) as db:
        rowids = {r[0] for r in db.execute('SELECT id FROM receipts')}
        event_count = db.execute('SELECT COUNT(*) FROM events').fetchone()[0]
        for mode in MODES:
            raw = load(run / mode / 'observations.json')
            admission = load(run / mode / 'storage-admission.json')
            submit = admission['operation_id']
            [(record, obj)] = db.execute('SELECT record, object FROM receipts WHERE id=?', (submit,)).fetchall()
            require(json.loads(record)['record'] == admission and raw['mode'] == mode
                    and raw['task']['binding']['generation'] == admission['generation']
                    and raw['consumer']['capability']['body']['generation'] == admission['generation']
                    and raw['consumer']['capability']['body']['recipient'] == raw['task']['binding']['recipient'],
                    'local task, download and remote service binding differ')
            business_relation(unpack(obj), approved)
            require(raw['consumer']['returncode'] == 0 and raw['task']['task_complete'] == (mode != 'unavailable-lookup'),
                    'consumer completion differs from case')
            if mode != 'unavailable-lookup':
                require(raw['application']['returncode'] == 0 and
                        raw['consumer']['receipt']['metadata']['generation'] == raw['application']['result']['generation']
                        == admission['generation'], 'business receipt differs')
            else:
                require(raw['application'] is None, 'an unresolved observation has an application posting')
            identifiers[mode] = {'operation_id': submit, 'generation': admission['generation']}
    require(len({r['generation'] for r in identifiers.values()}) == len(MODES)
            and {r['operation_id'] for r in identifiers.values()} == rowids and len(rowids) == len(MODES)
            and event_count == sum(len(r['methods']) for r in earlier['cases'].values()),
            'requests, inventory and remote transactions are not one-to-one')
    return {'status': 'verified', 'freeze_sha256': HASH,
            'scope': 'One protected native ledger per HTTP mode. The local staging endpoint survived all three cases.',
            'local': {'boot_id': str(local_boot), 'kernel': placement['local_kernel']},
            'peer': {'boot_id': str(peer_boot), 'kernel': placement['peer_kernel'], 'host_key_fingerprint': fingerprint,
                     'database_sha256': database_sha, 'database_bytes': database.stat().st_size},
            'cases': {mode: earlier['cases'][mode] | identifiers[mode] for mode in MODES},
            'archive_inventory_sha256': earlier['inventory_sha256'], 'fixture': plan['fixture'],
            'frozen_business_inputs_sha256': {name: frozen[name] for name in (fixture, oracle)},
            'metadata_sha256': {name: digest(run / name) for name in SIDE_RECORDS},
            'code_sha256': {f'artifacts/{name}': value for name, value in source_digests.items()} |
                           {f'paper-support/{p.name}': digest(p) for p in
                            (Path(__file__), SUPPORT / 'check_storage_receipts.py', driver, peer)}}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('evidence', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    directory = args.evidence.resolve()
    if args.output.resolve().is_relative_to(directory):
        parser.error('place the new summary outside the archived evidence')
    report = verify(directory)
    with args.output.open('x') as stream:
        json.dump(report, stream, sort_keys=True, indent=2)
        stream.write('\n')
    print('Verified three two-VM HTTP storage cases.')
