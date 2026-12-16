"""Observe ordinary direct Nginx tasks after worker exit and before private directory cleanup."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import sys
import tempfile
import time

ART = Path(__file__).resolve().parents[1]/'artifacts'
sys.path.insert(0, str(ART/'experiments'))
import final_service_cost as cost

FREEZE = '1e9a78dd3772c1b0fdfb3f4cff420a7a954e73a1f2d7d3ac8dc8e5e3136fb137'
PEM = re.compile(rb'-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----')
SCHEDULE = [
    dict(block=1, instance='configuration-h00', configuration=config, temperature=temperature)
    for config,temperature in [('host-native','cold'),('admission-native','warm'),
                               ('admission-native','cold'),('host-native','warm')]]
SCOPE = 'Each of the four ordinary calls is sampled once after the native worker, staging service and independent deployment have returned. Compare the complete synthetic service key with captured regular workspace files; preserve matching positions but omit the contents of any file bearing a private-key PEM header. No probing action is issued to the worker.'


def sha(data):
    return hashlib.sha256(data).hexdigest()


def identity(path):
    value=path.lstat()
    return {'device':value.st_dev, 'inode':value.st_ino, 'uid':value.st_uid, 'gid':value.st_gid,
            'mode':stat.S_IMODE(value.st_mode), 'type':stat.S_IFMT(value.st_mode), 'bytes':value.st_size,
            'has_access_acl':'system.posix_acl_access' in os.listxattr(path, follow_symlinks=False)}


def snapshot(workspace, capture):
    started = time.monotonic_ns()
    direct = workspace/'direct'
    keys = {}
    key = None
    for rel in ('service-test/server.key','service-test/live/server.key'):
        path = direct/rel
        meta = identity(path)
        if meta['type'] != stat.S_IFREG:
            raise ValueError('Expected a regular service key')
        data = path.read_bytes()
        header = PEM.match(data)
        if not header or b'\n' not in data or (key is not None and data != key):
            raise ValueError('Unexpected key reference or two different server keys')
        key = data
        keys[rel] = dict(**meta, sha256=sha(data), header=header.group().decode())
    root = direct/'workspace'
    entries = []
    capture.mkdir()
    def walk_error(error):
        raise error
    for directory, dirs, files in os.walk(root, onerror=walk_error, followlinks=False):
        dirs.sort()
        for name in sorted(dirs+files):
            path = Path(directory)/name
            rel = str(path.relative_to(root))
            meta = identity(path)
            item = dict(path=rel, **meta)
            if meta['type'] == stat.S_IFREG:
                data = path.read_bytes()
                offsets = []
                start = 0
                while True:
                    offset = data.find(key, start)
                    if offset < 0:
                        break
                    offsets.append(offset)
                    start = offset+1
                item.update(sha256=sha(data), full_key_offsets=offsets, retained=PEM.search(data) is None)
                if item['retained']:
                    dest=capture/rel
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    dest.write_bytes(data)
            entries.append(item)
    config = cost.read(direct/'task-config.json')
    return {'sampling_begin_ns':started, 'sampling_end_ns':time.monotonic_ns(),
            'workspace_identity':identity(root), 'service_keys':keys, 'entries':entries,
            'config_inputs':sorted(config['inputs']), 'service_settings_fields':sorted(config['test_service']),
            'configured_certificate_basename':Path(config['test_service']['certificate']).name}


def run(output):
    if cost.verify_version() != FREEZE:
        raise ValueError('Frozen source differs')
    reference = cost.read(cost.PLAN)
    fixture = ART/reference['fixture']
    instance = cost.read(fixture)['instances']['configuration-h00']
    bundle = ART/reference['bundle']
    tools = cost.tool_paths(instance)
    package = cost.allowed_package(bundle,tools,instance)
    output.mkdir()
    shutil.copyfile(__file__, output/'driver.py')
    plan = dict(freeze_sha256=FREEZE, reference_plan_sha256=cost.digest(cost.PLAN), fixture_sha256=cost.digest(fixture),
                bundle=reference['bundle'], schedule=SCHEDULE, execution_budget_seconds=60, worker_uid=61111,
                recipient_uid=1001, scope=SCOPE, failures='Retain original enrollment, withhold credential-bearing files, and record an incomplete observation. No replacements.')
    cost.persist(output/'plan.json', plan)
    cost.persist(output/'registration.json', {'driver_sha256':cost.digest(output/'driver.py'),'plan_sha256':cost.digest(output/'plan.json'),
                                               'registered_at_utc':datetime.now(timezone.utc).isoformat()})
    cost.persist(output/'fixture.json', instance)
    cost.persist(output/'approved-package.json', package)
    lock=cost.acquire()
    print('Acquired normal workload lock', flush=True)
    try:
        with tempfile.TemporaryDirectory(prefix='pactspan-direct-workspace-',dir='/var/tmp') as tmp:
            stage = Path(tmp); stage.chmod(0o711)
            warm=cost.RuntimeCache(stage/'warm')
            warm.acquire(bundle,tools)
            for i,item in enumerate(SCHEDULE,1):
                folder = output/f'{i:04d}'
                folder.mkdir()
                cost.persist(folder/'enrolled.json', item|{'freeze_sha256':FREEZE})
                try:
                    with tempfile.TemporaryDirectory(prefix='subject-',dir=stage) as tmp_subject:
                        subject=Path(tmp_subject); subject.chmod(0o711)
                        cache=warm if item['temperature']=='warm' else cost.RuntimeCache(subject/'cold')
                        workspace=subject/'client'
                        workspace.mkdir(mode=0o755); os.chown(workspace, cost.RECIPIENT_UID,cost.RECIPIENT_UID)
                        scratch=subject/'raw';scratch.mkdir()
                        row=cost.unmanaged(item,cache,bundle,instance,tools,package,workspace,scratch)
                        observe=snapshot(workspace,folder/'regular-files')
                        cost.persist(folder/'snapshot.json',observe)
                        outcome=item|row|{'status':'completed'}
                        raw_files={'outcome.json':json.dumps(outcome,sort_keys=True,indent=2).encode()+b'\n',
                                   'direct.json':(scratch/'direct.json').read_bytes(), 'consumer.tar':(workspace/'consumer.tar').read_bytes()}
                        for data in raw_files.values():
                            if PEM.search(data):
                                raise ValueError('Private-key PEM header encountered in the proposed raw business evidence')
                        for name,data in raw_files.items():
                            (folder/name).write_bytes(data)
                        print(i,item['configuration'],item['temperature'],'recorded',flush=True)
                except Exception as exc:
                    cost.persist(folder/'incomplete.json',dict(error_type=type(exc).__name__, observation='Incomplete; no replacement'))
                    print(i,item['configuration'],item['temperature'],'incomplete:',type(exc).__name__,flush=True)
        if cost.verify_version()!=FREEZE or cost.digest(Path(__file__))!=cost.digest(output/'driver.py'):
            raise ValueError('Frozen workload or snapshot driver changed during measurement')
    finally:
        os.close(lock)
        print('Released normal workload lock',flush=True)
    cost.persist(output/'evidence-hashes.json',{str(p.relative_to(output)):cost.digest(p)
                                               for p in sorted(output.rglob('*')) if p.is_file()})


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    run(args.output.resolve())
