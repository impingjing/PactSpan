"""Read the HTTP service database, original broker handoff, and recipient bytes independently."""
import argparse
import hashlib
import json
from pathlib import Path
import sqlite3
import shutil

HASH = '1e9a78dd3772c1b0fdfb3f4cff420a7a954e73a1f2d7d3ac8dc8e5e3136fb137'


def load(path):
    return json.loads(path.read_bytes())


def sha(data):
    return hashlib.sha256(data).hexdigest()


def archive(raw, dest):
    """Pack the original database, broker records and consumer bytes, excluding service secrets."""
    dest.mkdir()
    for mode in ('acknowledged','reply-lost','unavailable-lookup'):
        result = load(raw/mode/'observations.json')
        task = Path(result['task']['folder'])
        if not task.resolve().is_relative_to((raw/'pactspan/tasks').resolve()):
            raise ValueError('case task lies outside the run')
        case = dest/mode
        case.mkdir()
        shutil.copy2(raw/mode/'observations.json',case/'observations.json')
        shutil.copy2(raw/mode/'recipient/artifact.tar',case/'consumer.tar')
        for source in (task/'received').glob('storage-*.json'):
            shutil.copy2(source,case/source.name)
        proof = task/'received/authenticated-receipt.json'
        if proof.exists():
            shutil.copy2(proof,case/proof.name)
        shutil.copytree(task/'public/effects',case/'original-broker')
        lifecycle = task/'public/lifecycle.jsonl'
        if lifecycle.exists():
            shutil.copy2(lifecycle,case/lifecycle.name)
    shutil.copy2(raw/'store.sqlite',dest/'store.sqlite')
    index = {str(p.relative_to(dest)):sha(p.read_bytes()) for p in sorted(dest.rglob('*')) if p.is_file()}
    (dest/'inventory.json').write_text(json.dumps(index,sort_keys=True,indent=2)+'\n')


def check(run):
    inventory=load(run/'inventory.json')
    for name,expected in inventory.items():
        if sha((run/name).read_bytes())!=expected:
            raise ValueError(f'archived storage record differs: {name}')
    results={}
    with sqlite3.connect((run/'store.sqlite').resolve().as_uri()+'?mode=ro&immutable=1',uri=True) as db:
        count=db.execute('SELECT COUNT(*) FROM receipts').fetchone()[0]
        assert count==3
        for mode in ('acknowledged','reply-lost','unavailable-lookup'):
            folder=run/mode
            observation=load(folder/'observations.json')
            gate,=(load(p) for p in (folder/'original-broker').glob('*.accepted.json'))
            done,=(load(p) for p in (folder/'original-broker').glob('*.done.json'))
            admission=load(folder/'storage-admission.json')
            key=admission['operation_id']
            ((fact,content),)=db.execute('SELECT record, object FROM receipts WHERE id=?',(key,)).fetchall()
            methods=[r[0] for r in db.execute('SELECT method FROM events WHERE id=? ORDER BY rowid',(key,))]
            decision=observation['consumer']['receipt']['metadata']['status']
            actual=(folder/'consumer.tar').read_bytes()
            expected=mode!='unavailable-lookup'
            assert observation['freeze_sha256']==HASH
            assert json.loads(fact)['record']==admission==load(folder/'storage-submission.json')
            assert sha(content)==gate['request_sha256']==done['request_sha256']==admission['sha256']
            assert gate['binding']==done['binding']==observation['task']['binding']
            assert gate['operation']['kind']=='artifact.stage' and gate['binding']['generation']==admission['generation']
            assert methods==(['POST'] if mode=='acknowledged' else ['POST','GET'])
            assert decision==observation['task']['outcome']==('COMMITTED' if expected else 'ABORTED')
            assert len(actual)==observation['consumer']['receipt']['download_bytes']
            assert actual==(content if expected else b'')
            if expected:
                receipt=load(folder/'storage-confirmed.json')
                assert {k:receipt[k] for k in ('record','signature')}==json.loads(fact)
                assert receipt['observed_via']==('submit' if mode=='acknowledged' else 'lookup')
                assert done['outcome']=='RECEIVED'
                posted=observation['application']['result']
                assert posted['status']=='APPLIED' and posted['retry']=='ALREADY_APPLIED' and posted['object_sha256']==sha(actual)
            else:
                assert not (folder/'storage-confirmed.json').exists() and done['outcome'].startswith('UNKNOWN_')
            results[mode]={'methods':methods,'backend_bytes':len(content),'result':decision,'consumer_bytes':len(actual),
                           'application':'APPLIED' if expected else None}
    return {'status':'verified','freeze_sha256':HASH,'cases':results,'inventory_sha256':sha((run/'inventory.json').read_bytes())}


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('run',type=Path)
    p.add_argument('--output',type=Path)
    p.add_argument('--archive',type=Path,help='extract the reproducible evidence from a completed raw run to a new directory')
    a=p.parse_args()
    if a.archive:
        archive(a.run,a.archive)
    result=check(a.archive or a.run)
    if a.output:
        with a.output.open('x') as stream: json.dump(result,stream,indent=2);stream.write('\n')
    print(json.dumps(result))
