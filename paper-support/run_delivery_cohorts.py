"""Run the registered legitimate application, cancellation and model cohorts on the frozen tree."""
import argparse
import json
import os
import re
from pathlib import Path
import subprocess
import sys
import time

ART = Path(__file__).resolve().parents[1]/'artifacts'
ID = 'final-custody-20261122'
FREEZE = ART/'records'/ID
FINGERPRINT = '1e9a78dd3772c1b0fdfb3f4cff420a7a954e73a1f2d7d3ac8dc8e5e3136fb137'
PYTHON = '/usr/bin/python3'


def verify():
    actual=subprocess.check_output([PYTHON,'-B',str(ART/'scripts/final_freeze.py'),'verify',str(FREEZE)],text=True).strip()
    if actual!=FINGERPRINT:
        raise ValueError('wrong version for registered cohorts')


def run(root, label, args):
    verify()
    command=[PYTHON,'-B',*(str(x) for x in args)]
    plan={'argv':command,'cwd':str(ART),'freeze_sha256':FINGERPRINT,'started_ns':time.time_ns()}
    (root/(label+'-invocation.json')).write_text(json.dumps(plan,indent=2)+'\n')
    with (root/(label+'.log')).open('xb') as log:
        completed=subprocess.run(command,cwd=ART,env={**os.environ,'PYTHONUNBUFFERED':'1'},stdout=log,stderr=subprocess.STDOUT)
    verify()
    result={**plan,'ended_ns':time.time_ns(),'returncode':completed.returncode}
    (root/(label+'-status.json')).write_text(json.dumps(result,indent=2)+'\n')
    print(label,completed.returncode,flush=True)
    return completed.returncode==0


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--output',type=Path,required=True)
    p.add_argument('--run-id',default=ID,help='fresh name for the workflow, effects and model output directories')
    p.add_argument('--after-cost-pid',type=int,help='wait by pidfd for the active registered cost process to exit')
    args=p.parse_args()
    # The timing campaign owns the machine while it is running. Use a kernel
    # process reference, never a guessed duration, to hand over the VM.
    if args.after_cost_pid:
        import select
        pid=args.after_cost_pid
        fd=os.pidfd_open(pid)
        try:
            if b'final_service_cost.py' not in Path(f'/proc/{pid}/cmdline').read_bytes():
                raise ValueError('process is not the registered cost driver')
            poll=select.poll();poll.register(fd,select.POLLIN);poll.poll()
        finally:
            os.close(fd)
    if not re.fullmatch('[A-Za-z0-9][A-Za-z0-9_-]*',args.run_id):
        raise ValueError('simple run identifier required')
    verify()
    root=args.output.resolve();root.mkdir()
    plan=json.loads((ART/'records/final-lifecycle-plan.json').read_bytes())
    bundle=plan['runtime']
    runs=ART/'results'
    workflow=runs/(args.run_id+'-structural')
    effects=runs/(args.run_id+'-effects')
    model=Path('/var/tmp')/(args.run_id+'-models')
    # Each independent cohort and its verifier keeps the exit status. An
    # unverified cohort cannot be cited even when other cohorts succeed.
    done=[]
    if run(root,'structural',['experiments/structural_round.py','--plan',ART/plan['structural_plan'],'--bundle',bundle,'--output',workflow.name]):
        done.append(run(root,'structural-oracle',['experiments/verify_structural_round.py',workflow,'--output',root/'structural-oracle.json']))
    else:
        done.append(False)
    if run(root,'effects',['experiments/effect_round.py','--output',effects,'--bundle',bundle,'--scenarios',*plan['effect_scenarios'],'--entries',*plan['entries']]):
        verdict=run(root,'effects-oracle',['experiments/verify_effect_round.py',effects,'--output',root/'effects-oracle.json'])
        if not verdict:
            # The separate verifier accepts just the old observer's exact
            # timestamp error and checks the actual RETIRED, HTTP and TLS clocks.
            observer=Path(__file__).resolve().parent/'verify_effect_retirement.py'
            verdict=run(root,'effects-by-clock',[observer,effects,'--orchestration',root,'--output',root/'effects-retirement-oracle.json'])
        done.append(verdict)
    else:
        done.append(False)
    done.append(run(root,'models',['experiments/local_model_delivery.py','--freeze',FREEZE,model]))
    if not all(done):
        sys.exit(1)


if __name__=='__main__':
    main()
