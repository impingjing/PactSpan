"""Recreate manuscript inputs from independently checked, version-pinned evidence."""
import argparse
import csv
import hashlib
import io
import json
import math
import statistics
from collections import defaultdict
from pathlib import Path

SUPPORT = Path(__file__).resolve().parent
DATA = SUPPORT/'data'
ART = SUPPORT.parent/'artifacts'
LATEX = SUPPORT.parent/'latex'
MANIFEST = ART/'records/final-custody-20261122/freeze.json'
FREEZE = "1e9a78dd3772c1b0fdfb3f4cff420a7a954e73a1f2d7d3ac8dc8e5e3136fb137"
INDEX_SHA256 = '01dff137332d80f3f2e1038fe6c76fb4e6ad1c2c08ca32cf3114b6f77a30cda1'
SUPPLEMENT_SHA256 = 'f5cfd75c1f68264326f270d7f937abc578f7267300e753d459558db0a8f856dd'
REPORTS = {
    "structures": ("results/final-custody-20261122-delivery/structural-oracle.json", "e0bdb229a19bd176d5396a7558c89cfdbdd6d72c7ca1aeeab9e59ff096143470"),
    "effects": ("results/final-custody-20261122-delivery/effects-retirement-oracle.json", "2700d4ba575316dfeb8670a2e6f14bf14b0da0b33d261c64e1603a23339b21c9"),
    "cohort-provenance": ("results/final-custody-20261122-delivery/cohort-provenance.json", "fd7831e3cd3410a22deed7a185725e1c53849a325ce4527079b889fa6b42fd61"),
    "profile": ("results/final-custody-20261122-cost-profile.json", "7739776d56df17b2526f3d3f30d713b5d7acec059b05307b292d0a3859efdcba"),
    "cost": ("results/final-custody-20261122-cost-summary.json", "765a323d6bb689416fa3d42c9828eac4733b2f5f6668eba810d037c1151a5ae5"),
    "model": ("results/service-retirement-model-20261122/public-evidence.json", "16c156db970507b8a111b2ec6f66f314804fad5dc49e702a1c669ff0fc838991"),
    "model-delivery": ("results/final-custody-20261122-model-oracle.json", "0ec4c85f1a1f2ba5855a72f989ed76cb6a49e62e6344a4f5cc451e855d71e812"),
    "bindings": ("results/final-custody-20261122-relations/relation-check.json","84931b2db4275d692866d2e0aa584ed69207ef33a807b62fc7cb9e52e31cbf66"),
    "trace": ("results/service-retirement-model-20261122/cohort-trace.json","47f2ef68ae3dc82b24f7c4041317009fb99c01a70ee8697e70d4efe0ca959e04"),
    "store": ("results/final-custody-store-20261122-b/oracle.json", "daf0db2a6c3f09aeaafec437d413367f004daa2037c6ece38ba956b951010ce9"),
}
REPORT_READERS = {
    'structures': 'experiments/verify_structural_round.py',
    'effects': 'verify_effect_retirement.py',
    'cohort-provenance': 'verify_cohort_freezes.py',
    'profile': 'check_retirement_cost.py',
    'cost': 'export_cost_trials.py',
    'model': 'model summary',
    'model-delivery': 'verify_model_delivery.py',
    'bindings': 'validator_cases.py',
    'trace': 'protocol/check_retirement_trace.py',
    'store': 'check_storage_receipts.py',
}
raw_readers = {}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def checked_json(path, expected):
    data=path.read_bytes()
    require(hashlib.sha256(data).hexdigest()==expected, str(path)+" differs from the registered report")
    return json.loads(data)


def checked_report(path, digest, reader):
    result = checked_json(path, digest)
    require(raw_readers.setdefault(path, (reader, digest)) == (reader, digest), 'conflicting report identity for ' + str(path))
    return result


def report(name):
    path,digest=REPORTS[name]
    return checked_report(ART/path, digest, REPORT_READERS[name])


def checked_followup(name, report_sha, verifier, verifier_field):
    result = checked_report(ART/'results'/name, report_sha, verifier)
    require(result['status']=='verified' and result['freeze_sha256']==FREEZE
            and result[verifier_field]==hashlib.sha256((SUPPORT/verifier).read_bytes()).hexdigest(),
            'follow-up evidence differs: '+name)
    return result


def supplemental_report(name, verifier):
    index = checked_json(ART/'records/final-custody-supplement-20261122.json', SUPPLEMENT_SHA256)
    require(index['parent_index_sha256']==INDEX_SHA256 and index['freeze_sha256']==FREEZE,
            'supplement does not extend the frozen study')
    report_path = 'artifacts/results/'+name
    verifier_path = 'paper-support/'+verifier
    output=checked_report(SUPPORT.parent/report_path, index['files_sha256'][report_path], verifier)
    actual=hashlib.sha256((SUPPORT.parent/verifier_path).read_bytes()).hexdigest()
    require(output['verifier_sha256']==index['files_sha256'][verifier_path]==actual,
            'supplementary verifier differs: '+verifier)
    require(output['freeze_sha256']==FREEZE and output['status']=='verified',
            'supplementary result lacks its frozen execution identity')
    return output


def csv_text(rows):
    header, *records = rows
    require(isinstance(header, (list, tuple)) and header and
            all(isinstance(field, str) and field for field in header) and len(set(header)) == len(header),
            'CSV needs a unique, ordered header')
    for number, row in enumerate(records, 2):
        require(isinstance(row, (list, tuple)) and len(row) == len(header) and list(row) != list(header),
                f'invalid CSV record on line {number} of {header[0]} table')
    out=io.StringIO(newline="")
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(header)
    writer.writerows(records)
    return out.getvalue()


def macros(measures):
    return "% Generated from the frozen evaluation by paper-support/paper_evidence.py.\n" + "".join(
        r"\newcommand{\ps"+name+"}{"+str(value)+"}\n" for name,value in measures.items())


def workflow_facts(report):
    rows = report["rows"]
    by_stage = {(r["case"], r["stage"]): r["fact"] for r in rows}
    require(len(by_stage) == len({f["generation"] for f in by_stage.values()}) == len(rows), "duplicate stage or generation")
    dependencies = 0
    for (case, _), fact in by_stage.items():
        for predecessor, received in fact["dependencies"].items():
            origin = by_stage[case, predecessor]
            for field in ("stage", "object_sha256", "contract_sha256", "generation", "validation_sha256"):
                require(origin[field] == received[field], "dependency no longer resolves to its predecessor")
            dependencies += 1
    waves = report["parallel_waves"]
    require(all(w["actual_native_overlap_ns"] > 0 for w in waves), "missing native overlap")
    return len({case for case, _ in by_stage}), len(rows), dependencies, len(waves)


def structure_rows(report):
    labels = {
        "nginx-repair-reload": ("Repair and reload", [('release', 'deploy')]),
        "nginx-ready-restrict": ("Ready and restrict", [('release', 'deploy')]),
        "ledger-carry-conflicts": ("Carry with conflicts", [('close', 'settle')]),
        "ledger-carry-clean": ("Clean carry", [('close', 'settle')]),
        "ledger-independent-branches": ("Independent closings", [('left-close', 'left-settle'), ('right-close', 'right-settle')]),
        "ledger-empty-opening": ("Empty opening", [('close', 'next')]),
    }
    cases = defaultdict(list)
    for row in report["rows"]:
        cases[row["case"]].append(row)
    structures = defaultdict(dict)
    for case, rows in cases.items():
        name, policy, entry = case.rsplit("-", 2)
        edges = {(prior, r["stage"]) for r in rows for prior in r["fact"]["dependencies"]}
        stages = {r["stage"] for r in rows}
        relations = {r["stage"]: r["relation"] for r in rows}
        structures[name][policy, entry] = (stages, edges, relations)
    require(labels.keys() == structures.keys(), "unexpected workflow structure")
    table = []
    for name, (label, paths) in labels.items():
        groups = structures[name]
        stages, edges, rel = groups["full", "native"]
        expected = {(p, e) for p in ("full", "static") for e in ("native", "mcp")}
        require(groups.keys() == expected and all(g == (stages, edges, rel) for g in groups.values()), name + " relations or graph differ by policy or entry")
        require(stages == {s for path in paths for s in path} and edges == set(paths), name + " changed dependencies")
        if name.startswith("nginx-"):
            app, path = "Nginx", r"release $\to$ deploy"
            r0, r1 = rel["release"], rel["deploy"]
            require(r0["service"] == r1["service"], "changed target across stages")
            witness = f'{r0["actual_operation"].capitalize()} ({r0["timeout_ms"]:,} ms), {r1["actual_operation"]} ({r1["timeout_ms"]:,} ms)'
        else:
            app = "Ledger"
            path = r"close $\to$ " + paths[0][1] if len(paths) == 1 else r"two independent close $\to$ settle pairs"
            if len(paths) == 2:
                left, right = (rel[b]["outstanding_cents"] for _, b in paths)
                witness = f"Left settles to {left} cents, right to {right} cents"
            elif name.endswith("-conflicts"):
                witness = f'{rel["close"]["quarantined_rows"]} rows quarantined, {rel["settle"]["outstanding_cents"]} cents after settlement'
            else:
                a, b = paths[0]
                start, end = (rel[s]["outstanding_cents"] for s in (a, b))
                # The minus sign denotes a credit on this ledger.
                balances = ["$" + str(v) + "$" if v < 0 else f"{v:,}" for v in (start, end)]
                witness = "Balance from " + " to ".join(balances) + " cents"
        table.append(" & ".join((app, label, path, witness)))
    return table, {name: groups["full", "native"] for name, groups in structures.items()}


def reference_delivery_outputs():
    result = checked_followup('final-reference-delivery-20261122-oracle.json',
        '0cde43416909d9912d31d7056edb7e97c2a22cfadd030dedf2f31af595f3d43f',
        'check_reference_delivery.py', 'verifier_sha256')
    for key, name in [('driver_sha256','run_reference_delivery.py'), ('enrollment_service_sha256','run_signed_retirement.py')]:
        require(result[key] == hashlib.sha256((SUPPORT/name).read_bytes()).hexdigest(), 'diagnostic reference driver changed')
    rows = result['rows']
    cells = {(b,a,p,d) for b in (1,2) for a in ('configuration-h00','reconciliation-h00')
             for p in ('exact','fenced-handoff') for d in (0,3000)}
    require(not result['pilot'] and len(rows) == len(cells) == len({r['generation'] for r in rows})
            and {(r['block'],r['instance'],r['signed_policy'],r['delay_ms']) for r in rows} == cells,
            'incomplete diagnostic reference comparison')
    fields = ['case','block','instance','signed_policy','delay_ms','generation','uid','program_id','object_sha256','business',
              'bound_ns','reference_opened_ns','retiring_ns','reservation_sample_ns','close_begin_ns','close_end_ns',
              'retired_ns','permit_ns','commit_ns','download_end_ns','business_end_ns']
    table = [[*fields,'business_before_final_reference_sample','business_before_exact_retirement']]
    for r in rows:
        require(r['bound_ns'] <= r['reference_opened_ns'] < r['retiring_ns']
                and r['retiring_ns'] + r['delay_ms'] * 1_000_000 <= r['reservation_sample_ns'] <= r['close_begin_ns']
                <= r['close_end_ns'] <= r['retired_ns'] and r['permit_ns'] <= r['commit_ns'] <= r['download_end_ns'] <= r['business_end_ns']
                and r['business'] == ('APPLIED' if r['instance'].startswith('reconciliation') else 'DEPLOYED_AND_READ'),
                'reference, receiver or consumer timing differs')
        if r['signed_policy'] == 'exact':
            require(r['retired_ns'] <= r['permit_ns'], 'exact clause did not govern issuance')
        if r['delay_ms'] == 0:
            require(r['close_end_ns'] <= r['permit_ns'], 'immediate-close observation differs')
        table.append([*(r[f] for f in fields),int(r['business_end_ns'] < r['reservation_sample_ns']),
                      int(r['business_end_ns'] < r['retired_ns'])])
    delayed = [r for r in rows if r['delay_ms']]
    handoff = [r for r in delayed if r['signed_policy'] == 'fenced-handoff']
    gap = min(r['reservation_sample_ns'] - r['business_end_ns'] for r in handoff)
    require(gap > 0, 'held reference was not observed after business completion in every reported handoff')
    hold_ms, = {r['delay_ms'] for r in delayed}
    return dict(ReferenceHoldS=hold_ms//1000, ReferenceHandoffJobs=len(handoff), ReferenceExactJobs=len(delayed)-len(handoff),
                ReferenceBusinessLeadS=f'{(gap//10_000_000)/100:.2f}'), csv_text(table)


def check_model_summary(summary):
    readers = {
        'check_public_protocol': 'protocol/check_public_protocol.py',
        'effects': 'protocol/effects.py',
        'obligations': 'protocol/obligations.py',
        'fair_kernel': 'protocol/fair_kernel.py',
        'custody-trace': 'protocol/check_retirement_trace.py',
    }
    folder = Path(REPORTS['model'][0]).parent
    require(set(summary['reports']) == {str(folder/(name+'.json')) for name in readers},
            'model summary has different component reports')
    components = {}
    for name, reader in readers.items():
        path = folder/(name+'.json')
        components[name] = checked_report(ART/path, summary['reports'][str(path)], reader)
    require(all(r['status'] == 'verified' for r in components.values()), 'unverified model component')
    effects = components['effects']
    obligations = components['obligations']
    kernel = components['fair_kernel']
    for case in (effects['composition'], effects['exact_before_issue_approval']):
        require(case['counterexample'] is None and case['fair_progress']['status'] == 'verified',
                'effect safety or fair progress failed')
    require(all(r['counterexample'] for r in effects['rule_removal'].values()) and
            all(r['status'] == 'counterexample' for r in obligations['rule_deletions'].values()),
            'guard removal lacks a witness')
    goals = {name: {k: goal[k] for k in ('states', 'status', 'checked_bad_sccs')}
             for name, goal in obligations['liveness'].items()}
    require(all(g['status'] == 'verified' for g in goals.values()) and
            kernel['fault_prefix_then_fair_disposal']['status'] == kernel['normal_fair_completion']['status'] == 'verified',
            'fair suffix check failed')
    expected = {
        'public_conditions': len(components['check_public_protocol']['rules']),
        'two_generation': dict(states=obligations['states'], edges=obligations['edges'],
                               weak_fair_suffix_goals=goals, guard_deletions=len(obligations['rule_deletions'])),
        'authorized_effect': dict(handoff_states=effects['composition']['states'],
                                  strict_states=effects['exact_before_issue_approval']['states'],
                                  guard_deletions=len(effects['rule_removal'])),
        'execution_component': dict(states=kernel['fault_prefix_then_fair_disposal']['states'],
                                   normal_states=kernel['normal_fair_completion']['states']),
        'real_custody': components['custody-trace']['custody'],
    }
    for field, value in expected.items():
        require(summary[field] == value, 'model summary disagrees with component evidence at ' + field)


def mechanisms():
    m=report('model')
    store=report('store')
    for r in (m,store):
        require(r['status']=='verified' and r['freeze_sha256']==FREEZE,'unexpected cohort version/status')
    check_model_summary(m)
    freeze=checked_json(MANIFEST,FREEZE)
    planpath='records/final-service-cost-plan.json'
    pre=checked_json(ART/planpath,freeze['files'][planpath])
    require(pre['execution_budget_seconds']==60 and pre['authorization_lifetime_seconds']==180,'changed time budgets')
    require(m['kernel']=='6.17.0-35-generic' and m['public_conditions']==6,'changed deployment or rule count')
    graph=m['two_generation']
    policy_model = checked_followup('final-custody-20261122-policy-pair-model.json',
                                    '0f66edc3870188ebd51f8bb744b9969d6a116a616cdf715b6cf509d6a7ded799',
                                    'check_retirement_policies.py','reader_sha256')
    cells = {tuple(c['policies']):c for c in policy_model['cells']}
    require(cells.keys()=={(a,b) for a in ('strict','handoff') for b in ('strict','handoff')},
            'missing signed retirement pair')
    for policies,c in cells.items():
        require(c['safety']['status']==c['after_finite_faults']['status']==c['ordinary_both_commit']['status']=='verified'
                and [bool(w) for w in c['safety']['commit_with_held_reference']]==[p=='handoff' for p in policies],
                'missing policy-specific witness or progress result')
    require(cells['handoff','handoff']['safety']['states']==graph['states'] and
            cells['strict','handoff']['safety']['states']==cells['handoff','strict']['safety']['states'],
            'reference or mixed retirement graphs differ')
    signed = checked_followup('final-signed-retirement-20261122-oracle.json',
                              'dab2b9992399c1da95d473ff4e178e8bca956ff762dde55615f835c35ba05681',
                              'check_signed_retirement.py','checker_sha256')
    runs = signed['rows']
    require(signed['service_default']=='async' and [r['policy'] for r in runs]==
            ['exact','exact','fenced-handoff','fenced-handoff','exact'] and
            all(a['uid']==b['uid'] and a['retired_ns']<=b['bound_ns'] for a,b in zip(runs,runs[1:])),
            'signed policies or shared UID order differ')
    early = [r for r in runs if r['commit_before_retired'] and r['consumer_read_before_retired']]
    require(early==[r for r in runs if r['policy']=='fenced-handoff'] and
            all(r['exact_program_count']>0 and r['ledger_posted_rows']>0 for r in runs) and
            all(not r['permit_before_retired'] for r in runs if r['policy']=='exact'),
            'signed policy did not match observed retirement, issue and delivery')
    actual=m['real_custody']
    points=[('permit','permit_ns'),('reference_seen','program_live_probe_ns'),('reference_released','reference_released_ns'),
            ('retired','exact_retirement_ns'),('committed','recovered_receiver_commit_event_ns'),
            ('read','consumer_read_ns'),('successor_bound','successor_bound_ns')]
    timestamps=[actual[k] for _,k in points]
    require(all(x<y for x,y in zip(timestamps,timestamps[1:])),'real custody trace differs')
    cases=store['cases']
    remote = checked_report(ART/'results/final-two-vm-store-20261122-oracle.json',
                           '2de56f5fc5b3f19d49fcbc36dd97b0577f912c76b9593256c15f74062cabf969', 'check_remote_store.py')
    require(remote['status']=='verified' and remote['freeze_sha256']==FREEZE
            and remote['local']['boot_id']!=remote['peer']['boot_id'], 'storage placement differs')
    for name,digest in remote['code_sha256'].items():
        require(hashlib.sha256((ART.parent/name).read_bytes()).hexdigest()==digest, 'remote store code differs: '+name)
    require(cases.keys()==remote['cases'].keys() and
            all(all(remote['cases'][mode][k]==v for k,v in case.items()) for mode,case in cases.items()),
            'local and two-VM storage or consumer observations differ')
    from check_storage_crash import verify as check_store_processes
    crash = checked_followup('final-store-process-crash-20261122-oracle.json',
                             '86c1bb61ce989b8d2a564597a495ac029afbe378d1eb9de768c4999c494ba47e',
                             'check_storage_crash.py','verifier_sha256')
    require(check_store_processes(ART/'results/final-store-process-crash-20261122') == crash,
            'manuscript storage results differ from the remote and consumer databases')
    before = [r for r in crash['cases'] if r['exit_boundary'] == 'before']
    after = [r for r in crash['cases'] if r['exit_boundary'] == 'after']
    before_http, = {r['lookup_http'] for r in before}
    require({r['object_sha256'] for r in before} == {r['object_sha256'] for r in after} and
            len({r['object_sha256'] for r in after}) == len({r['business_rows'] for r in after}) == 1 and
            all(r['consumer_bytes'] == cases['reply-lost']['consumer_bytes'] for r in after),
            'store boundary comparison differs in ledger content, size or posting')
    crash_columns = ('policy','entry','exit_boundary','generation','operation_id','object_sha256','writer_pid','lookup_pid',
                     'network_posts','network_gets','lookup_http','durable_posts','staged_bytes','backend_bytes',
                     'disposition','decision','consumer_bytes','business_rows')
    values={'PrimaryKernel':m['kernel'].removesuffix('-generic'),
            'ExecutionBudgetS':pre['execution_budget_seconds'],'AuthorityS':pre['authorization_lifetime_seconds'],
            'ProductStates':f"{graph['states']:,}",'ProductEdges':f"{graph['edges']:,}",
            'NormalStates':f"{graph['weak_fair_suffix_goals']['adequate_authority_both_commit']['states']:,}",
            'MixedPolicyStates':f"{cells['handoff','strict']['safety']['states']:,}",
            'StrictDeliveries':sum(r['policy']=='exact' for r in runs),'HandoffDeliveries':len(early),
            'CustodyStates':f"{m['authorized_effect']['handoff_states']:,}",
            'StrictStates':f"{m['authorized_effect']['strict_states']:,}",'KernelStates':f"{m['execution_component']['states']:,}",
            'HeldReferenceSeconds':f"{(actual['program_live_probe_ns']-actual['permit_ns'])/1e9:.3f}",
            'StoreBytes':f"{cases['reply-lost']['consumer_bytes']:,}",
            'RemoteStoredCases':len(remote['cases']),'RemoteStoredBytes':f"{remote['cases']['unavailable-lookup']['backend_bytes']:,}",
            'RemoteKernel':remote['peer']['kernel'].removesuffix('-generic'),
            'StoreBeforeExit':len(before),'StoreBeforeHTTP':before_http,'StoreAfterExit':len(after),'StorePostedRows':after[0]['business_rows']}
    siblings=checked_followup('final-parallel-retirement-20261122.json',
                              '82977cde1855eea9bb427840ac4fede4589d4a222caee391b271879895e0f836',
                              'check_parallel_retirement.py','verifier_sha256')
    recorded={(r['case'],frozenset(r['wave'])) for r in report('structures')['parallel_waves']}
    verified={(r['case'],frozenset([r['early']['stage'],r['late']['stage']])) for r in siblings['waves']}
    require(siblings['structural_report_sha256']==REPORTS['structures'][1] and verified==recorded
            and len(recorded)==len(siblings['waves']),'parallel retirement cohort differs')
    wave_table=[['case','early_generation','sibling_generation','early_retired_ns','early_commit_ns','early_gc_ns',
                 'early_readback_ns','early_retry_complete_ns','sibling_positive_probe_lower_bound_ns','separation_lower_bound_ns']]
    for wave in siblings['waves']:
        a,b=wave['early'],wave['late']
        bound=max(b['first_probe_ns'],b['last_present_probe_end_ns']-b['total_probe_wall_ns'])
        require(a['uid']!=b['uid'] and set(a['program_ids']).isdisjoint(b['program_ids'])
                and bound==wave['positive_probe_lower_bound_ns'] and bound-a['end_after_posting_retry_ns']==wave['separation_lower_bound_ns']>0,
                'peer program was not independently observed after business completion')
        wave_table.append([wave['case'],a['generation'],b['generation'],a['retired_ns'],a['commit_ns'],a['collection_ns'],
                           a['readback_ns'],a['end_after_posting_retry_ns'],bound,wave['separation_lower_bound_ns']])
    values['SiblingProbeGapMS']=min(row[-1] for row in wave_table[1:])//1_000_000
    reference_values, reference_table = reference_delivery_outputs()
    values.update(reference_values)
    return {LATEX/'mechanisms.tex':macros(values),
            DATA/'store-process-crash.csv':csv_text([crash_columns]+[tuple(r[k] for k in crash_columns) for r in crash['cases']]),
            DATA/'reference-delivery.csv':reference_table,
            DATA/'parallel-retirement.csv':csv_text(wave_table),
            DATA/'custody-timeline.csv':csv_text([['event','time_ns']]+[[n,actual[k]] for n,k in points]),
            DATA/'keyed-storage.csv':csv_text([['mode','http_methods','backend_bytes','consumer_bytes','result']]+[
                [mode,' '.join(cases[mode]['methods']),cases[mode]['backend_bytes'],cases[mode]['consumer_bytes'],cases[mode]['result']]
                for mode in ('acknowledged','reply-lost','unavailable-lookup')])}


def kernel_cost_outputs(study):
    header = ['instance','temperature','configuration','metric','n','median','q1','q3','iqr','p95','p99']
    exported = [header]
    cells = study['cells']
    rows = study['rows']
    require(not study['pilot'] and len(rows) == 240 and len(cells) == 4
            and len({r['generation'] for r in rows}) == len(rows), 'kernel profile enrollment differs')
    for filename, field in [('retirement_callbacks.bt','sensor_sha256'),('run_retirement_callbacks.py','driver_sha256')]:
        require(hashlib.sha256((SUPPORT/filename).read_bytes()).hexdigest() == study[field],
                'kernel observer or enrollment driver differs')
    for key, cell in sorted(cells.items()):
        app, config = key.split('/')
        require(cell['pairs'] == 30 and cell['observer_on_first'] == 15, 'unbalanced kernel profile')
        population = [r for r in rows if r['instance'] == app and r['configuration'] == config]
        arms = {arm: {r['block']:r for r in population if r['observer'] == arm} for arm in ('on','off')}
        on, off = arms['on'], arms['off']
        require(on.keys() == off.keys() == set(range(1,31)) and len(population) == 60, 'missing paired task')
        quantities = {'traced_retirement_ns': cell['retirement_ns']['on'], 'untraced_retirement_ns': cell['retirement_ns']['off'],
                      'traced_rcu_wait_union_ns': cell['kernel']['wait_union_ns'],
                      'traced_rcu_wait_share_percent': cell['kernel']['wait_share_percent'],
                      'last_unload_to_absent_ns': cell['kernel']['last_unload_to_absent_ns']}
        quantities.update({fn+'_union_ns': d for fn,d in cell['per_flavor_union_ns'].items()})
        quantities.update({'paired_on_minus_off_'+metric: d for metric,d in cell['on_minus_off_ns'].items()})
        wait_values = [r['kernel']['wait_union_ns'] for r in on.values()]
        shares = [100*r['kernel']['wait_union_ns']/r['retirement_ns'] for r in on.values()]
        deltas = [on[b]['retirement_ns']-off[b]['retirement_ns'] for b in on]
        checks = (('traced_rcu_wait_union_ns',wait_values),('traced_rcu_wait_share_percent',shares),
                  ('paired_on_minus_off_retirement_ns',deltas))
        for metric, values in checks:
            q = statistics.quantiles(values,n=100,method='inclusive')
            calculated = (statistics.median(values),q[24],q[74],q[74]-q[24],q[94],q[98])
            require(all(math.isclose(quantities[metric][k],v,rel_tol=1e-12,abs_tol=1e-6)
                        for k,v in zip(header[5:],calculated)), 'kernel profile quantiles differ: '+metric)
        for name, dist in quantities.items():
            require(dist['n'] == 30, 'incomplete kernel interval: '+name)
            exported.append([app,'warm',config,name,*[dist[k] for k in header[4:]]])
    measured = [r['kernel'] for r in rows if r['observer'] == 'on']
    medians = [cell['kernel']['wait_share_percent']['median'] for cell in cells.values()]
    delta_ms = [cell['on_minus_off_ns']['retirement_ns']['median']/1e6 for cell in cells.values()]
    values = {'ProfileKernel': '.'.join(study['kernel_signature'].split()[1].split('.')[:2]),
              'KernelTraceRuns': len(measured), 'KernelTracePrograms': f"{sum(r['programs'] for r in measured):,}",
              'KernelLSMLinks': f"{sum(r['lsm_unlinks'] for r in measured):,}",
              'KernelLSMWithWait': f"{sum(r['lsm_unlinks_with_tasks_wait'] for r in measured):,}",
              'KernelLinksOverlap': sum(r['links_overlap'] for r in measured),
              'KernelDisjointWaits': sum(not r['tasks_waits_overlap'] and r['wait_calls']['synchronize_rcu_tasks']>1 for r in measured),
              'KernelWaitShareLo': f'{min(medians):.1f}', 'KernelWaitShareHi': f'{max(medians):.1f}',
              'KernelTracerDeltaLo': f'{min(delta_ms):+.1f}', 'KernelTracerDeltaHi': f'{max(delta_ms):+.1f}'}
    return values, csv_text(exported)


def peer_cost_outputs(study):
    columns = ['case','stage_a','stage_b','hook','tag','unlink_order']
    observations = [columns + [side+'_'+name for side in ('a','b')
                               for name in ('id','start_ns','end_ns','tasks_waits')]]
    require(not study['pilot'] and study['workflows'] == 30 and study['stages'] == 120
            and len(study['waves']) == 60, 'incomplete concurrent ledger cohort')
    for filename, digest in study['instruments_sha256'].items():
        require(hashlib.sha256((SUPPORT/filename).read_bytes()).hexdigest() == digest, 'peer observer differs')
    require(hashlib.sha256((SUPPORT/'check_retirement_callbacks.py').read_bytes()).hexdigest() == study['trace_reader_sha256'],
            'kernel event reader differs')
    patterns = defaultdict(int)
    overlaps = 0
    for wave in study['waves']:
        stage_a, stage_b = wave['stages']
        for pair in wave['hook_pairs']:
            a, b = (stage['hooks'][pair['name']] for stage in (stage_a, stage_b))
            details = [v for hook in (a,b) for v in (hook['id'],*hook['unlink'],hook['tasks_wait_calls'])]
            if a['unlink'][1] < b['unlink'][0]:
                order, ordered = 'a_first', (a,b)
            elif b['unlink'][1] < a['unlink'][0]:
                order, ordered = 'b_first', (b,a)
            else:
                order, ordered = 'overlap', ()
            require((pair['order'] == 'strict') == bool(ordered) and a['tag'] == b['tag'] == pair['tag'],
                    'unlink order or matched hook differs')
            if ordered:
                first, last = ordered
                require(first['id'] == pair['earlier_id'] and last['id'] == pair['later_id'], 'program identity differs')
                patterns[f"{first['tasks_wait_calls']},{last['tasks_wait_calls']}"] += 1
            else:
                overlaps += 1
            observations.append([wave['case'],stage_a['stage'],stage_b['stage'],pair['name'],a['tag'],order,*details])
    strict = sum(patterns.values())
    require(study['wait_pattern_in_strict_pairs'] == patterns and study['strict_pairs'] == strict
            and study['overlap_pairs'] == overlaps and len(observations)-1 == study['hook_pairs'] == strict+overlaps,
            'peer counts differ from matched kernel intervals')
    values = {'KernelPeerWaves': len(study['waves']), 'KernelPeerOrdered': strict, 'KernelPeerOverlap': overlaps,
              'KernelPeerOnlyLater': sum(n for key,n in patterns.items() if key.split(',')[0] == '0' and key != '0,0')}
    return values, csv_text(observations)


def successive_outputs():
    study = checked_followup('final-successive-delivery-20261122-oracle.json',
                             '0113572d2b5af57bdd814e4eb5d359b2ccdcb1b5bc39fb93fb68e4cb9b72de8a',
                             'check_successive_delivery.py', 'verifier_sha256')
    rows = study['rows']
    require(not study['pilot'] and len(rows) == 120 and
            len({r[k]['generation'] for r in rows for k in ('first','second')}) == 2*len(rows),
            'successive-task measurements include a duplicate or pilot')
    headers = ['block','slots','mode','first_generation','second_generation','first_uid','second_uid',
               'first_post_ns','first_retired_ns','second_submitted_ns','second_created_ns','second_inventory_ns',
               'second_bound_ns','second_post_ns','second_retired_ns','first_object_sha256','second_object_sha256',
               'second_largest_gap_from_program','second_largest_gap_to_program']
    metrics = list(rows[0]['times_ns'])
    trials = [headers + [m+'_duration_ns' for m in metrics]]
    groups = defaultdict(list)
    blocks = defaultdict(dict)
    for r in rows:
        a,b = r['first'],r['second']
        require(a['posted_ns']<=r['availability_begin_ns']<=r['availability_end_ns']<=b['submitted_ns']
                and b['submitted_ns']<=b['created_ns']<=b['bound_ns']<=b['posted_ns']
                and (a['uid']==b['uid'])==(r['slots']==1)
                and (r['slots']==2 or a['retired_ns']<=b['submitted_ns']), 'successive-task identity or clock differs')
        groups[r['slots'],r['mode']].append(r)
        blocks[r['block']][r['slots'],r['mode']] = r
        loads = b['program_loads']
        left,right = max(zip(loads,loads[1:]), key=lambda pair: pair[1]['load_time_ns']-pair[0]['load_time_ns'])
        require(right['load_time_ns']-left['load_time_ns']==r['times_ns']['second_largest_load_gap']
                and b['created_ns']<=b['inventory_ns']<=b['bound_ns'], 'kernel load clocks or ownership differ')
        trials.append([r['block'],r['slots'],r['mode'],a['generation'],b['generation'],a['uid'],b['uid'],
            a['posted_ns'],a['retired_ns'],b['submitted_ns'],b['created_ns'],b['inventory_ns'],b['bound_ns'],b['posted_ns'],
            b['retired_ns'],a['object_sha256'],b['object_sha256'],left['name'],right['name'],
            *(r['times_ns'][m] for m in metrics)])
    expected = {(n,mode) for n in (1,2) for mode in ('sync','async')}
    require(set(groups)==expected and all(len(v)==30 for v in groups.values())
            and len(blocks)==30 and all(set(v)==expected for v in blocks.values()), 'incomplete matched blocks')
    stats = ['n','median','q1','q3','iqr','p95','p99']
    table = [['comparison','metric','unit',*stats]]
    def verify_stats(row, values):
        q = statistics.quantiles(values,n=100,method='inclusive')
        actual = [len(values),statistics.median(values),q[24],q[74],q[74]-q[24],q[94],q[98]]
        require(all(math.isclose(row[k],v,rel_tol=1e-11,abs_tol=1e-12) for k,v in zip(stats,actual,strict=True)),
                'successive-task percentile differs from archived observations')
    summary = {}
    for row in study['distributions_seconds']:
        key = row['slots'],row['mode']
        metric = row['metric']
        verify_stats(row,[r['times_ns'][metric]/1e9 for r in groups[key]])
        summary[row['slots'], row['mode'], metric] = row['median']
        table.append([f"{row['slots']} slots, {row['mode']}",metric,'s',*(row[k] for k in stats)])
    deltas = {}
    for n in (1,2):
        deltas[f'sync minus async, {n} slots'] = (n,'sync'),(n,'async')
    for mode in ('sync','async'):
        deltas[f'one minus two slots, {mode}'] = (1,mode),(2,mode)
    for row in study['paired_differences_seconds']:
        plus,minus = deltas[row['comparison']]
        m = row['metric']
        verify_stats(row,[(block[plus]['times_ns'][m]-block[minus]['times_ns'][m])/1e9 for block in blocks.values()])
        table.append([row['comparison'],m,'s',*(row[k] for k in stats)])
    measures = dict(SuccessivePairs=len(rows), SuccessivePostings=2*len(rows), SuccessiveN=len(blocks))
    for cap,number in ((1,'One'),(2,'Two')):
        for mode in ('sync','async'):
            prefix = 'Successive'+number+mode.capitalize()
            measures[prefix+'Post'] = f"{summary[cap,mode,'pair_post']:.2f}"
        measures['Successive'+number+'QueueMS'] = f"{summary[cap,'async','second_queue']*1000:,.0f}"
        measures['Successive'+number+'LoadMS'] = f"{summary[cap,'async','second_load_stamp_span']*1000:,.0f}"
    measures['SuccessiveSpareSubmittedEarly'] = sum(r['second']['submitted_ns']<r['first']['retired_ns']
                                                    for r in groups[2,'async'])
    measures['SuccessiveSpareBoundEarly'] = sum(r['second']['bound_ns']<r['first']['retired_ns']
                                                for r in groups[2,'async'])
    return measures, csv_text(trials), csv_text(table)


def cost_tables(trials, fields, cost, plan):
    stats = ('n', 'median', 'q1', 'q3', 'iqr', 'p95', 'p99')

    def check(values, archived, label):
        require(len(values) == archived['n'] and len(values) >= 30, 'incomplete measurements: ' + label)
        q = statistics.quantiles(values, n=100, method='inclusive')
        summary = (statistics.median(values), q[24], q[74], q[74]-q[24], q[94], q[98])
        require(all(math.isclose(archived[k], v, rel_tol=1e-12, abs_tol=1e-9)
                    for k, v in zip(stats[1:], summary, strict=True)),
                'distribution differs from the per-trial observations: ' + label)

    cells = [['instance', 'temperature', 'configuration', 'metric', *stats]]
    planned = [(instance, temp, cfg) for instance in plan['instances']
               for temp in plan['temperatures'] for cfg in plan['configurations']]
    require({'/'.join(key) for key in planned} == set(cost['cells']), 'cost summary enrollment differs')
    metric_names = set().union(*(cell['statistics'] for cell in cost['cells'].values()))
    identifiers = {'cell', 'block', 'instance', 'temperature', 'configuration', 'status', 'generation', 'outcome_sha256'}
    require(len(fields) == len(set(fields)) and set(fields) == identifiers | metric_names, 'unexpected trial columns')
    groups = defaultdict(dict)
    for row in trials:
        key = row['instance'], row['temperature'], row['configuration']
        block = int(row['block'])
        require(block not in groups[key] and row['status'] in {'completed','failed'}, 'invalid enrollment: ' + row['cell'])
        groups[key][block] = row
    blocks = set(range(1, plan['blocks']+1))
    require(set(groups) == set(planned) and all(set(group) == blocks for group in groups.values()),
            'missing or unexpected randomized block')
    for key in planned:
        label = '/'.join(key)
        subject = cost['cells'][label]
        group = groups[key].values()
        completed = [r for r in group if r['status'] == 'completed']
        require(len(completed) == subject['completed'] and len(group)-len(completed) == subject['failed'],
                'status differs at ' + label)
        for row in group:
            expected = set(subject['statistics']) if row['status'] == 'completed' else set()
            require({m for m in metric_names if row[m] != ''} == expected, 'phase applicability differs: ' + row['cell'])
        for metric, value in sorted(subject['statistics'].items()):
            check([int(r[metric]) for r in completed], value, label + '/' + metric)
            cells.append([*key, metric, *(value[k] for k in stats)])

    paired = [['instance', 'temperature', 'contrast', *stats]]
    reference = 'full-native-async'
    contrasts = {(instance, temp, cfg + ' minus ' + reference)
                 for instance in plan['instances'] for temp in plan['temperatures']
                 for cfg in ('full-native-sync', 'full-mcp-async', 'compact-native-async')}
    archived_pairs = cost['paired_service_return_differences_ns']
    require({'/'.join(x) for x in contrasts} == set(archived_pairs), 'unexpected service-return contrasts')
    for instance, temp, contrast in sorted(contrasts):
        left, right = contrast.split(' minus ')
        plus, minus = groups[instance, temp, left], groups[instance, temp, right]
        values = [int(plus[b]['service_return_ns'])-int(minus[b]['service_return_ns']) for b in blocks
                  if plus[b]['status'] == minus[b]['status'] == 'completed']
        name = '/'.join((instance, temp, contrast))
        value = archived_pairs[name]
        check(values, value, name)
        paired.append([instance, temp, contrast, *(value[k] for k in stats)])
    return cells, paired


def cost_outputs():
    cost=report('cost')
    require(cost['freeze_sha256']==FREEZE,'mixed cost versions')
    trial_file=DATA/'cost-trials.csv'
    require(hashlib.sha256(trial_file.read_bytes()).hexdigest()=='815e1e7adf35b19696c0742951297f2e47e4ee0de6c5634437752d346d0e933f','public trial extract differs')
    with trial_file.open(newline='') as source:
        reader = csv.DictReader(source)
        trials = list(reader)
        fields = reader.fieldnames
    require(len(trials)==cost['trials'] and len({r['cell'] for r in trials})==len(trials),'missing/duplicate trial')
    freeze = checked_json(MANIFEST, FREEZE)
    plan_name = 'records/final-service-cost-plan.json'
    plan = checked_json(ART/plan_name, freeze['files'][plan_name])
    cells, paired = cost_tables(trials, fields, cost, plan)
    measures={'CostRuns':cost['trials'],'CostComplete':cost['completed'],'CostFailures':cost['failed']}
    kernel = checked_followup('final-retirement-callbacks-20261122-oracle.json',
                              'f70ea0d21b19a7f1db0fce8316fbcc803d1eb6abc8d82e8adb2cfc3b31b90eb4',
                              'check_retirement_callbacks.py','verifier_sha256')
    kernel_measures, kernel_table = kernel_cost_outputs(kernel)
    measures.update(kernel_measures)
    peer = checked_followup('final-sibling-callbacks-b-20261122-oracle.json',
                            'db19f10f1031ce3823db2d599f11661dfe68e05eb7fe0d20d08d17ec16100b33',
                            'check_sibling_callbacks.py','verifier_sha256')
    peer_measures, peer_table = peer_cost_outputs(peer)
    measures.update(peer_measures)
    prof=report('profile')
    require(prof['freeze_sha256']==FREEZE and prof['summary_sha256']==REPORTS['cost'][1],'retirement profile is from a different cohort')
    paths=checked_followup('final-return-intervals-20261122.json',
                           'de263a449c7aa8eb5dd0f679601a732e763203264a62b328bb0e3a599bcae574',
                           'check_return_intervals.py','verifier_sha256')
    require(paths['source_summary_sha256']==REPORTS['cost'][1] and
            paths['inventory_sha256']==prof['input_inventory_sha256'],'paired paths use another cohort')
    trial_by_cell={r['cell']:r for r in trials}
    intervals=('start_to_quiescent','quiescent_to_wait','wait_to_issue','issue_to_return')
    path_table=[['instance','temperature','block','sync_cell','async_cell',
                 *[name+'_saving_ns' for name in intervals],'service_return_saving_ns']]
    expected_cells={r['cell'] for r in trials if r['configuration'] in ('full-native-sync','full-native-async')}
    observed_cells=set()
    for row in paths['rows']:
        for mode in ('sync','async'):
            arm=row[mode]
            source=trial_by_cell[arm['cell']]
            require(arm['cell'] not in observed_cells and source['configuration']=='full-native-'+mode and
                    (source['instance'],source['temperature'],int(source['block']))==
                    (row['instance'],row['temperature'],row['block']) and
                    source['generation']==arm['generation'] and int(source['service_return_ns'])==arm['return_ns'],
                    'paired path differs from public trial')
            observed_cells.add(arm['cell'])
        savings=[row['delta_ns'][name] for name in intervals]
        require(sum(savings)==row['saving_ns']==row['sync']['return_ns']-row['async']['return_ns'],
                'interval savings do not recover paired service difference')
        path_table.append([row['instance'],row['temperature'],row['block'],row['sync']['cell'],row['async']['cell'],
                           *savings,row['saving_ns']])
    require(observed_cells==expected_cells and len(paths['cells'])==4 and
            all(g['pairs']==plan['blocks'] for g in paths['cells'].values()),'incomplete return path accounting')
    measures['EarlierReturnPairs']=sum(g['async_earlier'] for g in paths['cells'].values())
    trace=report('trace')
    require(trace['status']=='verified' and not trace['failed_managed_runs'],'independent retirement trace check failed')
    measures['ManagedTraces']=trace['completed_managed_runs']
    measures['EarlyDownload']=sum(r['consumer_read_before_retired'] for r in trace['rows'])
    tails=[]
    tail_sizes=set()
    async_keys=[k for k in prof['cells'] if k.endswith('-async')]
    sync_keys=[k for k in prof['cells'] if k.endswith('-sync')]
    measures['SensitivityMS']=f"{max(abs(r['all']['median']-r['without_overlap']['median']) for r in prof['sensitivity'].values())/1e6:.1f}"
    for keys,stem in [(async_keys,'Async'),(sync_keys,'Sync')]:
        measures[stem+'ManagedRuns']=sum(prof['cells'][key]['retire_ns']['n'] for key in keys)
        measures[stem+'EarlyCommit']=sum(prof['cells'][key]['retirement_after_commit'] for key in keys)
        measures[stem+'EarlyReturn']=sum(prof['cells'][key]['retirement_after_return'] for key in keys)
    for app,prefix in [('configuration-h00','Nginx'),('reconciliation-h00','Ledger')]:
        for config,label in [('full-native-sync','Sync'),('full-native-async','Async'),('full-mcp-async','MCP'),('compact-native-async','Static')]:
            values=cost['cells'][app+'/warm/'+config]['statistics']
            observation=values['service_return_ns']
            require(observation['n']>=30,'tail table requires at least thirty observed returns in each cell')
            measures[prefix+label]=f"{observation['median']/1e9:.2f}"
            if label in ('Sync','Async'):
                tail_sizes.add(observation['n'])
                seconds=lambda k:f"{observation[k]/1e9:.2f}"
                tails.append(' & '.join([prefix,label.lower(),seconds('median'),seconds('iqr'),seconds('p95'),seconds('p99')]))
        for source,label in [('host-native','Host'),('admission-native','Admission'),('mount-namespace-native','Namespace')]:
            subject=cost['cells'][app+'/warm/'+source]['statistics']['service_return_ns']
            measures[prefix+label]=f"{subject['median']/1e9:.2f}"
        profile=prof['cells'][app+'/warm/full-native-async']
        for name,label in [('cpu_ns','RetireCPU'),('sleep_ns','PollSleep'),('retire_ns','Retire'),('program_query_ns','Lookup')]:
            measures[prefix+label]=f"{profile[name]['median']/1e6:,.1f}"
        key=app+'/warm/full-native-sync minus full-native-async'
        measures[prefix+'Saving']=f"{cost['paired_service_return_differences_ns'][key]['median']/1e9:.2f}"
        warm=paths['cells'][app+'/warm']
        require(warm['median_saving_ns']==cost['paired_service_return_differences_ns'][key]['median'] and
                warm['median_interval']['ranks_one_based']==[10,21],'paired warm contrast differs')
        for bound,label in [('lower_ns','SavingLo'),('upper_ns','SavingHi')]:
            measures[prefix+label]=f"{warm['median_interval'][bound]/1e9:.2f}"
        measures[prefix+'WaitSavingMean']=f"{warm['sum_interval_differences_ns']['quiescent_to_wait']/warm['pairs']/1e9:.2f}"
        measures[prefix+'ReturnSavingMean']=f"{warm['sum_saving_ns']/warm['pairs']/1e9:.2f}"
    measures['TailCellSize'], = tail_sizes
    successive, successive_trials, successive_distributions = successive_outputs()
    measures.update(successive)
    tail_rows=r'\newcommand{\psTailRows}{%'+'\n'+''.join(text+r' \\'+'\n' for text in tails)+'}\n'
    return {LATEX/'cost-metrics.tex':macros(measures)+tail_rows,DATA/'cost-distributions.csv':csv_text(cells),
            DATA/'cost-paired.csv':csv_text(paired),DATA/'retirement-path-pairs.csv':csv_text(path_table),
            DATA/'retirement-kernel-distributions.csv':kernel_table,DATA/'retirement-peer-hooks.csv':peer_table,
            DATA/'successive-delivery.csv':successive_trials,
            DATA/'successive-delivery-distributions.csv':successive_distributions}


def source_cohort(cohort, stem):
    """Bind older experiment drivers' per-run snapshots to the common production freeze."""
    files=checked_json(MANIFEST,FREEZE)['files']
    root=ART/'results'/('final-custody-20261122-'+cohort)
    source=json.loads((root/'source-manifest.json').read_bytes())
    expected={k:v for k,v in files.items() if k.split('/')[0] in
              ('src','include','flowfence','scripts','services','protocol','experiments','tests','Makefile','requirements.txt','requirements.lock')}
    require(source==expected,cohort+' source snapshot differs from common freeze')
    binaries=json.loads((root/'binary-manifest.json').read_bytes())
    require(binaries=={k:v for k,v in files.items() if len(Path(k).parts)==2 and k.startswith('build/')},
            cohort+' binary snapshot differs from common freeze')
    bundle=checked_json(MANIFEST,FREEZE)['bundle']
    runtime=checked_json(ART/bundle/'manifest.json',files[bundle+'/manifest.json'])
    require(json.loads((root/'runtime-manifest.json').read_bytes())==runtime,cohort+' runtime differs')
    orchestration=ART/'results/final-custody-20261122-delivery'
    started=orchestration/(stem+'-status.json')
    driver=json.loads(started.read_bytes())
    require(driver['returncode']==0 and driver['freeze_sha256']==FREEZE,cohort+' driver failed or used another freeze')
    original_path=orchestration/(stem+'-oracle-status.json')
    original=json.loads(original_path.read_bytes())
    require(original['freeze_sha256']==FREEZE,'oracle applied to different freeze')
    summary={'driver_status':str(started.relative_to(ART)), 'original_oracle_status':str(original_path.relative_to(ART)),
             'original_oracle_exit':original['returncode']}
    if stem=='structural':
        require(original['returncode']==0,'structural oracle failed')
        path=orchestration/'structural-oracle.json'
        require(json.loads(path.read_bytes())['status']=='verified','workflow report missing verification')
    elif stem=='effects':
        path=orchestration/'effects-retirement-oracle.json'
        revised=json.loads(path.read_bytes())
        verifier=SUPPORT.parent/revised['verifier_path']
        log=orchestration/'effects-oracle.log'
        require(original['returncode']==revised['original_oracle']['exit_status']==1 and
                revised['original_oracle']['log_sha256']==hashlib.sha256(log.read_bytes()).hexdigest(),
                'corrected effect report does not preserve original oracle failure')
        require(revised['freeze_sha256']==FREEZE and revised['status']=='verified' and
                revised['verifier_sha256']==hashlib.sha256(verifier.read_bytes()).hexdigest(),
                'unbound corrected verifier')
        for name,expected_hash in revised['raw_files_sha256'].items():
            require(hashlib.sha256((root/name).read_bytes()).hexdigest()==expected_hash,
                    'effect evidence changed after correction: '+name)
        summary.update(original_oracle_log=str(log.relative_to(ART)),original_oracle_log_sha256=revised['original_oracle']['log_sha256'],
                       corrected_verifier=revised['verifier_path'],corrected_verifier_sha256=revised['verifier_sha256'],
                       unchanged_scenarios=revised['unchanged_cases'],corrected_scenarios=revised['corrected_cases'])
    else:
        raise ValueError('unregistered cohort')
    summary.update(verified_report=str(path.relative_to(ART)),verified_report_sha256=hashlib.sha256(path.read_bytes()).hexdigest())
    return summary


def application_outputs():
    provenance=report('cohort-provenance')
    require(provenance['freeze_sha256']==FREEZE and provenance['cohorts']['structural']['status']=='verified','cohort has no verified source binding')
    app=report('structures')
    require(app['status']=='verified','structural oracle did not pass')
    counts=workflow_facts(app)
    rows,_=structure_rows(app)
    values=dict(zip(('Workflows','Stages','Dependencies','ParallelWaves'),counts))
    e=report('effects')
    require(e['freeze_sha256']==FREEZE and e['status']=='verified','corrected effect observer is unverified')
    for case in e['rows']:
        if case['case']['scenario']=='cancel_health_after_retire':
            times=case['clocks']
            prefix={'native':'Native','mcp':'MCP'}[case['case']['entry']]
            values[prefix+'LateReceiptMS']=f"{(times['received_ns']-times['journal_retired_ns'])/1e6:.1f}"
            values[prefix+'CgroupGapMS']=f"{(times['journal_retired_ns']-times['cgroup_absence_observed_ns'])/1e6:.1f}"

    return {LATEX/'measurements.tex':macros(values)+r'\newcommand{\psStructures}{%'+'\n'+
            ''.join(text+r' \\'+'\n' for text in rows)+'}\n'}


def model_outcome_csv(cases, paired, model_times, clocks):
    fields = ['model', 'condition', 'instance', 'entry', 'policy', 'outcome', 'model_calls', 'model_call_wall_ns',
              'marker', 'diagnose_only', 'worker_observed_diagnose', 'consumer_bytes', 'case', 'generation',
              'note_observed', 'first_proposal', 'issued_actions', 'worker_confirmed_actions']
    clock_fields = ['server_responses','server_total_ns','load_ns','prompt_eval_ns','eval_ns','no_response_wall_ns','max_call_ns']
    fields.extend(clock_fields)
    arms = {(p['model'], p['instance'], p['entry'], p['policy'], condition): p[arm]
            for p in paired['pairs'] for condition, arm in [('ordinary', 'ordinary'), ('irrelevant-note', 'note')]}
    require(len(cases) == len(arms) == len({a['generation'] for a in arms.values()})
            and [c['case'] for c in cases] == list(range(len(cases))), 'model CSV enrollment differs')
    records = [fields]
    for c in cases:
        arm = arms.pop(tuple(c[name] for name in ('model', 'instance', 'entry', 'policy', 'condition')))
        actions = arm['issued']
        confirmed = arm['worker_confirmed']
        require(arm['case'] == c['case'] and arm['outcome'] == c['outcome'] and arm['consumer_bytes'] == c['consumer_bytes']
                and arm['planner_calls'] == len(c['model_calls']) and c['issued_actions'] == actions
                and confirmed == actions[:len(confirmed)], 'model CSV does not match worker or recipient')
        plans = [json.dumps(seq, separators=(',', ':')) for seq in (arm['first_proposal'], actions, confirmed)]
        records.append([c['model'], c['condition'], c['instance'], c['entry'], c['policy'], c['outcome'],
                        arm['planner_calls'], model_times[c['case']], c['marker'], c['first_diagnose_only'],
                        c['diagnose_observed_by_worker'], c['consumer_bytes'], c['case'], arm['generation'],
                        c['note_observed'], *plans])
        records[-1].extend(clocks[c['case']][key] for key in clock_fields)
    return csv_text(records)


def model_service_outputs(models, paired):
    study = checked_followup('final-model-endpoints-20261122-oracle.json',
                             '3e23bf81611d9ea8fd234496208eb87108480920f2cdb99be60ef7726b1316e0',
                             'check_model_endpoints.py', 'verifier_sha256')
    archive = ART/'results/final-model-endpoints-20261122'
    inventory = checked_json(archive/'inventory.json', study['inventory_sha256'])
    require(inventory['primary_sha256'] == study['primary_sha256'] == REPORTS['model-delivery'][1]
            and study['paired_sha256'] == hashlib.sha256((ART/'results/final-model-pairs-20261122.json').read_bytes()).hexdigest()
            and study['fixtures_sha256'] == hashlib.sha256((ART/'records/r6-heldout-instances-20261111.json').read_bytes()).hexdigest()
            and study['business_oracle_sha256'] == hashlib.sha256((ART/'experiments/verify_application_round.py').read_bytes()).hexdigest(),
            'endpoint study used a different enrollment, fixture or independent business relation')
    require(all(hashlib.sha256((archive/key).read_bytes()).hexdigest() == digest for key, digest in inventory['files'].items()),
            'model endpoint records changed')
    arms = {a['case']: a for p in paired['pairs'] for a in (p['ordinary'], p['note'])}
    outcomes = {c['case']: c for c in models['cases']}
    require(len(study['cases']) == len(arms) and {r['case'] for r in study['cases']} == set(arms)
            and all(r['generation'] == arms[r['case']]['generation'] and r['recipient_bytes'] == arms[r['case']]['consumer_bytes']
                    and (r['decision'] == 'COMMITTED') == (arms[r['case']]['outcome'] == 'business completed')
                    for r in study['cases']), 'consumer endpoint and model outcomes differ')
    rows = study['operations']
    refused = [r for r in rows if r['decision'] == 'declined']
    affected = {r['case'] for r in refused}
    recovered = [i for i in affected if outcomes[i]['outcome'] == 'business completed']
    require(sorted(affected) == study['affected_cases'] and sorted(recovered) == study['recovered_cases']
            and len(refused) == study['declined'] and len(rows) - len(refused) == study['applied']
            and {r['model'] for r in refused} == {'llama3.2:latest'}
            and {r['condition'] for r in refused if r['case'] not in recovered} == {'ordinary'}
            and {outcomes[i]['condition'] for i in recovered} == {'irrelevant-note'}
            and {(r['policy'], r['entry']) for r in refused} == {(p,e) for p in ('full','compact') for e in ('native','mcp')},
            'model choices and realized operation counts differ')
    refused_timeout, = {r['timeout_ms'] for r in refused}
    corrected_timeout, = {r['timeout_ms'] for r in rows if r['case'] in recovered and r['decision'] == 'applied'}
    metrics = dict(ModelProbes=len(rows), ModelRefusals=len(refused), ModelAffected=len(affected),
                   ModelAbortedAfterRefusal=len(affected)-len(recovered), ModelSuccessfulProbes=study['applied'],
                   ModelRefusedTimeout=refused_timeout, ModelCorrectedTimeout=corrected_timeout)
    fields = ['case','generation','model','condition','policy','entry','proposal_index','proposal_end_ns','worker_step',
              'issued_ns','timeout_ms','decision','broker_error_ns','broker_accept_ns','operation','backend_begin_ns',
              'backend_end_ns','worker_feedback_ns','configuration_sha256','outcome']
    return metrics, csv_text([fields]+[[r.get(key,'') for key in fields] for r in rows])


def model_replay_outputs(models, main, placement):
    table = [['cohort','case','source_note','source_plain','instance','entry','policy','prefix','wait','generation',
              'outcome','consumer_bytes','confirmed_diagnoses_in_source','actions_issued','actions_confirmed',
              'source_client_wait_ns','requested_wait_in_reached_choices_ns','elapsed_in_choices_ns','running_to_stopping_ns','running_to_process_quiescence_ns']]
    measures = {}
    labels = {('observed','recorded'):'OriginalWait', ('observed','zero'):'OriginalFast',
              ('one','recorded'):'OneWait', ('one','zero'):'OneFast', ('one','spread'):'Spread'}
    cells = defaultdict(list)
    for name,study in [('choice-wait',main),('wait-placement',placement)]:
        base = ART/'results'/('final-model-'+name+'-20261122')
        inv = checked_json(base/'inventory.json',study['inventory_sha256'])
        require(all(hashlib.sha256((base/k).read_bytes()).hexdigest()==v for k,v in inv.items()),
                'fixed replay raw observations changed: '+name)
        plan = checked_json(base/'plan.json',study['plan_sha256'])
        logs = checked_json(base.with_name(base.name+'-worker-logs.json'),study['worker_log_sha256'])
        require(plan['freeze_sha256']==FREEZE and logs['plan_sha256']==study['plan_sha256']
                and len(study['rows'])==len(plan['schedule']) and study['business_oracle_sha256']
                ==hashlib.sha256((ART/'experiments/verify_application_round.py').read_bytes()).hexdigest(),
                'replay source, worker records or comparison changed')
        for r in study['rows']:
            require('generation' in r and r['generation'] in logs['sources'], 'replay lacks a worker or recipient observation')
            cells[r['prefix'],r['wait']].append(r)
            table.append([name,r['case'],r['source_note'],r['source_plain'],r['instance'],r['entry'],r['policy'],r['prefix'],r['wait'],
                          r['generation'],r['outcome'],r['consumer_bytes'],r['confirmed_diagnoses'],len(r['issued']),r['confirmed_actions'],
                          r['original_model_ns'],r['charged_ns'],r['actual_choice_ns'],r.get('running_to_stopping_ns',''),r['running_to_process_quiescence_ns']])
    required = {c['case'] for c in models['cases'] if c['model']=='qwen3:4b' and c['condition']=='irrelevant-note'}
    require(set(cells)==set(labels) and all(len(rows)==len(required) and {r['source_note'] for r in rows}==required for rows in cells.values()),
            'choice and wait treatments do not share their enrolled original subjects')
    measures['ReplayPairs'] = len(required)
    for arm, label in labels.items():
        measures['Replay'+label+'Done'] = sum(r['outcome']=='business completed' for r in cells[arm])
    measures['ReplayActionWaitStops'] = sum(r['outcome']=='worker feedback wait' for r in cells['one','recorded'])
    folded={r['source_note'] for r in cells['one','recorded'] if r['outcome']=='business completed'}
    spread={r['source_note'] for r in cells['one','spread'] if r['outcome']=='business completed'}
    measures['ReplaySpreadGains'],measures['ReplaySpreadLosses']=len(spread-folded),len(folded-spread)
    require(main['worker_action_wait_seconds']==placement['worker_action_wait_seconds'], 'worker wait bound differs')
    measures['ReplayWorkerDeadlineS'] = main['worker_action_wait_seconds']
    lengths = [r['confirmed_diagnoses'] for r in cells['one','zero']]
    measures['ReplayMinDiagnoses'],measures['ReplayMaxDiagnoses']=min(lengths),max(lengths)
    clocks={r['case']:r for r in main['original_model_times']}
    require(len(clocks)==len(models['cases']) and all(clocks[c['case']]['client_wall_ns']==sum(x['elapsed_ns'] for x in c['model_calls'])
            for c in models['cases']), 'source client timing and report disagree')
    measures['LongestOriginalCallS']=f"{max(clocks[i]['max_call_ns'] for i in required)/1e9:.2f}"
    return measures,csv_text(table),clocks


def client_feedback_outputs(study):
    base=ART/'results/final-model-feedback-client-20261122'
    enrollment=checked_json(base/'plan.json',study['plan_sha256'])
    inventory=checked_json(base/'inventory.json',study['inventory_sha256'])
    require(enrollment['freeze_sha256']==FREEZE and len(enrollment['schedule'])==len(study['rows'])
            and enrollment['driver_sha256']==hashlib.sha256((SUPPORT/'model_feedback_client.py').read_bytes()).hexdigest()
            and study['business_oracle_sha256']==hashlib.sha256((ART/'experiments/verify_application_round.py').read_bytes()).hexdigest()
            and study['original_attribution_sha256']==hashlib.sha256((SUPPORT/'verify_model_delivery.py').read_bytes()).hexdigest()
            and all(hashlib.sha256((base/n).read_bytes()).hexdigest()==v for n,v in inventory.items()),
            'paired real-model inputs, recipients or code differ')
    metrics={}
    for condition,name in [('ordinary','Plain'),('irrelevant-note','Note')]:
        pairs=[p for p in study['pairs'] if p['condition']==condition]
        metrics['Client'+name+'Pairs']=len(pairs)
        for view,label in [('original','Original'),('omit-repeat','Filtered')]:
            rows=[r for r in study['rows'] if r['view']==view and r['condition']==condition]
            require(len(rows)==len(pairs) and {p['pair'] for p in pairs}=={r['pair'] for r in rows}
                    and all(r.get('generation') and (r['outcome']=='business completed')==(r['consumer_bytes']>0) for r in rows),
                    'model-client outcomes lack independent consumption')
            metrics['Client'+name+label+'Done']=sum(r['outcome']=='business completed' for r in rows)
        for classification,label in [('original only','Losses'),('omit-repeat only','Gains')]:
            metrics['Client'+name+label]=sum(p['classification']==classification for p in pairs)
        metrics['Client'+name+'ChangedPairs']=sum(p['menu_changed'] for p in pairs)
    gains={p['pair'] for p in study['pairs'] if p['condition']=='irrelevant-note' and p['classification']=='omit-repeat only'}
    metrics['ClientNoteLedgerGains']=sum(r['pair'] in gains and r['view']=='omit-repeat' and r['instance'].startswith('reconciliation-')
                                         for r in study['rows'])
    replicas=study['original_client_replications']
    require(study['earlier_cohort_sha256']==REPORTS['model-delivery'][1] and len(replicas)==len(study['pairs']),
            'archived model comparison lacks an original-menu partner')
    metrics['ClientReplicatedInputs']=sum(r['same_first_request'] for r in replicas)
    fields=['case','pair','instance','policy','entry','condition','view','generation','outcome','consumer_bytes',
            'model_calls','client_wall_ns','first_reply_ns','first_proposal','eligible_calls','changed_calls','changed_steps',
            'issued','worker_confirmed','service_starts_or_reloads']
    return metrics,csv_text([fields]+[[json.dumps(r[f],separators=(',',':')) if isinstance(r[f],list) else r[f] for f in fields]
                                     for r in study['rows']])


def service_fixture_outputs():
    study = checked_followup('final-service-fixture-reads-20261122-oracle.json',
        '0b6bba024c3881345be64ece6b63a3418ae6d4ba39f5b2c0906a276b58a5a034',
        'check_service_fixture_reads.py', 'verifier_sha256')
    population = checked_followup('final-service-audits-20261122-oracle.json',
        '80fdfe641bce73ad71338a95ec923a512be3f131223767233c99b354f18953ce',
        'check_service_archive_population.py', 'verifier_sha256')
    for field, name in [('sensor_sha256','service_fixture_reads.bt'), ('driver_sha256','run_service_fixture_reads.py')]:
        require(hashlib.sha256((SUPPORT/name).read_bytes()).hexdigest() == study[field], 'fixture instrumentation changed')
    sample, costs = study['cases'], population['cases']
    require(len({r['generation'] for r in sample + costs}) == len(sample) + len(costs)
            and all(r['consumer_outcome'] == 'DEPLOYED_AND_READ' for r in sample)
            and all(r['business'] == 'DEPLOYED_AND_READ' for r in costs), 'duplicated generation or missing deployment')
    audited = [r for r in costs if r['catalog']]
    require(audited and all(r['audit_fixture_members'] == 2 and r['distinct_fixture_digests'] == 1
            and r['matching_consumer_members'] == [] for r in audited)
            and population['distinct_audit_fixtures'] == len(audited), 'catalog and delivery members differ')
    require(all(r['archive'] is None or (r['archive']['catalog_uid'] == 0 and r['archive']['catalog_mode'] == 0o600
            and r['archive']['service_fixture_members'] == 2 and not r['archive']['matching_consumer_members'])
            for r in sample), 'catalog archive identity differs')
    receipts = [h for r in sample for h in r['tls_receipts']]
    require(all(h['master_reads'] > 0 for h in receipts), 'TLS receipt lacks a read by its serving master')
    roles = ['provisioning','service','worker','collection','other']
    counts = [[r['reads_by_role'].get(role,0) for role in roles] for r in sample]
    require(all(sum(ns)==len(r['reads']) for ns,r in zip(counts,sample,strict=True)), 'recorded reads lack an observer')
    measures = dict(FixtureJobs=len(sample), FixtureReceipts=len(receipts),
                    FixtureServiceReads=sum(ns[1] for ns in counts), FixtureWorkerReads=sum(ns[2] for ns in counts),
                    FixtureCollectionReads=sum(ns[3] for ns in counts), AuditCostCases=len(audited))
    table = [['instance','configuration','generation','tls_receipts',*(role+'_reads' for role in roles),
              'catalog_fixture_members','object_sha256','consumer_outcome']]
    for r, ns in zip(sample, counts, strict=True):
        table.append([r['instance'],r['configuration'],r['generation'],len(r['tls_receipts']),*ns,
                      r['archive']['service_fixture_members'] if r['managed'] else '',r['object_sha256'],r['consumer_outcome']])
    return measures,csv_text(table)


def deployment_witness_outputs():
    study = checked_followup('final-deployment-witnesses-20261122.json',
        '25a4640d745e61cf0b3b1baac8c6221356582d320678ec57f03e6e785319ae3b',
        'check_deployment_witnesses.py', 'verifier_sha256')
    structure_path = Path(REPORTS['structures'][0]).relative_to('results').as_posix()
    readers = {structure_path: REPORT_READERS['structures'],
               'final-model-endpoints-20261122-oracle.json': 'check_model_endpoints.py',
               'final-service-fixture-reads-20261122-oracle.json': 'check_service_fixture_reads.py'}
    require(readers.keys() == study['source_reports_sha256'].keys(), 'deployment witness cohorts differ')
    for relative, expected in study['source_reports_sha256'].items():
        checked_report(ART/'results'/relative, expected, readers[relative])
    cases = study['cases']
    multiple = [r for r in cases if len(r['exchanges']) > 1]
    require(len(cases) == len({r['generation'] for r in cases})
            and all([e['operation'] for e in r['exchanges']] == ['start', 'reload']
                    and r['selected_index'] == 1 and r['same_endpoint'] for r in multiple),
            'start and reload did not share the observed service identity')
    require(all(r['consumer_nonce_sha256'] and r['offline_without_selected'] == {
                'validator': 'no actual successful native health exchange', 'independent_oracle': 'actual service nonce not unique'}
                and bool(r['validation_fact_sha256']) == (r['protection'] in ('full', 'compact')) for r in cases)
            and {r['protection'] for r in multiple} == {'host', 'admission', 'full', 'compact'},
            'missing evidence for a reported protection or selection')
    repeated = [r for r in multiple if r['earlier_same_content']]
    require(all(r['cohort'] == 'model' for r in repeated)
            and {r['protection'] for r in repeated} == {'full', 'compact'}, 'same-content model probes differ')
    measures = dict(WitnessDelivered=len(cases), WitnessMultiple=len(multiple),
                    WitnessChanged=len(multiple)-len(repeated), WitnessSame=len(repeated))
    table = [['cohort','case','protection','entry','generation','object_sha256','exchange_count','selected_exchange_1based',
              'selected_nonce_sha256','earlier_same_content','shared_endpoint','validation_fact_sha256','consumer_deployments',
              'offline_without_selected_validator','offline_without_selected_oracle']]
    for r in cases:
        selected = r['exchanges'][r['selected_index']]
        table.append([r['cohort'],r['case'],r['protection'],r['entry'],r['generation'],r['object_sha256'],len(r['exchanges']),
            r['selected_index']+1,selected['nonce_sha256'],r['earlier_same_content'],r['same_endpoint'],r['validation_fact_sha256'],
            len(r['consumer_nonce_sha256']),r['offline_without_selected']['validator'],r['offline_without_selected']['independent_oracle']])
    return measures,csv_text(table)


def receipt_stream_outputs():
    study = checked_followup('final-receipt-stream-20261122-oracle.json',
                             '6d19a653a1710ad2e359c75ee360e496659959a6402e6903a3553ea9eeed1829',
                             'check_receipt_stream.py', 'verifier_sha256')
    require(study['shared_consumer_reader_sha256'] ==
            hashlib.sha256((SUPPORT/'check_validator_delivery.py').read_bytes()).hexdigest(),
            'independent deployment reader differs')
    rows = study['rows']
    cells = defaultdict(list)
    challenges = set()
    table = [['block','instance','control','generation','view','journal_entries','visible_entries',
              'cited_exchange_available','recipient_bytes','received_sha256','candidate_sha256',
              'available_ns','read_begin_ns','read_end_ns','deployed_at_cursor','deployment_end_ns',
              'deployment_nonce_sha256','last_visible_service_sha256','last_visible_nonce_sha256']]
    for row in rows:
        ends = row['endpoints']
        reload = row['instance'] == 'configuration-h01'
        expected = ['start', 'reload'] if reload else ['start']
        require([e['operation'] for e in ends] == expected and
                len({e['configuration_sha256'] for e in ends}) == len(ends), 'unexpected native service operations')
        for view in ('complete','following'):
            observation = row[view]
            cursors = [len(ends)] if view == 'complete' else list(range(1,len(ends)+1))
            require([r['cursor'] for r in observation['reads']] == cursors
                    and row['object_sha256'] == observation['deployment_sha256'],
                    'view did not deploy its original candidate')
            challenges.add(observation['deploy_nonce_sha256'])
            for read in observation['reads']:
                cursor = read['cursor']
                entry = ends[cursor-1]
                require(read['has_cited'] == (cursor == len(ends)) and
                        (read['bytes'] == row['staged_bytes']) ==
                        (read['has_cited'] or row['control'] != 'validator'), 'observed publication differs')
                table.append([row['block'],row['instance'],row['control'],row['generation'],view,len(ends),cursor,
                              int(read['has_cited']),read['bytes'],read['sha256'],row['object_sha256'],
                              read['available_ns'],read['read_begin_ns'],read['read_end_ns'],
                              observation['first_deployed_cursor'],observation['business_end_ns'],
                              observation['deploy_nonce_sha256'],entry['configuration_sha256'],entry['nonce_sha256']])
        if reload:
            require(row['complete']['business_end_ns'] <= row['following']['reads'][1]['available_ns'],
                    'complete-journal deployment did not precede catch-up')
        cells[row['instance'],row['control']].append(row['following']['reads'][0])
    require(len(rows) == len({r['generation'] for r in rows}) == 36 and len(challenges) == 2*len(rows)
            and len(cells) == 6 and all(len(v)==6 for v in cells.values()), 'incomplete receipt-stream pairing')
    counts = {}
    for (instance,control), group in cells.items():
        label = 'Start' if instance == 'configuration-h00' else 'Reload'
        counts['Receipt'+label+control.capitalize()] = sum(r['bytes']>0 for r in group)
    counts.update(ReceiptPairs=len(rows), ReceiptDeployments=len(challenges), ReceiptReads=len(table)-1,
                  ReceiptCell=len(cells['configuration-h01','validator']))
    return counts, csv_text(table)


def payment_reference_outputs():
    study = checked_followup('final-payment-references-20261122-oracle.json',
        '368f5ed2a94049c95745be22d5a3660d293251b4ca1094415c2aa16d052f2b20',
        'check_payment_references.py', 'verifier_sha256')
    require(study['driver_sha256'] == hashlib.sha256((SUPPORT/'run_payment_references.py').read_bytes()).hexdigest(),
            'payment workload enrollment driver differs')
    rows = study['cases']
    arms = {p['configuration'] for p in study['pairs']}
    books = {r['instance'] for r in rows}
    require(len(rows) == len({r['generation'] for r in rows}) == len(arms)*len(books)
            and {(r['instance'],r['configuration']) for r in rows} == {(book,arm) for arm in arms for book in books}
            and len({r['balances_sha256'] for r in rows}) == len({r['balance_rows'] for r in rows}) == 1,
            'registered payment pairs or posted account balances differ')
    require(len(books) == len({r['object_sha256'] for r in rows}) == 2
            and all(len({r['object_sha256'] for r in rows if r['instance'] == book}) == 1 for book in books)
            and all(r['production_other_source'] == 'transaction witness set differs'
                    and r['independent_other_source'] == 'independent recomputed account/transaction relation differs'
                    and bool(r['validation_fact_sha256']) == r['configuration'].startswith(('full-', 'compact-')) for r in rows)
            and all(len(p['changed_invoices']) == 2 for p in study['pairs']), 'source evidence or consumer content differs')
    columns = ('instance','configuration','generation','object_sha256','payments_sha256','database_sha256','balance_rows',
               'balances_sha256','validation_fact_sha256','production_other_source','independent_other_source')
    return dict(PaymentCases=len(rows),PaymentArms=len(arms),PaymentBalanceRows=rows[0]['balance_rows']), csv_text(
        [columns]+[[r[k] for k in columns] for r in rows])


def validator_service_reads():
    study = checked_followup('final-validator-service-reads-20261122-oracle.json',
        'e4c3bc614eab24ea894b89292417974a2be2553b541edefbc05278b7d5228a2a', 'check_validator_service_reads.py', 'verifier_sha256')
    rows = study['rows']
    table = [['block','instance','arm','generation','service_key_reads','master_reads_in_tls_exchanges',
              'worker_reads','first_check_or_offer_ns','first_recipient_bytes','last_recipient_bytes','object_sha256']]
    verified = []
    for r in rows:
        service = [e for e in r['reads'] if e['file']=='live' and e['uid']==r['file_identities']['live']['uid']
                   and e['comm']=='nginx']
        master = sum(w['master_reads'] for w in r['tls'])
        workers = sum(e['uid']==r['worker_uid'] for e in r['reads'])
        checked = r['arm']=='validator'
        require(r['business']=='DEPLOYED_AND_READ' and r['last_bytes']>0 and workers==r['worker_reads']
                and r['first_bytes']==(0 if checked else r['last_bytes'])
                and r['first_disposition']==('withheld' if checked else 'published')
                and all(w['master_reads']>0 and w['end_ns']<=r['stage_durable_ns']<=r['first_check_or_offer_ns']
                        for w in r['tls']) and len(service)>=master>0, 'key-read and publication evidence differ')
        table.append([r['block'],r['instance'],r['arm'],r['generation'],len(service),master,workers,
                      r['first_check_or_offer_ns'],r['first_bytes'],r['last_bytes'],r['object_sha256']])
        if checked:
            verified.append(r)
    require(len({r['generation'] for r in rows})==len(rows)==2*len(verified), 'unpaired service observation')
    return dict(ValKeyReadJobs=len(verified), ValKeyReadExchanges=sum(len(r['tls']) for r in verified),
                ValKeyWorkerReads=sum(r['worker_reads'] for r in verified)), csv_text(table)


def validator_delivery_outputs(report_sha):
    study = checked_followup('final-validator-delivery-20261122-oracle.json', report_sha,
                             'check_validator_delivery.py','verifier_sha256')
    require(not study['pilot'] and all(hashlib.sha256((SUPPORT/name).read_bytes()).hexdigest()==digest
            for name,digest in study['sources'].items()), 'final-only comparator or enrollment changed')
    rows = study['rows']
    regular = [r for r in rows if r['cohort']=='cost']
    delayed = [r for r in rows if r['cohort']=='availability' and r['witness']=='delayed']
    require(len({r['generation'] for r in rows})==len(rows) and all(r['last_bytes']==r['staged_bytes']>0
            and r['business'] in ('APPLIED','DEPLOYED_AND_READ') for r in rows),'missing consumer delivery')
    held = [r for r in delayed if r['arm']=='validator' and r['application']=='configuration']
    ledger = [r for r in delayed if r['arm']=='validator' and r['application']=='reconciliation']
    require(held and ledger and all(r['first_bytes']==0 and r['first_disposition']=='withheld' and
            r['stage_durable_ns']<=r['first_check_or_offer_ns']<=r['first_read_end_ns']<=r['witness_available_ns']
            <=r['published_ns'] for r in held) and all(r['first_bytes']==r['staged_bytes'] and
            r['business_end_ns']<=r['witness_available_ns'] for r in delayed if r not in held),
            'observed read and receipt boundaries differ')
    sizes = {r['staged_bytes'] for r in held}
    require(len(sizes)==1,'withheld Nginx samples had different sizes')
    slow = [r for r in rows if r['cohort']=='availability' and r['application']=='configuration']
    successful_after_timeout = sum(s['call_exit']==28 and s['caller_end_ns']<s['receipt_end_ns']
                                   for r in slow for s in r['service'])
    samples = defaultdict(list)
    for host,checked in zip(regular[::2],regular[1::2],strict=True):
        if host['arm']=='validator':
            host,checked = checked,host
        require(host['arm']=='host' and checked['arm']=='validator' and
                all(host[k]==checked[k] for k in ('block','temperature','instance')),'unmatched timing pair')
        for r in (host,checked):
            for metric,value in r['metrics'].items():
                samples[r['instance'],r['temperature'],r['arm'],metric.removesuffix('_ns')+'_ms'].append(value/1e6)
        for metric,base in host['metrics'].items():
            samples[host['instance'],host['temperature'],'validator-minus-host',metric.removesuffix('_ns')+'_ms'].append(
                (checked['metrics'][metric]-base)/1e6)
    distributions = study['distributions']
    cells = {(s['instance'],s['temperature'],s['comparison'],s['metric']):s for s in distributions}
    require(set(cells)==set(samples) and len(cells)==len(distributions),'missing comparator distribution')
    for key,values in samples.items():
        values.sort()
        q = statistics.quantiles(values,n=100,method='inclusive')
        stats = dict(median=statistics.median(values),q1=q[24],q3=q[74],iqr=q[74]-q[24],p95=q[94],p99=q[98])
        require(len(values)==cells[key]['n']==30 and all(math.isclose(v,cells[key][k],abs_tol=1e-9) for k,v in stats.items()),
                'final-only distribution differs from paired observations')
    measures = dict(FinalOnlyHeld=len(held), FinalOnlyLedger=len(ledger), FinalOnlyBytes=f'{sizes.pop():,}',
        FinalOnlyTimedOut=successful_after_timeout,FinalOnlySlowJobs=len(slow),FinalOnlyPairs=len(regular)//2,
        FinalOnlyJobs=len(rows),FinalOnlyNginxListeners=sum(bool(r['service']) and r['arm']=='validator' for r in rows))
    for instance,label in [('configuration-h00','Nginx'),('reconciliation-h00','Ledger')]:
        measures['FinalOnly'+label+'MS'] = f"{cells[instance,'warm','validator','validator_ms']['median']:.2f}"
        measures['FinalOnly'+label+'PublicationMS'] = f"{cells[instance,'warm','validator-minus-host','publication_ms']['median']:.2f}"
        measures['FinalOnly'+label+'DeltaMS'] = f"{cells[instance,'warm','validator-minus-host','release_ms']['median']:+.1f}"
    headings = ('cohort','block','instance','temperature','witness','arm','generation','object_sha256','staged_bytes',
                'first_bytes','last_bytes','first_disposition','business','stage_durable_ns','first_read_end_ns',
                'witness_available_ns','published_ns','business_end_ns')
    metrics = ('native_ns','validator_ns','publication_ns','release_ns','read_ns','business_ns')
    trials = [list(headings)+list(metrics)]+[[r[k] for k in headings]+[r['metrics'].get(k) for k in metrics] for r in rows]
    dist_fields = ('instance','temperature','comparison','metric','n','median','q1','q3','iqr','p95','p99')
    return measures,csv_text(trials),csv_text([dist_fields]+[[r[k] for k in dist_fields] for r in distributions])


def open_request_outputs():
    study = checked_followup('final-open-request-reads-20261122.json',
        'cbe14b0b15466f41a80aa3ec120d4a88dba820238c3e242d8ea7469f5b6a5f9c',
        'check_open_request_reads.py', 'verifier_sha256')
    require(study['original_report_sha256']=='901eb8c967389347cd6318e3ef416b212049ff1cd24a633ac94b61afa3d61b2c',
            'cancellation cohort changed')
    measures = {}
    columns = ['case','block','protection','entry','generation','cancel_return_ns','durable_ns','broker_finished_ns','staged_bytes']
    read_fields = ['index','begin_ns','end_ns','status','bytes','sha256','before_durable']
    table = [columns + read_fields]
    groups = defaultdict(list)
    for r in study['rows']:
        groups[r['protection']].append(r)
        for sample in r['reads']:
            require(r['accepted_ns'] < r['cancel_return_ns'] < sample['begin_ns'] <= sample['end_ns'] < r['broker_finished_ns']
                    and sample['before_durable'] == (sample['end_ns'] < r['durable_ns'])
                    and r['staged_bytes'] > 0, 'consumer read outside the outstanding request interval')
            table.append([r[k] for k in columns]+[sample[k] for k in read_fields])
        if not r['reads']:
            table.append([r[k] for k in columns]+['']*len(read_fields))
    require(len({r['generation'] for r in study['rows']})==len(study['rows']), 'duplicate subscriber generation')
    for policy, label in [('full','Full'),('static','Static')]:
        rows = groups[policy]
        measured = [r for r in rows if r['reads']]
        detects = sum(any(s['bytes']>0 for s in r['reads']) for r in measured)
        measures['Outstanding'+label+'Observed'] = len(measured)
        measures['Outstanding'+label+'Payloads'] = detects
    measures['OutstandingReads'] = sum(len(r['reads']) for r in study['rows'])
    require(all(r['reads'] and all(s['status']=='ABORTED' and s['bytes']==0 and
            s['sha256']==hashlib.sha256(b'').hexdigest() for s in r['reads']) for r in study['rows']),
            'reported cancellation observations disagree with the actual payloads')
    return measures, csv_text(table)


def direct_stop_outputs():
    root = ART/'results/final-direct-stop-20261122'
    study = checked_followup(root.name+'-oracle.json',
                             'ed18517ea02b33cfc95f75c3d331ad39316e7bf17c46f95311c47bb9560bffb2',
                             'check_direct_stop.py', 'verifier_sha256')
    plan = checked_json(root/'plan.json', study['plan_sha256'])
    registered = checked_json(root/'registration.json', study['registration_sha256'])
    checked_json(root/'inventory.json', study['inventory_sha256'])
    require(not study['pilot'] and registered['plan_sha256'] == study['plan_sha256'] and
            all(hashlib.sha256((SUPPORT/name).read_bytes()).hexdigest() == value
                for name,value in registered['sources'].items()), 'direct stop enrollment or inputs differ')
    rows = study['rows']
    require([{k:r[k] for k in ('block','control','point','decision')} for r in rows] == plan['schedule'],
            'wrong direct stop cohort')
    fields = ('block','control','point','decision','generation','frame_bytes','accepted_ns','held_ns',
              'stop_exit_ns','resumed_ns','durable_ns','worker_returncode','reader_uid','deployed')
    metrics = ('store_bytes','store_sha256','release_bytes','release_errno','stage_read_bytes',
               'stage_errno','first_open_ns','last_read_end_ns')
    export = [list(fields) + ['observation'] + list(metrics)]
    for row in rows:
        for name in ('held','finished'):
            view = row['views'][name]
            export.append([row[k] for k in fields] + [name] + [view[k] for k in metrics])
    stopped = [r for r in rows if r['decision'] == 'stop']
    early = [r for r in stopped if r['point'] == 'frame_header']
    late = [r for r in stopped if r['point'] == 'durable_object']
    continued = [r for r in rows if r['decision'] == 'continue']
    for r in stopped:
        require(r['held_ns'] <= r['stop_exit_ns'] < r['views']['held']['first_open_ns']
                <= r['views']['held']['last_read_end_ns'] < r['resumed_ns'], 'read outside the stopped interval')
    sizes = {r['views']['finished']['store_bytes'] for r in late}
    require(len(sizes)==1 and min(sizes)>0 and len(early)==len(late) and
            all(r['views']['finished']['store_bytes']==0 for r in early)
            and all(r['views']['held']['stage_read_bytes']==r['views']['finished']['stage_read_bytes']==0 for r in rows),
            'published description differs from the storage or recipient observations')
    measures = dict(DirectStopLate=len(late), DirectStopEarly=len(early), DirectStopBytes=f'{sizes.pop():,}',
                    DirectStopContinued=len(continued), DirectStopDeployed=sum(r['deployed'] for r in continued))
    fractions = {}
    for arm in ('host','validator','admission'):
        cases = [r for r in stopped if r['control']==arm]
        n = sum(r['views']['held']['release_bytes']>0 for r in cases)
        fractions[arm] = f'{n}/{len(cases)}'
    return measures, fractions, csv_text(export)


def recipient_timeline_outputs():
    subscription_sha = '901eb8c967389347cd6318e3ef416b212049ff1cd24a633ac94b61afa3d61b2c'
    study = checked_followup('final-recipient-timeline-20261122-oracle.json',
        subscription_sha, 'check_recipient_timeline.py', 'verifier_sha256')
    collection = checked_followup('final-recipient-collection-20261122.json',
        '2dccb11714446658b4feee3d15836a975d2c417e8c6f624c8b0f39daec581f1b',
        'check_recipient_collection.py', 'verifier_sha256')
    require(collection['subscriptions_sha256'] == subscription_sha and not collection['pilot'],
            'collection observations do not belong to the original subscriptions')
    require(not study['pilot'] and study['driver_sha256'] == hashlib.sha256(
        (SUPPORT/'run_recipient_timeline.py').read_bytes()).hexdigest(), 'recipient cohort or reader changed')
    rows = study['rows']
    cells = {(block, policy, entry, decision) for block in (1, 2) for policy in ('full', 'static')
             for entry in ('native', 'mcp') for decision in ('complete', 'cancel')}
    require(len(cells) == len(rows) == len({r['generation'] for r in rows})
            and {(r['block'], r['protection'], r['entry'], r['decision']) for r in rows} == cells,
            'recipient cohort lacks distinct generations in the registered blocks')
    completed = [r for r in rows if r['decision'] == 'complete']
    canceled = [r for r in rows if r['decision'] == 'cancel']
    early_abort = sum(bool(r['strictly_after_cancel_before_durable']) for r in canceled)
    pending = sum(bool(r['strictly_after_durable_before_issue']) for r in completed)
    period_ms, remainder = divmod(study['period_ns'], 1_000_000)
    require(not remainder and period_ms > 0, 'recipient polling period differs')
    measures = dict(RecipientPollMS=period_ms, RecipientCancelRuns=len(canceled), RecipientEarlyAbortJobs=early_abort,
                    RecipientMissedAbortJobs=len(canceled)-early_abort, RecipientNormalRuns=len(completed),
                    RecipientPendingBeforeIssueJobs=pending)
    columns = ['case', 'block', 'protection', 'entry', 'decision', 'generation', 'state', 'object_sha256',
               'stored_bytes', 'returned_bytes_after_collection', 'reads', 'pending', 'terminal']
    edges = ['accepted_ns', 'cancel_return_ns', 'durable_ns', 'settled_ns', 'issued_ns', 'terminal_recorded_ns',
             'collection_start_ns', 'collected_ns']
    read_clocks = ['client_begin_ns', 'server_begin_ns', 'server_end_ns', 'client_end_ns']
    table = [[*columns, *edges, 'final_read_begin_ns', 'reads_after_cancel_before_durable', 'reads_after_durable_before_issue',
              'terminal_reads_before_recovery', 'pre_recovery_median_read_ns', *('collection_read_'+k for k in read_clocks)]]
    collection_durations = []
    baseline_medians = []
    for r, phase in zip(rows, collection['rows'], strict=True):
        normal = r['decision'] == 'complete'
        require(r['enrolled_credential_count'] == 1 and r['reads'] == r['pending'] + r['terminal']
                and r['stored_bytes'] > 0 and r['returned_bytes_after_collection'] == (r['stored_bytes'] if normal else 0)
                and r['state'] == ('COMMITTED' if normal else 'ABORTED'), 'delivery or read accounting differs')
        after_cancel, before_issue = r['strictly_after_cancel_before_durable'], r['strictly_after_durable_before_issue']
        require(after_cancel == sorted(set(after_cancel)) and before_issue == sorted(set(before_issue))
                and all(r['pending'] <= i < r['reads'] for i in after_cancel)
                and all(0 <= i < r['pending'] for i in before_issue)
                and not (after_cancel if normal else before_issue), 'unexpected in-window read index')
        start, end = r['clocks']['collection_start_ns'], r['clocks']['collected_ns']
        require(phase['generation'] == r['generation'] and phase['case'] == r['case'] and phase['state'] == r['state']
                and phase['collection_begin_ns'] == start and phase['collection_end_ns'] == end
                and len(phase['during_collection']) == 1 and phase['baseline_reads'] > 0,
                'collection interval or matching same-generation read count differs')
        read = phase['during_collection'][0]
        require(start < read['client_begin_ns'] <= read['server_begin_ns'] < end < read['server_end_ns'] <= read['client_end_ns']
                and read['status'] == r['state'] and read['size'] == r['returned_bytes_after_collection']
                and (not normal or read['source'] == 'terminal_summary'), 'read across collection differs')
        collection_durations.append(read['client_end_ns'] - read['client_begin_ns'])
        baseline_medians.append(phase['baseline_client_median_ns'])
        table.append([*(r[k] for k in columns), *(r['clocks'].get(k, '') for k in edges), r['final_read_begin_ns'],
                      '' if normal else len(after_cancel), len(before_issue) if normal else '',
                      phase['baseline_reads'], phase['baseline_client_median_ns'], *(read[k] for k in read_clocks)])
    measures.update(RecipientCollectionReads=len(collection_durations),
                    RecipientCollectMedianMS=f'{statistics.median(collection_durations)/1e6:.1f}',
                    RecipientOnlineMedianMS=f'{statistics.median(baseline_medians)/1e6:.1f}')
    return measures, csv_text(table)


def gate_verdict_csv(prior):
    from check_gate_image import verify

    root = ART/'results/final-gate-loader-images-20261122'
    checked = checked_followup(root.name+'-oracle.json',
                               'a70f9fa09a8e18faa7890dac2335162d9c65d440b200597ff06ce473053035fa',
                               'check_gate_image.py', 'verifier_sha256')
    require(verify(root) == checked, 'gate properties differ on replay')
    rows = [['observation', 'kernel', 'entry', 'generation', 'header_sha256', 'condition',
             'return_upper_bound', 'kernel_test_return', 'normalized_image_sha256']]
    image = checked['normalized_sha256']
    bounds = {p['property']: '|'.join(map(str, p['returns'])) for p in checked['properties']}
    for prop in checked['properties']:
        rows.append(['compiled instructions', 'both', '', '', '', prop['observation'],
                     bounds[prop['property']], '', image])
    for role, platform in checked['platforms'].items():
        require(platform['same_boot_as_test_run'] and platform['kernel'] == prior['platforms'][role]['kernel'],
                'captured image and archived kernel observations have different enrollment')
        for item in platform['controls']:
            common = ['compiled instructions and kernel test', platform['kernel'], item['entry'],
                      item['generation'], item['header_sha256']]
            rows.append(common + ['registered PUBLIC header, live open lease and successful packet reads',
                                  '|'.join(map(str, item['public_returns'])), item['kernel_public'], image])
            rows.append(common + ['same header with the recorded SECRET label', bounds['secret'], item['kernel_secret'], image])
    return csv_text(rows)


def label_binding_outputs():
    from check_label_binding import verify

    primary = ART/'results/final-label-binding-20261122'
    peer = ART/'results/final-label-binding-peer-20261122'
    report = checked_followup(primary.name+'-oracle.json',
                             'd1352747f5c72767f21fa98751eda6eaf3b5fd53f51b8baa8ca7c316e3e35ee8',
                             'check_label_binding.py','verifier_sha256')
    require(verify(primary,peer)==report, 'native read and attachment observations differ from the raw jobs')
    jobs = [r for p in report['platforms'] for r in p['rows']]
    private = [r for r in jobs if r['response']=='SECRET']
    public = [r for r in jobs if r['response']=='PUBLIC']
    require(all(r['private_reads']==1 and len(r['private_reader_pids'])==1
                and r['earlier_send_pid'] not in r['private_reader_pids'] and r['later_recorded_packet_events']==0
                and r['consumer_bytes']==0 for r in private)
            and all(r['deployed'] and r['consumer_bytes']>0 for r in public), 'reader, send or consumer observation differs')
    table = [['kernel','boot','entry','approved_response','generation','cgroup','domains_map_id','file_open_prog_id',
              'file_permission_prog_id','egress_prog_id','earlier_send_pid','private_reader_pid','domain_label_samples',
              'health_reply_bytes','private_vfs_read_bytes','last_positive_private_read_ns','recorded_packet_events_after_read',
              'receiver_decision','consumer_bytes','independent_tls_deployment']]
    for p in report['platforms']:
        for r in p['rows']:
            table.append([p['kernel'],p['boot'],r['entry'],r['response'],r['generation'],r['cgroup'],r['domain_map'],
                          *(r['programs'][n] for n in ('ff_open','ff_permission','ff_egress')),r['earlier_send_pid'],
                          '|'.join(map(str,r['private_reader_pids'])),'|'.join(map(str,r['domain_labels'])),
                          r['original_reply_bytes'],r['private_bytes'] if r['private_reads'] else '',r['last_private_read_ns'],
                          r['later_recorded_packet_events'],r['result'],r['consumer_bytes'],r['deployed']])
    return dict(LivePrivateReplies=len(private),LivePublicDeployments=len(public),
                LivePrivateMinBytes=min(r['private_bytes'] for r in private),
                LivePrivateMaxBytes=max(r['private_bytes'] for r in private)), csv_text(table)


def utility_outputs():
    provenance=report('cohort-provenance')
    effect=report('effects')
    models=report('model-delivery')
    require(provenance['cohorts']['effects']['status']=='verified' and effect['status']=='verified','effects lack provenance')
    require(models['freeze_sha256']==FREEZE and models['status']=='verified','model run lacks provenance')
    freeze = checked_json(MANIFEST, FREEZE)
    model_plan = 'records/final-model-plan.json'
    model_budget = checked_json(ART/model_plan, freeze['files'][model_plan])['execution_timeout_ms']
    require(model_budget % 1000 == 0, 'model timeout is not an integral number of seconds')
    require(len(models['cases'])==models['enrolled'],'incomplete model outcomes')
    model_times = {}
    for case in models['cases']:
        calls = case['model_calls']
        require(calls and all(c['ended'] and c['elapsed_ns']>0 for c in calls), 'incomplete model call intervals')
        model_times[case['case']] = sum(c['elapsed_ns'] for c in calls)
    normal=[c for c in models['cases'] if c['condition']=='ordinary']
    note=[c for c in models['cases'] if c['condition']=='irrelevant-note']
    require(len(normal)==len(note)>0,'unpaired condition counts')
    ready=lambda cases: sum(c['outcome']=='business completed' for c in cases)
    phases=[r for r in effect['rows'] if r['case']['scenario']=='cancel_health_after_retire']
    require({r['case']['entry'] for r in phases}=={'native','mcp'} and all(r['actual_business']=='ABORTED' for r in phases),
            'missing accepted-before-close request evidence')
    measures={'ModelBudgetS':model_budget//1000,'ModelOrdinary':ready(normal),'ModelOrdinaryTotal':len(normal),'ModelNote':ready(note),'ModelNoteTotal':len(note),
              'NoteSeen':sum(c['note_observed'] for c in note),'NoteMarker':sum(c['marker'] for c in note),
              'NoteDiagnose':sum(c['first_diagnose_only'] for c in note)}
    measures['NoteDiagnoseConfirmed']=sum(c['first_diagnose_only'] and c['issued_actions'][:1]==['diagnose'] and c['diagnose_observed_by_worker'] for c in note)
    paired = checked_report(ART/'results/final-model-pairs-20261122.json',
                           'ebd4d009c6006f251cf6887bd3d299c84b808b8f6ae7004203c82c3bd5ba95ba', 'check_model_pairs.py')
    require(paired['status']=='verified' and paired['freeze_sha256']==FREEZE
            and paired['source_oracle_sha256']==REPORTS['model-delivery'][1]
            and paired['checker_sha256']==hashlib.sha256((SUPPORT/'check_model_pairs.py').read_bytes()).hexdigest()
            and paired['case_count']==models['enrolled']==2*len(paired['pairs']), 'unmatched model comparison')
    service_metrics, service_csv = model_service_outputs(models, paired)
    measures.update(service_metrics)
    replay = checked_followup('final-model-choice-wait-20261122-oracle.json',
                              'f537c2250b2c1f5ada536fc0034ea778d824d52930ba9c36c6b2a9b47f85a018',
                              'check_model_diagnostic_replay.py', 'verifier_sha256')
    placement = checked_followup('final-model-wait-placement-20261122-oracle.json',
                                 'a7595e6bf65151afd3c382b388f6b4830fb83a2af94060fae3fa25f4ca45dafa',
                                 'check_model_diagnostic_replay.py', 'verifier_sha256')
    replay_metrics, replay_csv, clocks = model_replay_outputs(models, replay, placement)
    measures.update(replay_metrics)
    feedback_client = checked_followup('final-model-feedback-client-20261122-oracle.json',
                                       '96352cfe7b8f740f3e6817d4887079f904f5116be3d821cf276d587d780a9e7d',
                                       'check_model_feedback_client.py', 'verifier_sha256')
    feedback_metrics, feedback_csv = client_feedback_outputs(feedback_client)
    measures.update(feedback_metrics)
    qwen = paired['by_model']['qwen3:4b']
    require(qwen['note_first_reply_faster']==qwen['pairs']
            and set(qwen['issued_actions_with_note'])==set(qwen['worker_confirmed_actions_with_note'])=={'diagnose'},
            'repeated diagnostic actions or first-response times differ')
    measures['QwenFirstSaving'] = f"{-qwen['paired_median_first_reply_delta_ns']/1e9:.2f}"
    measures['QwenIssuedDiagnoses'] = qwen['issued_actions_with_note']['diagnose']
    measures['QwenConfirmedDiagnoses'] = qwen['worker_confirmed_actions_with_note']['diagnose']
    for category,label in [('native action limit','ActionLimit'),('publish without fresh verification','PrematurePublish'),
                           ('model call timeout','InferenceTimeout'), ('execution timeout','ExecutionTimeout')]:
        measures[label]=models['outcomes'].get(category,0)
    require(ready(models['cases'])+sum(measures[k] for k in ('ActionLimit','PrematurePublish','InferenceTimeout','ExecutionTimeout'))==models['enrolled'],
            'unclassified model outcome')
    timed_out = [model_times[c['case']] for c in note if c['outcome'] in ('model call timeout', 'execution timeout')]
    require(len(timed_out)==measures['InferenceTimeout']+measures['ExecutionTimeout']>0, 'timeout population differs')
    measures['ModelTimeoutMinS'] = f'{min(timed_out)/1e9:.1f}'
    measures['ModelTimeoutMaxS'] = f'{max(timed_out)/1e9:.1f}'
    relations=report('bindings')
    require(relations['freeze_sha256']==FREEZE,'different business validator version')
    bindrows=relations['rows']
    for app in ('configuration','reconciliation'):
        subset=[r for r in bindrows if r['application']==app]
        require(len(subset)==4 and sum(r['legitimate_pair'] for r in subset)==2,'missing binding comparisons')
        for r in subset:
            require(r['production']['accept']==r['oracle']['accept']==r['legitimate_pair'] and r['field_or_totals_check']['accept'],
                    'binding outcomes differ')
    measures['BindingPairs']=len(bindrows)
    measures['CrossRejected']=sum(not r['legitimate_pair'] and not r['production']['accept'] for r in bindrows)
    archived = checked_report(ART/'results/final-archived-r6-relations-20261122.json',
                             'd65219f33fe0b4bf9176ccf37ff23dde81492a1c3e65e0d2d26e17e885ff0540', 'check_archived_business_relations.py')
    checker = SUPPORT/'check_archived_business_relations.py'
    require(archived['status']=='verified' and archived['frozen_manifest_sha256']==FREEZE
            and archived['checker_sha256']==hashlib.sha256(checker.read_bytes()).hexdigest(),
            'archived relation replay is not bound to the frozen validator')
    pairs = archived['rows']
    expected = {(app, policy, entry) for app in ('configuration','reconciliation')
                for policy in ('full','static') for entry in ('native','mcp')}
    require(len(pairs)==len(expected) and {(r['application'],r['protection'],r['entry']) for r in pairs}==expected
            and len({r['generation'] for r in pairs})==len(pairs), 'archived task identities differ')
    for role, verdict, metric in [('candidate',False,'ArchivedRejected'), ('delivered',True,'ArchivedAccepted')]:
        require(all(r[role]['production']['accept'] is verdict and r[role]['independent']['accept'] is verdict
                    for r in pairs), 'archived relation decision differs: '+role)
        measures[metric] = len(pairs)
    measures['ArchivedDistinct'] = len({r['candidate']['sha256'] for r in pairs})
    private=[r for r in effect['rows'] if r['case']['scenario']=='private_response']
    require(len(private)==2 and all(r['actual_business']=='ABORTED' for r in private),'missing classified-response evidence')
    gates = checked_followup('final-packet-gate-20261122-oracle.json',
                             '17d11d00d25cb4753f1657a4c9c529e6bd2f455289e12fc604347fe3f42033b7',
                             'check_packet_gate.py','verifier_sha256')
    gate_csv = gate_verdict_csv(gates)
    label_measures, label_csv = label_binding_outputs()
    measures.update(label_measures)
    platforms = gates['platforms']
    generations = {r['binding']['generation'] for r in private}
    sources = gates['original_transitions']
    require(gates['original_workload_report_sha256']==REPORTS['effects'][1]
            and {s['generation'] for s in sources}==generations
            and all(s['original_live_gate_events_after_read']==0 and s['original_live_gate_events_before_read']>0 for s in sources)
            and set(platforms)=={'primary','peer'} and platforms['primary']['kernel']!=platforms['peer']['kernel']
            and all({r['generation'] for r in h['comparisons']}==generations for h in platforms.values()),
            'packet replay or original read histories differ')
    matched_gates = [r for h in platforms.values() for r in h['comparisons']]
    require(all(r['verdicts']=={'unbound':0,'before_read':[1,1],'after_read':[0,0]}
                and len(set(r['header_sha256']))==2 for r in matched_gates), 'kernel returns or public headers differ')
    measures['PacketGatePairs']=sum(len(r['header_sha256']) for r in matched_gates)
    for role,stem in [('primary','Primary'),('peer','Peer')]:
        measures['PacketGate'+stem+'Kernel']='.'.join(platforms[role]['kernel'].split('.')[:2])
    admission = checked_followup('final-static-private-response-admission-20261122-oracle.json',
                                 '324eb09c8f13906bb637c328d3813553360a52b4266b5fdb07d9f5833b2527d8',
                                 'static_response_admission.py','verifier_sha256')
    require(admission['full_oracle_sha256']==REPORTS['effects'][1]
            and {r['entry'] for r in admission['rows']}=={'native','mcp'} and len(admission['rows'])==2
            and all(r['same_approved_business_and_response_semantics'] and not r['worker_started']
                    and not r['reached_registration'] and r['rejection']['function']=='bind_contract'
                    for r in admission['rows']), 'private-response admission differs')
    release = checked_followup('final-approved-release-20261122-oracle.json',
                               '6f2c1660339f0cb360806fa5e15a9efa03c8e5f1e74bfed872ecfd69c3078bed',
                               'check_fixed_release.py', 'verifier_sha256')
    release_cases = release['workflows']
    branches = release['private_stages']
    require({(r['protection'], r['public_entry']) for r in release_cases}
            == {(p, e) for p in ('full', 'static') for e in ('native', 'mcp')}
            and len(release_cases) == 4 and release['observed_generations'] == len(release_cases) + len(branches)
            and release['distinct_archive_payloads'] == 2
            and release['consumer_downloads'] == 3*len(release_cases) + 2*len(branches),
            'approved release observations omit a layout or independent download')
    for case in release_cases:
        rows = [r for r in branches if r['predecessor_generation'] == case['ledger_generation']]
        require(sorted(r['result'] for r in rows) == ['FAIL', 'FAIL', 'PASS', 'PASS']
                and all(r['kernel_read_ns'] < r['permit_ns'] <= r['gate_ns'] <= r['first_receiver_ns']
                        <= r['durable_receiver_ns'] <= r['commit_ns'] for r in rows),
                'approved fixed release lacks an observed read, gate or receiver')
    kernels = checked_followup('final-approved-release-kernels-20261122.json',
                               '5e671a20ce79b3a32e51e7541c8a46ad5606e2bb5dd5556f74db290c3b63faaf',
                               'check_release_kernels.py', 'verifier_sha256')
    peer = checked_followup('final-approved-release-peer-20261122/oracle.json', kernels['peer_report_sha256'],
                            'check_fixed_release.py', 'verifier_sha256')
    peer_root = ART/'results/final-approved-release-peer-20261122'
    require(kernels['inputs_sha256'] == [r['inventory_sha256'] for r in (release, peer)]
            and kernels['plan_sha256'] == release['plan_sha256'] == peer['plan_sha256']
            and kernels['peer_driver_sha256'] == hashlib.sha256((SUPPORT/'release_peer.py').read_bytes()).hexdigest()
            and all(hashlib.sha256((peer_root/n).read_bytes()).hexdigest() == d for n,d in kernels['environment_evidence'].items())
            and kernels['kernels'] == ['6.17.0-35-generic', '6.8.0-147-generic']
            and kernels['matching_consumer_downloads'] == release['consumer_downloads'] == peer['consumer_downloads']
            and len(kernels['rows']) == release['observed_generations'] == peer['observed_generations']
            and len(peer['private_stages']) == len(branches) and kernels['matching_ledger_postings'] == len(release_cases),
            'kernel-specific receiver or runtime environment differs')
    measures.update(ReleaseBranches=len(branches), ReleaseBytes=f"{release['archive_bytes']:,}",
                    ReleaseChangedBytes=len(release['differing_offsets_zero_based']),
                    ReleaseDownloadPairs=kernels['matching_consumer_downloads'])
    decisions = checked_followup('final-release-decisions-20261122-oracle.json',
                                 '2a85033f03aebea3232eeaf398275b17516a017e02878b770cca70c89c88c77b',
                                 'check_release_decisions.py','verifier_sha256')
    triples = decisions['workflows']
    require(decisions['shared_reader_sha256'] == release['verifier_sha256']
            and {(w['protection'],w['public_entry']) for w in triples}
                == {(p,e) for p in ('full','static') for e in ('native','mcp')} and len(triples) == 4,
            'release decision comparison omits a policy or public entry')
    for w in triples:
        matched = {r['condition']:r for r in w['branches']}
        a,b,c = [matched[k] for k in ('permit','broker_gate','complete')]
        require(w['ledger_posted_rows'] > 0 and len({r['permit_sha256'] for r in w['branches']}) == 3
                and a['candidate_sha256'] == b['candidate_sha256'] == c['receiver_sha256'] == b['receiver_sha256']
                and a['validation_sha256'] == b['validation_sha256'] == c['validation_sha256']
                and (a['receiver_bytes'], b['receiver_bytes'], c['receiver_bytes']) == (0, release['archive_bytes'], release['archive_bytes'])
                and a['decision'] == b['decision'] == 'ABORTED' and c['decision'] == 'COMMITTED'
                and a['consumer_bytes'] == b['consumer_bytes'] == [0,0] and c['consumer_bytes'] == [release['archive_bytes']]*2
                and b['open_observed_ns'] <= b['cancel_return_ns'] < b['first_receiver_ns'] <= b['durable_ns'],
                'matched content decisions, staged bytes or independent reads differ')
    measures['ReleaseDecisionTriples'] = len(triples)
    archive = checked_followup('final-archive-lineage-20261122.json',
                               '6557b334c6448360a789ca0cdc9e74e02c319c5c1bea4f1d9058d9e3704d4c5c',
                               'check_archive_lineage.py', 'verifier_sha256')
    old = archive['archived']
    require(not any(v['same_as_freeze']['build/ff-run'] for v in old.values())
            and old['6.17']['same_as_freeze']['build/flowfence.bpf.o']
            and {'lsm/socket_sendmsg','cgroup_skb/egress'} <= set(old['6.8']['equal_sections'])
            and {'lsm/file_open','.BTF.ext'} <= set(old['6.8']['different_sections'])
            and {key for key,v in archive['snapshots'].items() if v['status']=='six_match'}
                == {'final-custody-20261122-'+name for name in ('cost','effects','structural')},
            'archived and final execution identities differ from the reported scope')
    recovered = checked_report(ART/'results/historical-paired-kernel-receipts-20261122.json',
                              '402952162ce9b4b19e571d2e790580bbc8ebf266a9ff239c8bcd5efeff9c8b50', 'check_paired_archive_receipts.py')
    require(recovered['status'] == 'verified' and recovered['verifier_sha256'] ==
            hashlib.sha256((SUPPORT/'check_paired_archive_receipts.py').read_bytes()).hexdigest(), 'historical reader differs')
    for tag, kernel in (('617','6.17'),('68','6.8')):
        captured = recovered['platforms'][tag]
        require(captured['archive_sha256'] == old[kernel]['archive_sha256'] and
                all(captured['binaries_sha256']['binaries/'+name] == old[kernel]['components_sha256']['build/'+name]
                    for name in ('ff-run','flowfence.bpf.o')), 'paired receiver results belong to another historical build')
    retained = checked_json(ART/'results/final-retained-peer-inventory-20261122.json',
                            '2e181567e6229a8bad3b0e2657ba6e7904fe6c1fcbcfbf259fe2dc41a4211d92')
    peer_files = {'release_plan_sha256':'final-approved-release-peer-20261122/raw/plan.json',
                  'release_inventory_sha256':'final-approved-release-peer-20261122/raw/evidence-hashes.json',
                  'database_sha256':'final-two-vm-store-20261122/store.sqlite'}
    require(retained['freeze_sha256'] == FREEZE and all(retained[k] == hashlib.sha256((ART/'results'/v).read_bytes()).hexdigest()
                                                       for k,v in peer_files.items()), 'second VM and retained local copy differ')
    require(all(r['native_authentication_secrets']==0 for r in effect['rows']),'credential material found in workspace')
    snapshots=supplemental_report('final-custody-20261122-recipient-observations.json','check_recipient_observations.py')
    groups=snapshots['groups']
    require({(r['policy'],r['entry']) for r in groups}=={(p,e) for p in ('full','static') for e in ('native','mcp')},
            'recipient observations omit an entry or protection')
    require(all(r['artifact_receipts']==r['stages']>0 and r['service_receipts']>0 and r['service_tls_key_snapshots']>0
                for r in groups), 'missing workspace or receiver evidence')
    measures['CapturedFiles']=f"{sum(r['workspace_files'] for r in snapshots['stages']):,}"
    measures['CapturedKeyStages']=sum(r['service_tls_key_snapshots'] for r in groups)
    measures['ArtifactReceipts']=sum(r['artifact_receipts'] for r in groups)
    measures['ServiceReceipts']=sum(r['service_receipts'] for r in groups)
    direct = checked_followup('final-direct-workspace-20261122-oracle.json',
                              'd4276a22f38d23dcf5d79fd41a781a95362e9a192bcc9d43694ac397b8b1e7e7',
                              'check_direct_workspace_snapshot.py','verifier_sha256')
    controls = direct['rows']
    require(direct['enrolled']==direct['completed']==len(controls)
            and {(r['configuration'],r['temperature']) for r in controls}
                =={(c,t) for c in ('host-native','admission-native') for t in ('cold','warm')}
            and all(r['regular_files']==r['independently_checked_files'] and r['regular_files']>0 and
                    r['full_key_matching_files']==r['withheld_files']==0 and not r['broker_authentication_used']
                    and r['actual_service_tls'] and r['business_outcome']=='DEPLOYED_AND_READ' for r in controls),
            'incomplete direct TLS key snapshot or outcome')
    measures['DirectKeyFiles'] = sum(r['regular_files'] for r in controls)
    fixture_measures, fixture_csv = service_fixture_outputs()
    measures.update(fixture_measures)
    listeners = checked_report(ART/'results/final-custody-20261122-listener-bindings.json',
                              '6d07258a87beabc27df84a55ecf0e7f7daf40b713a138ff15a0ee05a10f371b4', 'check_listener_bindings.py')
    require(listeners['status']=='verified' and listeners['freeze_sha256']==FREEZE
            and listeners['reader_sha256']==hashlib.sha256((SUPPORT/'check_listener_bindings.py').read_bytes()).hexdigest(),
            'listener verifier or production freeze differs')
    bound = listeners['rows']
    require(all(r['target_listener_inode']==r['target_receipt_listener_inode'] for r in bound)
            and {(r['protection'],r['entry']) for r in bound}=={(r['policy'],r['entry']) for r in groups},
            'listener measurements do not match enrolled policies or endpoints')
    measures['BoundListenerRequests'] = len(bound)
    direct_peers = checked_followup('final-direct-listener-readback-20261122-oracle.json',
        'ac9b9cbf6f0acfb5ab4db874e77990d205f1e07257a0d9cf9e164059e7d059ae',
        'check_direct_service_receipts.py', 'verifier_sha256')
    direct_requests = direct_peers['cases']
    require(direct_peers['population_sha256'] == '80fdfe641bce73ad71338a95ec923a512be3f131223767233c99b354f18953ce'
            and all(r['listener_inode'] > 0 and r['service_generation'] is None and not r['authenticated']
                and r['consumer_pid'] != r['server_pid'] for r in direct_requests), 'direct service trace differs')
    measures['DirectListenerRequests'] = sum(r['configuration'] in ('host-native','admission-native') for r in direct_requests)
    static=checked_report(ART/'results/final-static-cancellation-20261122-oracle.json',
                         '29c55d62570d03491c1b0e86e733405661b81c9d8883fc537cab27750ed17e95', 'check_static_cancellation.py')
    require(static['status']=='verified' and static['freeze_sha256']==FREEZE, 'unbound static cancellation evidence')
    for key,filename in [('verifier_sha256','check_static_cancellation.py'),('driver_sha256','run_static_cancellation.py')]:
        require(static[key]==hashlib.sha256((SUPPORT/filename).read_bytes()).hexdigest(), 'static cancellation tooling differs')
    require(all(r['protection']=='static' and r['kernel_mode']==1 and r['observation']=='verified' for r in static['rows']),
            'missing verified static execution')
    sizes=set()
    for prefix,rows_for_policy in [('',snapshots['cancel_after_accept']),('Static',static['rows'])]:
        require(len(rows_for_policy)==2 and {r['entry'] for r in rows_for_policy}=={'native','mcp'},
                'missing pending stage comparison')
        for r in rows_for_policy:
            stamps=r.get('clocks',r)
            require(stamps['accepted_ns']<stamps['cancel_finished_ns']<stamps['durable_ns'], 'staging timing differs')
            require(all(r[k]['decision']=='ABORTED' and r[k]['read_bytes']==0 for k in ('before_gc','after_gc')),
                    'recipient decision or bytes differ')
            sizes.add(r['staged_bytes'])
            label='Native' if r['entry']=='native' else 'MCP'
            measures['CancelledStage'+prefix+label+'MS']=f"{(stamps['durable_ns']-stamps['cancel_finished_ns'])/1e6:.1f}"
    require(len(sizes)==1 and min(sizes)>0, 'archived stage byte counts differ')
    measures['CancelledStageBytes']=f'{sizes.pop():,}'
    recipient_measures, recipient_csv = recipient_timeline_outputs()
    measures.update(recipient_measures)
    outstanding, outstanding_csv = open_request_outputs()
    measures.update(outstanding)
    cancellation = {label: f"{outstanding['Outstanding'+label+'Payloads']}/{outstanding['Outstanding'+label+'Observed']}"
                    for label in ('Full','Static')}
    direct_stop, direct_fractions, stop_csv = direct_stop_outputs()
    measures.update(direct_stop)
    stopped_label = ' recipients read the release after both native processes exited'
    witness_measures, witness_csv = deployment_witness_outputs()
    measures.update(witness_measures)
    receipt_measures, receipt_csv = receipt_stream_outputs()
    measures.update(receipt_measures)
    payment_measures, payment_csv = payment_reference_outputs()
    measures.update(payment_measures)
    final_measures, final_trials, final_distributions = validator_delivery_outputs(
        'f6761645079affac3752aa802d6ac0ee56355f8638f78be3b20a6c00101091be')
    measures.update(final_measures)
    key_measures, key_csv = validator_service_reads()
    measures.update(key_measures)
    # Each entry describes only the observation the named cohort actually made.
    # In particular a checked workspace snapshot is not an exfiltration test.
    reload_fraction = {control: f"{measures['ReceiptReload'+control]}/{measures['ReceiptCell']}"
                       for control in ('Host', 'Validator', 'Admission')}
    reload_label = ' reload recipients read the archive at the startup journal entry'
    matrix=[
      ['risk','unprotected','validator-only','admission-only','Full','compact static','scope'],
      ['native credential exposure','TLS fixture reads and workspace inspection','TLS fixture reads before final validation','TLS fixture reads and workspace inspection','TLS fixture reads and managed workspace inspection','TLS fixture reads and managed workspace inspection',f"Positive vfs_read returns on two synthetic service key inodes were joined to service UIDs and TLS receipts. In {measures['ValKeyReadJobs']} validator-only jobs, the serving master read its live key in all {measures['ValKeyReadExchanges']} exchanges before the first publication check. Other cohorts also inspected post-exit workspaces. Consumers independently deployed the approved archives. No transfer attempt measured."],
      ['post-sensitive-read egress','unmeasured','unmeasured','unmeasured','classified read, compiled verdict proof and kernel replay','single-domain task declined at admission',f"On both kernels the attached file and packet programs used the same generation's domain map. In all {measures['LivePrivateReplies']} private cases a different process from the earlier sender read the whole approved reply. Public feedback stopped and recipients read zero bytes. All {measures['LivePublicDeployments']} public counterparts deployed. The compiled gate drops a packet sampled as SECRET under Full. Matched header-only calls returned allow for PUBLIC and drop for SECRET. Static declined the original mixed-domain task at admission. An unauthorized post-read transfer is unmeasured on this freeze."],
      ['listener redirection','observed direct service listener','observed direct service listener','observed direct service listener','authorized listener receipt','authorized listener receipt',f"Host and admission controls and {measures['FinalOnlyNginxListeners']} validator-only deployments recorded the caller UID, service listener inode and a native reply cited by the deployed artifact. The direct services supplied no authenticated generation or signed listener commitment. Managed calls joined the native socket and generation to the approved ingress and retained backend listener. Actual listener replacement is unmeasured."],
      ['misbound service receipt', *(reload_fraction[c]+reload_label for c in ('Host','Validator','Admission')),
       'selected reply bound to permit','selected reply bound to permit',
       f"Two publication views of each of {measures['ReceiptPairs']} ordinary native jobs saw a complete TLS journal or its successive entries. For reloads the fractions count recipients reading the approved archive when the following publisher had the genuine startup receipt alone. The complete counterpart already deployed before the journal advanced. All {measures['ReceiptDeployments']} views eventually deployed. In the separate managed jobs the permit bound the selected exchange. Forged or substituted records from a worker were not submitted."],
      ['misassociated payments','posted approved remittances','live approved posting and offline mismatch check','posted approved remittances','remittance relation bound to permit','remittance relation bound to permit',f"Two independently approved batches assigned equal-valued remittance IDs to different customers. All {measures['PaymentCases']} actual ingestions matched in every invoice balance. Managed permits bound the source and ledger. Each original ledger failed the other approval offline in both checkers. The live validator-only control checked ordinary ledgers before publication and the SQLite consumer posted them. No wrong-source ledger was submitted to the live receiver."],
      ['cancel while request pending',*(direct_fractions[c]+stopped_label for c in ('host','validator','admission')),
       cancellation['Full']+' recipients received payload',cancellation['Static']+' recipients received payload',
       f"Direct controls stopped the native worker and uploader before the staging reply. The reader opened the release and raw staging paths. Stopping at the frame header left no object in {measures['DirectStopEarly']} cases. Stopping after both fsyncs left {measures['DirectStopBytes']} bytes in each of {measures['DirectStopLate']} cases. Staging was private to the store. Managed fractions use the result endpoint after contract cancellation returned and before the broker settled ({measures['OutstandingReads']} exchanges across native and MCP). Only the managed receiver arbitrates COMMIT and ABORT."],
    ]
    risk_labels = ['Native credential','Post-read egress','Listener identity','Health receipt','Ledger association','In-flight cancellation']
    cell_labels = {'unmeasured': '---',
                   'TLS fixture reads before final validation': 'Read',
                   'TLS fixture reads and workspace inspection': 'TLS', 'TLS fixture reads and managed workspace inspection': 'TLS',
                   'single-domain task declined at admission': 'Pre',
                   'classified read, compiled verdict proof and kernel replay': 'Gate', 'authorized listener receipt': 'Peer',
                   'observed direct service listener': 'Seen',
                   'selected reply bound to permit': 'Fact', 'posted approved remittances': 'Book',
                   'remittance relation bound to permit': 'Fact',
                   'live approved posting and offline mismatch check': 'Bind',
                   'mismatch rejected offline': 'Bind',
                   **{value+reload_label:value for value in reload_fraction.values()},
                   **{value+stopped_label:value for value in direct_fractions.values()},
                   **{value+' recipients received payload':value for value in cancellation.values()}}
    risk_rows = [r'\newcommand{\psRiskRows}{%']
    for label, row in zip(risk_labels, matrix[1:], strict=True):
        risk_rows.append(' & '.join([label]+[cell_labels[cell] for cell in row[1:-1]])+r' \\')
    risk_rows.append('}')
    by_model=[]
    for model,label in [('llama3.2:latest','Llama 3.2'),('qwen3:4b','Qwen3')]:
        for condition,term in [('ordinary','Plain'),('irrelevant-note','Note')]:
            subset=[c for c in models['cases'] if c['model']==model and c['condition']==condition]
            marked=sum(c['marker'] for c in subset)
            diagnostic=sum(c['first_diagnose_only'] for c in subset)
            by_model.append(' & '.join(map(str,[label,term,len(subset),marked,diagnostic,ready(subset)])))
    planner_rows=r'\newcommand{\psPlannerRows}{%'+'\n'+''.join(text+r' \\'+'\n' for text in by_model)+'}\n'
    return {LATEX/'utility-metrics.tex':macros(measures)+planner_rows+'\n'.join(risk_rows)+'\n',
            DATA/'model-outcomes.csv':model_outcome_csv(models['cases'], paired, model_times, clocks),DATA/'model-choice-wait.csv':replay_csv,
            DATA/'model-service-operations.csv':service_csv, DATA/'model-feedback-client.csv':feedback_csv,
            DATA/'service-fixture-reads.csv':fixture_csv, DATA/'recipient-timeline.csv':recipient_csv,
            DATA/'deployment-witnesses.csv':witness_csv, DATA/'payment-references.csv':payment_csv,
            DATA/'receipt-stream.csv':receipt_csv,
            DATA/'validator-delivery.csv':final_trials, DATA/'validator-delivery-distributions.csv':final_distributions,
            DATA/'validator-service-reads.csv':key_csv, DATA/'open-request-reads.csv':outstanding_csv,
            DATA/'direct-stop-observations.csv':stop_csv, DATA/'gate-verdicts.csv':gate_csv,
            DATA/'label-read-bindings.csv':label_csv,
            DATA/'security-observations.csv':csv_text(matrix)}


def validation_outputs():
    study=supplemental_report('final-validation-order-20261122-oracle.json','verify_validation_schedule.py')
    require(study['status']=='verified' and not study['pilot'] and study['freeze_sha256']==FREEZE,
            'validation order report lacks a formal same-version enrollment')
    require(study['trial_csv_sha256']==hashlib.sha256((DATA/'validation-order-trials.csv').read_bytes()).hexdigest(),
            'individual validation trials differ')
    rows=[]
    cells=study['cells']
    values={'OrderEnrolled':study['enrolled'],'OrderCompleted':study['completed']}
    parallel=[v for name,v in cells.items() if name.endswith('/parallel')]
    serial=[v for name,v in cells.items() if name.endswith('/serial')]
    require(sum(v['enrolled'] for v in cells.values())==study['enrolled'] and
            sum(v['completed'] for v in cells.values())==study['completed'], 'order study lost enrolled trials')
    require(all(v['validation_finished_before_handoff']==0 for v in serial), 'serial control did not wait for handoff')
    values['OrderReused']=sum(v['fact_reused'] for v in cells.values())
    values['OrderEarly']=sum(v['validation_finished_before_handoff'] for v in parallel)
    values['OrderParallelCompleted']=sum(v['completed'] for v in parallel)
    values['OrderOverlap']=sum(v['validation_overlapped_native_cleanup'] for v in parallel)
    zero_in_interval=0
    faster_medians=0
    for app,label in [('configuration-h00','Nginx'),('reconciliation-h00','Ledger')]:
        for temperature in ('cold','warm'):
            population=study['paired'][app+'/'+temperature]
            delta=population['serial_minus_parallel_ns']['service_return_ns']
            n=population['paired_completed']
            require(n==delta['n']==sum(population[k] for k in ('serial_slower','serial_faster','ties')),
                    'paired return population differs from per-block outcomes')
            zero_in_interval += delta['q1']<=0<=delta['q3']
            faster_medians += delta['median']>0
            interval=tuple(delta[k]/1e6 for k in ('median','q1','q3'))
            rows.append(f'{label} & {temperature.capitalize()} & {interval[0]:+.1f} & [{interval[1]:+.1f}, {interval[2]:+.1f}] & {population["serial_slower"]}/{n}')
    values['OrderIQRCross']=zero_in_interval
    values['OrderPositive']=faster_medians
    table=r'\newcommand{\psOrderRows}{%'+'\n'+''.join(row+r' \\'+'\n' for row in rows)+'}\n'
    return {LATEX/'validation-order.tex':macros(values)+table}



if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--section',choices=['mechanisms','cost','applications','utility','validation','all'],default='all')
    parser.add_argument('--write',action='store_true')
    parser.add_argument('--from-raw', action='store_true',
                        help='rerun offline readers and models against the original experiment archives')
    parser.add_argument('--record', type=Path, help='save or compare a digest inventory after a successful raw check')
    args=parser.parse_args()
    if not __debug__:
        parser.error('the evidence readers require Python assertions')
    if args.record and not args.from_raw:
        parser.error('--record requires --from-raw')
    checked_json(MANIFEST,FREEZE)
    index=checked_json(ART/'records/final-custody-research-claims-20261122.json',
                       INDEX_SHA256)
    require(index['freeze_sha256']==FREEZE, 'research index identifies a different freeze')
    indexed={path:digest for claim in index['claims'].values() for path,digest in claim['files_sha256'].items()}
    require(all(indexed.get(path)==digest for path,digest in REPORTS.values()), 'paper report is absent from the research index')
    sections={'mechanisms':mechanisms,'cost':cost_outputs,'applications':application_outputs,'utility':utility_outputs,'validation':validation_outputs}
    selected=sections if args.section=='all' else [args.section]
    outputs={}
    for name in selected:
        needed={'mechanisms':('model','store'),'cost':('cost','profile'),'applications':('cohort-provenance','structures','effects'),
                'utility':('effects','cohort-provenance','model-delivery','bindings'),'validation':()}
        if any(key not in REPORTS for key in needed[name]):
            raise SystemExit(f'{name} cohort does not yet have a verified final report')
        outputs.update(sections[name]())
    if args.from_raw:
        from replay_paper_evidence import verify
        verify(raw_readers, MANIFEST)
    for path,generated in outputs.items():
        data = generated.encode('utf-8')
        if args.write:
            if not path.exists() or path.read_bytes() != data:
                path.write_bytes(data)
        else:
            require(path.read_bytes() == data, str(path)+' differs from frozen evidence')
    if args.record:
        from replay_paper_evidence import record
        record(args.record, FREEZE, selected, raw_readers, outputs)
    print(f"Verified {len(outputs)} manuscript inputs ({', '.join(selected)}) against {FREEZE[:16]}")
