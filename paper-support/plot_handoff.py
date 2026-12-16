"""Single-column views of the observed UID handoff and keyed-storage outcomes."""
import csv
from pathlib import Path
import matplotlib.pyplot as plt
from matplotlib.ticker import MaxNLocator

DATA = Path(__file__).resolve().parent/'data'
INK, GREEN, RUST, MUTED, GRID = '#19354B','#16736D','#A65032','#536573','#D7DFE2'


def read(name):
    with (DATA/name).open(newline='') as stream:
        return list(csv.DictReader(stream))


def admission_timeline():
    rows=read('custody-timeline.csv')
    timestamps=[int(r['time_ns']) for r in rows]
    labels=['Permit issued','Program observed live','Held descriptor closed','Exact retirement','Commit in recovery','Recipient read','Successor bound']
    if [r['event'] for r in rows]!=['permit','reference_seen','reference_released','retired','committed','read','successor_bound']:
        raise ValueError('unrecognized event order')
    times=[(t-timestamps[0])/1e9 for t in timestamps]
    if times!=sorted(times) or len(set(times))!=len(times):
        raise ValueError('events violate the observed order')
    fig,ax=plt.subplots(figsize=(3.36,2.05))
    fig.subplots_adjust(left=.402,bottom=.23,top=.96,right=.968)
    ax.axvspan(times[0],times[3],color='#ECF3F3',lw=0)
    for i,(time,kind) in enumerate(zip(times,['result','identity','identity','identity','result','result','identity'])):
        color=GREEN if kind=='identity' else RUST
        ax.hlines(i,0,time,color='#C5D0D4',lw=.65)
        ax.plot(time,i,'o' if kind=='result' else 's',ms=4.4,color=color,clip_on=False)
    ax.set(yticks=range(len(rows)),yticklabels=labels,ylim=(6.65,-.65),xlim=(-.07,times[-1]*1.055),xlabel='Seconds since permit issuance')
    ax.xaxis.set_major_locator(MaxNLocator(5,integer=True))
    ax.spines[['left','right','top']].set_visible(False)
    ax.spines['bottom'].set_color(GRID)
    ax.tick_params(axis='y',length=0,labelsize=7.1,pad=5,colors=INK)
    ax.tick_params(axis='x',labelsize=7,length=2,colors=MUTED)
    ax.xaxis.label.set_size(7.5)
    return fig


def service_disposition():
    baseline = read('keyed-storage.csv')
    if [r['mode'] for r in baseline] != ['acknowledged', 'reply-lost', 'unavailable-lookup']:
        raise ValueError('storage cohort differs')
    rows = []
    for condition, record in zip(('Normal reply', 'Reply lost', 'Lookup unavailable'), baseline):
        method = record['http_methods'].split()[-1]
        response = method + (' OK' if record['result']=='COMMITTED' else ' failed')
        rows.append((condition, response, int(record['backend_bytes']), int(record['consumer_bytes'])))
    crashes = read('store-process-crash.csv')
    for boundary in ('before', 'after'):
        group = [r for r in crashes if r['exit_boundary']==boundary]
        if {(r['policy'],r['entry']) for r in group} != {(p,e) for p in ('full','compact') for e in ('native','mcp')}:
            raise ValueError('missing storage process condition')
        (status, stored, consumed), = {(r['lookup_http'],int(r['backend_bytes']),int(r['consumer_bytes'])) for r in group}
        rows.append((f'Exit {boundary} commit', 'GET '+status, stored, consumed))
    fig, ax = plt.subplots(figsize=(3.36,1.62))
    fig.subplots_adjust(left=.012, right=.988, bottom=.016, top=.986)
    ax.set(xlim=(0,1), ylim=(5.55,-.92))
    ax.axis('off')
    for x, label in zip((.005,.414,.665,.85), ('Storage condition','HTTP reply','Stored','Read')):
        ax.text(x,-.53,label,va='center',fontsize=7.2,weight='bold',color=INK)
    ax.hlines([-.12,2.73,5.26],0,1,color=[INK,GRID,INK],lw=[.7,.7,.5])
    for (label, reply, stored, consumed), y in zip(rows, (.39,1.31,2.23,3.39,4.49)):
        ax.text(.005,y,label,va='center',fontsize=7.2,color=INK)
        ax.text(.414,y,reply,va='center',fontsize=6.9,color=MUTED)
        for x, amount in ((.68,stored),(.865,consumed)):
            color = GREEN if amount else RUST
            ax.plot(x,y,'s' if amount else 'o',ms=4.0,markerfacecolor=color if amount else 'white',
                    markeredgecolor=color,markeredgewidth=.9)
            size = f'{amount/1024:g} KiB' if amount else '0 B'
            ax.text(x+.027,y,size,va='center',fontsize=7.05,color=INK)
    return fig
