"""A bounded diagnostic stream retains errors and missed pass intervals."""
from pass_totals import aggregate_window, validate
from measurement_quality import process_identity
import copy
import math
import re


def setup_identity(row):
    identity=process_identity(row)
    match=re.match(r'^([1-9][0-9]*) \(',row['stat'])
    if match is None or row.get('path')!='/proc/'+match[1]:
        raise ValueError('setup stat PID differs from proc path')
    return identity


def analyze(rows, *, setup_request=None):
    if (len(rows)<4 or rows[0].get('kind')!='header' or rows[0].get('schema')!=1 or rows[-1].get('kind')!='footer'
            or not re.fullmatch(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}',str(rows[0].get('boot','')))
            or rows[0].get('boot')!=rows[-1].get('boot')):
        raise ValueError('observer header, normal stop or unchanged boot missing')
    header, footer = rows[0], rows[-1]
    if setup_request is None:
        if footer.get('stopped') is not True or header.get('mode','marker')!='marker' or footer.get('mode','marker')!='marker':
            raise ValueError('normal marker stop required; scheduled streams require explicit setup request')
    else:
        if (type(header.get('schema')) is not int or type(footer.get('samples')) is not int
                or not isinstance(setup_request,dict) or setup_request.get('mode')!='setup'
                or type(setup_request.get('seconds')) is not int or setup_request['seconds']!=120
                or setup_request.get('boot')!=header['boot'] or header.get('mode')!='setup' or footer.get('mode')!='setup'
                or type(header.get('requestedSeconds')) is not int or header['requestedSeconds']!=120
                or type(footer.get('requestedSeconds')) is not int or footer['requestedSeconds']!=120
                or type(header.get('intervalMs')) is not int or header['intervalMs']!=1000
                or type(header.get('maxSeconds')) is not int or header['maxSeconds']!=900
                or footer.get('scheduled') is not True or footer.get('stopped') is not False):
            raise ValueError('pinned setup scheduled request/header/footer mismatch')
        clocks=[header.get('monotonicMs'),footer.get('startedMonotonicMs'),footer.get('monotonicMs')]
        if (any(type(v) not in (int,float) or not math.isfinite(v) for v in clocks)
                or not clocks[0]<=clocks[1]<=clocks[2] or not 120000<=clocks[2]-clocks[1]<900000):
            raise ValueError('setup scheduled monotonic bounds unread or expired')
    samples=rows[1:-1]
    if len(samples)!=rows[-1].get('samples'):raise ValueError('observer stream truncated')
    paths=rows[0].get('processes',[])
    if len(paths)!=3 or len(set(paths))!=3 or not all(re.fullmatch('/proc/[1-9][0-9]*',p) for p in paths):
        raise ValueError('observer module process identities unread')
    expected=None
    if setup_request is not None:
        expected=setup_request.get('identities')
        identities=header.get('identities',[])
        if (not isinstance(expected,dict) or set(expected)!={'agentd','pppoed','wanbindd'}
                or len(identities)!=3 or {p.get('name') for p in identities}!=set(expected)
                or {p.get('path') for p in identities}!=set(paths)):
            raise ValueError('setup three-role identities missing')
        closing=footer.get('identities',[])
        if len(closing)!=3 or {p.get('name') for p in closing}!=set(expected):
            raise ValueError('setup closing identities missing')
        for row in identities+closing:
            argv=(row.get('cmdline') or '').split()
            if (not argv or argv[0] not in ('ucode','/usr/bin/ucode')
                    or '/usr/share/bm/'+row['name']+'.uc' not in argv
                    or list(setup_identity(row))!=list(expected[row['name']])):
                raise ValueError('setup daemon identity differs from observed owner boundary')
        expected={row['path']:setup_identity(row) for row in identities}
    problems=[];events=[];previous=None
    initial={}
    for index,row in enumerate(samples):
        if row.get('kind')!='sample' or row.get('index')!=index:raise ValueError('observer sample missing or reordered')
        if type(row.get('monotonicMs')) not in [int,float] or not math.isfinite(row['monotonicMs']):raise ValueError('observer clock unread')
        if previous is not None and row['monotonicMs']<=previous['monotonicMs']:raise ValueError('observer clock reversed')
        if setup_request is not None:
            if type(row.get('index')) is not int:raise ValueError('setup sample index must be exact integer')
            if not footer['startedMonotonicMs']<=row['monotonicMs']<footer['startedMonotonicMs']+120000:
                raise ValueError('setup sample outside requested recording window')
            for process in row.get('processes',[]):
                if setup_identity(process)!=expected.get(process.get('path')):
                    raise ValueError('setup daemon restarted during recording')
        if (not all(isinstance(row.get(k),str) and row[k] for k in ['cpu','memory'])
                or len(row.get('processes',[]))!=3 or {p.get('path') for p in row['processes']}!=set(paths)
                or any(not p.get('stat') or not p.get('status') or type(p.get('fd')) is not int for p in row['processes'])):
            problems.append(f'{index}: process/CPU/memory observation incomplete')
        for name in ['pppoe','binding']:
            if row.get(name,{}).get('error') or not isinstance(row.get(name,{}).get('value'),dict):
                problems.append(f'{index}: {name} stats unread');continue
            if previous is None:
                try:initial[name]=copy.deepcopy(validate(row[name]['value'].get('passTotals')))
                except (ValueError,TypeError) as error:problems.append(f'{index}: {name}: {error}')
                continue
            try:delta=aggregate_window(dict(samples=[previous,row]),name)
            except ValueError as error:
                problems.append(f'{index}: {name}: {error}');continue
            if any(delta[k] for k in ['overBudget','unread','errors','clockErrors']):
                value=row[name]['value']
                events.append(dict(index=index,daemon=name,at=row['at'],previousAt=previous['at'],
                    intervalMs=row['monotonicMs']-previous['monotonicMs'],
                    outcomes={k:delta[k] for k in ['attempts','completed','unread','errors','clockErrors','overBudget']},
                    exactSinglePassMs=delta['totalMs'] if delta['attempts']==delta['completed']==1 and delta['clockErrors']==0 else None,
                    phases=value.get('pass' if name=='pppoe' else 'timings') if delta['attempts']==delta['completed']==1 else None,
                    rpcMs=row[name].get('ms'),observerMs=row.get('observerMs')))
        previous=row
    window={}
    for name in ['pppoe','binding']:
        try:window[name]=aggregate_window(dict(samples=samples),name)
        except (ValueError,TypeError) as error:problems.append(name+': '+str(error))
    return dict(collectionComplete=not problems,samples=len(samples),problems=problems,events=events,
                initialLifetime=initial,initialLifetimeLeftCensored=True,initialLifetimeAttribution=None,
                observedWindow=window,mode='setup' if setup_request is not None else 'marker',
                recordingBounds=(dict(clock='guest monotonic milliseconds',started=footer['startedMonotonicMs'],
                    scheduledEnd=footer['startedMonotonicMs']+120000,finished=footer['monotonicMs']) if setup_request is not None else None),
                scope='correlation and phase timing only; multiple passes cannot identify the last timing with the slow pass')
