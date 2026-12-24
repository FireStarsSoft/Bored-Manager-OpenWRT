"""Instrument a private copy of the read-only binding context builder."""
def topology_inputs(path, wire):
    """Explicit MULTI/MIXED input mode, retaining the default reader elsewhere."""
    import json
    import pathlib
    from load_topology import load_plan
    from rig_runner import fingerprint
    plan=load_plan(path);wire=pathlib.Path(wire)
    if plan['variant'] not in ('multi','mixed'):
        raise ValueError('context topology mode permits exact MULTI/MIXED only')
    files={lan['name']:wire/(lan['name']+'-dhcp.json') for lan in plan['lans'] if lan['dhcpClients']}
    proofs={};pins={}
    for name,file in files.items():
        if not file.is_file() or file.stat().st_size>8*1024*1024:raise ValueError('bounded per-LAN DHCP proof required')
        body=file.read_bytes();value=json.loads(body)
        if value.get('complete') is not True:raise ValueError('complete current per-LAN DHCP proof required')
        proofs[name]=value;pins[name]=fingerprint(file)
    return plan,proofs,dict(topologySha256=fingerprint(path),wireHashes=pins)

REPLACEMENTS = {
    'refreshFacts();': "rigMeasure('refreshFacts',()=>refreshFacts());",
    'let ruleSet = rtnl.rules4();': "let ruleSet = rigMeasure('rules4',()=>rtnl.rules4());",
    'let routeSet = rtnl.routes4();': "let routeSet = rigMeasure('routes4',()=>rtnl.routes4());",
    'let cut = cutRules(ruleSet);': "let cut = rigMeasure('cutRules',()=>cutRules(ruleSet));",
    'let view = lanCtl.classify(facts.list,\n\t\tlanCtl.statements(lanCtl.defaultRouteDevices(routeSet), captured));':
        "let routeDevices = rigMeasure('defaultRouteDevices',()=>lanCtl.defaultRouteDevices(routeSet));\n"
        "\tlet statements = rigMeasure('lanStatements',()=>lanCtl.statements(routeDevices, captured));\n"
        "\tlet view = rigMeasure('classify',()=>lanCtl.classify(facts.list,statements));",
    'reserved: reservedAddresses(snap),': "reserved: rigMeasure('reservedAddresses',()=>reservedAddresses(snap)),",
    'leases: lanCtl.leaseMap(),': "leases: rigMeasure('leaseMap',()=>lanCtl.leaseMap()),",
    'tableBase: tableBaseOf(snap),': "tableBase: rigMeasure('tableBase',()=>tableBaseOf(snap)),",
    'tablePools: pools.read(),': "tablePools: rigMeasure('tablePools',()=>pools.read()),",
    'tableWindows: pools.windows(pools.read()),': "tableWindows: rigMeasure('tableWindowsAndSecondRead',()=>pools.windows(pools.read())),",
    'reservedWans: reservedWans(snap)': "reservedWans: rigMeasure('reservedWans',()=>reservedWans(snap))",
}
HELPERS = r'''
import { millis as rigClock } from 'bm.lib.clock';
import { readfile as rigRead } from 'fs';
let rigRows=[];
function rigCPU() {
    let row=match(trim(rigRead('/proc/self/stat') || ''), /^[0-9]+ \(.*\) (.+)$/);
    if (!row) die('process CPU ticks unread');
    let fields=split(row[1], /\s+/);
    if (length(fields)<20) die('process CPU ticks truncated');
    return { user:int(fields[11]), system:int(fields[12]) };
}
function rigMeasure(name,fn) {
    let cpu=rigCPU(), at=rigClock(), value=fn(), elapsed=rigClock()-at, after=rigCPU();
    push(rigRows,{phase:name,ms:elapsed,userTicks:after.user-cpu.user,systemTicks:after.system-cpu.system});
    return value;
}
export function rigProfileReset(){rigRows=[];};
export function rigProfileRead(){return rigRows;};
'''


def instrument(source):
    if 'rigMeasure' in source: raise ValueError('already instrumented source')
    result = source
    for old, new in REPLACEMENTS.items():
        if result.count(old) != 1: raise ValueError('missing or ambiguous context anchor: '+old)
        result = result.replace(old, new)
    anchor='const WAN_TABLE_BASE = WAN_TABLE_BASE_DEFAULT;'
    if result.count(anchor) != 1: raise ValueError('missing context helper anchor')
    return result.replace(anchor, HELPERS+'\n'+anchor)


def probe(remote, samples, leases):
    import re
    if not re.fullmatch(r'/tmp/bm-rig-transition-[0-9]+', remote) or not 1<=samples<=100 or not 1<=leases<=1000:
        raise ValueError('owned path and bounded sample/workload counts required')
    return r'''
import { connect } from 'ubus';
import { millis } from 'bm.lib.clock';
import { init, done } from 'bm.api.loop';
import * as store from 'bm.wanbind.ctl.wans';
import * as cfg from 'bm.wanbind.ctl.config';
import * as profile from 'REMOTE/context.uc';
if(!init())die('uloop unavailable');
let bus=connect(null,5);
if(bus===null || !store.attach(bus))die('cannot attach bus');
if(store.begin().subscribed!==true)die('cannot subscribe');
for(let i=0;i<150&&!store.complete();i++)store.tick();
if(!store.complete())die('facts unread');
let samples=[];
for(let i=0;i<SAMPLES;i++){
    let began=millis(), snap=cfg.snapshot(), configMs=millis()-began;
    profile.rigProfileReset();began=millis();let value=profile.context(snap), totalMs=millis()-began;
    if(value.ok!==true || value.ctx.leases===null || length(value.ctx.leases)!=LEASES)die('context workload unread or changed');
    push(samples,{iteration:i,configMs,contextMs:totalMs,phases:profile.rigProfileRead(),
        interfaces:length(value.facts.list),rules:length(value.ctx.present),leases:length(value.ctx.leases)});
}
printf('%J\n',{complete:true,samples,store:store.stats()});store.reset();done();
'''.replace('REMOTE',remote).replace('SAMPLES',str(samples)).replace('LEASES',str(leases))
