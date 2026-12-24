// Generate offline with real libuci and the product's pool writer/reconciler.
import * as uci from 'uci';
import { readfile } from 'fs';
import { attach } from 'bm.api.uci';
import * as records from 'bm.pppoe.ctl.records';
import { fromSpec } from 'bm.pppoe.model.record';
import { desired, reconcile, removeAll } from 'bm.pppoe.ctl.network';
import * as bindings from 'bm.wanbind.ctl.config';
import { capture, captured } from 'bm.lib.log';

let root=ARGV[0];
if (!match(root || '', /^\/tmp\/bm-rig-transition-[0-9]+$/)) die('owned temporary directory required');
function cursor() { return uci.cursor(root+'/config',root+'/delta',root+'/override'); }
function reset() { if (!attach({uci:{cursor},bus:null})) die('isolated libuci refused'); }
function load(name) {
	let cur=cursor(); if (cur.load(name)!==true) die('unread input '+name);
	let value=cur.get_all(name); if(type(value)!='object') die('unread sections '+name);
	return value;
}
function canonical(value) {
	if (type(value)=='object') {
		let out={}; for(let key in sort(keys(value))) if(key!='.index') out[key]=canonical(value[key]); return out;
	}
	return type(value)=='array' ? map(value,canonical) : value;
}
function equal(a,b) { return sprintf('%J',canonical(a))==sprintf('%J',canonical(b)); }
function namesOf(rows,kind) { return filter(keys(rows),(name)=>rows[name]['.type']==kind); }
function put(cur,pkg,row,options) {
	if(cur.get_all(pkg,row.name)!=null) die('section collision '+pkg+'.'+row.name);
	if(cur.set(pkg,row.name,row.type)!==true) die('cannot create '+row.name);
	for(let key in options) {
		if(type(options[key])=='array' && !length(options[key])) continue;
		if(cur.set(pkg,row.name,key,options[key])!==true) die('cannot set '+row.name+'.'+key);
	}
}
function commit(cur,pkg) { if(cur.save(pkg)!==true || cur.commit(pkg)!==true) die('cannot commit '+pkg); reset(); }

let recipe=json(readfile(root+'/recipe.json'));
if(recipe.schema!=1 || index(['multi','mixed','over-support','single-50','single-250'],recipe.variant)<0) die('unknown recipe');
let stagedWan = recipe.variant == 'single-50' ? 50 : recipe.variant == 'single-250' ? 250 : null;
let wantedPools = stagedWan != null ? 1 : 2;
if (stagedWan != null && (!equal(recipe.expected, { wan:stagedWan, lan:stagedWan*2,
	pppoe:stagedWan, ordinary:0, dhcp:stagedWan*2, static:0 }) ||
	length(recipe.pools)!=1 || length(recipe.pools[0].members)!=stagedWan ||
	length(recipe.lanNetworks)!=1 || length(recipe.ordinaryNetworks))) die('staged cohort differs');
reset();capture();
let packages=['network','firewall','dhcp','bm_pppoe','bm_wanbind','bm_agent'], before={};
for(let pkg in packages) before[pkg]=load(pkg);
let old=records.pools();
if(length(old)!=1 || old[0].id!='rig500' || old[0].carrier!='eth2' || old[0].prefix!='r5' || length(old[0].members)!=500)
	die('expected the recorded 500-WAN reference pool');
if (stagedWan != null) {
	if(old[0].tableBase!==10000) die('staged original table identity differs');
	for(let i=0;i<500;i++) if(old[0].members[i].vlan!==101+i) die('staged original member identity differs');
}
let want=desired(old[0],'52:54:00:50:00:03'), removedNames=[...keys(want.devices),...keys(want.interfaces)];
if(length(removedNames)!=1000) die('reference sections differ');
for(let key in removedNames) if(!exists(before.network,key)) die('reference section missing');
let oldBind=namesOf(before.bm_wanbind,'instance');
if(length(oldBind)!=1 || oldBind[0]!='rig_clients' || length(namesOf(before.bm_wanbind,'direct')))
	die('unexpected baseline binding configuration');
let oldDns=namesOf(before.dhcp,'dnsmasq');
if(length(oldDns)!=1 || length(namesOf(before.dhcp,'host'))) die('reference dnsmasq/hosts differ');
if(removeAll(old[0]).ok!==true || records.forget(old[0].id).ok!==true) die('cannot remove owned reference pool offline');

let cur=cursor();cur.load('network');
for(let row in recipe.network) put(cur,'network',row,row.options);
commit(cur,'network');
for(let spec in recipe.pools) {
	let pool=fromSpec(spec.id,spec,1757000000);
	if(records.remember(pool).ok!==true || reconcile(pool,null,'52:54:00:50:00:03').ok!==true) die('pool writer refused '+spec.id);
}
cur=cursor();cur.load('bm_wanbind');cur.delete('bm_wanbind','rig_clients');
for(let row in recipe.binder) put(cur,'bm_wanbind',row,row.options);
commit(cur,'bm_wanbind');

cur=cursor();cur.load('dhcp');cur.delete('dhcp',oldDns[0]);
for(let name in namesOf(before.dhcp,'dhcp')) {
	cur.set('dhcp',name,'ignore','1');
	cur.set('dhcp',name,'instance','rig_disabled');
}
let dnsBase={};for(let key in before.dhcp[oldDns[0]]) if(substr(key,0,1)!='.') dnsBase[key]=before.dhcp[oldDns[0]][key];
for(let row in recipe.dns) put(cur,'dhcp',row,{...dnsBase,...row.options});
for(let row in recipe.dhcp) put(cur,'dhcp',row,row.options);
commit(cur,'dhcp');

cur=cursor();cur.load('firewall');let zones={};
for(let name in namesOf(before.firewall,'zone')) zones[before.firewall[name].name]=name;
if(!zones.lan || !zones.bmwanpool) die('expected LAN and PPP zones');
let oldNets=before.firewall[zones.bmwanpool].network;
let oldDevices=before.firewall[zones.bmwanpool].device;
if(length(oldNets) || !equal(oldDevices,['pppoe-'+old[0].prefix+'+'])) die('PPP zone includes unrelated membership');
cur.set('firewall',zones.bmwanpool,'device',map(recipe.pools,(pool)=>'pppoe-'+pool.prefix+'+'));
if(length(recipe.ordinaryNetworks)) cur.set('firewall',zones.bmwanpool,'network',recipe.ordinaryNetworks);
let lanNets=before.firewall[zones.lan].network;
if(type(lanNets)!='array' || index(lanNets,'lan')<0) die('management LAN absent');
cur.set('firewall',zones.lan,'network',[...lanNets,...recipe.lanNetworks]);
commit(cur,'firewall');

let after={};for(let pkg in packages) after[pkg]=load(pkg);
let changed={}, removed={}, added={};
for(let pkg in packages) {
	removed[pkg]=filter(keys(before[pkg]),(name)=>!exists(after[pkg],name));
	added[pkg]=filter(keys(after[pkg]),(name)=>!exists(before[pkg],name));
	changed[pkg]=filter(keys(before[pkg]),(name)=>exists(after[pkg],name) && !equal(before[pkg][name],after[pkg][name]));
}
if(length(changed.network) || !equal(sort(removed.network),sort(removedNames))) die('non-owned network changed');
if(!equal(before.bm_agent,after.bm_agent)) die('backend or agent settings changed');
if(length(removed.firewall) || length(added.firewall) || !equal(sort(changed.firewall),sort([zones.lan,zones.bmwanpool]))) die('firewall management rules changed');
let cfg=bindings.snapshot({});
if(!cfg.read || length(cfg.refusals)) die('binding configuration refused: '+sprintf('%J',cfg.refusals));
if(length(cfg.instances)!=wantedPools || length(cfg.bindings)!=recipe.expected.static) die('binding or instance totals differ');
for(let row in recipe.binder) {
	let parsed=(row.type=='instance' ? cfg.instanceById : cfg.directById)[row.name];
	if(!parsed || parsed.lan!=row.options.lan) die('binding LAN identity differs');
	if(row.type=='direct' && (parsed.ip!=row.options.ip || parsed.wan!=row.options.wan ||
		parsed.pref!=int(row.options.pref) || parsed.table!=int(row.options.table))) die('static target differs');
	if(row.type=='instance' && parsed.carrier!=row.options.carrier) die('instance carrier differs');
}
let pools=records.pools();
if(length(pools)!=wantedPools || length(namesOf(after.network,'interface'))!=5+recipe.expected.wan+length(recipe.lanNetworks))
	die('logical interface totals differ');
if (stagedWan != null && (length(pools[0].members)!=stagedWan ||
	int(after.dhcp[recipe.lanNetworks[0]].limit)!=stagedWan*2)) die('rendered staged load differs');
printf('%J\n',{complete:true,acceptance:false,variant:recipe.variant,expected:recipe.expected,
	changed,removed,added,pools:map(pools,(p)=>({id:p.id,members:length(p.members),carrier:p.carrier})),
	instances:length(cfg.instances),bindings:length(cfg.bindings),managementPreserved:true,logs:captured()});
