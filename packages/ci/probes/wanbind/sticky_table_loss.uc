// Current-bound grace must survive netifd's down-time omission of ip4table.
// The network snapshot proves ownership only; it never makes a WAN usable.
import { seed } from 'fs';
import { cursor } from 'uci';
import * as uciApi from 'bm.api.uci';
import * as netifd from 'bm.api.netifd';
import * as rtnl from 'rtnl';
import * as kernelApi from 'bm.api.rtnl';
import * as engine from 'bm.wanbind.ctl.engine';
import * as reconcile from 'bm.wanbind.ctl.reconcile';
import * as adoption from 'bm.wanbind.ctl.reconcile_adopt';
import * as model from 'bm.wanbind.model.wans';
import { check, report } from 'probe';

const A='aa:bb:cc:00:00:01', B='aa:bb:cc:00:00:02';
const IP='10.9.0.11';
let uci=cursor(), serial=0;
function rawWan(name,index) {
	return { interface:name, proto:'pppoe', device:'eth1.'+index,
		l3_device:'pppoe-'+name, up:true, pending:false, uptime:900,
		ip4table:''+(10000+index),
		'ipv4-address':[{address:'203.0.113.'+index,mask:32}] };
};
function config() {
	let names=[];uci.foreach('network','interface',(s)=>push(names,s['.name']));
	for(let name in names) uci.delete('network',name);
	for (let name in ['WAN1','WAN2']) {
		uci.set('network',name,'interface');
		uci.set('network',name,'proto','pppoe');
		uci.set('network',name,'device',name=='WAN1'?'eth1.10':'eth1.11');
		uci.set('network',name,'ip4table',name=='WAN1'?'10010':'10011');
	}
};
function network() { return uciApi.snapshot('network',{fresh:true}); };
function facts() {
	let raw=[{interface:'lan',proto:'static',device:'br-lan',l3_device:'br-lan',
		up:true,pending:false,uptime:900,'ipv4-address':[{address:'10.9.0.1',mask:24}]},
		rawWan('WAN1',10),rawWan('WAN2',11)];
	let f=model.store(), list=[];
	for(let one in raw) push(list,netifd.normalise(one,one.interface));
	model.setList(f,list,'probe');model.setComplete(f,true);return f;
};
function state(limit) {
	let id='tableloss'+(++serial), sticky={};sticky[A]='WAN2';
	seed('/etc/bm/state/wanbind-'+id+'.json',sprintf('%J',
		{schema:1,sticky:sticky,assignedAt:{},held:{}}));
	return engine.create({id:id,lan:'lan',carrier:'eth1',enabled:true,sticky:true,
		remap:true,clientsPerWan:limit || 1,wanWarnUptime:5,wanErrorGrace:20,
		releaseGrace:120,rangeFrom:'',rangeTo:'',rulePrefBase:20000,
		catchAllPref:30000,catchAllTable:253});
};
function leases() { let all={};all[A]={ip:IP,host:'client'};return all; };
function pass(st,f,now,proof,reserved,current,reservedWans) {
	return reconcile.run(st,{facts:f,leases:current ?? leases(),network:proof ?? network(),
		reserved:reserved || {},reservedWans:reservedWans || {},now:now});
};
function down(f,kind) {
	let raw=rawWan('WAN2',11);raw.up=false;raw.uptime=0;
	raw['ipv4-address']=[];raw.errors=[{subsystem:'pppoe',code:'HANGUP'}];
	if(kind=='missing') delete raw.ip4table;
	if(kind=='zero') raw.ip4table='0';
	model.fold(f,netifd.normalise(raw,'WAN2'));
};
function start() {
	config();rtnl.setRules([]);rtnl.setRulesReadable(true);
	let f=facts(),st=state();pass(st,f,1000);
	check('the control begins on its saved WAN',st.devices[A].wan,'WAN2');
	return {st:st,f:f};
};

for(let kind in ['missing','zero','preserved']) {
	let c=start();down(c.f,kind);
	let first=pass(c.st,c.f,1001);
	check(kind+': configured down WAN keeps its client rule before grace',c.st.devices[A].wan,'WAN2');
	check(kind+': no early remap is reported',first.remapped,0);
	check(kind+': the owned rule is not called stray',first.removedStrays,0);
	check(kind+': down facts remain unusable',model.usable(model.entry(c.f,'WAN2'),5,c.f),false);
	if(kind!='preserved') check(kind+': no live table is invented',model.entry(c.f,'WAN2').table,0);
	pass(c.st,c.f,1020);
	check(kind+': t19 still preserves the binding',c.st.devices[A].wan,'WAN2');
	let expired=pass(c.st,c.f,1021);
	check(kind+': t20 uses the bound remap path',expired.remapped,1);
	check(kind+': the failed WAN is avoided after grace',c.st.devices[A].wan,'WAN1');
}

let short=start();down(short.f,'missing');pass(short.st,short.f,1001);
model.fold(short.f,netifd.normalise(rawWan('WAN2',11),'WAN2'));
pass(short.st,short.f,1005);
check('a short reconnect recovers the original sticky binding',short.st.devices[A].wan,'WAN2');
check('a short reconnect leaves sticky unchanged',short.st.sticky[A],'WAN2');
check('recovery clears the real error timer',short.st.wanErrorSince.WAN2,null);

let dialing=start();down(dialing.f,'missing');pass(dialing.st,dialing.f,1001);
let pending=rawWan('WAN2',11);pending.up=false;pending.pending=true;
pending.uptime=0;pending['ipv4-address']=[];delete pending.ip4table;
model.fold(dialing.f,netifd.normalise(pending,'WAN2'));
let pendingPass=pass(dialing.st,dialing.f,1002);
check('a pending down WAN retains its original rule',dialing.st.devices[A].wan,'WAN2');
check('dialing does not classify the original rule as stray',pendingPass.removedStrays,0);
check('dialing stays unusable despite configured identity',model.usable(model.entry(dialing.f,'WAN2'),5,dialing.f),false);
let pendingFresh=state();pass(pendingFresh,dialing.f,1003);
check('restart during pending down state adopts the retained rule',pendingFresh.devices[A].wan,'WAN2');
model.fold(dialing.f,netifd.normalise(rawWan('WAN2',11),'WAN2'));
pass(dialing.st,dialing.f,1005);
check('pending then recovery leaves the original sticky WAN',dialing.st.sticky[A],'WAN2');

let unready=start();let noTable=rawWan('WAN2',11);delete noTable.ip4table;
model.fold(unready.f,netifd.normalise(noTable,'WAN2'));
let unreadyPass=pass(unready.st,unready.f,1001);
check('an up WAN without an effective table cannot adopt from configuration',unreadyPass.removedStrays,1);

let restarted=start();down(restarted.f,'missing');
let kernel=sprintf('%J',rtnl.kernelRules());
let fresh=state();pass(fresh,restarted.f,1001);
check('daemon restart while down adopts the retained original rule',fresh.devices[A].wan,'WAN2');
check('daemon restart while down leaves kernel rules unchanged',sprintf('%J',rtnl.kernelRules()),kernel);

config();rtnl.setRules([]);let coldFacts=facts();down(coldFacts,'missing');
let cold=state();pass(cold,coldFacts,1001);
check('no retained original rule still permits initial fallback',cold.devices[A].wan,'WAN1');

let unread=start();down(unread.f,'missing');
let oldKernel=sprintf('%J',rtnl.kernelRules()), oldDevice=sprintf('%J',unread.st.devices[A]);
let failed=pass(unread.st,unread.f,1001,{read:false,sections:[],reason:'unread network'});
check('unread identity proof defers the uncertain pass',failed.read,false);
check('unread identity proof preserves kernel rules',sprintf('%J',rtnl.kernelRules()),oldKernel);
check('unread identity proof preserves device ownership',sprintf('%J',unread.st.devices[A]),oldDevice);
check('unread identity proof preserves sticky',unread.st.sticky[A],'WAN2');

// A readable changed/deleted configuration is not the old table's owner.
for(let kind in ['changed','missing','deleted']) {
	let c=start();down(c.f,'missing');
	if(kind=='changed') uci.set('network','WAN2','ip4table','10012');
	if(kind=='missing') uci.delete('network','WAN2','ip4table');
	if(kind=='deleted') uci.delete('network','WAN2');
	let result=pass(c.st,c.f,1001);
	check(kind+': obsolete configured ownership is not retained',c.st.devices[A].wan,'WAN1');
	check(kind+': the obsolete rule is classified as stray',result.removedStrays,1);
}

let effective=start();uci.set('network','WAN2','ip4table','10012');
pass(effective.st,effective.f,1001);
check('a current effective table wins over changed configuration',effective.st.devices[A].wan,'WAN2');

let decimal=start();down(decimal.f,'missing');uci.set('network','WAN2','ip4table','010011');
pass(decimal.st,decimal.f,1001);
check('a leading-zero decimal identity still names the same table',decimal.st.devices[A].wan,'WAN2');
let integer=start();down(integer.f,'missing');let integerProof=network();integerProof.sections[1].options.ip4table=10011;
pass(integer.st,integer.f,1001,integerProof);
check('an integer configured identity names the same table',integer.st.devices[A].wan,'WAN2');

let deleted=start();down(deleted.f,'missing');uci.delete('network','WAN2');
model.setList(deleted.f,filter(deleted.f.list,(w)=>w.name!='WAN2'),'probe');
pass(deleted.st,deleted.f,1001);
check('a genuinely removed WAN is not revived from sticky',deleted.st.devices[A].wan,'WAN1');

// Ambiguity must stop before device refresh, lease expiry or rule writes.
for(let kind in ['configured','effective','effective-outside','duplicate-section','duplicate-section-changed']) {
	let c=start();down(c.f,'missing');let proof=network();
	if(kind=='configured') {
		uci.set('network','OTHER','interface');uci.set('network','OTHER','ip4table','10011');
		proof=network();
	}
	if(kind=='effective') model.fold(c.f,netifd.normalise(rawWan('OTHER',11),'OTHER'));
	if(kind=='effective-outside') {
		let other=rawWan('OTHER',11);other.device='eth2.11';
		model.fold(c.f,netifd.normalise(other,'OTHER'));
		check('the competing effective owner is outside the instance pool',
			length(filter(model.pool(c.f.list,c.st.instance,{}),(w)=>w.name=='OTHER')),0);
	}
	if(kind=='duplicate-section') push(proof.sections,{...proof.sections[1]});
	if(kind=='duplicate-section-changed') push(proof.sections,{...proof.sections[1],options:{ip4table:'10012'}});
	let before=sprintf('%J',rtnl.kernelRules()), device=sprintf('%J',c.st.devices[A]);
	let result=pass(c.st,c.f,1201,proof,{},{});
	check(kind+': competing table owners defer',result.read,false);
	check(kind+': competing table owners preserve kernel rules',sprintf('%J',rtnl.kernelRules()),before);
	check(kind+': ambiguity is detected before lease expiry',sprintf('%J',c.st.devices[A]),device);
	check(kind+': competing table owners preserve sticky',c.st.sticky[A],'WAN2');
}

// Strict configuration parsing must not accept coercions as a table identity.
for(let value in ['+10011','1e4','10011x',['10011'],10011.5,0,-1,4294967296]) {
	let c=start();down(c.f,'missing');let proof=network();
	proof.sections[1].options.ip4table=value;
	let result=pass(c.st,c.f,1001,proof);
	check(sprintf('invalid configured table %J cannot adopt the old rule',value),result.removedStrays,1);
}

// Table ownership alone cannot relax client scope or allocation protections.
let scoped=start();down(scoped.f,'missing');
let foreign={family:2,priority:20050,src:'10.8.0.11/32',dst:'',table:10011,action:1};
let outsidePref={family:2,priority:19999,src:IP+'/32',dst:'',table:10011,action:1};
let rules=rtnl.kernelRules();push(rules,foreign);push(rules,outsidePref);rtnl.setRules(rules);
pass(scoped.st,scoped.f,1001);
check('down-table adoption leaves foreign LAN rules intact',length(filter(rtnl.kernelRules(),(r)=>r.src=='10.8.0.11/32')),1);
check('down-table adoption leaves foreign priorities intact',length(filter(rtnl.kernelRules(),(r)=>r.priority==19999)),1);

let unrelated=start();down(unrelated.f,'missing');
let known=rtnl.kernelRules();for(let row in known) if(row.src==IP+'/32') row.table=10010;
push(known,foreign);rtnl.setRules(known);
uci.set('network','OTHER','interface');uci.set('network','OTHER','ip4table','10011');
let unrelatedPass=pass(unrelated.st,unrelated.f,1001);
check('ambiguity on a foreign LAN does not refuse known scoped ownership',unrelatedPass.read,true);
check('an unaffected current effective owner is still adopted',unrelated.st.devices[A].wan,'WAN1');
let unreadUnrelated=pass(unrelated.st,unrelated.f,1002,{read:false,sections:[]});
check('unread config does not refuse an already identified effective table',unreadUnrelated.read,true);

let full=start();down(full.f,'missing');let extra=leases();extra[B]={ip:'10.9.0.12',host:'second'};
pass(full.st,full.f,1001,null,null,extra);
check('retained down seat counts against the seat limit',full.st.wanCount.WAN2,1);
check('another client cannot use the down retained seat',full.st.devices[B].wan,'WAN1');

let excess=start();down(excess.f,'missing');let two=leases();two[B]={ip:'10.9.0.12',host:'second'};
let retained=rtnl.kernelRules();push(retained,{family:2,priority:20001,src:'10.9.0.12/32',dst:'',table:10011,action:1});
rtnl.setRules(retained);let limited=pass(excess.st,excess.f,1001,null,null,two);
check('a down retained rule beyond the seat limit is removed',limited.removedStrays,1);
check('adoption preserves the configured seat limit while down',excess.st.wanCount.WAN2,1);
check('the lower priority original down binding wins the seat',excess.st.devices[A].wan,'WAN2');
check('the excess client can use another available WAN',excess.st.devices[B].wan,'WAN1');

let reserved=start();down(reserved.f,'missing');let reservations={};reservations[IP]='hand';
pass(reserved.st,reserved.f,1001,null,reservations);
check('a manual IP reservation still releases the retained pool seat',reserved.st.devices[A].wan,null);
check('a manually reserved client is not queued again',length(reserved.st.waiting),0);

let excluded=start();down(excluded.f,'missing');pass(excluded.st,excluded.f,1001,null,null,null,{WAN2:true});
check('a reserved WAN cannot be revived by configured identity',excluded.st.devices[A].wan,'WAN1');

let direct=start();down(direct.f,'missing');let old=sprintf('%J',rtnl.kernelRules());
let refused=adoption.adopt(direct.st,kernelApi.rules(),model.pool(direct.f.list,direct.st.instance,{}),leases(),1001,
	{network:{read:false,sections:[]},effectiveWans:direct.f.list});
check('the direct adoption door also refuses unread down-table identity',refused.read,false);
check('direct unread adoption preserves kernel rules',sprintf('%J',rtnl.kernelRules()),old);
check('direct unread adoption preserves current ownership',direct.st.devices[A].wan,'WAN2');

let collision=start();let collided=rawWan('WAN1',10);collided.ip4table='10011';
model.fold(collision.f,netifd.normalise(collided,'WAN1'));
let incomplete=adoption.tableIdentity(collision.st,kernelApi.rules(),
	model.pool(collision.f.list,collision.st.instance,{}),{effectiveWans:[],network:network()});
check('an incomplete global view cannot hide colliding pool owners',incomplete.read,false);

report();
