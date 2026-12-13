// Snapshot injection covers the decision/cache, not Linux digest or dlopen.
// Actual mappings, package data and binary loading are qualified on the VM.
import * as policy from 'bm.lib.native_policy';
import * as stack from 'bm.api.fast_stack';
import * as fs from 'bm.api.fs';
import * as shell from 'bm.api.shell';
import * as store from 'fs';
import * as recorder from 'shell';
import { check, says, report } from 'probe';
import * as log from 'bm.lib.log';
log.capture();

const RTNL = '/usr/lib/ucode/rtnl.so';
const UC = '/usr/lib/libucode.so.20230711';
const A = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
const B = 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';
const C = 'cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc';
const OLD = 'df79296c7e3c7adcade77c7cc3c9bec0e0cb919ff0b13f07d0746de1ce6a8a1b';
function clone(value) { return json(sprintf('%J', value)); }
let firmware = { version:'25.12.5', revision:'r33051-f5dae5ece4', target:'x86/64', architecture:'x86_64' };
let profile = { id:'test-only-stack', firmware:firmware, abi:1, rtnlVersion:'2026.01.16~85922056-r91',
	files:{}, nativeSha256:C, autoQualified:false };
profile.files[RTNL] = A; profile.files[UC] = B;
let catalogue = { schema:1, profiles:[profile] };
let identity = { firmware:firmware, rtnlVersion:profile.rtnlVersion, files:{}, nativeSha256:C };
identity.files[RTNL] = {sha256:A,current:true}; identity.files[UC] = {sha256:B,current:true};
let got = policy.assess(identity,catalogue,1);
check('exact firmware ABI and library stack is compatible',got.compatible,true);
check('compatibility alone never enables automatic native',got.autoQualified,false);
check('known correct mapped rule library is safe',got.rulesSafe,true);
check('matched profile is reported',got.profile,'test-only-stack');
check('expected native binary digest is returned',got.nativeSha256,C);
let certified=clone(catalogue);certified.profiles[0].autoQualified=true;
check('only explicit accepted profile enables automatic selection',policy.assess(identity,certified,1).autoQualified,true);
certified.profiles[0].autoQualified='true';
check('text true does not qualify a profile',policy.assess(identity,certified,1).autoQualified,false);
for (let field in ['version','revision','target','architecture']) {
	let other=clone(identity);other.firmware[field]='different';
	check('different firmware field refuses native '+field,policy.assess(other,catalogue,1).compatible,false);
	other.firmware[field]=null;
	check('missing firmware field refuses native '+field,policy.assess(other,catalogue,1).compatible,false);
}
check('a different ABI refuses compatibility',policy.assess(identity,catalogue,2).compatible,false);
for (let path in [RTNL,UC]) {
	let other=clone(identity);other.files[path].sha256=C;
	check('changed library hash refuses native '+path,policy.assess(other,catalogue,1).compatible,false);
	other.files[path].sha256=null;
	check('unread library hash refuses native '+path,policy.assess(other,catalogue,1).compatible,false);
	other=clone(identity);other.files[path].current=false;
	check('stale library mapping refuses native '+path,policy.assess(other,catalogue,1).compatible,false);
	other.files[path].current=null;
	check('unverified library mapping refuses native '+path,policy.assess(other,catalogue,1).compatible,false);
}
let other=clone(identity);other.rtnlVersion='different';
check('package version is checked as well as hashes',policy.assess(other,catalogue,1).compatible,false);
other=clone(identity);other.files[RTNL].sha256=OLD;
check('original firmware rule decoder is unsafe',policy.assess(other,catalogue,1).rulesSafe,false);
check('known bad hash is blocked even without catalogue',policy.assess(other,null,1).rulesSafe,false);
says('known bad library gives recovery instructions',policy.assess(other,null,1).ruleReason,/backport/);
other=clone(identity);other.rtnlVersion='2026.01.16~85922056-r2';other.files[RTNL].sha256=C;
check('known buggy package on another architecture is unsafe',policy.assess(other,null,1).rulesSafe,false);
other=clone(identity);other.files[RTNL].current=false;
check('replaced rtnl mapping blocks rule operations',policy.assess(other,catalogue,1).rulesSafe,false);
says('replaced library requires a process restart',policy.assess(other,catalogue,1).reason,/restart/);
other=clone(catalogue);push(other.profiles,clone(profile));
check('ambiguous matching profiles are rejected',policy.assess(identity,other,1).compatible,false);
other=clone(catalogue);other.profiles[0].nativeSha256=null;
check('no native binary digest means no compatible native',policy.assess(identity,other,1).compatible,false);
for (let bad in [null,'bad',{}, {files:{}}])
	check('unread or malformed identity never qualifies '+sprintf('%J',bad),policy.assess(bad,catalogue,1).compatible,false);
check('malformed catalogue is a refusal',policy.assess(identity,'bad',1).compatible,false);
let release="DISTRIB_RELEASE='25.12.5'\nDISTRIB_REVISION='r33051-f5dae5ece4'\nDISTRIB_TARGET='x86/64'\nDISTRIB_ARCH='x86_64'\n";
for (let key in ['version','revision','target','architecture'])
	check('release text parsed without execution '+key,policy.releaseOf(release)[key],firmware[key]);
check('duplicate architecture is unknown',policy.releaseOf(release+"DISTRIB_ARCH='x86_64'\n").architecture,null);
check('missing release stays unknown',policy.releaseOf(null).version,null);
let stat={inode:1434,dev:{major:254,minor:2}};
let mapping='7f1000-7f2000 r-xp 00002000 fe:02 1434  /usr/lib/ucode/rtnl.so\n';
check('mapping is matched by device and inode',policy.mappedCurrent(mapping,RTNL,stat),true);
check('different inode is rejected',policy.mappedCurrent(mapping,RTNL,{inode:1435,dev:stat.dev}),false);
check('different device is rejected',policy.mappedCurrent(mapping,RTNL,{inode:1434,dev:{major:253,minor:2}}),false);
check('missing maps is unknown',policy.mappedCurrent(null,RTNL,stat),null);
check('library not mapped is unknown',policy.mappedCurrent(mapping,UC,stat),null);
let deleted=replace(mapping,RTNL,RTNL+' (deleted)');
check('deleted library cannot match its replacement',policy.mappedCurrent(deleted,RTNL,stat),false);
check('one stale mapping rejects the whole library',policy.mappedCurrent(mapping+deleted,RTNL,stat),false);
let calls=0;
check('controlled snapshot attached',stack.attach({snapshot:()=>{calls++;return {identity:identity,catalogue:catalogue};}}),true);
check('reader uses the same compatibility logic',stack.report().compatible,true);
stack.report();stack.report();
check('hot-path reports never repeat snapshot I/O',calls,1);
check('explicit refresh rereads identity',stack.refresh().compatible,true);
check('refresh performs exactly one new read',calls,2);
check('invalid dependency is refused',stack.attach({snapshot:'bad'}),false);
check('refused attachment retains cached identity',stack.report().compatible,true);
check('refused attachment did not read again',calls,2);
stack.attach({snapshot:()=>{die('I/O failure');}});
check('a failing identity read is a refusal',stack.report().compatible,false);
stack.attach({snapshot:()=> 'wrong shape'});
check('a malformed reader result does not raise',stack.report().compatible,false);
check('snapshot injection can be removed',stack.attach({snapshot:null}),true);

// Exercise the production reader through its real API doors. The shell recorder
// writes its output into the shared store; shell.capture constructs {code,out}.
// The digest stub cannot hash fake files, so this also covers package identity
// when the binary digest is unread. Actual digest and maps still require the VM.
check('snapshot filesystem is attached',fs.attach({fs:store}),true);
check('snapshot shell recorder is attached',shell.attach(recorder),true);
store.wipe();recorder.resetLog();store.seed('/etc/openwrt_release',release);
recorder.setCapture(0,'ucode-mod-rtnl-2026.01.16~85922056-r91 x86_64 {feeds/base} (ISC) [installed]\n');
let live=stack.refresh();
check('production snapshot reads the capture out field',live.identity.rtnlVersion,'2026.01.16~85922056-r91');
check('a version alone cannot qualify unread libraries',live.compatible,false);
check('snapshot invokes the package reader once',length(recorder.capturesAsked()),1);
stack.report();stack.report();
check('cached production snapshots do not repeat apk',length(recorder.capturesAsked()),1);
recorder.setCapture(1,'ucode-mod-rtnl-2026.01.16~85922056-r91 x86_64\n');
check('failed apk output cannot supply the package version',stack.refresh().identity.rtnlVersion,null);
recorder.setCapture(0,'ucode-mod-rtnl-2026.01.16~85922056-r2 x86_64 [installed]\n');
check('known-bad package stays blocked when hashing is unread',stack.refresh().rulesSafe,false);
recorder.setCapture(0,'ucode-mod-rtnl-2026.01.16~85922056-r91 '+sprintf('%8192s','x'));
check('clipped package output stays unread',stack.refresh().identity.rtnlVersion,null);
recorder.setCapture(0,'ucode-mod-fs-2026.01.16~85922056-r91 x86_64\n');
check('another package name does not supply the rtnl version',stack.refresh().identity.rtnlVersion,null);
report();
