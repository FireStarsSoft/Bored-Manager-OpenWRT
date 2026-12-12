"""Whole-router inventory for the exact private multi-LAN plans.

DHCP addresses come from current ACK/lease evidence, never from row order.
This reader does not apply configuration or repair missing runtime state.
"""
from collections import Counter
import ipaddress
import copy
import hashlib
import json
import runpy

from dhcp_wire import active_leases, verified_clients
from load_topology import topology
from network_recovery import lines, link_rows, vlan_rows, kernel_proof as reference_kernel_proof
from rig_cases import RIG
from rig_runner import save_json
from scale_state import PendingWorkload
from support_boundary import support_counts
from transport_clients import client_identity

PAGE=runpy.run_path(str(RIG/'transport-vm.py'))['validate_page']


def unique(rows, key, count):
    if not isinstance(rows,list) or len(rows)!=count or any(not isinstance(r,dict) or not r.get(key) for r in rows):
        raise ValueError('incomplete inventory: '+key)
    result={row[key]:row for row in rows}
    if len(result)!=count:raise ValueError('duplicate inventory identity: '+key)
    return result


def inventory_proof(plan, infos, sessions, assignments, bindings, ordinary, clients):
    if plan!=topology(plan.get('variant')):raise ValueError('exact private plan required')
    agent,ppp,binder=(infos.get(k,{}) for k in ['agent','pppoe','wanbind'])
    if (agent.get('interfaces',{}).get('complete') is not True or
            any(info.get('read') is not True or info.get('complete') is not True for info in [ppp,binder])):
        raise PendingWorkload('publishers have not read the entire workload')
    native=agent.get('native',{})
    if not (agent.get('backend')=='ucode' and native.get('compatible') is True and native.get('rulesSafe') is True
            and native.get('autoQualified') is False and agent.get('guard',{}).get('armed') is False):
        raise ValueError('expected compatible ucode without guard or automatic C qualification')
    by_wan=unique(sessions,'section',plan['expected']['pppoe'])
    expected={pool['prefix']+str(member['vlan']):(pool,member) for pool in plan['pools'] for member in pool['members']}
    if set(by_wan)!=set(expected):raise ValueError('PPP inventory differs from both declared pools')
    for name,(pool,member) in expected.items():
        row=by_wan[name]
        if not (row.get('status')=='up' and row.get('pool')==pool['id'] and row.get('device')==pool['carrier']
                and row.get('table')==pool['table_base']+member['vlan'] and row.get('vlan')==member['vlan']):
            raise PendingWorkload('PPP identity/table/carrier is not ready: '+name)
        ipaddress.IPv4Address(row.get('ip',''))
    if len({r['ip'] for r in sessions})!=len(sessions):raise ValueError('PPP addresses collide')
    if set(ordinary)!={wan['name'] for wan in plan['ordinaryWans']}:raise ValueError('ordinary WAN inventory differs')
    for wan in plan['ordinaryWans']:
        row=ordinary[wan['name']]
        if not (row.get('up') is True and row.get('l3_device')==wan['device']
                and row.get('ipv4-address')==[{'address':wan['address'],'mask':wan['prefix']}]
                and row.get('proto')=='static'):
            raise PendingWorkload('ordinary WAN is not ready: '+wan['name'])
    by_binding=unique(bindings,'ip',plan['expected']['lan'])
    unique(bindings,'id',plan['expected']['lan'])
    by_client=unique(clients,'mac',plan['expected']['lan']);unique(clients,'ip',len(clients))
    instances=unique(binder.get('instances'),'id',sum(bool(lan['dhcpClients']) for lan in plan['lans']))
    if set(instances)!={lan['instance'] for lan in plan['lans'] if lan['dhcpClients']}:
        raise ValueError('binding instances differ')
    selected=[];static_index=0
    for lan in plan['lans']:
        subnet=ipaddress.ip_interface(lan['gateway']+'/'+str(lan['prefix']))
        rows=assignments.get(lan['instance'],[]) if lan['dhcpClients'] else []
        by_ip=unique(rows,'ip',lan['dhcpClients'])
        if lan['dhcpClients']:
            instance=instances[lan['instance']]
            if (instance.get('bound')!=lan['dhcpClients'] or instance.get('waiting')!=0):
                raise PendingWorkload('instance not fully bound: '+lan['instance'])
            if any(n>lan['clientsPerWan'] for n in Counter(r.get('wan') for r in rows).values()):
                raise ValueError('clients exceed declared seats')
        for planned in lan['clients']:
            actual=by_client.get(planned['mac'],{})
            identity=client_identity(actual,subnet,lan)
            row=by_binding.get(actual['ip'],{})
            if planned['method']=='dhcp':
                assignment=by_ip.get(actual['ip'],{});wan=by_wan.get(assignment.get('wan'),{})
                if (assignment.get('mac')!=planned['mac'] or assignment.get('wanStatus')!='bound'
                        or assignment.get('wanIp')!=wan.get('ip') or assignment.get('table')!=wan.get('table')
                        or not wan or expected[wan['section']][0]['carrier']!=lan['carrier']
                        or any(row.get(k)!=assignment.get(k) for k in ['wan','table','pref'])
                        or row.get('source')!=lan['instance']):
                    raise ValueError('DHCP client mapping crosses LAN/pool or differs from binding: '+actual['ip'])
                chosen={**identity,**{k:assignment[k] for k in ['wan','wanIp','table','pref']}}
            else:
                wan=next(w for w in plan['ordinaryWans'] if w['name']==planned['directWan'])
                wanted=dict(id=f'rig_static{planned["index"]:04d}',ip=planned['address'],wan=wan['name'],
                            lan=lan['name'],table=wan['table'],pref=19000+static_index,source='manual')
                if any(row.get(k)!=v for k,v in wanted.items()):raise ValueError('direct mapping differs: '+planned['address'])
                static_index+=1
                chosen={**identity,'wan':wan['name'],'wanIp':wan['address'],'table':wan['table'],'pref':wanted['pref']}
            selected.append({**chosen,'method':planned['method'],'lan':lan['name']})
    if len(selected)!=plan['expected']['lan'] or set(by_binding)!={r['ip'] for r in selected}:
        raise ValueError('binding list loses or invents clients')
    return selected


def removed_reference(original):
    """Derive ownership only from the current full, independently valid baseline."""
    if not isinstance(original,dict) or not isinstance(original.get('snapshot'),dict) or not isinstance(original.get('inventory'),dict):
        raise ValueError('staged workload requires current full original reference')
    snapshot,inventory=original['snapshot'],original['inventory']
    sessions,assignments=inventory.get('sessions'),inventory.get('assignments')
    if (not isinstance(sessions,list) or len(sessions)!=500 or not isinstance(assignments,list) or len(assignments)!=1000
            or any(not isinstance(row,dict) for row in sessions+assignments)):
        raise ValueError('staged original reference requires exactly500 WAN and1000 clients')
    if ({row.get('vlan') for row in sessions}!=set(range(101,601)) or any(
            row.get('pool')!='rig500' or row.get('section')!='r5'+str(row.get('vlan'))
            or row.get('device')!='eth2.'+str(row.get('vlan')) or row.get('table')!=10000+row['vlan']
            for row in sessions)):
        raise ValueError('staged original generated pool identity differs')
    reference_kernel_proof(snapshot,snapshot,inventory,inventory,require_recreated=False,allow_remap=False)
    links=link_rows(snapshot['links']);devices={'pppoe-'+row['section'] for row in sessions};rules=[]
    for row in sessions:
        address,table=row['ip'],row['table'];device='pppoe-'+row['section']
        rules += [f'10000: from {address} lookup {table}',f'20000: from all to {address} lookup {table}',
                  f'{90000+links[device]["index"]}: from all iif lo lookup {table}']
    rules += [f'{row["pref"]}: from {row["ip"]} lookup {row["table"]}' for row in assignments]
    routes=[row for row in lines(snapshot['routes']) for words in [row.split()]
            if 'dev' in words and words[words.index('dev')+1:words.index('dev')+2]
            and words[words.index('dev')+1] in devices]
    result=dict(devices=sorted(devices),rules=sorted(rules),routes=sorted(routes))
    result['sha256']=hashlib.sha256(json.dumps(result,sort_keys=True).encode()).hexdigest()
    return result


def kernel_proof(plan, sessions, clients, state, *, original=None):
    """Independent kernel proof; retain all non-owned rows for later comparison."""
    links=link_rows(state['links']);vlans=vlan_rows(state['vlans'])
    rules=Counter(lines(state['rules']));routes=lines(state['routes']);expected=[];defaults=[]
    for pool in plan['pools']:
        if vlans.get(pool['carrier'])!=(int(pool['carrier'].split('.')[-1]),'eth2'):
            raise ValueError('PPP carrier VLAN differs in kernel')
    for row in sessions:
        name='pppoe-'+row['section'];link=links.get(name,{})
        if not link or 'link/ppp' not in link['body'] or 'UP' not in link['body'].split('>',1)[0]:
            raise ValueError('PPP link missing/down in kernel')
        expected += [f'10000: from {row["ip"]} lookup {row["table"]}',
                     f'20000: from all to {row["ip"]} lookup {row["table"]}',
                     f'{90000+link["index"]}: from all iif lo lookup {row["table"]}']
        defaults.append((row['table'],'10.64.0.1',name))
        if routes.count(f'local {row["ip"]} dev {name} table local scope host src {row["ip"]}')!=1:
            raise ValueError('PPP local address missing/duplicated in kernel')
    for wan in plan['ordinaryWans']:
        if vlans.get(wan['device'])!=(int(wan['device'].split('.')[-1]),'eth2'):
            raise ValueError('ordinary WAN VLAN differs in kernel')
        defaults.append((wan['table'],wan['gateway'],wan['device']))
    for lan in plan['lans']:
        if vlans.get(lan['device'])!=(lan['vlan'],'br-lan'):raise ValueError('LAN VLAN differs in kernel')
    expected += [f'{r["pref"]}: from {r["ip"]} lookup {r["table"]}' for r in clients]
    if len(expected)!=len(set(expected)) or any(rules[row]!=1 for row in expected):
        raise ValueError('owned kernel rule missing, duplicated or incorrect')
    for table,gateway,device in defaults:
        matches=[r.split() for r in routes if r.startswith('default ') and ' table '+str(table)+' ' in r+' ']
        if (len(matches)!=1 or matches[0][:5]!=['default','via',gateway,'dev',device]):
            raise ValueError('WAN default route differs in kernel: '+str(table))
    residual=[r for r in lines(state['rules']) if r not in set(expected)]
    ppp_tables={str(r['table']) for r in sessions}
    if any(r.split()[-2:-1]==['lookup'] and r.split()[-1] in ppp_tables for r in residual):
        raise ValueError('additional or stale rule selects an owned PPP table')
    removed=None
    if plan['variant'] in ('single-50', 'single-250'):
        removed=removed_reference(original)
        if set(links) & set(removed['devices']) or any(
                'dev' in words and words[words.index('dev')+1:words.index('dev')+2]
                and words[words.index('dev')+1] in removed['devices']
                for words in (row.split() for row in routes)):
            raise ValueError('removed original PPP device remains in staged kernel')
        if set(residual) & set(removed['rules']) or set(routes) & set(removed['routes']):
            raise ValueError('removed original owned tuple remains in staged kernel')
    return dict(complete=True,wanCount=plan['expected']['wan'],lanCount=len(clients),
                ruleCount=sum(rules.values()),routeCount=len(routes),ownedRules=len(expected),nonOwnedRules=residual,
                **(dict(removedOriginalReference=dict(wan=500,lan=1000,ownershipSha256=removed['sha256'])) if removed else {}))


class TopologyState:
    def __init__(self,vm,plan,proofs, *, original=None, verify_sticky=False, sticky_guard=None):
        if plan!=topology(plan.get('variant')):raise ValueError('exact topology required')
        self.vm,self.plan,self.proofs=vm,plan,proofs
        self.original=copy.deepcopy(original) if plan['variant'] in ('single-50','single-250') else None
        if self.original is not None or plan['variant'] in ('single-50','single-250'):
            removed_reference(self.original)
        self.verify_sticky=False;self.sticky_guard=None;self.sticky_witnesses=[]
        if type(verify_sticky) is not bool:raise ValueError('explicit topology sticky read mode required')
        if verify_sticky:self.enable_sticky(sticky_guard)
        elif sticky_guard is not None:raise ValueError('sticky guard requires explicit sticky read mode')

    def enable_sticky(self, guard):
        if self.plan['variant'] not in ('multi','mixed') or not callable(guard):
            raise ValueError('topology sticky requires multi/mixed and a live read guard')
        self.verify_sticky=True;self.sticky_guard=guard

    def check_sticky(self, labels=None):
        if not self.verify_sticky:raise ValueError('topology sticky mode is not enabled')
        from topology_sticky import retained_complete
        return retained_complete(self,labels)

    def page(self,label,obj,method,field,count,extra=None):
        rows=[]
        while len(rows)<count:
            raw=self.vm.call(label+'-'+str(len(rows)),obj,method,{**(extra or {}),'offset':len(rows),'limit':500})
            chunk,_=PAGE(raw,field,len(rows),500,count,method=='sessions');rows.extend(chunk)
        return rows

    def read(self,label):
        if self.verify_sticky:
            from topology_sticky import capture
            return capture(self,label)
        return self._read(label)

    def _read(self,label):
        vm,plan=self.vm,self.plan
        boot=vm.read(label+'-boot','cat /proc/sys/kernel/random/boot_id').decode().strip()
        infos={name:vm.call(label+'-'+name,'bm.'+name) for name in ['agent','pppoe','wanbind']}
        sessions=self.page(label+'-sessions','bm.pppoe','sessions','sessions',plan['expected']['pppoe'])
        assignments={lan['instance']:self.page(label+'-'+lan['instance'],'bm.wanbind','assignments','assignments',
                     lan['dhcpClients'],dict(instance=lan['instance'])) for lan in plan['lans'] if lan['dhcpClients']}
        bindings=self.page(label+'-bindings','bm.wanbind','bindings','bindings',plan['expected']['lan'])
        ordinary={w['name']:vm.call(label+'-'+w['name'],'network.interface.'+w['name'],'status') for w in plan['ordinaryWans']}
        clients=[]
        for lan in plan['lans']:
            if lan['dhcpClients']:
                proof=self.proofs[lan['name']]
                leases=active_leases(vm.read(label+'-'+lan['name']+'-leases','cat '+lan['leaseFile']).decode(),
                                     int(vm.read(label+'-time','date +%s')))
                clients+=verified_clients(proof,ipaddress.ip_interface(lan['gateway']+'/'+str(lan['prefix'])),
                                           boot,lan['dhcpClients'],leases)
            else:clients += [dict(mac=c['mac'],ip=c['address']) for c in lan['clients']]
        selected=inventory_proof(plan,infos,sessions,assignments,bindings,ordinary,clients)
        state={k:vm.read(label+'-'+k,cmd).decode() for k,cmd in dict(rules='ip -4 rule show',routes='ip -4 route show table all',
              links='ip -o link show',vlans='cat /proc/net/vlan/config').items()}
        kernel=kernel_proof(plan,sessions,selected,state,original=self.original)
        support=support_counts(vm.call(label+'-capacity','bm.agent','capacity'),plan['expected']['wan'],plan['expected']['lan'])
        if vm.read(label+'-boot-after','cat /proc/sys/kernel/random/boot_id').decode().strip()!=boot:
            raise ValueError('VM rebooted while reading topology')
        result=dict(boot=boot,infos=infos,sessions=sessions,assignments=assignments,bindings=bindings,ordinary=ordinary,
                    clients=selected,kernel=kernel,state=state,support=support)
        save_json(vm.out/(label+'-state.json'),result);return result
