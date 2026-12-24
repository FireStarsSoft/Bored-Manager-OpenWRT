"""Read the complete reference workload without repairing or synthesizing state."""
import ipaddress
import json
import re
import runpy
import shlex
from collections import Counter

from daemon_recovery import identities as daemon_identities
from measurement_quality import memory_values
from network_recovery import platform_identities, reference_inventory
from rig_cases import RIG
from rig_runner import save_json
from mapping_policy import (strict_context, validate_context, capture_witness, validate_witness,
                            MANUAL_BINDINGS_COMMAND)

WINDOW = runpy.run_path(str(RIG/'network-window.py'))
SNAPSHOTS = dict(WINDOW['SNAPSHOTS'])
SNAPSHOTS['native'] = 'if [ -f /usr/lib/ucode/bmfast.so ]; then sha256sum /usr/lib/ucode/bmfast.so; else echo absent; fi'
PAGE = WINDOW['PAGE']


class PendingWorkload(ValueError):
    pass


class PendingReferenceAudit(PendingWorkload):
    """A published reference interface audit after strict restoration checks."""


class PendingReferenceCohort(PendingWorkload):
    """A fully paginated, baseline-checked subset; never a complete workload."""
    def __init__(self, observed, *, mapping_changes=0, configured_context=None):
        self.evidence = dict(expected=1000, observed=observed, fullyPaginated=True,
                             baselineMappingUnchanged=mapping_changes==0, workloadComplete=False)
        if configured_context is not None:
            self.evidence.update(mappingPolicy=configured_context,observedMappingChanges=mapping_changes)
        super().__init__(f'reference assignment cohort pending: {observed} of 1000')


class PendingReferencePageDrift(PendingWorkload):
    """Individually checked pages from different totals; never a snapshot."""
    def __init__(self, observed, totals, offsets, *, mapping_changes, context, boot, config):
        self.evidence = dict(expected=1000, observed=observed, pageTotals=totals,
            pageOffsets=offsets, fullyPaginated=False, workloadComplete=False,
            baselineMappingUnchanged=mapping_changes==0)
        if context['mode']=='configured':
            self.evidence.update(mappingPolicy=context,observedMappingChanges=mapping_changes)
        self.boot, self.config = boot, config
        super().__init__('reference assignment page totals changed: '+str(totals))


def validate_reference_cohort(before, inventory, *, mapping_policy_context=None, cross_outage=False):
    """Check all captured rows without claiming that their pages cohere."""
    if (not isinstance(before, dict) or not isinstance(inventory, dict)
            or not isinstance(before.get('sessions'), list) or len(before['sessions']) != 500
            or not isinstance(before.get('assignments'), list) or len(before['assignments']) != 1000
            or not isinstance(inventory.get('sessions'), list) or len(inventory['sessions']) != 500
            or not isinstance(inventory.get('assignments'), list)
            or not 1 <= len(inventory['assignments']) <= 1000
            or any(not isinstance(row, dict) for rows in (before['sessions'], before['assignments'],
                                                        inventory['sessions'], inventory['assignments']) for row in rows)):
        raise ValueError('reference pending cohort scope invalid')
    reference_inventory(before)
    context = validate_context(strict_context() if mapping_policy_context is None else mapping_policy_context)
    if type(cross_outage) is not bool: raise ValueError('reference pending cohort transition scope invalid')
    remap = context['mode'] == 'configured' and cross_outage and context['allocationPolicy']['remap']
    fields = ('section', 'pool', 'device', 'vlan', 'mac', 'table', 'autostart')
    original_wans = {row['section']: row for row in before['sessions']}
    current_wans = {row.get('section'): row for row in inventory['sessions']}
    if (len(current_wans) != 500 or set(current_wans) != set(original_wans)
            or any(type(current_wans[name].get(key)) is not type(original.get(key))
                   or current_wans[name].get(key) != original.get(key)
                   for name, original in original_wans.items() for key in fields)):
        raise ValueError('reference pending cohort WAN identity changed')
    original_clients = {row['mac']: row for row in before['assignments']}
    allowed_prefs = {row['pref'] for row in before['assignments']}
    changes = ('wanStatus', 'wanIp', 'wan', 'table', 'pref') if remap else ('wanStatus', 'wanIp')
    for row in inventory['assignments']:
        original = original_clients.get(row.get('mac'))
        if (original is None or set(row) != set(original)
                or any(type(row.get(key)) is not type(original.get(key)) or row.get(key) != original.get(key)
                       for key in original if key not in changes)
                or type(row.get('pref')) is not int or row['pref'] not in allowed_prefs):
            raise ValueError('reference pending cohort client schema/identity/mapping changed')
    if any(count > 2 for count in Counter(row.get('wan') for row in inventory['assignments']).values()):
        raise ValueError('reference pending cohort WAN client capacity exceeded')
    # The existing validator checks duplicates, selectors, WAN addresses and
    # known recovery statuses on a private projection. The captured rows stay
    # intact; a short cohort is pending even when every present row is bound.
    try:
        ready_reference_inventory(inventory)
    except PendingWorkload:
        pass
    moved=sum(any(row.get(key)!=original_clients[row['mac']].get(key) for key in ('wan','table','pref'))
              for row in inventory['assignments'])
    return context, moved


def pending_reference_cohort(before, inventory, *, mapping_policy_context=None, cross_outage=False):
    """Only a fully paginated short cohort uses the coherent-subset marker."""
    context, moved = validate_reference_cohort(before,inventory,
        mapping_policy_context=mapping_policy_context,cross_outage=cross_outage)
    if len(inventory['assignments']) >= 1000: raise ValueError('reference pending cohort scope invalid')
    raise PendingReferenceCohort(len(inventory['assignments']),mapping_changes=moved,
        configured_context=context if context['mode']=='configured' else None)


def reference_interface_audit(interfaces, expected_total):
    if type(expected_total) is not int or expected_total < 1:
        raise ValueError('expected interface audit total invalid')
    if not isinstance(interfaces, dict) or set(interfaces) != {'complete', 'auditing'}:
        raise ValueError('reference interface audit metadata unread or malformed')
    progress = interfaces['auditing']
    if interfaces['complete'] is True:
        if progress is not None:
            raise ValueError('complete reference interfaces still report an audit')
        return None
    if (interfaces['complete'] is not False or not isinstance(progress, dict)
            or set(progress) != {'done', 'total'} or type(progress.get('done')) is not int
            or type(progress.get('total')) is not int or progress['total'] != expected_total
            or not 0 <= progress['done'] < progress['total']):
        raise ValueError('reference interface audit progress invalid or unexplained')
    return dict(progress)


def reference_binder_audit(binder, expected_total):
    """Only the published netifd audit explains an incomplete binder read."""
    if type(expected_total) is not int or expected_total < 1 or not isinstance(binder, dict):
        raise ValueError('reference binder audit scope invalid')
    if not all(key in binder for key in ('read','complete','auditing')) or binder.get('blind') is not None:
        raise ValueError('reference binder audit metadata unread')
    progress = binder['auditing']
    if binder['read'] is True and binder['complete'] is True:
        if progress is not None: raise ValueError('complete reference binder still reports an audit')
        return None
    if (binder['read'] is not False or binder['complete'] is not False or not isinstance(progress, dict)
            or set(progress) != {'done','total','sweep'} or type(progress['done']) is not int
            or type(progress['total']) is not int or progress['total'] != expected_total
            or not 0 <= progress['done'] < expected_total or type(progress['sweep']) is not int
            or progress['sweep'] < 0):
        raise ValueError('reference binder audit progress invalid or unexplained')
    return dict(progress)


def ready_reference_inventory(inventory):
    """Retry known recovery status only after the entire strict identity check.

    Surface status can lag the session/info reads during recovery. Validate a
    separate projection so status alone is retryable; never normalize saved
    evidence or make duplicate/corrupt mappings pass the strict oracle.
    """
    sessions = inventory['sessions']
    pending_sessions = sum(row.get('status') in ('error', 'down', 'dialing') for row in sessions)
    pending = sum(row.get('wanStatus') in ('error', 'warning', 'dialing')
                  for row in inventory['assignments'])
    checked = inventory
    if pending:
        checked = {**inventory, 'assignments': [
            {**row, 'wanStatus': 'bound'} if row.get('wanStatus') in ('error', 'warning', 'dialing') else row
            for row in inventory['assignments']]}
    if pending_sessions:
        addresses, macs = set(), set()
        for row in sessions:
            address = row.get('ip')
            if not isinstance(address, str) or (not address and row.get('status') not in ('error', 'down', 'dialing')):
                raise ValueError('reference WAN address unread')
            if address:
                ipaddress.IPv4Address(address)
                if address in addresses: raise ValueError('duplicate WAN address')
                addresses.add(address)
            if row.get('mac') in macs: raise ValueError('duplicate WAN MAC')
            macs.add(row.get('mac'))
        names = {row['section']: row for row in sessions}
        for row in inventory['assignments']:
            wan = names.get(row.get('wan'))
            address = row.get('wanIp')
            if wan is None or not isinstance(address, str):
                raise ValueError('unknown WAN or incorrect client WAN address')
            if address: ipaddress.IPv4Address(address)
            # Separate ubus pages can catch a newly connected address after
            # the session page recorded recovery with no address. This remains
            # pending, and is allowed only when both rows report recovery.
            if address != wan.get('ip') and not (wan.get('ip') == ''
                    and wan.get('status') in ('error', 'down', 'dialing')
                    and row.get('wanStatus') in ('error', 'warning', 'dialing') and address):
                raise ValueError('incorrect client WAN address')
        # These private placeholders only let the unchanged strict validator
        # inspect all identities/bindings despite absent recovery addresses.
        # They never enter saved evidence or a returned reference inventory.
        occupied = addresses | {row['ip'] for row in inventory['assignments']}
        projected, next_address = [], 1
        for row in sessions:
            address = row['ip']
            if not address:
                while str(ipaddress.IPv4Address(next_address)) in occupied: next_address += 1
                address = str(ipaddress.IPv4Address(next_address)); next_address += 1
                occupied.add(address)
            projected.append({**row, 'ip': address,
                'status': 'up' if row.get('status') in ('error', 'down', 'dialing') else row.get('status')})
        projected_ips = {row['section']: row['ip'] for row in projected}
        checked = {**checked, 'sessions': projected, 'assignments': [
            {**row, 'wanIp': projected_ips[row['wan']]} for row in checked['assignments']]}
    result = reference_inventory(checked)
    if pending_sessions:
        raise PendingWorkload(f'reference sessions not ready: {pending_sessions} recovery statuses')
    if pending:
        raise PendingWorkload(f'reference assignments not ready: {pending} recovery statuses')
    return result


class ReferenceState:
    def __init__(self, vm, wan, lan, *, compact=False, interface_audit_total=None, binder_audit_total=None,
                 mapping_policy='strict', mapping_policy_context=None):
        if type(wan) is not int or type(lan) is not int or not 1 <= wan <= 500 or not 1 <= lan <= 1000:
            raise ValueError('reference state requires 1..500 WAN and 1..1000 LAN clients')
        self.vm, self.wan, self.lan, self.compact = vm, wan, lan, compact
        if interface_audit_total is not None and (type(interface_audit_total) is not int or interface_audit_total < wan):
            raise ValueError('reference interface audit opt-in total invalid')
        self.interface_audit_total = interface_audit_total
        if binder_audit_total is not None and (wan != 500 or lan != 1000 or binder_audit_total != 505
                or type(binder_audit_total) is not int or interface_audit_total != 505):
            raise ValueError('reference binder audit requires exact restored 500/1000 fixture')
        self.binder_audit_total = binder_audit_total
        if mapping_policy not in ('strict', 'configured') or (mapping_policy == 'configured'
                and (wan != 500 or lan != 1000 or interface_audit_total is not None or binder_audit_total is not None)):
            raise ValueError('configured mapping policy requires ordinary 500/1000 reference')
        self.mapping_policy = mapping_policy
        self.mapping_policy_context = validate_context(mapping_policy_context) if mapping_policy_context is not None else None
        if self.mapping_policy_context is not None and self.mapping_policy_context['mode'] != mapping_policy:
            raise ValueError('reference mapping policy mode/context differs')

    def response(self, label, command, data=b''):
        raw = self.vm.run(label, command, data, timeout=20, expected=None)
        if raw.returncode != 0 or raw.stderr or not raw.stdout.strip():
            raise PendingWorkload('unread response: '+label)
        return raw.stdout.decode()

    def processes(self, label, platform):
        file = RIG/('network-processes.uc' if platform else 'daemon-processes.uc')
        rows = json.loads(self.response(label, 'ucode -', file.read_bytes()))
        (platform_identities if platform else daemon_identities)(rows)
        return rows

    def read(self, label, *, assignment_cohort_before=None, assignment_cohort_cross_outage=False):
        if type(assignment_cohort_cross_outage) is not bool or assignment_cohort_cross_outage and assignment_cohort_before is None:
            raise ValueError('reference cohort outage requires explicit baseline')
        if assignment_cohort_before is not None and (self.wan != 500 or self.lan != 1000
                or self.interface_audit_total is not None or self.binder_audit_total is not None):
            raise ValueError('reference pending cohort requires ordinary 500/1000 scope')
        config_before = (self.response(label+'-mapping-config-before', SNAPSHOTS['config'])
                         if self.mapping_policy == 'configured' or assignment_cohort_before is not None else None)
        boot_before = (self.response(label+'-cohort-boot-before', SNAPSHOTS['boot'])
                       if assignment_cohort_before is not None else None)
        info_raw = {name: self.response(label+'-'+name, 'ubus -t 10 call bm.'+name+' info {}')
                    for name in ['agent', 'pppoe', 'wanbind']}
        infos = {name: json.loads(raw) for name, raw in info_raw.items()}
        if not all(isinstance(row, dict) for row in infos.values()): raise PendingWorkload('info reply is not an object')
        agent, ppp, binder = infos['agent'], infos['pppoe'], infos['wanbind']
        audit = (reference_interface_audit(agent.get('interfaces'), self.interface_audit_total)
                 if self.interface_audit_total is not None else None)
        binder_audit = (reference_binder_audit(binder, self.binder_audit_total)
                        if self.binder_audit_total is not None else None)
        instances = binder.get('instances')
        if not isinstance(instances, list) or len(instances) != 1 or not isinstance(instances[0], dict):
            raise PendingWorkload('one reference instance must be readable')
        instance = instances[0]
        if not (isinstance(agent.get('interfaces'), dict) and (agent['interfaces'].get('complete') is True or audit is not None) and ppp.get('read') is True
                and ppp.get('complete') is True and ((binder.get('read') is True and binder.get('complete') is True) or binder_audit is not None)
                and instance.get('id') == 'rig_clients' and type(instance.get('bound')) is int and instance['bound'] == self.lan
                and type(instance.get('waiting')) is int and instance['waiting'] == 0):
            raise PendingWorkload('reference workload not fully read/bound')
        native = agent.get('native', {})
        if not (agent.get('backend') == 'ucode' and isinstance(native, dict) and native.get('rulesSafe') is True
                and native.get('compatible') is True and native.get('autoQualified') is False
                and isinstance(agent.get('guard'), dict) and agent['guard'].get('armed') is False):
            raise ValueError('expected compatible ucode without guard')
        inventory = {}; page_totals, page_offsets = [], []
        for obj, field, count, extra in [('bm.pppoe', 'sessions', self.wan, {}),
                ('bm.wanbind', 'assignments', self.lan, {'instance': 'rig_clients'})]:
            rows = []
            cohort = field == 'assignments' and assignment_cohort_before is not None
            total = None if cohort else count
            while total is None or len(rows) < total:
                query = json.dumps({**extra, 'offset': len(rows), 'limit': 500})
                raw = json.loads(self.response(label+'-'+field+'-'+str(len(rows)), 'ubus -t 10 call '+obj+' '+field+' '+shlex.quote(query)))
                if not isinstance(raw, dict):
                    if cohort: raise ValueError('reference assignment page is not an object')
                    raise PendingWorkload('page is not an object: '+field)
                if cohort and (set(raw) - {'assignments', 'total', 'filteredCount', 'offset', 'limit', 'capped',
                                          'sort', 'read', 'complete', 'ok'}
                        or any(key in raw and raw[key] is not True for key in ('read', 'complete', 'ok'))
                        or 'sort' in raw and raw['sort'] != ''):
                    raise ValueError('reference assignment page schema/readability changed')
                # Generic PAGE still rejects changing totals. Only this explicit
                # reference reader validates each complete window separately;
                # any total drift below is pending, even with 1000 gathered rows.
                chunk, total = PAGE(raw, field, len(rows), 500, None if cohort else total, field == 'sessions')
                if cohort:
                    if total > count: raise ValueError('reference assignment cohort exceeds expected scope')
                    if len(chunk) != min(500,total-len(rows)):
                        raise ValueError('reference assignment page has a missing row batch')
                    page_totals.append(total);page_offsets.append(len(rows))
                rows.extend(chunk)
            inventory[field] = rows
        witness = None
        if self.mapping_policy == 'configured':
            manual_raw = self.response(label+'-mapping-manual-bindings', MANUAL_BINDINGS_COMMAND)
            config_after = self.response(label+'-mapping-config-after', SNAPSHOTS['config'])
            witness = capture_witness(info_raw['wanbind'], manual_raw, config_before, config_after,
                                      self.mapping_policy_context)
        if len(set(page_totals)) > 1:
            context, moved = validate_reference_cohort(assignment_cohort_before,inventory,
                mapping_policy_context=validate_witness(witness) if witness is not None else None,
                cross_outage=assignment_cohort_cross_outage)
            if self.mapping_policy != 'configured':
                config_after=self.response(label+'-cohort-config-after',SNAPSHOTS['config'])
            boot_after=self.response(label+'-cohort-boot-after',SNAPSHOTS['boot'])
            if not config_before or config_before != config_after or not boot_before or boot_before != boot_after:
                raise ValueError('reference assignment page drift crossed boot/config change')
            raise PendingReferencePageDrift(len(inventory['assignments']),page_totals,page_offsets,
                mapping_changes=moved,context=context,boot=boot_after,config=config_after)
        if len(inventory['assignments']) != self.lan:
            pending_reference_cohort(assignment_cohort_before, inventory,
                mapping_policy_context=validate_witness(witness) if witness is not None else None,
                cross_outage=assignment_cohort_cross_outage)
        if audit is not None or binder_audit is not None:
            # The opt-in carries only fully bound rows to the caller's strict
            # kernel/configuration proof. An audit cannot hide row recovery.
            reference_inventory(inventory)
        else:
            ready_reference_inventory(inventory)
        state = {key: self.response(label+'-'+key, command) for key, command in SNAPSHOTS.items()}
        if witness is not None and state['config'] != witness['configAfter']:
            raise ValueError('mapping policy configuration changed before full state')
        memory_text = self.response(label+'-memory', 'cat /proc/meminfo')
        memory = memory_values(memory_text)
        if memory['MemAvailable'] < max(memory['MemTotal']*.15, 64*1024):
            raise ValueError('memory reserve below max(15%, 64 MiB)')
        daemons = self.processes(label+'-daemons', False)
        binding = next(row for row in daemons if row['name'] == 'wanbindd')
        rss = re.search(r'^VmRSS:\s+(\d+)\s+kB$', binding['status'], re.M)
        if rss is None or int(rss[1]) > 40000: raise ValueError('binding RSS unread or exceeds 40000 KiB')
        value = {'snapshot': state, 'inventory': inventory, 'infos': infos, 'memory': memory_text,
                 'platform': self.processes(label+'-platform', True), 'daemons': daemons}
        if witness is not None: value['mappingPolicyWitness'] = witness
        save_json(self.vm.out/(label+'-state.json'), value, compact=self.compact)
        return value
