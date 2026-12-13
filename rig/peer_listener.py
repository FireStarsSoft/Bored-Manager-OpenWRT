"""Temporary listener on an existing private PPPoE rig link; no peer restart."""
import json
import pathlib
import re
import subprocess
import time

from rig_runner import fingerprint, save_json


def listeners(text):
    lines = text.strip().splitlines()
    if len(lines) < 2 or lines[0].split() != ['interface:', 'connections:', 'state:'] or set(lines[1]) != {'-'}:
        raise ValueError('unread PPPoE listener table')
    result = {}
    for line in lines[2:]:
        fields = line.split()
        if len(fields) != 3 or fields[0] in result or not fields[1].isdigit() or fields[2] not in ['active','disabled']:
            raise ValueError('invalid PPPoE listener row')
        result[fields[0]] = dict(connections=int(fields[1]), state=fields[2])
    return result


class PeerListener:
    def __init__(self, root, mode, out):
        if mode not in ['direct','vlan']: raise ValueError('unknown boundary carrier')
        self.root, self.out = pathlib.Path(root).resolve()/'work', pathlib.Path(out)
        self.name = 'bmr-wan' if mode == 'direct' else 'bmr-wan.601'
        self.cli = self.root/'accel-ppp/build/accel-cmd/accel-cmd'
        self.state = dict(interface=self.name, complete=False, created=False, restored=False)

    def save(self): save_json(self.out/'peer-listener.json', self.state)

    def command(self, *args):
        result = subprocess.run([str(self.cli), *args], check=True, capture_output=True, text=True, timeout=15)
        if result.stderr: raise ValueError('peer CLI diagnostic: '+result.stderr.strip())
        return result.stdout

    def identity(self):
        pid = int((self.root/'accel-pppd.pid').read_text())
        argv = pathlib.Path(f'/proc/{pid}/cmdline').read_bytes().split(b'\0')
        if not argv[0].endswith(b'/accel-pppd') or str(self.root/'accel-ppp.conf').encode() not in argv:
            raise ValueError('owned PPPoE process missing')
        stat = pathlib.Path(f'/proc/{pid}/stat').read_text().rsplit(')',1)[1].split()
        return dict(pid=pid, start=stat[19], argv=[p.decode() for p in argv],
                    configSha256=fingerprint(self.root/'accel-ppp.conf'), cliSha256=fingerprint(self.cli))

    def link(self):
        root = pathlib.Path('/sys/class/net/bmr-wan')
        if not (root/'bridge').is_dir() or any(not p.name.startswith('bmr-') for p in (root/'brif').iterdir()):
            raise ValueError('private PPPoE bridge is not isolated')
        rows = json.loads(subprocess.check_output(['ip','-d','-j','link','show','dev',self.name]))
        if len(rows) != 1 or rows[0].get('ifname') != self.name or 'UP' not in rows[0].get('flags',[]):
            raise ValueError('required private PPPoE link is not up')
        row = rows[0]
        if self.name.endswith('.601') and (row.get('linkinfo',{}).get('info_kind') != 'vlan'
            or row['linkinfo'].get('info_data',{}).get('id') != 601
            or not (row.get('link_index') == int((root/'ifindex').read_text()) or row.get('link') == 'bmr-wan')):
            raise ValueError('VLAN601 does not belong to the private bridge')
        return dict(ifindex=row['ifindex'], address=row['address'], parentIndex=int((root/'ifindex').read_text()))

    def prepare(self):
        self.state.update(identity=self.identity(), link=self.link(), before=listeners(self.command('pppoe','interface','show')))
        previous = self.state['before'].get(self.name)
        if previous is not None:
            if previous['state'] != 'active': raise ValueError('pre-existing listener is disabled')
            self.state['reused'] = True; self.state['complete'] = True; self.save(); return
        self.state['addIntent'] = True; self.save()
        self.state['addResponse'] = self.command('pppoe','interface','add',self.name); self.save()
        self.state['created'] = self.name in listeners(self.command('pppoe','interface','show')); self.save()
        if not self.state['created'] or self.identity() != self.state['identity'] or self.link() != self.state['link']:
            raise ValueError('temporary listener creation not verified')
        current = listeners(self.command('pppoe','interface','show'))
        if current.get(self.name,{}).get('state') != 'active' or set(current) != set(self.state['before']) | {self.name}:
            raise ValueError('listener set changed unexpectedly')
        self.state['complete'] = True; self.save()

    def restore(self):
        if not self.state.get('identity'): return
        if self.identity() != self.state['identity'] or self.link() != self.state['link']:
            raise ValueError('peer identity/config/link changed; do not delete a listener')
        if self.state.get('addIntent'):
            end = time.monotonic()+30
            while True:
                current = listeners(self.command('pppoe','interface','show'))
                if self.name not in current: break
                if current[self.name]['connections'] == 0:
                    self.state['deleteResponse'] = self.command('pppoe','interface','del',self.name); break
                if time.monotonic() >= end: raise ValueError('temporary listener still has sessions; do not drop them')
                time.sleep(1)
        after = listeners(self.command('pppoe','interface','show'))
        if after != self.state['before']: raise ValueError('original listener/session table not restored')
        self.state.update(after=after, restored=True); self.save()


def recovery_state(value, root):
    """Validate historical data before using it as the existing restore journal."""
    required = {'interface','complete','created','restored','identity','link','before','addIntent'}
    allowed = required | {'addResponse','deleteResponse','after','reused'}
    if not isinstance(value, dict) or not required <= value.keys() or value.keys()-allowed:
        raise ValueError('unrecognized listener recovery state')
    if (value['interface'] not in ['bmr-wan','bmr-wan.601']
            or any(type(value[k]) is not bool for k in ['complete','created','restored','addIntent'])
            or not value['addIntent'] or value['restored'] or value.get('reused',False) is not False
            or value['complete'] and not value['created']):
        raise ValueError('state does not own a pending added listener')
    work = pathlib.Path(root)/'work'
    owner = value['identity']
    argv = [str(work/'accel-ppp/build/accel-pppd/accel-pppd'), '-d', '-c',
            str(work/'accel-ppp.conf'), '-p', str(work/'accel-pppd.pid'), '']
    if (not isinstance(owner,dict) or set(owner) != {'pid','start','argv','configSha256','cliSha256'}
            or type(owner['pid']) is not int or not 1 <= owner['pid'] <= 2**31-1
            or not isinstance(owner['start'],str) or not re.fullmatch(r'[1-9][0-9]{0,19}',owner['start'])
            or owner['argv'] != argv
            or any(not isinstance(owner[k],str) or not re.fullmatch(r'[0-9a-f]{64}',owner[k])
                   for k in ['configSha256','cliSha256'])):
        raise ValueError('saved peer identity is not the exact isolated peer')
    link = value['link']
    if (not isinstance(link,dict) or set(link) != {'ifindex','address','parentIndex'}
            or any(type(link[k]) is not int or not 1 <= link[k] <= 2**31-1 for k in ['ifindex','parentIndex'])
            or not isinstance(link['address'],str) or not re.fullmatch(r'(?:[0-9a-f]{2}:){5}[0-9a-f]{2}',link['address'])
            or (value['interface']=='bmr-wan') != (link['ifindex']==link['parentIndex'])):
        raise ValueError('invalid saved private link')
    before = value['before']
    known = {'bmr-wan'} | {'bmr-wan.'+str(n) for n in range(101,602)}
    if not isinstance(before,dict) or len(before)>501 or value['interface'] in before or set(before)-known:
        raise ValueError('original listener table is not an owned addition baseline')
    for row in before.values():
        if (not isinstance(row,dict) or set(row) != {'connections','state'}
                or type(row['connections']) is not int or not 0 <= row['connections'] <= 2000
                or row['state'] not in ['active','disabled']):
            raise ValueError('invalid original listener row')
    for key in ['addResponse','deleteResponse']:
        if key in value and (not isinstance(value[key],str) or len(value[key].encode())>16384):
            raise ValueError('invalid saved CLI response')
    if 'after' in value: raise ValueError('pending state unexpectedly has a restored table')
    return 'direct' if value['interface']=='bmr-wan' else 'vlan'


def main(argv=None):
    import argparse
    import os
    from host_underlay import path_no_links, read_file, decode
    from rig_cases import RIG, load_profile
    from rig_runner import target_lock, verify_target_lock
    from vm_boot import process
    parser = argparse.ArgumentParser(description='Recover only an owned temporary isolated peer listener; never stop sessions or restart the peer.')
    for name in ['profile','state','state-sha256','out']: parser.add_argument('--'+name,required=True)
    parser.add_argument('--maintenance',action='store_true')
    args = parser.parse_args(argv)
    profile = load_profile(args.profile)
    if (not args.maintenance or profile['role']!='scale' or profile['name']!='bm-scale-s500'
            or profile['host']!='127.0.0.1' or profile['port']!=2222
            or profile['rigRoot']!=os.path.expanduser('~/bm-rig')):
        parser.error('maintenance and exact isolated bm-scale-s500 ~/bm-rig required')
    root = path_no_links(profile['rigRoot'])
    body,pin = read_file(args.state,65536)
    if not re.fullmatch(r'[0-9a-f]{64}',args.state_sha256) or pin['sha256']!=args.state_sha256:
        parser.error('exact existing listener state SHA256 required')
    state = decode(body); mode = recovery_state(state,root)
    out = path_no_links(args.out)
    if out.exists() or out.is_relative_to(RIG.parent) or out==pathlib.Path(pin['path']).parent:
        parser.error('new external recovery output required; original evidence is retained')
    out.mkdir(mode=0o700,parents=True)
    report = dict(schema=1,case='peer-listener-recovery',complete=False,acceptance=False,
        target=profile['name'],ssh='127.0.0.1:2222',input=pin,
        profileSha256=fingerprint(args.profile),sourceSha256=fingerprint(__file__),
        scope='owned listener cleanup only; failed original case remains failed')
    item = PeerListener(root,mode,out); item.state=state
    command = item.command
    def guarded(*arguments):
        verify_target_lock(profile,lease)
        if (read_file(args.state,65536)[1]!=pin
                or fingerprint(args.profile)!=report['profileSha256']):
            raise ValueError('pinned recovery inputs changed before peer command')
        if process(root)!=report['qemu']:
            raise ValueError('owned current QEMU changed before peer command')
        if arguments[:3]==('pppoe','interface','del'):
            if item.identity()!=state['identity'] or item.link()!=state['link']:
                raise ValueError('peer identity/link changed before deletion')
            current=listeners(command('pppoe','interface','show'))
            if (arguments!=('pppoe','interface','del',item.name)
                    or current.get(item.name)!={'connections':0,'state':'active'}
                    or {k:v for k,v in current.items() if k!=item.name}!=state['before']):
                raise ValueError('listener ownership/session table changed before deletion')
        return command(*arguments)
    try:
        with target_lock(profile) as lease:
            verify_target_lock(profile,lease)
            if read_file(args.state,65536)[1]!=pin: raise ValueError('input changed before recovery')
            report['qemu']=process(root)
            if report['qemu'] is None: raise ValueError('exact isolated QEMU is not running')
            item.command=guarded; item.save(); item.restore()
            if (item.identity()!=state['identity'] or item.link()!=state['link']
                    or process(root)!=report['qemu']):
                raise ValueError('peer identity/link/QEMU changed after recovery')
            report['listenerRestored']=item.state['restored']
        report['complete']=True
    except (Exception,KeyboardInterrupt) as error:
        report['error']=type(error).__name__+': '+str(error)[:2048]
    finally:
        try:
            report['inputsUnchanged']=(read_file(args.state,65536)[1]==pin
                and fingerprint(args.profile)==report['profileSha256'] and fingerprint(__file__)==report['sourceSha256'])
        except (Exception,KeyboardInterrupt) as error:
            report['inputsUnchanged']=False;report.setdefault('error',type(error).__name__+': '+str(error)[:2048])
        report['complete']=report['complete'] and report['inputsUnchanged']; save_json(out/'result.json',report)
    print(json.dumps({k:report.get(k) for k in ['complete','acceptance','listenerRestored','error']}))
    return 0 if report['complete'] else 1


if __name__=='__main__': raise SystemExit(main())
