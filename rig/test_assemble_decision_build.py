"""Offline artifact assembly tests; local JSON APK adapter proves only this layer."""
import copy
import importlib.util
import json
import os
import pathlib
import tempfile
import unittest
from unittest import mock

import decision_session as ds

spec=importlib.util.spec_from_file_location('assemble_decision_build',pathlib.Path(__file__).with_name('assemble-decision-build.py'))
assembly=importlib.util.module_from_spec(spec);spec.loader.exec_module(assembly)


def package(name,diagnostic=False):
    paths=sorted(ds.MODIFIED|({ds.ADDED} if diagnostic else set())) if name=='bm-wanbind' else ['usr/share/test/'+name]
    files={}
    for path in paths:
        body=(('diagnostic:' if diagnostic and path in ds.MODIFIED|{ds.ADDED} else 'original:')+path).encode()
        files[path]=dict(sha256=ds.sha(body),mode=420,acl=dict(mode=420),size=len(body),
                         metadata=dict(name=path.rsplit('/',1)[-1],mtime=123))
    registry=None
    if name=='bm-wanbind':
        text=''.join('/'+p+'\n' for p in sorted(files));raw=text.encode()
        registry=dict(text=text,sha256=ds.sha(raw),bytes=len(raw))
        files[ds.REGISTRY]=dict(sha256=ds.sha(raw),mode=420,acl=dict(mode=420),size=len(raw),
            metadata=dict(name='bm-wanbind.list',mtime=123))
    result=dict(file=name+'.apk',sha256=ds.sha((name+str(diagnostic)).encode()) if name=='bm-wanbind' else ds.sha(name.encode()),
        info=dict(name=name,version='3.0.0-r1',arch='x86_64' if name=='bm-native' else 'all'),payload=files,
        metadata=dict(scripts=dict(postinstall='pinned restart script')),directories={})
    if registry is not None:result['registry']=registry
    return result


def inventories():
    def build(diagnostic):
        packages={name:package(name,diagnostic) for name in ds.NAMES}
        return dict(schema=1,reportSha256=('a' if not diagnostic else 'b')*64,sourceManifestSha256=('c' if not diagnostic else 'd')*64,
            packages=packages,payload={p:row for value in packages.values() for p,row in value['payload'].items()})
    original,diagnostic=build(False),build(True)
    row=diagnostic['packages']['luci-app-bm'];row['sha256']='e'*64
    original['packages']['luci-app-bm']['info']['hashes']='a'*40;row['info']['hashes']='b'*40
    next(iter(row['payload'].values()))['metadata']['mtime']=456
    return original,diagnostic


class SelectionTests(unittest.TestCase):
    def test_selects_exact_original_five_and_diagnostic_wanbind(self):
        original,diagnostic=inventories();before=copy.deepcopy((original,diagnostic))
        value,checked,diffs=assembly.selection(original,diagnostic)
        for name in ds.NAMES:
            self.assertEqual(value['packages'][name],(diagnostic if name=='bm-wanbind' else original)['packages'][name])
        self.assertEqual(diffs['luci-app-bm'],[dict(path=['payload','usr/share/test/luci-app-bm','metadata','mtime'],before=123,after=456),
            dict(path=['info','hashes'],before='a'*40,after='b'*40,consequence='mtime metadata')])
        self.assertEqual(checked['modified'],sorted(ds.MODIFIED));self.assertFalse(checked['acceptance'])
        self.assertEqual((original,diagnostic),before)

    def test_only_exact_numeric_mtime_difference_is_allowed(self):
        for mode in ('hash','size','acl','trigger','info','foreignmeta','missing','bool','unknownbytes','wanmeta','badinfohash'):
            a,b=inventories();p=b['packages']['luci-app-bm'];file=next(iter(p['payload'].values()))
            if mode=='hash':file['sha256']='f'*64
            elif mode=='size':file['size']+=1
            elif mode=='acl':file['acl']['mode']=493
            elif mode=='trigger':p['metadata']['scripts']['postinstall']='foreign'
            elif mode=='info':p['info']['arch']='foreign'
            elif mode=='foreignmeta':file['metadata']['uid']=42
            elif mode=='missing':file['metadata'].pop('mtime')
            elif mode=='bool':file['metadata']['mtime']=True
            elif mode=='unknownbytes':file['metadata']['mtime']=123
            elif mode=='wanmeta':b['packages']['bm-wanbind']['metadata']['scripts']['postinstall']='foreign'
            else:p['info']['hashes']='unread'
            with self.subTest(mode=mode),self.assertRaises(ValueError):assembly.selection(a,b)

    def test_directory_mtime_is_recorded_and_acl_is_not_exempt(self):
        a,b=inventories();a['packages']['bm-ui']['directories']={'usr/share/test':dict(name='usr/share/test',mtime=1,acl=dict(mode=493))}
        b['packages']['bm-ui']['directories']=copy.deepcopy(a['packages']['bm-ui']['directories'])
        b['packages']['bm-ui']['directories']['usr/share/test']['mtime']=2;b['packages']['bm-ui']['sha256']='f'*64
        _,_,diff=assembly.selection(a,b)
        self.assertEqual(diff['bm-ui'][0]['path'],['directories','usr/share/test','mtime'])
        b['packages']['bm-ui']['directories']['usr/share/test']['acl']['mode']=420
        with self.assertRaises(ValueError):assembly.selection(a,b)


@unittest.skipUnless(os.name=='posix','local executable adapter requires POSIX')
class PipelineTests(unittest.TestCase):
    def fixture(self,root):
        original,diagnostic=inventories();source=lambda path:'packages/bm-wanbind/files/'+path
        # This fixture seals the actual four controller/helper bytes and manifests.
        manifests=[]
        for name,inventory in [('original',original),('variant',diagnostic)]:
            directory=root/name;directory.mkdir();(directory/'apks').mkdir();manifest={};rows=[]
            for pname,package_row in sorted(inventory['packages'].items()):
                by_directory={}
                for path,row in package_row['payload'].items():
                    parent,file=path.rsplit('/',1)
                    by_directory.setdefault(parent,[]).append(dict(hash=row['sha256'],size=row['size'],acl=row['acl'],**row['metadata']))
                    if pname=='bm-wanbind' and path!=ds.REGISTRY:
                        body=(('diagnostic:' if name=='variant' else 'original:')+path).encode()
                        full=directory/'source'/source(path);full.parent.mkdir(parents=True,exist_ok=True);full.write_bytes(body)
                        manifest[source(path)]=ds.sha(body)
                meta=dict(info=package_row['info'],scripts=package_row['metadata']['scripts'],
                    paths=[dict(name=parent,files=files) for parent,files in sorted(by_directory.items())])
                blob=dict(metadata=meta,registry=package_row.get('registry',{}).get('text'))
                file=pname+'.apk';body=json.dumps(blob,sort_keys=True).encode();(directory/'apks'/file).write_bytes(body)
                rows.append(dict(file=file,sha256=ds.sha(body)))
            manifest_path=directory/'source-hashes.json';manifest_path.write_text(json.dumps(manifest,sort_keys=True))
            manifests.append(manifest)
            report=dict(complete=True,sourceDrift=[],manifestUnchanged=True,installed=False,target='x86/64',firmware='fixture',
                source=str(directory/'source'),sourceManifestSha256=ds.sha(manifest_path.read_bytes()),apks=rows)
            (directory/'build.json').write_text(json.dumps(report))
        variant=root/'variant';base=root/'base.json';base.write_text(json.dumps(manifests[0],sort_keys=True))
        proof=dict(schema=1,case='sticky-decision-trace-build',complete=True,sourceUnchanged=True,diagnostic=True,acceptance=False,
            vmAccess=False,installed=False,baseManifestSha256=ds.sha(base.read_bytes()),manifestSha256=ds.sha((variant/'source-hashes.json').read_bytes()),
            files=len(manifests[1]),delta={source(p):dict(before=manifests[0].get(source(p)),after=manifests[1][source(p)]) for p in ds.MODIFIED|{ds.ADDED}})
        (variant/'result.json').write_text(json.dumps(proof))
        tool=root/'apk-adapter';tool.write_text('#!/usr/bin/python3\nimport json,sys,pathlib\n'
            'blob=json.load(open(sys.argv[-1]))\n'
            'if sys.argv[1]=="adbdump":print(json.dumps(blob["metadata"]))\n'
            'elif sys.argv[1]=="extract":\n'
            ' p=pathlib.Path(sys.argv[sys.argv.index("--destination")+1])/"lib/apk/packages/bm-wanbind.list"\n'
            ' p.parent.mkdir(parents=True,exist_ok=True);p.write_text(blob["registry"])\n');tool.chmod(0o700)
        values={'original-build':root/'original/build.json','diagnostic-build':variant/'build.json','apk-tool':tool,
            'variant-report':variant/'result.json','base-manifest':base,'original-manifest':root/'original/source-hashes.json'}
        args=[]
        for name,path in values.items():args+=['--'+name,str(path),'--'+name+'-sha256',ds.sha(path.read_bytes())]
        return args,values

    def test_end_to_end_sealed_selection_and_strict_emitted_consumer(self):
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory);args,values=self.fixture(root);out=root/'assembled'
            self.assertEqual(assembly.main(args+['--out',str(out)]),0)
            report=ds.decode((out/'result.json').read_bytes())
            self.assertTrue(report['artifactAssembly']);self.assertFalse(report['compiled']);self.assertFalse(report['installed'])
            self.assertTrue(report['inputsUnchanged']);self.assertTrue(report['sourceUnchanged'])
            self.assertEqual(len(report['discardedParentMtimeDifferences']['luci-app-bm']),2)
            for row in report['apks']:
                parent=root/('variant' if row['package']=='bm-wanbind' else 'original')/'apks'/row['file']
                self.assertEqual((out/'apks'/row['file']).read_bytes(),parent.read_bytes())
            emitted=ds.inspect_build(out/'result.json',ds.sha((out/'result.json').read_bytes()),values['apk-tool'],ds.sha(values['apk-tool'].read_bytes()))
            self.assertEqual(set(emitted['packages']),ds.NAMES)
            with self.assertRaises(FileExistsError):assembly.main(args+['--out',str(out)])

    def test_changed_parent_after_copy_is_retained_as_failed_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory);args,values=self.fixture(root);out=root/'failed'
            original_copy=assembly.copy_selection
            def copy_then_change(inventory,output):
                rows=original_copy(inventory,output)
                with values['original-build'].open('ab') as stream:stream.write(b' ')
                return rows
            with mock.patch.object(assembly,'copy_selection',side_effect=copy_then_change):
                self.assertEqual(assembly.main(args+['--out',str(out)]),1)
            report=ds.decode((out/'result.json').read_bytes())
            self.assertFalse(report['complete']);self.assertFalse(report['inputsUnchanged'])
            self.assertIn('inputs changed',report['error']);self.assertEqual(len(list((out/'apks').iterdir())),6)

    def test_no_complete_report_is_published_before_last_strict_check(self):
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory);args,_=self.fixture(root);out=root/'late-failure'
            original_check=ds.correspondence
            def fail_last(a,b):
                if b['packages']['bm-wanbind']['file'].startswith(str(out)):
                    visible=ds.decode((out/'result.json').read_bytes())
                    self.assertFalse(visible['complete']);self.assertEqual(visible['state'],'running')
                    raise ValueError('last strict check failed')
                return original_check(a,b)
            with mock.patch.object(ds,'correspondence',side_effect=fail_last):
                self.assertEqual(assembly.main(args+['--out',str(out)]),1)
            report=ds.decode((out/'result.json').read_bytes())
            self.assertFalse(report['complete']);self.assertEqual(report['state'],'closed')
            self.assertIn('last strict check failed',report['error'])

    def test_output_changed_after_copy_refuses_and_tiny_overall_budget_refuses(self):
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory);args,_=self.fixture(root);out=root/'output-drift'
            original_copy=assembly.copy_selection
            def corrupt(inventory,output):
                rows=original_copy(inventory,output);(output/'apks/bm-ui.apk').write_bytes(b'foreign');return rows
            with mock.patch.object(assembly,'copy_selection',side_effect=corrupt):
                self.assertEqual(assembly.main(args+['--out',str(out)]),1)
            self.assertIn('emitted assembly APK changed',ds.decode((out/'result.json').read_bytes())['error'])
            timed=root/'timed'
            with mock.patch.object(assembly,'MAX_SECONDS',.05):
                self.assertEqual(assembly.main(args+['--out',str(timed)]),1)
            report=ds.decode((timed/'result.json').read_bytes())
            self.assertFalse(report['complete']);self.assertFalse(report['withinDeadline'])

    def test_output_filename_collision_never_overwrites_existing_bytes(self):
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory);one=root/'one';two=root/'two';one.mkdir();two.mkdir()
            (one/'same.apk').write_bytes(b'first');(two/'same.apk').write_bytes(b'second')
            inventory=dict(packages={name:dict(file=str(path),sha256=ds.sha(path.read_bytes()))
                for name,path in [('a',one/'same.apk'),('b',two/'same.apk')]})
            out=root/'out';out.mkdir()
            with self.assertRaisesRegex(ValueError,'filename collision'):assembly.copy_selection(inventory,out)
            self.assertEqual((out/'apks/same.apk').read_bytes(),b'first')


if __name__=='__main__':unittest.main()
