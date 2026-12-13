"""Typed persistent-job revision propagation; no VM or endurance verdict."""
import contextlib
import copy
import io
import json
import os
import pathlib
import runpy
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import test_endurance_job as job_tests

TOOL=job_tests.TOOL

WINDOW=runpy.run_path(str(pathlib.Path(__file__).parent/'endurance-window.py'))


@unittest.skipUnless(sys.platform=='linux','Linux job caller required')
class EnduranceJobContractRevisionTests(unittest.TestCase):
    def start(self,root,revision=None):
        args,profile,script,_=job_tests.EnduranceJobTests().job_inputs(root)
        args+=['--operation-mode','normal-operation']
        if revision is not None:args+=['--contract-rev',str(revision)]
        command=[];expected=dict(pid=123,uid=0,argv=command)
        def launch(argv,**kwargs):command.extend(argv);return SimpleNamespace(pid=123)
        with patch.dict(TOOL['main'].__globals__,
                load_profile=lambda unused:dict(role='scale',profilePath=str(profile)),
                source_snapshot=lambda unused:(script,dict(sha256='frozen-source')),identity=lambda unused:expected),\
                patch.object(TOOL['os'],'geteuid',return_value=0),\
                patch.object(TOOL['subprocess'],'Popen',side_effect=launch),contextlib.redirect_stdout(io.StringIO()) as stdout:
            self.assertEqual(TOOL['main'](args),0)
            status=TOOL['describe'](root/'job')
        descriptor=json.loads((root/'job/job.json').read_text())
        return command,descriptor,status,json.loads(stdout.getvalue()),profile

    def test_default16_is_explicit_in_child_descriptor_and_status(self):
        with tempfile.TemporaryDirectory() as directory:
            command,descriptor,status,ack,_=self.start(pathlib.Path(directory))
            self.assertEqual(command.count('--contract-rev'),1)
            self.assertEqual(command[command.index('--contract-rev')+1],'16')
            for value in (descriptor,status,ack):self.assertEqual(value['contractRevision'],16)
            self.assertEqual(descriptor['source'],dict(sha256='frozen-source'))
            self.assertNotIn('enduranceAccepted',ack)

    def test_explicit17_and_future_positive_revision_are_pinned_without_whitelist(self):
        for revision in (17,18):
            with self.subTest(revision=revision),tempfile.TemporaryDirectory() as directory:
                command,descriptor,status,ack,_=self.start(pathlib.Path(directory),revision)
                self.assertEqual(command[command.index('--contract-rev')+1],str(revision))
                for value in (descriptor,status,ack):self.assertEqual(value['contractRevision'],revision)

    def test_invalid_revision_refuses_before_source_read_job_creation_or_launch(self):
        for revision in ('abc','17.5','0','-1'):
            with self.subTest(revision=revision),tempfile.TemporaryDirectory() as directory:
                root=pathlib.Path(directory);args,_,_,_=job_tests.EnduranceJobTests().job_inputs(root)
                with patch.object(TOOL['subprocess'],'Popen') as spawn,\
                        patch.dict(TOOL['main'].__globals__,source_snapshot=lambda unused:self.fail('source touched')),\
                        contextlib.redirect_stderr(io.StringIO()),self.assertRaises(SystemExit):
                    TOOL['main'](args+['--contract-rev',revision])
                spawn.assert_not_called();self.assertFalse((root/'job').exists())

    def test_descriptor_revision_command_mismatch_duplicate_missing_and_wrong_type_refuse(self):
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory);_,original,_,_,_=self.start(root,17)
            for fault in ('mismatch','duplicate','missing-value','invalid-value','bool-field','missing-field'):
                row=copy.deepcopy(original);command=row['command'];index=command.index('--contract-rev')
                if fault=='mismatch':command[index+1]='16'
                if fault=='duplicate':command+=['--contract-rev','17']
                if fault=='missing-value':row['command']=command[:index+1]
                if fault=='invalid-value':command[index+1]='17.5'
                if fault=='bool-field':row['contractRevision']=True
                if fault=='missing-field':row.pop('contractRevision')
                (root/'job/job.json').write_text(json.dumps(row))
                with self.subTest(fault=fault),self.assertRaisesRegex(ValueError,'contract revision'):
                    TOOL['describe'](root/'job')

    def test_legacy_default16_descriptor_without_revision_field_or_option_remains_readable(self):
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory);_,row,_,_,_=self.start(root)
            row.pop('contractRevision');index=row['command'].index('--contract-rev')
            del row['command'][index:index+2];row['controller']['argv']=row['command']
            (root/'job/job.json').write_text(json.dumps(row))
            with patch.dict(TOOL['describe'].__globals__,identity=lambda unused:row['controller']),\
                    patch.object(TOOL['os'],'geteuid',return_value=0):
                self.assertEqual(TOOL['describe'](root/'job')['contractRevision'],16)

    def test_child_accepted_noncanonical_options_cannot_misreport_persisted_revision(self):
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory);_,original,_,_,_=self.start(root)
            for options in (['--contract-rev=17'], ['--contract-rev','16','--contract-rev=17'],
                    ['--contract','17'], ['--contract=17'], ['--contract-re','17']):
                row=copy.deepcopy(original);index=row['command'].index('--contract-rev')
                row['command'][index:index+2]=options
                row['controller']['argv']=copy.deepcopy(row['command'])
                parser_type=WINDOW['argparse'].ArgumentParser;parse_args=parser_type.parse_args
                revisions=[]
                class Parsed(Exception):pass
                def parse(parser,*args,**kwargs):
                    revisions.append(parse_args(parser,*args,**kwargs).contract_rev)
                    raise Parsed()
                with self.subTest(options=options),patch.object(parser_type,'parse_args',parse),self.assertRaises(Parsed):
                    WINDOW['main'](row['command'][2:])
                self.assertEqual(revisions,[17])
                (root/'job/job.json').write_text(json.dumps(row))
                with self.subTest(options=options),self.assertRaisesRegex(ValueError,'contract revision'):
                    TOOL['describe'](root/'job')

    def test_noncanonical_explicit16_is_refused_even_when_metadata_agrees(self):
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory);_,row,_,_,_=self.start(root)
            index=row['command'].index('--contract-rev')
            row['command'][index:index+2]=['--contract-rev=16']
            row['controller']['argv']=copy.deepcopy(row['command'])
            (root/'job/job.json').write_text(json.dumps(row))
            with self.assertRaisesRegex(ValueError,'canonical separated spelling'):
                TOOL['describe'](root/'job')

    def test_persisted_launch_failure_still_reports_expected_revision_without_acceptance(self):
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory);_,row,_,_,_=self.start(root,17)
            row['controller']=None;(root/'job/job.json').write_text(json.dumps(row))
            status=TOOL['describe'](root/'job')
            self.assertEqual(status['contractRevision'],17)
            self.assertFalse(status['running']);self.assertFalse(status['complete']);self.assertFalse(status['enduranceAccepted'])

    def test_real_window_parser_accepts_forwarded17_and_real_browser_builder_preserves_it(self):
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory);command,_,_,_,profile=self.start(root,17)
            parsed=[]
            parser_type=WINDOW['argparse'].ArgumentParser;original=parser_type.parse_args
            def parse(parser,*args,**kwargs):
                value=original(parser,*args,**kwargs);parsed.append(value);return value
            class VM:
                def __init__(self,profile,out,report):self.out=out;self.report=report
                def save(self):WINDOW['save_json'](self.out/'result.json',self.report)
            config=dict(role='scale',name='bm-scale-s500',profilePath=str(profile),rigRoot='/private/rig')
            with patch.dict(WINDOW['main'].__globals__,load_profile=lambda unused:config,
                    LabSession=VM,source_hashes=lambda:{},plan_case=lambda *args:dict(kind='latency')),\
                    patch.object(parser_type,'parse_args',parse),contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(WINDOW['main'](command[2:]+['--plan']),0)
            self.assertEqual(len(parsed),1);self.assertIs(type(parsed[0].contract_rev),int)
            self.assertEqual(parsed[0].contract_rev,17)
            browser=WINDOW['browser_argv'](parsed[0],config,root/'browser')
            self.assertEqual(browser[browser.index('--contract-rev')+1],'17')
            self.assertTrue(json.loads((root/'job/run/result.json').read_text())['planReady'])


if __name__=='__main__':unittest.main()
