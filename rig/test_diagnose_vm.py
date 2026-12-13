import pathlib
import runpy
import subprocess
import unittest

TOOL=runpy.run_path(str(pathlib.Path(__file__).parent/'diagnose-vm.py'))
PAGE=TOOL['page_next']


class DiagnosticTests(unittest.TestCase):
    def test_successful_console_envelope_cannot_hide_failed_or_partial_reads(self):
        body='\nBM_READ_BEGIN:cpu\nmissing PSI\nBM_READ_END:cpu:1\n'
        parsed=TOOL['console_results'](body,['cpu'])
        # Transport succeeds, but the actual guest command failed. The sample
        # can still be partial and have no final console field at all.
        report=dict(runs=[dict(label='console-envelope',exit=0)],samples=[{}],
                    consoleDiagnostics={'sample-1-console':parsed})
        self.assertEqual(TOOL['read_failures'](report),['sample-1-console:cpu'])
        parsed['cpu']['exit']=0
        self.assertEqual(TOOL['read_failures'](report),[])

    def test_summary_retains_ssh_peer_and_unfinished_command_failures(self):
        report=dict(runs=[dict(label='board',exit=255),dict(label='memory'),dict(label='good',exit=0)],
                    samples=[{'peer-sessionsExit':1,'peer-statExit':0},{'peer-logExit':2}])
        self.assertEqual(TOOL['read_failures'](report),
                         ['board','memory','sample-1:peer-sessions','sample-2:peer-log'])

    def test_missing_dump_cannot_report_no_interfaces_or_valid_zone_input(self):
        import json
        for raw in [None,'null','{}','not-json','{"interface":[null]}','{"interface":[{"interface":"wan"},{"interface":"wan"}]}']:
            got=TOOL['dump_summary'](raw);self.assertFalse(got['read']);self.assertIsNone(got['count'])
        got=TOOL['dump_summary'](json.dumps({'interface':[{'interface':'wan','device':'eth1','up':True}]}))
        self.assertEqual(got['count'],1);self.assertEqual(got['management'][0]['device'],'eth1')
        self.assertFalse(TOOL['input_branches'](None)['read'])
        rule='\t\tiifname "eth1" jump input_wan'
        self.assertEqual(TOOL['input_branches']('chain input {\n'+rule+'\n\t}\n')['lines'],[rule.strip()])
        self.assertEqual(TOOL['input_branches']('chain input {\n\tjump handle_reject\n}\n')['lines'],[])

    def test_console_keeps_failed_reads_and_rejects_missing_or_duplicate_blocks(self):
        body=''.join('\nBM_READ_BEGIN:'+name+'\nsaved value\nBM_READ_END:'+name+':'+('1' if name=='listeners' else '0')+'\n'
                     for name in TOOL['CONSOLE_READS'])
        parsed=TOOL['console_results'](body.replace('\n','\r\n'))
        self.assertEqual(parsed['listeners'],dict(raw='saved value',exit=1))
        for bad in [body.replace('BM_READ_END:clock:0','truncated'),body+body]:
            with self.assertRaises(ValueError):TOOL['console_results'](bad)
        checked=subprocess.run(['sh','-n'],input=TOOL['console_command'](),capture_output=True,text=True)
        self.assertEqual(checked.returncode,0,checked.stderr)
        for name in TOOL['CONSOLE_READS']:
            self.assertLess(len(TOOL['console_command']([name]).encode()),400)
            self.assertEqual(set(TOOL['console_results'](body,[name])),{name})

    def test_incomplete_rows_and_unread_metadata_are_not_zero_or_end(self):
        value={'sessions':[{}]*500,'total':501,'offset':0,'limit':500,'read':True,'complete':True,'capped':True}
        self.assertEqual(PAGE(value,'sessions',0),(500,None))
        for change in [{'read':False},{'complete':False},{'total':None},{'sessions':[]},{'offset':1}]:
            next_page,problem=PAGE({**value,**change},'sessions',0)
            self.assertIsNone(next_page);self.assertTrue(problem)
        self.assertEqual(PAGE({**value,'sessions':[{}],'offset':500,'capped':False},'sessions',500),(None,None))


if __name__=='__main__':unittest.main()
