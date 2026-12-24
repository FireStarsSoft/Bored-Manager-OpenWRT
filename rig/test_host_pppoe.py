import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch

spec=importlib.util.spec_from_file_location('host_pppoe',Path(__file__).with_name('build-host-pppoe.py'))
host=importlib.util.module_from_spec(spec);spec.loader.exec_module(host)


class HostPppoeTests(unittest.TestCase):
    def test_only_ppp_features_and_tool_versions_may_change(self):
        before='CONFIG_MODVERSIONS=y\nCONFIG_SMP=y\nCONFIG_GCC_VERSION=130200\n# CONFIG_PPP is not set\n'
        after='CONFIG_MODVERSIONS=y\nCONFIG_SMP=y\nCONFIG_GCC_VERSION=130300\n'+''.join(key+'=m\n' for key in host.FEATURES)
        after+=''.join(key+'='+value+'\n' for key,value in host.PPP_DEFAULTS.items())
        self.assertIn('CONFIG_PPP',host.check_config(before,after))
        for wrong in [after.replace('CONFIG_SMP=y','CONFIG_SMP=n'),after.replace('CONFIG_MODVERSIONS=y','CONFIG_MODVERSIONS=n'),
                      after.replace('CONFIG_PPPOE=m','CONFIG_PPPOE=y'),after+'CONFIG_NETFILTER=n\nCONFIG_KPROBES=y\n',
                      after.replace('CONFIG_PPPOE_HASH_BITS=4','CONFIG_PPPOE_HASH_BITS=8')]:
            with self.subTest(wrong=wrong),self.assertRaises(ValueError):host.check_config(before,wrong)
        with self.assertRaises(ValueError):host.check_config(before.replace('# CONFIG_PPP is not set','CONFIG_PPP=y'),after)

    def test_duplicate_configs_and_symbol_versions_fail_closed(self):
        for body in ['CONFIG_PPP=m\nCONFIG_PPP=m','# CONFIG_PPP is not set\nCONFIG_PPP=m']:
            with self.assertRaises(ValueError):host.config_values(body)
        for body in ['', 'bad', '0x00000001 symbol\n0x00000001 symbol', '0x1 short']:
            with self.assertRaises(ValueError):host.versions(body)
        self.assertEqual(host.versions('0x1234ABCD module_layout\n'),{'module_layout':'0x1234abcd'})

    def test_crc_mismatch_is_not_force_loaded_and_unknown_is_not_success(self):
        result=host.compare_versions({'known':'a','ours':'b','unseen':'c'},{'known':'a'},{'ours':'b'})
        self.assertEqual(result,dict(stockMatched=['known'],cohortMatched=['ours'],unverified=['unseen']))
        with self.assertRaises(ValueError):host.compare_versions({'known':'bad'},{'known':'good'},{})
        with self.assertRaises(ValueError):host.merge_versions({'symbol':'a'},{'symbol':'b'})

    def test_vermagic_requires_exact_release_flags_and_modversions(self):
        value=host.RELEASE+' SMP preempt mod_unload modversions '
        host.check_vermagic(value,value)
        for wrong in [value.replace('6.18.40.1','6.18.33.2'),value.replace('modversions ',''),value.replace('preempt ','')]:
            with self.assertRaises(ValueError):host.check_vermagic(wrong,value)

    def test_compiler_prefix_is_not_shell_code_or_a_relative_search(self):
        for value in ['', '/private/toolchain/bin/x86_64-linux-']:
            self.assertEqual(host.compiler_prefix(value),value)
        for value in ['x86_64-linux-', '/tmp/../other/gcc-', '/tmp/a b/gcc-', '/tmp/a;echo/gcc-', '/tmp/$(id)-']:
            with self.subTest(value=value),self.assertRaises(ValueError):host.compiler_prefix(value)

    def test_build_environment_excludes_inherited_compiler_and_loader_overrides(self):
        with patch.dict(host.os.environ,{'KCFLAGS':'-DMODVERSIONS=0','LD_PRELOAD':'/tmp/untrusted.so',
                                         'C_INCLUDE_PATH':'/tmp/headers','PATH':'/tmp/tools'}):
            plain=host.build_environment(False)
            self.assertNotIn('KCFLAGS',plain)
            self.assertNotIn('LD_PRELOAD',plain)
            self.assertNotIn('C_INCLUDE_PATH',plain)
            self.assertEqual(plain['PATH'],'/usr/bin:/bin')
            libc=host.build_environment(True)
            self.assertEqual(libc['C_INCLUDE_PATH'],'/usr/include:/usr/include/x86_64-linux-gnu')
            self.assertEqual(set(libc)-set(plain),{'C_INCLUDE_PATH','LIBRARY_PATH'})


if __name__=='__main__':unittest.main()
