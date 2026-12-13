import pathlib
import runpy
import unittest


cache_names = runpy.run_path(str(pathlib.Path(__file__).with_name('refresh-vm-dhcp.py')))['cache_names']


class DhcpCacheScopeTests(unittest.TestCase):
    def scope(self, selected=None):
        return {'dhcp': [{'interface': 'lan'}, {'interface': 'wan'}],
                'dnsmasq': [{'interface': selected, 'notinterface': None, 'instance': None}]}

    def test_default_and_lan_filter_keep_every_configured_dhcp_network(self):
        for selected in [None, 'lan', ['lan']]:
            with self.subTest(selected=selected):
                self.assertEqual(cache_names(self.scope(selected)), ['lan', 'wan'])
        scope = self.scope(['lan'])
        scope['dhcp'] += [{'interface': 'wan6'}, {'interface': 'loopback'}, {'interface': 'lan'}]
        self.assertEqual(cache_names(scope), ['lan', 'loopback', 'wan', 'wan6'])

    def test_extra_dns_filters_are_refused_before_refresh(self):
        for selected in ['', [], ['lan', 'wan'], ['lan', 'lan'], 'br-lan', 'wan', 'pppoe-*', False, 1, {}]:
            with self.subTest(selected=selected), self.assertRaises(ValueError):
                cache_names(self.scope(selected))
        for field in ['notinterface', 'instance']:
            for value in ['', [], 'wan', False]:
                scope = self.scope(['lan'])
                scope['dnsmasq'][0][field] = value
                with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                    cache_names(scope)

    def test_lan_filter_does_not_hide_an_unread_dhcp_network(self):
        for interfaces in [[], ['wan'], ['lan', 'guest'], ['lan', '!wan'], ['lan', None]]:
            scope = self.scope(['lan'])
            scope['dhcp'] = [{'interface': name} for name in interfaces]
            with self.subTest(interfaces=interfaces), self.assertRaises(ValueError):
                cache_names(scope)

    def test_malformed_reader_results_do_not_become_an_empty_cache(self):
        for scope in [None, {}, {'dhcp': None, 'dnsmasq': []},
                      {'dhcp': [{}], 'dnsmasq': []},
                      {'dhcp': [{'interface': 'lan'}], 'dnsmasq': [None]}]:
            with self.subTest(scope=scope), self.assertRaises(ValueError):
                cache_names(scope)


if __name__ == '__main__':
    unittest.main()
