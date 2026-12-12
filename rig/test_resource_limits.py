import unittest

from resource_limits import arp_overflows, read_limits, validate_limits


class ResourceLimitsTests(unittest.TestCase):
    def test_stock_neighbor_limits_refuse_2000_wire_clients(self):
        stock = dict(conntrack_max=65536, gc_thresh1=128, gc_thresh2=512, gc_thresh3=1024)
        validate_limits(stock, 500)
        with self.assertRaisesRegex(ValueError, 'cannot hold'):
            validate_limits(stock, 2000)
        validate_limits({**stock, 'gc_thresh1':2048, 'gc_thresh2':4096, 'gc_thresh3':8192}, 2000)

    def test_incomplete_unknown_or_reversed_limits_are_not_capacity(self):
        base = dict(conntrack_max=65536, gc_thresh1=128, gc_thresh2=512, gc_thresh3=1024)
        for value in [None, {}, {**base, 'gc_thresh3':None}, {**base, 'gc_thresh1':True},
                      {**base, 'gc_thresh2':0}, {**base, 'gc_thresh3':256}]:
            with self.subTest(value=value), self.assertRaises(ValueError):
                validate_limits(value, 500)
        with self.assertRaises(ValueError):
            validate_limits({**base, 'gc_thresh2':500, 'gc_thresh3':500}, 500)

    def test_kernel_read_must_contain_all_four_values(self):
        self.assertEqual(read_limits(lambda _: '65536\n2048\n4096\n8192\n')['gc_thresh3'],8192)
        for text in ['65536\n2048\n', '65536\n2048\n4096\nunknown\n']:
            with self.assertRaises(ValueError):
                read_limits(lambda _:text)

    def test_overflow_counter_sums_hex_per_cpu_and_ignores_neighbor_count(self):
        self.assertEqual(arp_overflows('entries table_fulls allocs\n00000100 0000000a 00000001\n00000100 00000003 00000005\n'),13)
        for text in ['', 'entries allocs\n1 2\n', 'entries table_fulls\n', 'entries table_fulls\n1\n']:
            with self.assertRaises(ValueError):
                arp_overflows(text)


if __name__ == '__main__':
    unittest.main()
