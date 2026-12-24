"""Explicit RED oracle: same lifecycle assertions against exact held V1 source.

Root invokes on Linux after source review. Expected nonzero on the old bugs;
this does not wrap a failing old implementation into a passing test result.
"""
import hashlib
import os
import pathlib
import sys
import types
import unittest

import test_wire_producer_lifecycle as lifecycle

V1_SHA256 = '8b2f6b250a9e8bfb401e3bdefec5325ed33f697516cbf91d7d2537277d421144'


def main():
    path = os.environ.get('BM_WIRE_V1_MODULE')
    if not path or os.name != 'posix':
        raise ValueError('explicit oracle requires Linux and BM_WIRE_V1_MODULE with exact held source')
    body = pathlib.Path(path).read_bytes()
    if len(body) > 1 << 20 or hashlib.sha256(body).hexdigest() != V1_SHA256:
        raise ValueError('exact immutable V1 module pin required')
    legacy = types.ModuleType('wire_producer_v1_exact_oracle')
    legacy.__file__ = str(pathlib.Path(path).absolute())
    sys.modules[legacy.__name__] = legacy
    # Compile exact pinned source. Do not read/execute historical bytecode.
    exec(compile(body, legacy.__file__, 'exec'), legacy.__dict__)
    lifecycle.w = legacy
    names = (
        'test_qualifier_launcher_error_survives_missing_guard_and_reads_partial_raw',
        'test_qualifier_missing_raw_keeps_unknown_total_and_known_subtotal',
        'test_qualifier_commit_then_raise_leaves_false_disk_and_unclosed_candidate',
        'test_qualifier_slow_final_result_write_hits_actual_postwrite_deadline',
        'test_qualifier_source_drift_after_green_write_is_not_published_closed',
        'test_qualifier_raw_drift_after_green_write_is_not_published_closed',
        'test_qualifier_false_republish_failure_retains_only_unclosed_green')
    suite = unittest.TestSuite(lifecycle.WireLifecycleTests(name) for name in names)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if result.wasSuccessful() else 1


if __name__ == '__main__':
    raise SystemExit(main())
