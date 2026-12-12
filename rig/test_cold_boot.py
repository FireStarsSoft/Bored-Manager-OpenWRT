import copy
import contextlib
import io
import json
import os
import pathlib
import runpy
import shlex
import subprocess
import sys
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

import cold_boot
from mapping_policy import state_context
from test_mapping_policy import policy_state, swap_clients
from test_network_window import workload


# Two complete captured rate windows; section order matches the 500-WAN fixture.
CAPTURED_RATE_WINDOWS = (
    '[[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0]]',
    '[[0,0],[0,0],[0,0],[69,69],[69,69],[69,79],[69,69],[69,69],[69,79],[69,79],[69,69],[69,69],[69,79],[69,79],[69,69],[0,0],[0,0],[0,0],[69,69],[0,0],[69,69],[0,0],[0,0],[0,0],[69,69],[69,79],[0,0],[69,69],[0,0],[69,69],[0,0],[0,0],[0,0],[0,0],[0,0],[69,69],[0,0],[69,69],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[69,79],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[69,79],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[69,69],[0,0],[69,69],[0,0],[69,69],[69,69],[69,69],[69,69],[69,69],[69,69],[69,69],[0,0],[0,0],[69,79],[0,0],[69,69],[69,69],[69,69],[58,79],[0,0],[69,79],[69,79],[0,0],[69,69],[0,0],[0,0],[0,0],[69,79],[69,69],[69,79],[0,0],[0,0],[69,69],[0,0],[69,79],[69,79],[69,69],[69,79],[69,69],[69,69],[69,69],[69,69],[69,69],[69,69],[69,69],[69,69],[69,69],[69,69],[69,79],[69,79],[69,69],[69,69],[69,79],[69,79],[69,69],[69,69],[69,69],[69,79],[69,79],[69,69],[69,69],[69,79],[69,79],[69,79],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[69,69],[0,0],[0,0],[0,0],[69,79],[69,69],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[69,69],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[69,69],[69,79],[69,79],[69,79],[138,138],[69,69],[69,69],[69,69],[69,69],[69,79],[69,69],[69,79],[69,69],[138,138],[138,138],[138,148],[138,138],[69,69],[138,148],[138,138],[138,148],[138,159],[69,79],[138,148],[138,148],[138,148],[69,69],[138,148],[69,69],[69,79],[138,138],[138,138],[69,79],[69,69],[138,138],[138,148],[138,138],[69,69],[138,159],[138,138],[138,138],[69,69],[138,148],[138,138],[138,148],[138,148],[138,148],[138,159],[138,148],[69,69],[138,148],[138,138],[138,138],[138,148],[69,79],[138,138],[69,79],[138,148],[138,138],[138,148],[69,69],[148,159],[138,148],[138,138],[138,148],[138,159],[138,148],[138,148],[138,148],[69,69],[69,79],[69,79],[69,79],[69,79],[69,69],[69,79],[69,69],[138,148],[69,69],[69,69],[69,69],[69,79],[69,69],[69,69],[69,79],[69,69],[69,79],[69,79],[69,69],[69,69],[69,69],[69,69],[69,69],[69,69],[69,69],[69,69],[69,69],[69,69],[69,69],[69,69],[69,69],[69,69],[69,69],[69,69],[69,69],[69,69],[69,69],[69,69],[69,79],[69,69],[69,69],[69,69],[69,69],[69,79],[69,69],[69,79],[69,69],[69,69],[138,148],[138,148],[138,138],[138,138],[138,138],[138,138],[138,148],[138,148],[138,138],[69,69],[138,138],[138,138],[69,69],[0,0],[138,138],[138,148],[138,138],[69,79],[69,69],[69,69],[69,79],[69,69],[138,138],[138,148],[69,69],[69,69],[69,69],[69,69],[69,69],[69,69],[69,69],[69,69],[69,69],[69,79],[69,69],[69,69],[69,69],[69,69],[69,69],[69,69],[69,79],[69,69],[69,79],[69,79],[69,69],[69,79],[69,69],[69,79],[69,79],[69,69],[69,69],[69,69],[69,69],[69,69],[69,69],[69,69],[69,69],[69,69],[69,69],[69,69],[69,69],[69,79],[69,69],[69,69],[69,69],[69,69],[69,69],[69,79],[69,69],[69,69],[69,79],[69,69],[69,69],[69,69],[69,69],[69,69],[69,79],[69,79],[69,79],[69,69],[69,69],[69,69],[69,69],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[69,69],[69,69],[69,69],[0,0],[0,0],[69,79],[69,79],[0,0],[69,69],[69,69],[0,0],[69,69],[69,69],[69,79],[69,69],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[69,69],[69,79],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[69,69],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0]]',
    '[[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0]]',
    '[[69,69],[138,148],[138,138],[69,69],[69,79],[69,69],[69,69],[69,69],[69,79],[69,69],[138,148],[69,79],[69,69],[69,79],[138,138],[138,138],[138,138],[138,138],[69,69],[138,148],[69,69],[138,138],[138,138],[138,148],[138,148],[69,69],[138,148],[138,148],[138,148],[138,148],[138,138],[138,138],[138,138],[138,148],[138,148],[138,138],[138,148],[138,148],[138,138],[138,159],[138,148],[138,138],[138,138],[128,159],[138,138],[138,138],[128,148],[138,138],[138,138],[138,148],[138,148],[128,148],[138,159],[138,148],[138,138],[138,138],[138,138],[138,148],[138,148],[138,159],[138,159],[138,138],[138,138],[138,138],[138,159],[138,138],[138,138],[138,148],[138,148],[138,148],[128,159],[138,138],[138,138],[148,148],[138,138],[138,138],[138,138],[138,148],[138,148],[138,138],[138,138],[138,138],[138,148],[138,148],[138,148],[138,138],[138,138],[138,148],[138,138],[138,138],[138,138],[138,159],[138,159],[138,148],[138,138],[138,138],[138,138],[138,148],[138,159],[138,138],[138,148],[138,148],[138,148],[138,148],[138,148],[138,138],[138,138],[138,138],[138,148],[138,138],[138,159],[138,138],[138,148],[138,138],[138,138],[138,148],[138,138],[138,138],[138,138],[138,159],[138,138],[138,138],[138,138],[69,79],[138,148],[138,148],[138,148],[138,138],[138,148],[138,148],[138,148],[138,138],[138,148],[138,148],[138,138],[138,138],[138,138],[138,138],[138,148],[138,148],[138,138],[138,138],[128,159],[138,159],[138,138],[138,148],[138,138],[138,138],[138,138],[138,148],[138,138],[138,148],[128,148],[138,138],[138,138],[138,138],[138,148],[138,148],[138,148],[138,138],[138,148],[138,148],[138,148],[138,148],[138,138],[148,148],[138,148],[138,159],[138,138],[138,148],[138,148],[138,148],[138,148],[138,148],[138,138],[138,138],[138,138],[138,138],[138,148],[138,148],[138,138],[128,148],[138,159],[138,159],[138,148],[128,148],[138,148],[138,138],[138,148],[138,138],[138,148],[138,148],[138,138],[138,148],[138,148],[138,148],[138,138],[138,148],[138,148],[138,138],[138,138],[138,138],[138,148],[138,148],[138,148],[138,148],[138,159],[138,159],[138,138],[138,138],[138,148],[138,138],[138,148],[138,148],[138,138],[138,148],[138,148],[138,148],[138,138],[138,138],[138,148],[138,148],[138,138],[138,138],[138,148],[138,138],[138,138],[138,138],[138,159],[138,138],[138,148],[138,138],[138,148],[138,138],[138,148],[138,148],[138,159],[128,148],[138,148],[138,138],[138,148],[138,138],[138,159],[138,138],[138,148],[138,159],[138,138],[138,148],[138,148],[138,138],[138,148],[138,159],[138,138],[138,159],[138,138],[138,138],[138,148],[138,138],[138,148],[138,159],[138,159],[138,159],[128,148],[138,138],[138,148],[138,148],[138,138],[138,148],[138,138],[138,159],[138,138],[138,138],[138,148],[138,138],[138,159],[138,138],[138,138],[128,148],[138,138],[138,138],[138,138],[138,138],[138,148],[138,138],[138,148],[138,138],[138,159],[138,148],[138,148],[138,148],[138,148],[138,148],[138,138],[138,148],[138,148],[138,138],[138,148],[138,148],[138,138],[138,148],[138,138],[138,148],[138,148],[138,138],[138,138],[138,148],[69,69],[138,138],[138,148],[138,138],[138,148],[138,148],[138,138],[69,69],[138,148],[138,138],[138,148],[138,159],[138,148],[69,69],[138,148],[138,138],[138,148],[138,138],[138,148],[138,148],[138,148],[138,148],[69,69],[138,138],[138,138],[138,138],[138,138],[138,138],[138,138],[69,69],[138,138],[138,138],[69,69],[138,138],[138,138],[138,138],[138,138],[138,148],[138,138],[138,138],[69,69],[69,79],[128,148],[138,159],[138,138],[69,69],[138,138],[69,69],[138,138],[138,138],[138,138],[138,138],[138,138],[138,148],[138,138],[138,148],[69,69],[69,79],[69,69],[138,159],[138,138],[69,69],[138,138],[69,69],[138,138],[69,69],[138,148],[138,138],[69,69],[138,138],[69,69],[138,138],[69,69],[69,69],[69,69],[69,69],[69,69],[69,69],[69,69],[69,69],[69,69],[69,79],[69,69],[69,79],[69,69],[69,69],[69,69],[69,79],[69,69],[69,69],[10,10],[138,138],[138,148],[138,138],[0,0],[0,0],[138,148],[138,159],[0,0],[138,148],[138,138],[0,0],[138,148],[138,138],[138,138],[138,138],[0,0],[128,148],[0,0],[0,0],[0,0],[0,0],[138,148],[138,138],[0,0],[138,138],[138,148],[138,148],[138,148],[138,148],[138,148],[138,148],[138,138],[138,148],[0,0],[138,138],[138,138],[138,138],[0,0],[138,138],[138,148],[138,148],[138,138],[138,148],[138,148],[0,0],[0,0],[138,138],[0,0],[0,0],[138,148],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[0,0],[138,159],[138,159],[138,148]]',
)

RIG = pathlib.Path(__file__).parent
WATCH = runpy.run_path(str(RIG/'vm-resume-watchdog.py'))


def state(epoch):
    kernel, inventory = workload(epoch)
    for key in ['config', 'packages', 'firmware', 'module', 'luci', 'native', 'networkInit', 'nft', 'publishers']:
        kernel[key] = 'unchanged '+key
    kernel['boot'] = f'0000000{epoch+1}-1111-2222-3333-444444444444\n'
    return dict(snapshot=kernel, inventory=inventory)


def full_state(epoch):
    kernel,inventory=workload(epoch,500,1000)
    for key in ('config','packages','firmware','module','luci','native','networkInit','nft','publishers'):
        kernel[key]='unchanged '+key+'\n'
    kernel['boot']=state(epoch)['snapshot']['boot']
    for row in inventory['sessions']:row.update(rxBps=0,txBps=0)
    return dict(snapshot=kernel,inventory=inventory)


def persisted(state):
    rows=state['inventory']['assignments']
    return dict(schema=1,sticky={row['mac']:row['wan'] for row in rows},
                assignedAt={row['mac']:123 for row in rows},held={})


def configured_cold_state(boot, remap=True):
    value=policy_state(remap)
    value['snapshot']['boot']=boot+'\n'
    for key in ('packages','firmware','module','luci','native','networkInit','nft','publishers'):
        value['snapshot'][key]='unchanged '+key
    for row in value['inventory']['sessions']:row.update(rxBps=0,txBps=0)
    return value


class ColdBootTests(unittest.TestCase):
    def test_captured_full_session_rate_changes_and_fractional_schema_preserve_strict_mapping(self):
        for configured in (False,True):
            for phase,expected_changed in ((0,291),(1,434)):
                with self.subTest(configured=configured,phase=phase):
                    ready=(configured_cold_state('22222222-2222-2222-2222-222222222222')
                           if configured else full_state(1))
                    after=copy.deepcopy(ready)
                    samples=[json.loads(CAPTURED_RATE_WINDOWS[phase*2+n]) for n in (0,1)]
                    self.assertEqual([len(r) for r in samples],[500,500])
                    for value,rates in zip((ready,after),samples):
                        for row,(rx,tx) in zip(value['inventory']['sessions'],rates):row.update(rxBps=rx,txBps=tx)
                    for direction in ('rxBps','txBps'):
                        self.assertEqual(sum(a[direction]!=z[direction] for a,z in zip(
                            ready['inventory']['sessions'],after['inventory']['sessions'])),expected_changed)
                    original=copy.deepcopy((ready,after))
                    proof=cold_boot.traffic_proof(ready,after,mapping_policy=state_context(ready))
                    self.assertEqual((proof['wanCount'],proof['lanCount']),(500,1000))
                    self.assertEqual(proof['movedClients'],[]);self.assertFalse(proof['remapAllowed'])
                    self.assertEqual((ready,after),original)
        ready=full_state(1);after=copy.deepcopy(ready)
        after['inventory']['sessions'][0].update(rxBps=0.5,txBps=1.25)
        self.assertEqual(cold_boot.traffic_proof(ready,after)['movedClients'],[])
        ready['inventory']['sessions'][0].update(rxBps=100,txBps=50)
        after['inventory']['sessions'][0].update(rxBps=0,txBps=0)
        self.assertEqual(cold_boot.traffic_proof(ready,after)['movedClients'],[])

    def test_session_rates_missing_unread_nonfinite_or_negative_never_become_zero(self):
        ready=full_state(1)
        faults=(None,True,False,'0',-1,-0.25,float('nan'),float('inf'),-float('inf'),10**400,'missing')
        for side in ('before','after'):
            for direction in ('rxBps','txBps'):
                for value in faults:
                    with self.subTest(side=side,direction=direction,value=value):
                        before,after=copy.deepcopy(ready),copy.deepcopy(ready)
                        row=(before if side=='before' else after)['inventory']['sessions'][0]
                        if value=='missing':row.pop(direction)
                        else:row[direction]=value
                        with self.assertRaisesRegex(ValueError,'WAN rate unread/invalid'):
                            cold_boot.traffic_proof(before,after)
            before,after=copy.deepcopy(ready),copy.deepcopy(ready)
            row=(before if side=='before' else after)['inventory']['sessions'][0]
            row.pop('rxBps');row.pop('txBps')
            with self.assertRaisesRegex(ValueError,'WAN rate unread/invalid'):cold_boot.traffic_proof(before,after)
        for direction in ('rxBps','txBps'):
            after=copy.deepcopy(ready);after['inventory']['sessions'][0][direction]=0.25
            self.assertEqual(cold_boot.traffic_proof(ready,after)['movedClients'],[])

    def test_valid_rate_changes_cannot_hide_session_identity_mapping_or_kernel_drift(self):
        ready=full_state(1);samples=json.loads(CAPTURED_RATE_WINDOWS[1])
        for fault in ('client','table','pref','wan-ip','wan-mac','wan-section','metadata','kernel','foreign-rule','config','boot'):
            with self.subTest(fault=fault):
                after=copy.deepcopy(ready)
                for row,(rx,tx) in zip(after['inventory']['sessions'],samples):row.update(rxBps=rx,txBps=tx)
                assignment=after['inventory']['assignments'][0];session=after['inventory']['sessions'][0]
                if fault=='client':assignment['mac']='02:42:39:aa:aa:aa'
                elif fault in ('table','pref'):assignment[fault]+=1
                elif fault=='wan-ip':session['ip']='192.0.2.1'
                elif fault=='wan-mac':session['mac']='02:82:45:aa:aa:aa'
                elif fault=='wan-section':session['section']='foreign'
                elif fault=='metadata':session['redials']=1
                elif fault=='kernel':after['snapshot']['rules']=after['snapshot']['rules'].replace(
                    after['snapshot']['rules'].splitlines()[-2]+'\n','')
                elif fault=='foreign-rule':after['snapshot']['rules']+='\n123: from all lookup 123'
                elif fault=='config':after['snapshot']['config']+='drift'
                else:after['snapshot']['boot']=full_state(0)['snapshot']['boot']
                with self.assertRaises(ValueError):cold_boot.traffic_proof(ready,after)

    def test_configured_cold_remap_requires_real_sealed_policy_and_keeps_strict_default(self):
        before=configured_cold_state('11111111-1111-1111-1111-111111111111')
        after=configured_cold_state('22222222-2222-2222-2222-222222222222');swap_clients(after)
        original=copy.deepcopy((before,after));context=state_context(before)
        proof=cold_boot.restored_proof(before,after,mapping_policy=context)
        self.assertEqual((proof['kernelProof']['wanCount'],proof['kernelProof']['lanCount']),(500,1000))
        self.assertEqual(len(proof['kernelProof']['movedClients']),2)
        self.assertTrue(proof['kernelProof']['foreignRuleOrderUnchanged'])
        self.assertEqual(proof['mappingPolicyWitness'],after['mappingPolicyWitness'])
        self.assertEqual((before,after),original)
        for value in (None,dict(schema=1,mode='configured')):
            with self.subTest(context=value),self.assertRaises(ValueError):
                cold_boot.restored_proof(before,after,mapping_policy=value)
        before=configured_cold_state('11111111-1111-1111-1111-111111111111',False)
        after=configured_cold_state('22222222-2222-2222-2222-222222222222',False);swap_clients(after)
        with self.assertRaisesRegex(ValueError,'identities/WANs/tables'):
            cold_boot.restored_proof(before,after,mapping_policy=state_context(before))

    def test_configured_cold_never_waives_boot_config_raw_policy_capacity_or_foreign_rules(self):
        before=configured_cold_state('11111111-1111-1111-1111-111111111111');context=state_context(before)
        for fault in ('boot','config','missing-witness','raw-info','capacity','foreign-route','stale-rule'):
            after=configured_cold_state('22222222-2222-2222-2222-222222222222');swap_clients(after)
            if fault=='boot':after['snapshot']['boot']=before['snapshot']['boot']
            elif fault=='config':after['snapshot']['config']+='drift'
            elif fault=='missing-witness':after.pop('mappingPolicyWitness')
            elif fault=='raw-info':after['mappingPolicyWitness']['info']['sha256']='0'*64
            elif fault=='capacity':after['inventory']['assignments'][2].update(
                **{key:after['inventory']['assignments'][0][key] for key in ('wan','wanIp','table')})
            elif fault=='foreign-route':after['snapshot']['routes']+='\n203.0.113.0/24 dev eth9'
            else:
                row=before['inventory']['assignments'][0]
                after['snapshot']['rules']+=f'\n{row["pref"]}: from {row["ip"]} lookup {row["table"]}'
            with self.subTest(fault=fault),self.assertRaises(ValueError):
                cold_boot.restored_proof(before,after,mapping_policy=context)

    def test_configured_cold_traffic_fences_current_mapping_pref_boot_and_narrow_uptime(self):
        ready=configured_cold_state('22222222-2222-2222-2222-222222222222');context=state_context(ready)
        for row in ready['inventory']['sessions']:row['uptime']=10
        after=copy.deepcopy(ready)
        for row in after['inventory']['sessions']:row['uptime']=25
        original=copy.deepcopy((ready,after));proof=cold_boot.traffic_proof(ready,after,mapping_policy=context)
        self.assertFalse(proof['remapAllowed']);self.assertEqual(proof['movedClients'],[])
        self.assertEqual((ready,after),original)
        for fault in ('mapping','pref','wan-ip','boot','uptime-unread','uptime-decreased','metadata'):
            bad=copy.deepcopy(after)
            if fault=='mapping':swap_clients(bad)
            elif fault=='pref':
                one,two=bad['inventory']['assignments'][:2];one['pref'],two['pref']=two['pref'],one['pref']
            elif fault=='wan-ip':bad['inventory']['sessions'][0]['ip']='192.0.2.1'
            elif fault=='boot':bad['snapshot']['boot']='33333333-3333-3333-3333-333333333333\n'
            elif fault=='uptime-unread':bad['inventory']['sessions'][0]['uptime']=True
            elif fault=='uptime-decreased':bad['inventory']['sessions'][0]['uptime']=9
            else:bad['inventory']['assignments'][0]['host']='foreign'
            with self.subTest(fault=fault),self.assertRaises(ValueError):cold_boot.traffic_proof(ready,bad,mapping_policy=context)

    def test_configured_cold_cli_refuses_unsealed_composition_and_foreign_capacity_before_input(self):
        main=runpy.run_path(str(RIG/'cold-boot-window.py'))['main']
        basic=['--profile','/never-read','--out','/never-created','--wire-clients','/never-read',
               '--wan','500','--lan','1000','--maintenance','--plan']
        with patch.dict(main.__globals__,load_profile=Mock(side_effect=AssertionError('input read'))):
            for extra,kw in ((['--mapping-policy','configured','--wan','499'],{}),
                             (['--mapping-policy','configured','--establish-baseline-from','/old-failure'],{}),
                             ([],dict(mapping_policy_context=state_context(configured_cold_state(
                                 '11111111-1111-1111-1111-111111111111'))))):
                with self.subTest(extra=extra),contextlib.redirect_stderr(io.StringIO()),self.assertRaises(SystemExit):
                    main(basic+extra,**kw)

    def controller_capture_case(self, *, start_failure=False, forwarding_failure=False,
                                recovery_failure=False, log_finish_failure=False, lcp_complete=True,
                                capture_peer=False, peer_start_failure=False, peer_complete=True, peer_finish_failure=False,
                                capture_peer_sessions=False, sessions_start_failure=False, sessions_complete=True,
                                sessions_finish_failure=False, sessions_pending_finish=False,
                                capture_lcp=True, capture_logs=True, readiness_failure=False,
                                readiness_cleanup_failure=False, composition=False, configured=False,
                                configured_traffic_drift=False, after_flow_fault=None):
        """Run the real controller; replace only its external I/O and observers."""
        main = runpy.run_path(str(RIG/'cold-boot-window.py'))['main']
        events, captures, saved = [], {}, {}
        clock=time.monotonic;clock_offset=[0]
        sessions = [dict(section='r5'+str(101+i)) for i in range(500)]
        old_boot, new_boot = state(0)['snapshot']['boot'], state(1)['snapshot']['boot']
        before,after=full_state(0),full_state(1)
        sessions=before['inventory']['sessions']
        if configured:
            before=configured_cold_state(old_boot.strip());after=configured_cold_state(new_boot.strip())
            swap_clients(after);sessions=before['inventory']['sessions']
        backup = b'private config backup'
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory); work = root/'work'; work.mkdir()
            (work/'qemu.pid').write_text('owned fixture')
            wire = root/'wire.json'; wire.write_text('{}')
            profile = root/'profile.json'; profile.write_text('{}')
            out = root/'out'

            class VM:
                def __init__(self, profile, output, report):
                    self.root, self.out, self.report = root, output, report
                    self.hostname, self.stamp, self.ssh = 'bm-scale-s500', '123', ['fixture-ssh']
                    report['runs']=[]
                    saved['report'] = report
                def save(self):
                    (self.out/'result.json').write_text(json.dumps(self.report))
                def ownership(self): events.append('ownership')
                def call(self, label, *args):
                    return dict(hostname=self.hostname, model='QEMU fixture', release=dict(
                        target='x86/64', version='25.12.5', revision='r33051-f5dae5ece4'))
                def run(self, *args, **kwargs): return None
                def upload(self, *args): return None
                def read(self, label, command):
                    if label.endswith('-backup-hash'):
                        return (main.__globals__['digest'](backup)+' backup.tar').encode()
                    return b'{}'
                def console(self, command, label): events.append(label)
                def check(self, name, passed):
                    if not passed: raise RuntimeError(name)

            class Reader:
                def __init__(self, *args, **kwargs): pass
                def retain(self,label,body):
                    file=f'{len(saved["report"]["runs"]):04d}-'+label
                    raw=body.encode();(out/(file+'.stdout')).write_bytes(raw);(out/(file+'.stderr')).write_bytes(b'')
                    saved['report']['runs'].append(dict(label=label,file=file,exit=0,
                        stdoutSha256=main.__globals__['digest'](raw),stderrSha256=main.__globals__['digest'](b'')))
                    return body
                def read(self, label):
                    events.append(label)
                    value=copy.deepcopy(before if 'resume' not in events else after)
                    if label=='forwarding-cycle-1-after-flows':
                        if configured_traffic_drift:swap_clients(value,2,3)
                        if after_flow_fault=='mapping':value['inventory']['assignments'][0]['table']+=1
                        elif after_flow_fault=='kernel':value['snapshot']['rules']=value['snapshot']['rules'].replace(
                            value['snapshot']['rules'].splitlines()[-2]+'\n','')
                        elif after_flow_fault=='boot':value['snapshot']['boot']=old_boot
                        elif after_flow_fault=='config':value['snapshot']['config']+='drift'
                        elif after_flow_fault=='unread':raise ValueError('post-traffic full state unread')
                        elif after_flow_fault=='rates':
                            for index,row in enumerate(value['inventory']['sessions']):row.update(rxBps=index/2,txBps=index/3)
                    (out/(label+'-state.json')).write_text(json.dumps(value))
                    if label=='forwarding-cycle-1-after-flows' and after_flow_fault=='deadline':clock_offset[0]=3000
                    return value
                def response(self, label, command):
                    value=before if 'resume' not in events else after
                    if 'sticky' in label:
                        cache=persisted(value)
                        if label=='forwarding-cycle-1-sticky-after-flows' and after_flow_fault=='sticky':
                            cache['sticky'].pop(value['inventory']['assignments'][-1]['mac'])
                        return self.retain(label,json.dumps(cache))
                    if label.endswith('-boot'):
                        boot=value['snapshot']['boot']
                        if label=='forwarding-cycle-1-closing-boot' and after_flow_fault=='closing-boot':boot=old_boot
                        return self.retain(label,boot)
                    if 'info' in label: return json.dumps(dict(read=True, complete=True))
                    if 'sessions' in label: return json.dumps(dict(sessions=sessions))
                    raise AssertionError('unexpected fixture read: '+label)

            class Readiness:
                def __init__(self,vm,label,previous=None):
                    self.vm,self.label=vm,label
                    self.report=dict(ready=False,elapsedSeconds=0,acceptance=False)
                def pin_baseline(self,inventory):events.append(self.label+'-readiness-baseline')
                def wait(self,read,prove,initial=None):
                    events.append(self.label+'-readiness-wait')
                    if readiness_failure and self.label=='cycle-1':raise ValueError('unknown peer session')
                    current=read(self.vm,self.label+'-fresh-state');prove(current)
                    events.append(self.label+'-readiness-dut-rechecked')
                    self.report['ready']=True
                    return current
                def close(self):
                    events.append(self.label+'-readiness-close')
                    if readiness_cleanup_failure and self.label=='cycle-1':raise ValueError('readiness cleanup failure')

            class Watchdog:
                def __init__(self, argv, **kwargs):
                    events.append('watchdog-armed')
                    self.path = pathlib.Path(argv[argv.index('--directory')+1])/'watchdog.json'
                    self.path.write_text(json.dumps(dict(armed=True)))
                def poll(self): return None
                def wait(self, **kwargs):
                    events.append('watchdog-stopped')
                    self.path.write_text(json.dumps(dict(complete=True, fired=False, exitReason='disarmed')))
                    return 0

            class LCP:
                def __init__(self, output, selected, *, seconds, sections):
                    assert capture_lcp, 'unexpected packet observer'
                    self.active = False; captures['lcp'] = self
                    assert selected == sessions and seconds == 1800
                    assert sections == ['r5101', 'r5111', 'r5236']
                def start(self):
                    self.active = True; events.append('lcp-start')
                    if start_failure: raise ValueError('partial LCP start')
                def finish(self):
                    self.active = False; events.append('lcp-finish')
                    return dict(complete=lcp_complete and not start_failure, acceptance=False)

            class Peer:
                def __init__(self, output, observed_work, *, seconds):
                    assert observed_work == work and seconds == 1800
                    self.active = False; captures['peer'] = self
                def start(self):
                    self.active = True; events.append('peer-start')
                    if peer_start_failure: raise ValueError('partial peer start')
                def finish(self):
                    self.active = False; events.append('peer-finish')
                    if peer_finish_failure: raise OSError('peer finish failed')
                    return dict(complete=peer_complete and not peer_start_failure, acceptance=False)

            class PeerSessions:
                def __init__(self, output, observed_work, *, seconds):
                    assert capture_peer_sessions and observed_work == work and seconds == 1800
                    assert output.name == 'cycle-1-peer-sessions.jsonl'
                    self.active = False; self.finishes = 0; captures['sessions'] = self
                def start(self):
                    self.active = True; events.append('peer-sessions-start')
                    if sessions_start_failure: raise ValueError('partial peer sessions start')
                def finish(self):
                    self.finishes += 1; events.append('peer-sessions-finish')
                    if sessions_pending_finish and self.finishes == 1:
                        return dict(complete=False, acceptance=False, stopped=False,
                                    ownedChildCleaned=False, pendingChildPid=991)
                    self.active = False
                    if sessions_finish_failure: raise OSError('peer sessions finish failed')
                    return dict(complete=sessions_complete and not sessions_start_failure and not sessions_pending_finish,
                                acceptance=False, stopped=True, ownedChildCleaned=True)

            class Log:
                def __init__(self, *args):
                    assert capture_logs, 'unexpected guest log observer'
                    self.active = True; captures['log'] = self; events.append('log-start')
                def sticky(self, vm, label):
                    events.append(label); return dict(complete=True)
                @contextlib.contextmanager
                def recovery(self, vm, label):
                    try: yield
                    finally:
                        self.sticky(vm, label+'-sticky-after-recovery'); self.finish()
                def finish(self):
                    self.active = False; events.append('log-finish')
                    if log_finish_failure: raise OSError('log finish failed')
                    return dict(complete=True, acceptance=False)

            def dhcp(argv, **kwargs):
                phase = argv[argv.index('--phase')+1]; events.append('dhcp-'+phase)
                target = pathlib.Path(argv[argv.index('--output')+1])
                target.write_text(json.dumps(dict(complete=True, renewed=1000)))
                return 0

            def plan(case, profile, options, output):
                return dict(argv=[str(output)], timeoutSeconds=1)

            def execute(argv, *args):
                output = pathlib.Path(argv[0]); label = output.parent.name; events.append(label)
                if label == 'forwarding-cycle-1' or (label == 'forwarding-recovered' and forwarding_failure):
                    if capture_logs: assert captures['log'].active
                    if capture_lcp: assert captures['lcp'].active
                    if capture_peer: assert captures['peer'].active
                    if capture_peer_sessions: assert captures['sessions'].active
                failed = ((label == 'forwarding-cycle-1' and forwarding_failure)
                          or (label == 'forwarding-recovered' and recovery_failure))
                from test_topology_owned_boot import full_forwarding
                current=before if 'resume' not in events else after
                ack=wire if label=='forwarding-before' else out/('recovery-dhcp.json' if label=='forwarding-recovered' else 'cycle-1-dhcp-after.json')
                raw=full_forwarding(current,dict(path=str(ack),sha256=main.__globals__['fingerprint'](ack)))
                raw['complete']=not failed
                output.write_text(json.dumps(raw))
                return int(failed)

            spec = dict(pid=0, startTime=1)
            def resume(spec):
                events.append('resume')
                return dict(launched=True, process=dict(pid=1, startTime=2))

            real_read = pathlib.Path.read_text
            def read_text(path, *args, **kwargs):
                if path.as_posix() == '/proc/self/stat': return 'fixture controller identity'
                return real_read(path, *args, **kwargs)

            replacements = dict(LabSession=VM, ReferenceState=Reader, LCPCapture=LCP, GuestLog=Log, PeerProcessCapture=Peer,
                PeerSessionCapture=PeerSessions,
                TransitionReadiness=Readiness,
                load_profile=lambda path: dict(role='scale', name='bm-scale-s500'), plan_case=plan,
                source_hashes=lambda: {'fixture': 'unchanged'}, verify_target_lock=lambda *args: None,
                allocation_policy=lambda *args: {}, kernel_proof=cold_boot.kernel_proof,
                binding_view=lambda *args: (_ for _ in ()).throw(AssertionError('unexpected binding snapshot')),
                sticky_proof=cold_boot.sticky_proof, capture=lambda *args: dict(pid=1,startTime=2) if 'resume' in events else spec,
                failure_log=lambda vm,report: events.append('failure-only-log'),
                backup_stopped_image=lambda *args: dict(sourceUnchanged=True, noOpeners=True),
                resume=resume, qemu_process=lambda *args: spec, DHCP=dhcp, execute=execute,
                PAGE=lambda reply, *args: (reply['sessions'], None), selected_session=lambda *args: None,
                process_identity=lambda *args: (0, 1), restored_proof=cold_boot.restored_proof)
            with patch.dict(main.__globals__, replacements), \
                    patch.object(os, 'geteuid', return_value=0, create=True), \
                    patch.object(os, 'setns', create=True), patch.object(os, 'fchmod', create=True), \
                    patch.object(subprocess, 'run', return_value=SimpleNamespace(stdout=backup)), \
                    patch.object(subprocess, 'Popen', side_effect=Watchdog), \
                    patch.object(main.__globals__['time'], 'sleep', side_effect=AssertionError('unexpected fixture wait')), \
                    patch.object(main.__globals__['time'], 'monotonic',side_effect=lambda:clock()+clock_offset[0]), \
                    patch.object(pathlib.Path, 'read_text', read_text), contextlib.redirect_stdout(io.StringIO()):
                code = main(['--profile', str(profile), '--out', str(out), '--wire-clients', str(wire),
                             '--wan', '500', '--lan', '1000', '--cycles', '1', '--maintenance',
                             ] + (['--capture-log-only'] if capture_logs else []) + (['--capture-lcp'] if capture_lcp else [])
                            + (['--capture-peer'] if capture_peer else [])
                            + (['--capture-peer-sessions'] if capture_peer_sessions else [])
                            + (['--mapping-policy','configured'] if configured else []), lock_descriptor=99,
                            **(dict(transition=lambda stage,cycle,identity:events.append('vm-'+stage),
                                deadline=time.monotonic()+1800,recovery_deadline=time.monotonic()+2400) if composition else {}))
            return code, copy.deepcopy(saved['report']), events, captures

    def test_strict_controller_requires_full_after_flow_kernel_sticky_and_closing_boot(self):
        code,report,events,_=self.controller_capture_case(capture_lcp=False,capture_logs=False)
        self.assertEqual(code,0);self.assertTrue(report['complete']);self.assertEqual(report['trafficClosureVersion'],1)
        self.assertEqual(report['initialState'],report['children'][0]['state'])
        self.assertEqual(report['cycles'][0]['proof'],cold_boot.restored_proof(full_state(0),full_state(1)))
        self.assertIn('finalState',report['cycles'][0])
        for child in report['children']:
            self.assertTrue(child['complete']);self.assertEqual(child['trafficProof']['movedClients'],[])
            self.assertEqual(child['stickyProof']['activeChoices'],1000)
            self.assertTrue(child['stickyProof']['allActiveClientsPersisted'])
            self.assertEqual(child['forwardingProof']['flows'],2000)
            for key in ('readyState','state','stickyRaw','bootRaw'):self.assertEqual(set(child[key]),{'path','sha256'})
        self.assertLess(events.index('forwarding-cycle-1'),events.index('forwarding-cycle-1-after-flows'))

    def test_full_after_flow_controller_accepts_valid_rate_changes_in_both_policy_modes(self):
        for configured in (False,True):
            with self.subTest(configured=configured):
                code,report,_,_=self.controller_capture_case(configured=configured,after_flow_fault='rates',
                    capture_lcp=False,capture_logs=False)
                self.assertEqual(code,0);self.assertTrue(report['complete']);self.assertFalse(report['qualified'])
                child=report['children'][-1]
                self.assertTrue(child['complete']);self.assertEqual(child['trafficProof']['movedClients'],[])
                self.assertTrue(child['stickyProof']['allActiveClientsPersisted'])

    def test_strict_controller_after_flow_drift_is_failed_and_separate_recovery_never_accepts_it(self):
        for fault in ('mapping','kernel','boot','config','unread','sticky','closing-boot'):
            with self.subTest(fault=fault):
                code,report,events,_=self.controller_capture_case(after_flow_fault=fault,capture_lcp=False,capture_logs=False)
                self.assertEqual(code,1);self.assertFalse(report['complete']);self.assertFalse(report['qualified'])
                self.assertTrue(report['error']);self.assertTrue(report['restored']);self.assertNotIn('recoveryError',report)
                child=next(row for row in report['children'] if row['label']=='forwarding-cycle-1')
                self.assertFalse(child['complete']);self.assertNotIn('stickyProof',child)
                self.assertIn('forwarding-recovered',events)

    def test_full_after_flow_read_over_deadline_cannot_publish_child_complete(self):
        code,report,events,_=self.controller_capture_case(after_flow_fault='deadline',composition=True,
            capture_lcp=False,capture_logs=False)
        self.assertEqual(code,1);self.assertIn('outer cold/recovery deadline reached',report['error'])
        child=next(row for row in report['children'] if row['label']=='forwarding-cycle-1')
        self.assertFalse(child['complete']);self.assertNotIn('stickyProof',child)
        self.assertFalse(report['complete']);self.assertFalse(report['qualified'])

    def test_strict_full_traffic_oracle_refuses_mapping_kernel_sticky_or_source_token_drift(self):
        from test_topology_owned_boot import full_forwarding
        ready=full_state(1);wire=dict(path='/pinned/current-ack.json',sha256='a'*64)
        raw=full_forwarding(ready,wire);original=copy.deepcopy(raw)
        self.assertEqual(cold_boot.forwarding_proof(raw,ready,wire)['flows'],2000)
        self.assertEqual(raw,original)
        for fault in ('source','token','protocol','duplicate','selected','boot','ack'):
            bad=copy.deepcopy(raw)
            if fault=='source':bad['observed'][-1]['source'][0]='192.0.2.1'
            elif fault=='token':bad['observed'][-1]['token']='00'*25
            elif fault=='protocol':bad['observed'][-1]['protocol']='icmp'
            elif fault=='duplicate':bad['observed'][-1]=copy.deepcopy(bad['observed'][0])
            elif fault=='selected':bad['selected'][-1]['table']+=1
            elif fault=='boot':bad['guestBootId']=full_state(0)['snapshot']['boot'].strip()
            else:bad['dhcpEvidence']['sha256']='b'*64
            with self.subTest(fault=fault),self.assertRaises(ValueError):cold_boot.forwarding_proof(bad,ready,wire)
        after=copy.deepcopy(ready);after['snapshot']['rules']=after['snapshot']['rules'].replace(
            after['snapshot']['rules'].splitlines()[-2]+'\n','')
        with self.assertRaises(ValueError):cold_boot.traffic_proof(ready,after)
        cache=persisted(ready);cache['held'][ready['inventory']['assignments'][0]['mac']]=True
        with self.assertRaises(ValueError):cold_boot.sticky_proof(cache,ready['inventory'])

    def test_new_cold_completion_cannot_use_partial_after_flow_fields_or_upgrade_legacy(self):
        _,report,_,_=self.controller_capture_case(capture_lcp=False,capture_logs=False)
        self.assertTrue(cold_boot.completed(report))
        for fault in ('version','ready','state','sticky','boot','proof','flows','initial','final'):
            bad=copy.deepcopy(report);child=bad['children'][-1]
            if fault=='version':bad['trafficClosureVersion']=True
            elif fault in ('ready','state','sticky','boot'):child.pop(dict(ready='readyState',state='state',sticky='stickyRaw',boot='bootRaw')[fault])
            elif fault=='proof':child['stickyProof']['allActiveClientsPersisted']=False
            elif fault=='flows':child['forwardingProof']['flows']=1999
            elif fault=='initial':bad.pop('initialState')
            else:bad['cycles'][0].pop('finalState')
            with self.subTest(fault=fault):self.assertFalse(cold_boot.completed(bad))
        report.pop('trafficClosureVersion')
        self.assertFalse(cold_boot.completed(report))  # Partial new fields cannot become historical.

    def test_configured_controller_pins_ready_and_final_states_with_no_movement_through_traffic(self):
        code,report,events,_=self.controller_capture_case(configured=True,capture_lcp=False,capture_logs=False)
        self.assertEqual(code,0);self.assertTrue(report['complete']);self.assertTrue(report['restored'])
        self.assertFalse(report['qualified']);self.assertEqual(report['mappingPolicy']['mode'],'configured')
        self.assertEqual(len(report['cycles'][0]['proof']['kernelProof']['movedClients']),2)
        for child in report['children']:
            self.assertTrue(child['complete']);self.assertIn('readyState',child);self.assertIn('state',child)
            self.assertEqual(child['trafficProof']['movedClients'],[]);self.assertFalse(child['trafficProof']['remapAllowed'])
        self.assertEqual(report['initialState'],report['children'][0]['state'])
        self.assertIn('finalState',report['cycles'][0])
        self.assertLess(events.index('watchdog-armed'),events.index('cycle-1-poweroff'))
        self.assertLess(events.index('watchdog-stopped'),events.index('forwarding-cycle-1'))

    def test_configured_controller_late_traffic_mapping_failure_stays_failed_after_separate_recovery(self):
        code,report,events,_=self.controller_capture_case(configured=True,configured_traffic_drift=True,
            capture_lcp=False,capture_logs=False)
        self.assertEqual(code,1);self.assertFalse(report['complete']);self.assertFalse(report['qualified'])
        self.assertIn('cold traffic ready mapping/identity changed',report['error'])
        failed=next(row for row in report['children'] if row['label']=='forwarding-cycle-1')
        self.assertFalse(failed['complete']);self.assertNotIn('trafficProof',failed)
        self.assertTrue(report['restored']);self.assertIn('forwarding-recovered',events)
        self.assertNotIn('recoveryError',report)

    def test_configured_cold_completion_requires_each_raw_witness_and_strict_traffic_proof(self):
        _,report,_,_=self.controller_capture_case(configured=True,capture_lcp=False,capture_logs=False)
        self.assertTrue(cold_boot.completed(report))
        for fault in ('policy-missing','policy-raw','cycle-policy','ready-pin','final-pin','traffic-remap','traffic-move','child-witness'):
            bad=copy.deepcopy(report)
            if fault=='policy-missing':bad.pop('mappingPolicy')
            elif fault=='policy-raw':bad['mappingPolicyWitness']['info']['sha256']='0'*64
            elif fault=='cycle-policy':bad['cycles'][0]['proof']['mappingPolicyWitness']['configAfter']+='drift'
            elif fault=='ready-pin':bad['children'][-1].pop('readyState')
            elif fault=='final-pin':bad['children'][-1].pop('state')
            elif fault=='traffic-remap':bad['children'][-1]['trafficProof']['remapAllowed']=True
            elif fault=='traffic-move':bad['children'][-1]['trafficProof']['movedClients']=[dict(ip='10.10.0.1')]
            else:bad['children'][-1].pop('mappingPolicyWitness')
            with self.subTest(fault=fault):self.assertFalse(cold_boot.completed(bad))

    def test_dependency_readiness_is_pinned_before_poweroff_and_rechecked_before_traffic(self):
        code,report,events,_=self.controller_capture_case(capture_lcp=False,capture_logs=False)
        self.assertEqual(code,0)
        self.assertLess(events.index('cycle-1-readiness-baseline'),events.index('cycle-1-poweroff'))
        self.assertLess(events.index('cycle-1-readiness-dut-rechecked'),events.index('forwarding-cycle-1'))
        self.assertIn('workloadReadyClock',report['cycles'][0])
        self.assertIn('peerDependencyReadyClock',report['cycles'][0])
        self.assertEqual(report['cycles'][0]['peerDependencyDelaySeconds'],0)

    def test_composition_records_each_exact_vm_handoff_before_workload(self):
        code,report,events,_=self.controller_capture_case(capture_lcp=False,capture_logs=False,composition=True)
        self.assertEqual(code,0)
        stages=['vm-pinned','vm-poweroff-intent','cycle-1-poweroff','vm-stopped','vm-resume-intent','resume','vm-resumed','forwarding-cycle-1']
        self.assertEqual(sorted(stages,key=events.index),stages)
        self.assertTrue(report['cycles'][0]['finalState']['sha256']);self.assertNotIn('failure-only-log',events)

    def test_failure_only_log_precedes_recovery_without_replacing_original_error(self):
        code,report,events,_=self.controller_capture_case(capture_lcp=False,capture_logs=False,forwarding_failure=True)
        self.assertEqual(code,1);self.assertIn('forwarding-cycle-1',report['error'])
        self.assertLess(events.index('failure-only-log'),events.index('forwarding-recovered'))

    def test_failure_log_capture_and_cleanup_errors_are_separate(self):
        namespace=runpy.run_path(str(RIG/'cold-boot-window.py'));reader=Mock(records=[{'outputLimit':True}],bytes=7)
        reader.read.side_effect=ValueError('output cap');reader.close.return_value=dict(stopped=False,pendingChildPid=4)
        vm=Mock(out=pathlib.Path('/owned/test'),ssh=['fixed-ssh']);report=dict(error='original decision failure')
        with patch.dict(namespace['failure_log'].__globals__,ReadCommands=Mock(return_value=reader)):
            namespace['failure_log'](vm,report)
        self.assertEqual(report['error'],'original decision failure');self.assertFalse(report['failureLog']['complete'])
        reader.read.assert_called_once_with('cold-failure-log',['fixed-ssh','logread -l 2000'],256*1024)
        self.assertTrue(report['failureLog']['reads'][0]['outputLimit']);self.assertEqual(report['failureLog']['cleanup']['pendingChildPid'],4)

    def test_terminal_dependency_error_never_starts_failed_traffic_or_replaces_original(self):
        code,report,events,_=self.controller_capture_case(capture_lcp=False,capture_logs=False,
            readiness_failure=True,readiness_cleanup_failure=True)
        self.assertEqual(code,1);self.assertEqual(report['error'],'ValueError: unknown peer session')
        self.assertNotIn('forwarding-cycle-1',events);self.assertIn('forwarding-recovered',events)
        self.assertIn('readinessCleanupError',report)

    def test_host_session_observer_has_no_guest_or_packet_reads_and_keeps_recovery_lifecycle(self):
        cases = [{}, dict(forwarding_failure=True, recovery_failure=True), dict(sessions_start_failure=True),
                 dict(sessions_complete=False), dict(sessions_finish_failure=True)]
        for options in cases:
            with self.subTest(options=options):
                code, report, events, captures = self.controller_capture_case(capture_peer=True,
                    capture_peer_sessions=True, capture_lcp=False, capture_logs=False, **options)
                self.assertEqual(code, int(bool(options))); self.assertEqual(report['complete'], not options)
                self.assertEqual(set(captures), {'peer', 'sessions'})
                self.assertTrue(report['diagnostic']); self.assertEqual(report['captureMode'], 'peer-only')
                self.assertTrue(report['peerSessionsCaptureRequested'])
                self.assertNotIn('bindingBeforeDhcp', report['cycles'][0])
                self.assertNotIn('logCapture', report['cycles'][0]); self.assertNotIn('lcpCapture', report['cycles'][0])
                self.assertTrue(all(not item.active for item in captures.values()))
                self.assertLess(events.index('peer-sessions-finish'), events.index('peer-finish'))
                if options.get('sessions_start_failure'):
                    self.assertNotIn('cycle-1-poweroff', events); self.assertIn('watchdog-stopped', events)
                    self.assertEqual(report['error'], 'ValueError: partial peer sessions start')
                else:
                    self.assertLess(events.index('peer-sessions-start'), events.index('cycle-1-poweroff'))
                    self.assertLess(events.index('dhcp-renew'), events.index('peer-sessions-finish'))
                if options.get('forwarding_failure'):
                    self.assertLess(events.index('forwarding-recovered'), events.index('peer-sessions-finish'))
                    self.assertEqual(report['error'], 'RuntimeError: forwarding-cycle-1 all client TCP/UDP flows passed')

    def test_session_cleanup_errors_do_not_replace_forwarding_failure_or_skip_proc_cleanup(self):
        for options in [dict(sessions_complete=False), dict(sessions_finish_failure=True)]:
            code, report, events, captures = self.controller_capture_case(capture_peer=True,
                capture_peer_sessions=True, forwarding_failure=True, recovery_failure=True,
                log_finish_failure=True, lcp_complete=False, **options)
            self.assertEqual(code, 1)
            self.assertEqual(report['error'], 'RuntimeError: forwarding-cycle-1 all client TCP/UDP flows passed')
            self.assertIn('peerSessionsCaptureErrors', report)
            self.assertEqual(events.count('peer-finish'), 1)
            self.assertTrue(all(not item.active for item in captures.values()))

    def test_session_capture_can_accompany_log_and_proc_without_lcp(self):
        code, report, events, captures = self.controller_capture_case(capture_peer=True,
            capture_peer_sessions=True, capture_lcp=False)
        self.assertEqual(code, 0); self.assertTrue(report['cycles'][0]['peerSessionsCapture']['complete'])
        self.assertEqual(report['captureMode'], 'log-only')
        self.assertEqual(set(captures), {'peer','sessions','log'})

    def test_pending_session_cleanup_is_retried_without_replacing_forwarding_failure(self):
        code, report, events, captures = self.controller_capture_case(capture_peer=True,
            capture_peer_sessions=True, capture_lcp=False, capture_logs=False,
            forwarding_failure=True, recovery_failure=True, sessions_pending_finish=True)
        self.assertEqual(code, 1)
        self.assertEqual(report['error'], 'RuntimeError: forwarding-cycle-1 all client TCP/UDP flows passed')
        self.assertEqual(events.count('peer-sessions-finish'), 2)
        self.assertEqual(events.count('peer-finish'), 1)
        self.assertTrue(all(not item.active for item in captures.values()))
        session_report = report['cycles'][0]['peerSessionsCapture']
        self.assertTrue(session_report['stopped']); self.assertTrue(session_report['ownedChildCleaned'])
        self.assertNotIn('pendingChildPid', session_report); self.assertFalse(session_report['complete'])

    def test_peer_capture_failure_before_poweroff_still_disarms_watchdog(self):
        code, report, events, captures = self.controller_capture_case(capture_peer=True, peer_start_failure=True)
        self.assertEqual(code, 1); self.assertFalse(report['complete'])
        self.assertEqual(report['error'], 'ValueError: partial peer start')
        self.assertNotIn('cycle-1-poweroff', events); self.assertNotIn('lcp-start', events)
        self.assertIn('watchdog-stopped', events); self.assertEqual(events.count('peer-finish'), 1)
        self.assertFalse(captures['peer'].active)

    def test_peer_only_keeps_lifecycle_without_constructing_packet_observer(self):
        for failure in [False, True]:
            with self.subTest(failure=failure):
                code, report, events, captures = self.controller_capture_case(capture_peer=True,
                    capture_lcp=False, forwarding_failure=failure, recovery_failure=failure)
                self.assertEqual(code, int(failure)); self.assertEqual(report['complete'], not failure)
                self.assertNotIn('lcp', captures); self.assertNotIn('lcp-start', events)
                self.assertFalse(report['lcpCaptureRequested']); self.assertEqual(report['lcpSelectedSections'], [])
                self.assertTrue(report['diagnostic']); self.assertTrue(report['peerCaptureRequested'])
                self.assertLess(events.index('peer-start'), events.index('cycle-1-poweroff'))
                self.assertLess(events.index('forwarding-cycle-1'), events.index('peer-finish'))
                if failure: self.assertLess(events.index('forwarding-recovered'), events.index('peer-finish'))
                self.assertTrue(report['cycles'][0]['peerCapture']['complete'])
                self.assertFalse(captures['peer'].active)

    def test_standalone_lcp_has_no_guest_log_or_peer_observer_and_preserves_recovery(self):
        cases = [{}, dict(forwarding_failure=True), dict(forwarding_failure=True, recovery_failure=True),
                 dict(start_failure=True), dict(lcp_complete=False)]
        for options in cases:
            with self.subTest(options=options):
                code, report, events, captures = self.controller_capture_case(capture_logs=False, **options)
                self.assertEqual(code, int(bool(options))); self.assertEqual(report['complete'], not options)
                self.assertEqual(set(captures), {'lcp'})
                self.assertTrue(report['diagnostic']); self.assertEqual(report['captureMode'], 'lcp-only')
                self.assertTrue(report['lcpCaptureRequested']); self.assertFalse(report['peerCaptureRequested'])
                self.assertFalse(report['peerSessionsCaptureRequested'])
                self.assertNotIn('bindingBeforeDhcp', report['cycles'][0]); self.assertNotIn('logCapture', report['cycles'][0])
                self.assertFalse(captures['lcp'].active); self.assertEqual(events.count('lcp-finish'), 1)
                if options.get('start_failure'):
                    self.assertNotIn('cycle-1-poweroff', events); self.assertIn('watchdog-stopped', events)
                else:
                    self.assertLess(events.index('lcp-start'), events.index('cycle-1-poweroff'))
                    self.assertLess(events.index('forwarding-cycle-1'), events.index('lcp-finish'))
                if options.get('forwarding_failure'):
                    self.assertLess(events.index('forwarding-recovered'), events.index('lcp-finish'))
                    self.assertEqual(report['error'], 'RuntimeError: forwarding-cycle-1 all client TCP/UDP flows passed')

    def test_host_peer_observation_never_constructs_guest_or_packet_observers(self):
        cases = [{}, dict(forwarding_failure=True, recovery_failure=True), dict(peer_start_failure=True),
                 dict(peer_complete=False), dict(peer_finish_failure=True)]
        for options in cases:
            with self.subTest(options=options):
                code, report, events, captures = self.controller_capture_case(capture_peer=True,
                    capture_lcp=False, capture_logs=False, **options)
                self.assertEqual(code, int(bool(options))); self.assertEqual(report['complete'], not options)
                self.assertEqual(set(captures), {'peer'})
                self.assertTrue(report['diagnostic']); self.assertEqual(report['captureMode'], 'peer-only')
                self.assertTrue(report['peerCaptureRequested']); self.assertFalse(report['lcpCaptureRequested'])
                self.assertNotIn('bindingBeforeDhcp', report['cycles'][0])
                self.assertNotIn('logCapture', report['cycles'][0]); self.assertNotIn('lcpCapture', report['cycles'][0])
                self.assertFalse(captures['peer'].active)
                if options.get('peer_start_failure'):
                    self.assertNotIn('cycle-1-poweroff', events); self.assertIn('watchdog-stopped', events)
                else:
                    self.assertLess(events.index('peer-start'), events.index('cycle-1-poweroff'))
                    self.assertLess(events.index('forwarding-cycle-1'), events.index('peer-finish'))
                if options.get('forwarding_failure'):
                    self.assertLess(events.index('forwarding-recovered'), events.index('peer-finish'))
                    self.assertEqual(report['error'], 'RuntimeError: forwarding-cycle-1 all client TCP/UDP flows passed')

    def test_peer_remains_active_through_failed_forwarding_recovery_and_log_cleanup(self):
        code, report, events, captures = self.controller_capture_case(capture_peer=True,
            forwarding_failure=True, recovery_failure=True, log_finish_failure=True, lcp_complete=False)
        self.assertEqual(code, 1); self.assertFalse(report['complete'])
        self.assertEqual(report['error'], 'RuntimeError: forwarding-cycle-1 all client TCP/UDP flows passed')
        self.assertLess(events.index('peer-start'), events.index('cycle-1-poweroff'))
        self.assertLess(events.index('forwarding-recovered'), events.index('peer-finish'))
        self.assertLess(events.index('lcp-finish'), events.index('peer-finish'))
        self.assertEqual(events.count('peer-finish'), 1)
        self.assertTrue(report['cycles'][0]['peerCapture']['complete'])
        self.assertTrue(all(not capture.active for capture in captures.values()))

    def test_peer_incomplete_or_close_error_never_replaces_forwarding_failure(self):
        for fail_close in (False, True):
            with self.subTest(fail_close=fail_close):
                code, report, events, captures = self.controller_capture_case(capture_peer=True,
                    forwarding_failure=True, recovery_failure=True, peer_complete=False, peer_finish_failure=fail_close)
                self.assertEqual(code, 1); self.assertFalse(report['complete'])
                self.assertEqual(report['error'], 'RuntimeError: forwarding-cycle-1 all client TCP/UDP flows passed')
                self.assertIn('peerCaptureErrors', report); self.assertFalse(captures['peer'].active)

    def test_successful_peer_capture_stops_after_lcp_and_is_recorded_separately(self):
        code, report, events, captures = self.controller_capture_case(capture_peer=True)
        self.assertEqual(code, 0); self.assertTrue(report['complete']); self.assertTrue(report['diagnostic'])
        self.assertTrue(report['peerCaptureRequested']); self.assertTrue(report['cycles'][0]['peerCapture']['complete'])
        self.assertLess(events.index('lcp-finish'), events.index('peer-finish'))
        self.assertTrue(all(not capture.active for capture in captures.values()))

    def test_partial_lcp_start_is_cleaned_before_any_poweroff(self):
        code, report, events, captures = self.controller_capture_case(start_failure=True)
        self.assertEqual(code, 1); self.assertFalse(report['complete'])
        self.assertEqual(report['error'], 'ValueError: partial LCP start')
        self.assertLess(events.index('watchdog-armed'), events.index('lcp-start'))
        self.assertNotIn('cycle-1-poweroff', events); self.assertNotIn('resume', events)
        self.assertIn('watchdog-stopped', events); self.assertEqual(events.count('lcp-finish'), 1)
        self.assertFalse(captures['lcp'].active); self.assertNotIn('log', captures)

    def test_forwarding_and_recovery_failures_keep_both_collectors_until_cleanup(self):
        code, report, events, captures = self.controller_capture_case(
            forwarding_failure=True, recovery_failure=True)
        self.assertEqual(code, 1); self.assertFalse(report['complete'])
        self.assertEqual(report['error'], 'RuntimeError: forwarding-cycle-1 all client TCP/UDP flows passed')
        self.assertEqual(report['recoveryError'], 'RuntimeError: forwarding-recovered all client TCP/UDP flows passed')
        self.assertLess(events.index('lcp-start'), events.index('cycle-1-poweroff'))
        self.assertLess(events.index('forwarding-recovered'), events.index('log-finish'))
        self.assertLess(events.index('log-finish'), events.index('lcp-finish'))
        self.assertIn('cycle-1-sticky-at-failure', events)
        self.assertIn('cycle-1-sticky-after-recovery', events)
        self.assertTrue(all(not capture.active for capture in captures.values()))

    def test_log_finish_failure_still_finishes_lcp_and_preserves_original_error(self):
        code, report, events, captures = self.controller_capture_case(
            forwarding_failure=True, recovery_failure=True, log_finish_failure=True)
        self.assertEqual(code, 1); self.assertFalse(report['complete'])
        self.assertEqual(report['error'], 'RuntimeError: forwarding-cycle-1 all client TCP/UDP flows passed')
        self.assertIn('OSError: log finish failed', report['logCaptureErrors'])
        self.assertEqual(events.count('lcp-finish'), 1)
        self.assertTrue(all(not capture.active for capture in captures.values()))

    def test_incomplete_lcp_finish_never_completes_or_replaces_a_forwarding_error(self):
        for failed in [False, True]:
            with self.subTest(forwarding_failure=failed):
                code, report, events, captures = self.controller_capture_case(
                    forwarding_failure=failed, recovery_failure=True, lcp_complete=False)
                self.assertEqual(code, 1); self.assertFalse(report['complete'])
                self.assertFalse(report['cycles'][0]['lcpCapture']['complete'])
                expected = ('RuntimeError: forwarding-cycle-1 all client TCP/UDP flows passed' if failed
                            else 'RuntimeError: boot diagnostic LCP headers captured completely')
                self.assertEqual(report['error'], expected)
                self.assertTrue(all(not capture.active for capture in captures.values()))

    def test_capture_lifecycle_success_control_completes_the_real_controller(self):
        code, report, events, captures = self.controller_capture_case()
        self.assertEqual(code, 0); self.assertTrue(report['complete'])
        self.assertTrue(report['cycles'][0]['lcpCapture']['complete'])
        self.assertEqual(events.count('lcp-finish'), 1)
        self.assertTrue(all(not capture.active for capture in captures.values()))

    def test_log_only_skips_every_synchronous_before_dhcp_snapshot_read(self):
        helpers = runpy.run_path(str(RIG/'cold-boot-window.py'))
        snapshot = helpers['binding_snapshot_before_dhcp']
        vm = Mock()
        view = Mock(return_value={'complete': True})
        with patch.dict(snapshot.__globals__, binding_view=view):
            self.assertIsNone(snapshot(vm, 'cycle-1', enabled=False))
            vm.read.assert_not_called(); view.assert_not_called()
            self.assertEqual(snapshot(vm, 'cycle-2', enabled=True), {'complete': True})
            vm.read.assert_called_once_with('cycle-2-sticky-before-dhcp', 'cat /etc/bm/state/wanbind-rig_clients.json')
            view.assert_called_once_with(vm, 'cycle-2-binding-before-dhcp')

    def test_capture_modes_are_diagnostic_and_exclusive_in_offline_plan(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory); profile = root/'profile.json'; wire = root/'wire.json'
            wire.write_text('{}')
            profile.write_text(json.dumps(dict(schema=1, name='fixture', role='scale', host='127.0.0.1', port=2222, rigRoot=directory)))
            cmd = [sys.executable, str(RIG/'cold-boot-window.py'), '--profile', str(profile), '--wire-clients', str(wire),
                   '--wan', '500', '--lan', '1000', '--plan', '--maintenance']
            for flags, mode in [([], 'none'), (['--capture-log'], 'binding-and-log'), (['--capture-log-only'], 'log-only')]:
                out = root/mode
                result = subprocess.run(cmd+['--out', str(out)]+flags, capture_output=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                report = json.loads((out/'result.json').read_text())
                self.assertEqual(report['captureMode'], mode)
                self.assertEqual(report['diagnostic'], bool(flags))
                self.assertFalse(report['complete']); self.assertFalse(report['qualified'])
                self.assertTrue(report['planReady']); self.assertEqual(report['runs'], [])
            rejected = root/'rejected'
            result = subprocess.run(cmd+['--out', str(rejected), '--capture-peer-sessions'], capture_output=True)
            self.assertNotEqual(result.returncode, 0); self.assertFalse(rejected.exists())
            result = subprocess.run(cmd+['--out', str(rejected), '--capture-log', '--capture-log-only'], capture_output=True)
            self.assertNotEqual(result.returncode, 0); self.assertFalse(rejected.exists())
            result = subprocess.run(cmd+['--out', str(root/'host-lcp'), '--capture-lcp'], capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            host_lcp = json.loads((root/'host-lcp/result.json').read_text())
            self.assertTrue(host_lcp['diagnostic']); self.assertEqual(host_lcp['captureMode'], 'lcp-only')
            self.assertFalse(host_lcp['peerCaptureRequested']); self.assertFalse(host_lcp['peerSessionsCaptureRequested'])
            self.assertEqual(host_lcp['lcpSelectedSections'], ['r5101', 'r5111', 'r5236'])
            self.assertFalse(host_lcp['complete']); self.assertEqual(host_lcp['runs'], [])
            result = subprocess.run(cmd+['--out', str(root/'lcp'), '--capture-log-only', '--capture-lcp'], capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            report = json.loads((root/'lcp/result.json').read_text())
            self.assertTrue(report['diagnostic']); self.assertTrue(report['lcpCaptureRequested'])
            self.assertEqual(report['lcpSelectedSections'], ['r5101', 'r5111', 'r5236'])
            self.assertEqual(report['runs'], []); self.assertFalse(report['complete'])
            for invalid in ['', 'r5101,r5101', 'r5100', 'r5601', ','.join('r'+str(n) for n in range(5101, 5110))]:
                result = subprocess.run(cmd+['--out', str(rejected), '--capture-log-only', '--capture-lcp', '--lcp-wans', invalid], capture_output=True)
                self.assertNotEqual(result.returncode, 0); self.assertFalse(rejected.exists())
            result = subprocess.run(cmd+['--out', str(rejected), '--lcp-wans', 'r5101'], capture_output=True)
            self.assertNotEqual(result.returncode, 0); self.assertFalse(rejected.exists())
            result = subprocess.run(cmd+['--out', str(root/'selected'), '--capture-log-only', '--capture-lcp', '--lcp-wans', 'r5111,r5600'], capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            selected = json.loads((root/'selected/result.json').read_text())
            self.assertEqual(selected['lcpSelectedSections'], ['r5111', 'r5600'])
            for flags in [['--capture-log', '--capture-peer'], ['--capture-log', '--capture-lcp'],
                          ['--capture-lcp', '--capture-peer'], ['--capture-lcp', '--capture-peer', '--capture-peer-sessions']]:
                result = subprocess.run(cmd+['--out', str(rejected), *flags], capture_output=True)
                self.assertNotEqual(result.returncode, 0); self.assertFalse(rejected.exists())
            result = subprocess.run(cmd+['--out', str(root/'peer'), '--capture-log-only', '--capture-lcp', '--capture-peer'], capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            observed = json.loads((root/'peer/result.json').read_text())
            self.assertTrue(observed['peerCaptureRequested']); self.assertTrue(observed['diagnostic'])
            self.assertEqual(observed['runs'], []); self.assertFalse(observed['complete'])
            result = subprocess.run(cmd+['--out', str(root/'peer-only'), '--capture-log-only', '--capture-peer'], capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            observed = json.loads((root/'peer-only/result.json').read_text())
            self.assertTrue(observed['peerCaptureRequested']); self.assertTrue(observed['diagnostic'])
            self.assertFalse(observed['lcpCaptureRequested']); self.assertEqual(observed['lcpSelectedSections'], [])
            result = subprocess.run(cmd+['--out', str(root/'host-peer'), '--capture-peer'], capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            observed = json.loads((root/'host-peer/result.json').read_text())
            self.assertTrue(observed['diagnostic']); self.assertEqual(observed['captureMode'], 'peer-only')
            self.assertTrue(observed['peerCaptureRequested']); self.assertFalse(observed['lcpCaptureRequested'])
            result = subprocess.run(cmd+['--out', str(root/'host-sessions'), '--capture-peer', '--capture-peer-sessions'], capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            observed = json.loads((root/'host-sessions/result.json').read_text())
            self.assertTrue(observed['peerSessionsCaptureRequested']); self.assertTrue(observed['diagnostic'])
            self.assertEqual(observed['captureMode'], 'peer-only'); self.assertEqual(observed['runs'], [])
            for dimension in ['--wan', '--lan']:
                bounded = list(cmd); bounded[bounded.index(dimension)+1] = '1'
                for flags in [['--capture-log-only', '--capture-peer'], ['--capture-peer'],
                              ['--capture-peer', '--capture-peer-sessions'], ['--capture-lcp']]:
                    result = subprocess.run(bounded+['--out', str(rejected), *flags], capture_output=True)
                    self.assertNotEqual(result.returncode, 0); self.assertFalse(rejected.exists())
            self.assertFalse((root/'work').exists())

    def test_capture_errors_preserve_the_boot_failure_and_every_cleanup_error(self):
        capture_error = runpy.run_path(str(RIG/'cold-boot-window.py'))['capture_error']
        original = dict(error='ValueError: client mappings changed', recoveryError='KeyboardInterrupt: ')
        report = dict(original)
        capture_error(report, OSError('sticky read failed'))
        capture_error(report, KeyboardInterrupt())
        self.assertEqual({key: report[key] for key in original}, original)
        self.assertEqual(report['logCaptureErrors'], ['OSError: sticky read failed', 'KeyboardInterrupt: '])
        self.assertEqual(report['logCaptureError'], report['logCaptureErrors'][-1])
        capture_error(report, ValueError('LCP capture dropped packets'), kind='lcp')
        self.assertEqual(report['lcpCaptureErrors'], ['ValueError: LCP capture dropped packets'])
        self.assertEqual(report['error'], original['error'])
        self.assertEqual(len(report['logCaptureErrors']), 2)
        no_original = {}
        capture_error(no_original, ValueError('capture incomplete'))
        capture_error(no_original, OSError('cleanup failed'))
        self.assertEqual(no_original['error'], no_original['logCaptureErrors'][0])

    def test_baseline_preparation_preserves_failure_and_allows_only_two_exact_default_duplicates(self):
        before, after = state(0), state(1)
        for record in [before, after]:
            record['snapshot']['rules'] += '\n32767: from all lookup default\n'
        for row in ['32766: from all lookup main', '32767: from all lookup default']:
            before['snapshot']['rules'] += row+'\n'
        original = copy.deepcopy(before)
        proof = cold_boot.baseline_proof(before, after)
        self.assertTrue(proof['baselineTransition']); self.assertFalse(proof['networkRecoveryAccepted'])
        self.assertEqual(len(proof['discardedOnColdBoot']), 2); self.assertEqual(before, original)
        with self.assertRaises(ValueError): cold_boot.restored_proof(before, after)
        for change in [lambda r: r['snapshot'].update(rules=r['snapshot']['rules']+'123: from all lookup 123\n'),
                       lambda r: r['snapshot'].update(rules=r['snapshot']['rules']+'32766: from all lookup main\n'),
                       lambda r: r['snapshot'].update(rules=r['snapshot']['rules'].replace('lookup main', 'lookup 123')),
                       lambda r: r['snapshot'].update(config='changed')]:
            bad=copy.deepcopy(after); change(bad)
            with self.assertRaises(ValueError): cold_boot.baseline_proof(before,bad)
        with self.assertRaises(ValueError): cold_boot.baseline_proof(state(0), after)
        row=dict(complete=True,poweredOff=True,newQemu=True,dhcpRenewed=4,
                 backup=dict(sourceUnchanged=True,noOpeners=True),proof=proof,watchdogFired=False,watchdogExited=True)
        report=dict(case='baseline-after-failed-network-restart',requestedCycles=1,requestedLoad=dict(wan=2,lan=4),
                    cycles=[row],restored=False,baselineReady=True,networkRecoveryAccepted=False,priorFailure={'sha256':'a'*64},
                    inputsUnchanged=True,children=[dict(label=k,complete=True) for k in ['forwarding-before','forwarding-cycle-1']])
        self.assertTrue(cold_boot.baseline_completed(report)); self.assertFalse(cold_boot.completed(report))
        for key,value in [('restored',True),('networkRecoveryAccepted',True),('baselineReady',False),('priorFailure',None)]:
            self.assertFalse(cold_boot.baseline_completed({**report,key:value}))

    def test_boot_proof_preserves_every_client_and_kernel_policy_on_a_new_boot(self):
        before, after = state(0), state(1)
        result = cold_boot.restored_proof(before, after)
        self.assertEqual(result['kernelProof']['wanCount'], 2)
        self.assertEqual(result['kernelProof']['lanCount'], 4)
        # Ifindices may be reused in a new kernel, unlike a network restart.
        reused = copy.deepcopy(before); reused['snapshot']['boot'] = after['snapshot']['boot']
        cold_boot.restored_proof(before, reused)
        for field in ['boot', 'config', 'packages', 'native', 'nft', 'publishers']:
            invalid = copy.deepcopy(after)
            invalid['snapshot'][field] = before['snapshot']['boot'] if field == 'boot' else 'changed'
            with self.subTest(field=field), self.assertRaises(ValueError): cold_boot.restored_proof(before, invalid)
        invalid = copy.deepcopy(after); invalid['inventory']['assignments'][0]['wan'] = 'unknown'
        with self.assertRaises(ValueError): cold_boot.restored_proof(before, invalid)

    def test_saved_sticky_choices_are_checked_without_writing_or_inventing_state(self):
        _, inventory = workload(wan=500, lan=1000)
        rows = inventory['assignments']
        saved = dict(schema=1, sticky={r['mac']:r['wan'] for r in rows},
                     assignedAt={r['mac']:123456 for r in rows}, held={})
        self.assertEqual(cold_boot.sticky_proof(saved, inventory)['activeChoices'], 1000)
        for change in [lambda s: s.update(schema=True), lambda s: s['sticky'].pop(rows[-1]['mac']),
                       lambda s: s['sticky'].update({rows[-1]['mac']: 'different'}),
                       lambda s: s['assignedAt'].update({rows[-1]['mac']: False}),
                       lambda s: s['held'].update({rows[-1]['mac']: True})]:
            invalid=copy.deepcopy(saved); change(invalid)
            with self.assertRaises(ValueError): cold_boot.sticky_proof(invalid, inventory)

    def test_stopped_image_backup_is_private_verified_and_never_overwrites_or_copies_live_image(self):
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory)/'bm-rig'; (root/'work').mkdir(parents=True); (root/'recovery').mkdir()
            image=root/'work/openwrt.img'; image.write_bytes(b'unchanged raw image\0'*1024)
            target=root/'recovery/before.img'; spec={}
            with patch.object(cold_boot.vm_boot,'validate',return_value=root), patch.object(cold_boot.vm_boot,'image_openers',return_value=[]):
                result=cold_boot.backup_stopped_image(spec,target)
                self.assertEqual(result['sourceSha256'], result['backupSha256']); self.assertEqual(image.read_bytes(), target.read_bytes())
                self.assertEqual(target.stat().st_mode & 0o777, 0o600)
                with self.assertRaises(ValueError): cold_boot.backup_stopped_image(spec,target)
                with self.assertRaises(ValueError): cold_boot.backup_stopped_image(spec,root/'elsewhere.img')
                (root/'work/qemu.pid').write_text('1')
                with patch.object(cold_boot.vm_boot,'process',return_value={'pid':1}), self.assertRaisesRegex(ValueError,'exited'):
                    cold_boot.backup_stopped_image(spec,root/'recovery/live.img')
                self.assertFalse((root/'recovery/live.img').exists())
                with patch.object(cold_boot.vm_boot,'process',return_value=None), patch.object(cold_boot.vm_boot,'image_openers',return_value=[42]), self.assertRaisesRegex(ValueError,'open'):
                    cold_boot.backup_stopped_image(spec,root/'recovery/open.img')
                self.assertFalse((root/'recovery/open.img').exists())

    def test_watchdog_detects_exit_zombie_and_pid_reuse(self):
        with tempfile.TemporaryDirectory() as directory:
            proc=pathlib.Path(directory); (proc/'99').mkdir()
            def write(state, start): (proc/'99/stat').write_text('99 (controller) '+' '.join([state]+['0']*18+[str(start)]))
            write('S',10); self.assertTrue(WATCH['controller_alive'](99,10,proc))
            write('S',11); self.assertFalse(WATCH['controller_alive'](99,10,proc))
            write('Z',10); self.assertFalse(WATCH['controller_alive'](99,10,proc))
            self.assertFalse(WATCH['controller_alive'](100,10,proc))

    def test_cold_boot_completion_requires_actual_shutdown_new_qemu_dhcp_backup_and_recovery(self):
        proof=cold_boot.restored_proof(state(0),state(1))
        row=dict(complete=True,poweredOff=True,newQemu=True,dhcpRenewed=4,
                 backup=dict(sourceUnchanged=True,noOpeners=True),proof=proof,watchdogFired=False,watchdogExited=True)
        report=dict(requestedCycles=1,requestedLoad=dict(wan=2,lan=4),cycles=[row],restored=True,inputsUnchanged=True,
                    children=[dict(label=k,complete=True) for k in ['forwarding-before','forwarding-cycle-1']])
        self.assertTrue(cold_boot.completed(report))
        for key in ['poweredOff','newQemu','watchdogExited','complete']:
            bad=copy.deepcopy(report); bad['cycles'][0][key]=False
            with self.subTest(key=key): self.assertFalse(cold_boot.completed(bad))
        for key in ['error','recoveryError','watchdogError','watchdogRecoveryPending','provenanceError']:
            self.assertFalse(cold_boot.completed({**report,key:'failure'}))
        bad=copy.deepcopy(report); bad['cycles'][0]['dhcpRenewed']=3; self.assertFalse(cold_boot.completed(bad))
        bad=copy.deepcopy(report); bad['cycles'][0]['watchdogFired']=True; self.assertFalse(cold_boot.completed(bad))
        bad=copy.deepcopy(report); bad['children'].pop(); self.assertFalse(cold_boot.completed(bad))

    def test_offline_plan_never_contacts_either_vm_and_production_is_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory); profile=root/'profile.json'; wire=root/'wire.json'; wire.write_text('{}')
            cmd=[sys.executable,str(RIG/'cold-boot-window.py'),'--profile',str(profile),'--wire-clients',str(wire),
                 '--wan','500','--lan','1000','--out',str(root/'out'),'--plan']
            for role,host,port in [('router','192.0.2.1',22),('upgrade','127.0.0.1',2223)]:
                profile.write_text(json.dumps(dict(schema=1,name='fixture',role=role,host=host,port=port,rigRoot=directory)))
                self.assertNotEqual(subprocess.run(cmd+['--maintenance'],capture_output=True).returncode,0)
                self.assertFalse((root/'out').exists())
            profile.write_text(json.dumps(dict(schema=1,name='fixture',role='scale',host='127.0.0.1',port=2222,rigRoot=directory)))
            self.assertNotEqual(subprocess.run(cmd,capture_output=True).returncode,0)
            result=subprocess.run(cmd+['--maintenance'],capture_output=True)
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertTrue(json.loads((root/'out/result.json').read_text())['planReady'])
            self.assertFalse((root/'work').exists())

    def test_baseline_plan_requires_one_cycle_and_exact_preserved_failure_hash(self):
        import hashlib
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory); profile=root/'profile.json'; wire=root/'wire.json'; wire.write_text('{}')
            profile.write_text(json.dumps(dict(schema=1,name='fixture',role='scale',host='127.0.0.1',port=2222,rigRoot=directory)))
            failure=root/'failed.json'
            failure.write_text(json.dumps(dict(case='network-restarts',complete=False,ssh='127.0.0.1:2222',cycles=[{}])))
            cmd=[sys.executable,str(RIG/'cold-boot-window.py'),'--profile',str(profile),'--wire-clients',str(wire),
                 '--wan','500','--lan','1000','--out',str(root/'out'),'--plan','--maintenance',
                 '--establish-baseline-from',str(failure),'--cycles','1']
            self.assertNotEqual(subprocess.run(cmd,capture_output=True).returncode,0)
            self.assertNotEqual(subprocess.run(cmd+['--failure-sha256','0'*64],capture_output=True).returncode,0)
            sha=hashlib.sha256(failure.read_bytes()).hexdigest()
            self.assertNotEqual(subprocess.run(cmd+['--failure-sha256',sha,'--cycles','3'],capture_output=True).returncode,0)
            result=subprocess.run(cmd+['--failure-sha256',sha],capture_output=True)
            self.assertEqual(result.returncode,0,result.stderr)
            saved=json.loads((root/'out/result.json').read_text())
            self.assertFalse(saved['complete']); self.assertFalse(saved['networkRecoveryAccepted'])
            self.assertEqual(saved['priorFailure']['sha256'],sha); self.assertFalse((root/'work').exists())

    def test_poweroff_action_is_fenced_and_shell_syntax_is_valid(self):
        body=cold_boot.poweroff_script('/tmp/bm-rig-transition-123','11111111-2222-3333-4444-555555555555','a'*64)
        self.assertEqual(subprocess.run(['sh','-n'],input=body.encode(),capture_output=True).returncode,0)
        self.assertEqual(subprocess.run(['sh','-n'],input=b'((sleep 2; sh /tmp/test poweroff) >/tmp/test.log 2>&1 </dev/null &)\n',capture_output=True).returncode,0)
        for remote,boot,sha in [('/etc/unsafe','11111111-2222-3333-4444-555555555555','a'*64),
                                ('/tmp/bm-rig-transition-123','bad','a'*64),('/tmp/bm-rig-transition-123','11111111-2222-3333-4444-555555555555','bad')]:
            with self.assertRaises(ValueError): cold_boot.poweroff_script(remote,boot,sha)

    def test_shell_refuses_wrong_boot_config_or_backend_before_calling_poweroff(self):
        import hashlib
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory); remote=root/'remote'; remote.mkdir(); bindir=root/'bin'; bindir.mkdir()
            boot='11111111-2222-3333-4444-555555555555'
            config=root/'config'; config.write_text('unchanged\n')
            sums=(hashlib.sha256(config.read_bytes()).hexdigest()+'  '+str(config)+'\n').encode()
            (remote/'config.sha256').write_bytes(sums)
            (root/'boot').write_text(boot+'\n'); (root/'hostname').write_text('bm-scale-s500\n')
            log=root/'actions'
            for name,body in [('uci','case "$*" in changes) printf %s "${PENDING:-}";; *) printf %s "${NATIVE:-0}";; esac'),
                              ('sync','printf "sync\\n" >> "$ACTION_LOG"'),
                              ('poweroff','printf "poweroff\\n" >> "$ACTION_LOG"; exit "${POWER_CODE:-0}"')]:
                path=bindir/name; path.write_text('#!/bin/sh\n'+body+'\n'); path.chmod(0o700)
            body=cold_boot.poweroff_script('/tmp/bm-rig-transition-123',boot,hashlib.sha256(sums).hexdigest())
            body=body.replace('/tmp/bm-rig-transition-123',str(remote)).replace('/proc/sys/kernel/hostname',str(root/'hostname')).replace('/proc/sys/kernel/random/boot_id',str(root/'boot'))
            script=root/'poweroff.sh';script.write_text(body)
            def run(mode,**env):
                return subprocess.run(['sh',str(script),mode],capture_output=True,
                    env={**os.environ,'PATH':str(bindir)+':'+os.environ['PATH'],'ACTION_LOG':str(log),**env})
            self.assertEqual(run('verify').returncode,0);self.assertFalse(log.exists())
            self.assertEqual(run('poweroff').returncode,0);self.assertEqual(log.read_text().splitlines(),['sync','poweroff'])
            self.assertNotEqual(run('poweroff',POWER_CODE='7').returncode,0)
            original=log.read_bytes()
            for env in [dict(NATIVE='1'),dict(PENDING='uncommitted')]:
                self.assertNotEqual(run('poweroff',**env).returncode,0);self.assertEqual(log.read_bytes(),original)
            for path,change in [(root/'boot','changed'),(root/'hostname','other'),(config,'changed')]:
                prior=path.read_bytes();path.write_text(change)
                self.assertNotEqual(run('poweroff').returncode,0);self.assertEqual(log.read_bytes(),original)
                path.write_bytes(prior)


if __name__ == '__main__': unittest.main()
