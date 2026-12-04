#!/usr/bin/python3
"""Start or stop the installed service network namespace."""

import runpy
import sys

sys.path.insert(0, '/usr/lib/lanrith')
runpy.run_module('lanrith.runtime.network.service_namespace', run_name='__main__')
