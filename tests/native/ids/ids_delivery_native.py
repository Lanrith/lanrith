#!/usr/bin/env python3
"""Check the projected EVE message at a local TLS OTLP receiver."""

import argparse
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from lanrith.runtime.observations.ids_observer import alert
from tests.native.logs.logs_native import SECRET, unauthenticated_delivery
from tests.support.checks import check_fixture

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--alloy', type=Path, required=True)
    args = parser.parse_args()
    check_fixture(
        os.geteuid() == 0 and {p.name for p in Path('/sys/class/net').iterdir()} == {'lo'}
    )
    event = {
        'event_type': 'alert',
        'timestamp': '2026-11-20T12:34:56.123456+0000',
        'in_iface': 'wan',
        'alert': {'signature_id': 1000001, 'signature': SECRET.decode()},
        'src_ip': '192.0.2.2',
    }
    projected = alert(event, 'wan')
    check_fixture(
        projected
        == {'sid': 1000001, 'event_time': '2026-11-20T12:34:56.123456+00:00', 'interface': 'wan'}
    )
    unauthenticated_delivery(
        args.alloy,
        message=json.dumps(projected, separators=(',', ':')),
        unit='lanrith-ids-observer.service',
        redaction_probe=False,
    )
    sys.stdout.write(
        'Projected WAN interface, SID, and event timestamp arrived through the real local '
        'TLS OTLP queue.\n'
    )
