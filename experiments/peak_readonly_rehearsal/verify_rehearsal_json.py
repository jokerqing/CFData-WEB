#!/usr/bin/env -S python3 -B
"""Standalone read-only single-file acceptance CLI for evening-peak >=900s zero-download rehearsal JSONs.

Requirements enforced:
- Purely read-only on the target JSON file; ZERO historical directory or manifest auto-discovery.
- Exits `0` ONLY when OPSEC is clean, latency summaries match raw rows, and BOTH `reportedAcceptancePassed`
  AND `independentAcceptancePassed` are strictly boolean `true` and agree.
- Exits non-zero (`1` or `2`) when both verdicts are `false`, on short self-tests, missing fields/markers,
  non-boolean values, tampered thresholds/verdicts, deleted readbacks, cursor gaps/rollbacks, polling gaps,
  clock jumps, or OPSEC leaks.
"""
from __future__ import annotations

import os
import sys

os.environ['PYTHONDONTWRITEBYTECODE'] = '1'
sys.dont_write_bytecode = True

import argparse
import json
from pathlib import Path

PKG_DIR = Path(__file__).resolve().parent
if str(PKG_DIR) not in sys.path:
    sys.path.insert(0, str(PKG_DIR))

import recalculate_rehearsal_metrics as recalc  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser(
        description='Standalone single-file read-only acceptance verifier (requires reported==true and independent==true)',
    )
    ap.add_argument(
        '--rehearsal-json',
        dest='rehearsal_json_opt',
        type=Path,
        default=None,
        help='Path to the zero-download rehearsal JSON file to verify',
    )
    ap.add_argument(
        'rehearsal_json_pos',
        nargs='?',
        type=Path,
        default=None,
        help='Optional positional path to the zero-download rehearsal JSON file',
    )
    ap.add_argument(
        '--require-live-host-evidence',
        action='store_true',
        help='Require live_host_openssh_control_master channel evidence (rejects synthetic offline fixtures and loopback self-tests)',
    )
    ns = ap.parse_args()

    if ns.rehearsal_json_opt is not None and ns.rehearsal_json_pos is not None:
        sys.stderr.write('error: specify either --rehearsal-json <path> or positional <path>, not both\n')
        return 2
    target = ns.rehearsal_json_opt or ns.rehearsal_json_pos
    if target is None:
        sys.stderr.write('error: --rehearsal-json <path> is required\n')
        return 2

    res = recalc.verify_single_rehearsal_json_strict(
        target, require_live_host_evidence=bool(ns.require_live_host_evidence)
    )
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return int(res['exitCode'])


if __name__ == '__main__':
    sys.exit(main())
