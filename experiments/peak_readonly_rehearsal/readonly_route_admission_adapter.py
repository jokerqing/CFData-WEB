#!/usr/bin/env -S python3 -B
"""Independently verifiable read-only route, unified worker-path binding, connection-level
post-transfer real-Xray confirmation, 200ms/50ms clock-bound, & dynamic 900s admission adapter (v4_rev2).

Revisions over v4_rev1 (preserving v1, v2, v3, v4, and v4_rev1 byte-for-byte untouched):
1. Unified worker parameter generation/verification & strict separation of Preflight vs Post-Transfer confirmation:
   - Closes Astra's fixed-path worker miswiring & stale-log counterexample (`mismatch`: worker pointed to `cf01`
     proxy port while `cf02` proxy stayed alive with prior `control` logs).
   - Unifies generation and pre-warmup verification of worker `--proxy-url`, proxy `127.0.0.1:<port>`, `(boot_id, pid,
     starttime_ticks)` process identity token, config inode & `SHA-256`, `boundGeneration`, `pinnedPrimarySlot`, and
     `pinnedAnonEndpoint`. Pre-warmup mismatch rejects with ZERO HTTP requests (`0`). Mid-run drift aborts immediately
     and disqualifies the entire block (`completeVerifiedBlockCount = 0`).
   - Separates pre-departure configuration verification (`verify_preflight_proxy_config_and_process`, which NEVER
     treats old logs as transfer proof) from post-transfer path confirmation (`verify_post_transfer_path_confirmation`),
     correlating client TCP 4-tuple (`localAddr -> remoteAddr`) <-> proxy inbound (`Xray access.log` + `/proc/<pid>/fd`
     live `ESTABLISHED` socket) <-> proxy actual outbound (`Xray error.log` session `[<sid>]` `via <ip>:<port>` +
     `/proc/<pid>/fd` live `ESTABLISHED` socket) via per-round byte cursors, connection IDs, and `[t_start, t_end]`
     windows. Rejects stale logs, empty log deltas, PID reuse, missing evidence, and log rotation/truncation.
   - Proves Group B connection reuse (`formal.localAddr == warmup.localAddr`, `reused=True`, `connectCount=0`,
     live `ESTABLISHED` kernel socket pair verified at post-warmup gate + zero re-dial delta) without requiring
     re-dialing on every formal request.
2. Dual-host SSH return -> executor-local real-Xray path verification integration:
   - Integrates `apply_executor_local_preflight_path_verification` directly into `merge_dual_host_and_map_route` and
     `execute_readonly_dual_ssh_sample`, verifying real `xray-core` (`v26.3.27`) ELF process, config AST, kernel
     sockets, and native `access.log` + `error.log` (`loglevel: info|debug`). Explicitly rejects fixture-dedicated
     processes and JSONL (`loopback_single_vnext_proxy.py --audit-log`) when `require_real_xray_evidence=True` (default).
3. Fail-closed `cfdata-hk-watch.timer` gate (`hkNoTime`, missing fields, empty rules, parse failure, past elapse):
   - Requires active `cfdata-hk-watch.timer` to have valid schedule fields, zero unparseable `OnCalendar` rules
     (strict date/time/ZoneInfo validation), no past `nextElapseRealtimeTs`, and at least one usable future trigger.
4. Unified `50 ms` (`0.050 s`) session cumulative clock drift ceiling & mandatory session clock anchor:
   - Unifies `SESSION_DRIFT_LIMIT_SEC = 0.050` (`±50.0 ms`) with mandatory `session_clock_anchor` enforcement across
     admission and all 4 runtime phases, keeping `onlineExperimentAuthorized = False` unconditionally.
"""
from __future__ import annotations

import os as _os_init
import sys as _sys_init
_os_init.environ['PYTHONDONTWRITEBYTECODE'] = '1'
_sys_init.dont_write_bytecode = True

ADAPTER_BUNDLE_VERSION = 'v4_rev5_20270102'
PINNED_REUSE_COORDINATOR_FILENAME = 'reuse_experiment_coordinator.py'
PINNED_REUSE_COORDINATOR_VERSION = 'v3_20270101'
PINNED_REUSE_COORDINATOR_BYTES = 111750
PINNED_REUSE_COORDINATOR_SHA256 = '92BDE7AFE8FED66DD7C0918269F91BC7E2A406DD24E444E77C8D4629F7E5CAC1'

import copy
import csv
from datetime import datetime, timedelta, timezone
import hashlib
import io
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import secrets
import socket
import struct
import subprocess
import threading
import time
from typing import Any, Callable
from urllib.parse import urlparse
from zoneinfo import ZoneInfo

CST = timezone(timedelta(hours=8))
HEX64_RE = re.compile(r'^[0-9a-fA-F]{64}$')
CLOCK_LIMIT_SEC = 0.200          # 200 ms hard ceiling on client-vs-host & inter-host worst-case offset
SESSION_DRIFT_LIMIT_SEC = 0.050  # 50 ms hard ceiling on cumulative session local wall-vs-monotonic drift
CALL_JUMP_LIMIT_SEC = 0.050      # 50 ms per-call local/remote wall-vs-monotonic jump ceiling

WORKER_CONN_ID_RE = re.compile(
    r'^pid(?P<pid>\d+)-dial#(?P<seq>\d+):'
    r'(?P<local>\d{1,3}(?:\.\d{1,3}){3}:\d+)->'
    r'(?P<remote>\d{1,3}(?:\.\d{1,3}){3}:\d+)$'
)
XRAY_ACCESS_LINE_RE = re.compile(
    r'^(?P<ts>\d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?)\s+'
    r'from\s+(?:tcp:)?(?P<client_addr>\d{1,3}(?:\.\d{1,3}){3}:\d+)\s+'
    r'(?P<verdict>accepted|rejected)\s+(?P<target>\S+)'
    r'(?:\s+\[(?P<route_tags>[^\]]*)\])?'
)
XRAY_ERROR_LINE_RE = re.compile(
    r'^(?P<ts>\d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?)\s+'
    r'\[(?P<level>Debug|Info|Warning|Error)\]\s+'
    r'(?:\[(?P<sid>\d+)\]\s+)?(?P<msg>.+)$'
)
XRAY_HTTP_CONNECT_MSG_RE = re.compile(
    r'proxy/http:\s+request to Method \[CONNECT\] Host \[(?P<host>[^\]]+)\]'
)
XRAY_TRANSPORT_DIAL_MSG_RE = re.compile(
    r'transport/internet/[a-zA-Z0-9_]+:\s+(?:creating connection|dialing TCP|dialing)\s+to\s+'
    r'(?:tcp:|wss?://)?(?P<dial_ep>\d{1,3}(?:\.\d{1,3}){3}:\d+)'
)
XRAY_VLESS_VIA_MSG_RE = re.compile(
    r'proxy/vless/outbound:\s+tunneling request to\s+(?P<dest>\S+)\s+via\s+(?:tcp:)?(?P<via_ep>\d{1,3}(?:\.\d{1,3}){3}:\d+)'
)
XRAY_ANY_OUTBOUND_EP_MSG_RE = re.compile(
    r'(?:proxy/[a-zA-Z0-9_]+(?:/outbound)?|transport/internet/[a-zA-Z0-9_]+):.*?'
    r'(?:via|opening connection to|creating connection to|dialing TCP to|dialing to)\s+'
    r'(?:tcp:|udp:|wss?://)?(?P<ep>\d{1,3}(?:\.\d{1,3}){3}:\d+)'
)


def anon_endpoint(endpoint: str | None) -> str:
    """Exact production `cf_busy.anon_endpoint` mapping (`EP-<12hex>`)."""
    ep = (endpoint or '').strip()
    if not ep:
        return 'EP-none'
    if ep.startswith('EP-'):
        return ep
    return 'EP-' + hashlib.sha256(f'cfdata-ep-v1:{ep}'.encode('utf-8')).hexdigest()[:12]


def anon_generation(gen: int | str | None) -> str:
    """Exact production `cf_busy.anon_generation` mapping (`G-<8hex>`)."""
    if isinstance(gen, str) and gen.startswith('G-'):
        return gen
    try:
        g = int(gen or 0)
    except (TypeError, ValueError):
        g = 0
    if g <= 0:
        return 'G-00000000'
    return 'G-' + hashlib.sha256(f'cfdata-gen:{g}'.encode('utf-8')).hexdigest()[:8]


def canonical_ipv4_endpoint(raw: Any) -> str | None:
    if not isinstance(raw, str) or ':' not in raw.strip():
        return None
    host_s, port_s = raw.strip().rsplit(':', 1)
    try:
        addr = ipaddress.ip_address(host_s)
        port = int(port_s)
    except ValueError:
        return None
    if addr.version != 4 or not (1 <= port <= 65535):
        return None
    return f'{addr}:{port}'


def _positive_int_generation(val: Any) -> int | None:
    if isinstance(val, bool) or val is None:
        return None
    if isinstance(val, int):
        return val if val > 0 else None
    if isinstance(val, float):
        if math.isfinite(val) and val > 0 and int(val) == val:
            return int(val)
        return None
    if isinstance(val, str) and val.strip().isdigit():
        iv = int(val.strip())
        return iv if iv > 0 else None
    return None


def _status_head(raw_status: Any) -> str:
    s = str(raw_status or '').strip()
    return s.split()[0].upper() if s else ''


# ============================================================================
# 1. HAProxy Config / Runtime Parser & Pre/Post Consistency Sandwich
# ============================================================================

def parse_haproxy_backend_config(cfg_text: str, backend: str = 'cloudflare_nodes') -> dict[str, Any]:
    if not isinstance(cfg_text, str) or not cfg_text.strip():
        return {'ok': False, 'error': 'empty_haproxy_cfg'}

    in_backend = False
    found_backend = False
    balance_alg: str | None = None
    ipv4_servers: dict[str, dict[str, Any]] = {}
    dns_fallback_backups: dict[str, dict[str, Any]] = {}
    config_order_slots: list[str] = []
    errors: list[str] = []

    for raw in cfg_text.splitlines():
        line = raw.strip()
        if not line or line.startswith('#'):
            continue
        if re.match(r'^(frontend|backend|listen|global|defaults|resolvers)\b', line):
            in_backend = (line == f'backend {backend}')
            if in_backend:
                found_backend = True
            continue
        if not in_backend:
            continue
        if line.startswith('balance '):
            parts = line.split()
            if len(parts) >= 2:
                balance_alg = parts[1].strip()
            continue
        if not line.startswith('server '):
            continue
        parts = line.split()
        if len(parts) < 3:
            errors.append('malformed_server_directive')
            continue
        slot_name, target = parts[1].strip(), parts[2].strip()
        opts = parts[3:]
        is_backup = ('backup' in opts)
        weight: int | None = None
        if 'weight' in opts:
            w_idx = opts.index('weight')
            if w_idx + 1 < len(opts) and opts[w_idx + 1].isdigit():
                weight = int(opts[w_idx + 1])

        if slot_name in ipv4_servers or slot_name in dns_fallback_backups:
            errors.append(f'duplicate_cfg_slot:{slot_name}')
            continue

        config_order_slots.append(slot_name)
        canon_ep = canonical_ipv4_endpoint(target)
        if canon_ep is not None:
            ipv4_servers[slot_name] = {
                'slot': slot_name,
                'endpoint': canon_ep,
                'anonEndpoint': anon_endpoint(canon_ep),
                'role': 'backup' if is_backup else 'primary',
                'isBackup': is_backup,
                'weight': weight,
            }
        elif is_backup and ':' in target:
            dns_fallback_backups[slot_name] = {
                'slot': slot_name,
                'anonTarget': anon_endpoint(target),
                'role': 'dns_fallback_backup',
                'isBackup': True,
                'weight': weight,
            }
        else:
            errors.append(f'invalid_non_ipv4_primary_or_target:{slot_name}')

    if not found_backend:
        return {'ok': False, 'error': f'backend_not_found:{backend}'}
    if errors:
        return {'ok': False, 'error': ';'.join(errors)}
    if not any(info['role'] == 'primary' for info in ipv4_servers.values()):
        return {'ok': False, 'error': 'no_primary_servers_in_cfg'}
    if not balance_alg:
        return {'ok': False, 'error': 'missing_balance_directive_in_cfg'}

    ep_list = [info['endpoint'] for info in ipv4_servers.values()]
    if len(set(ep_list)) != len(ep_list):
        return {'ok': False, 'error': 'duplicate_ipv4_endpoint_across_cfg_slots'}

    return {
        'ok': True,
        'cfgSha256': hashlib.sha256(cfg_text.encode('utf-8')).hexdigest().upper(),
        'balance': balance_alg,
        'configOrderSlots': config_order_slots,
        'ipv4Servers': ipv4_servers,
        'dnsFallbackBackups': dns_fallback_backups,
    }


def parse_haproxy_show_stat_csv(stat_csv: str, backend: str = 'cloudflare_nodes') -> dict[str, Any]:
    if not isinstance(stat_csv, str) or not stat_csv.strip():
        return {'ok': False, 'error': 'empty_show_stat'}

    reader = csv.DictReader(io.StringIO(stat_csv.lstrip('# ')))
    cols = set(reader.fieldnames or [])
    required_cols = {'pxname', 'svname', 'status', 'scur', 'stot', 'act', 'bck', 'addr'}
    missing_cols = sorted(required_cols - cols)
    if missing_cols:
        return {'ok': False, 'error': f"missing_show_stat_columns:{','.join(missing_cols)}"}

    servers: dict[str, dict[str, Any]] = {}
    backend_summary: dict[str, Any] | None = None
    for row in reader:
        if row.get('pxname') != backend:
            continue
        sv = (row.get('svname') or '').strip()
        if not sv or sv == 'FRONTEND':
            continue
        try:
            scur = int(row.get('scur') or 0)
            stot = int(row.get('stot') or 0)
            act = int(row.get('act') or 0)
            bck = int(row.get('bck') or 0)
        except ValueError:
            return {'ok': False, 'error': f'invalid_numeric_counter_in_show_stat:{sv}'}

        st_raw = (row.get('status') or '').strip()
        st_head = _status_head(st_raw)
        if not st_head:
            return {'ok': False, 'error': f'empty_runtime_status:{sv}'}

        if sv == 'BACKEND':
            backend_summary = {
                'status': st_raw,
                'statusHead': st_head,
                'scur': scur,
                'stot': stot,
                'act': act,
                'bck': bck,
            }
            continue

        raw_addr = (row.get('addr') or '').strip()
        canon_addr = canonical_ipv4_endpoint(raw_addr)
        servers[sv] = {
            'slot': sv,
            'status': st_raw,
            'statusHead': st_head,
            'isUp': st_head == 'UP',
            'scur': scur,
            'stot': stot,
            'act': act,
            'bck': bck,
            'rawAddr': canon_addr,
            'anonAddr': anon_endpoint(canon_addr or raw_addr) if (canon_addr or raw_addr) else None,
        }

    if backend_summary is None:
        return {'ok': False, 'error': f'missing_backend_summary_row:{backend}'}
    if not servers:
        return {'ok': False, 'error': f'no_runtime_servers:{backend}'}

    return {'ok': True, 'backendSummary': backend_summary, 'servers': servers}


def _extract_fence_fingerprint(raw_stage: dict[str, Any]) -> tuple[bool, str, dict[str, Any]]:
    if not isinstance(raw_stage, dict):
        return False, 'non_dict_fence_stage', {}

    st_doc = raw_stage.get('statusDoc')
    wd_doc = raw_stage.get('watchdogDoc')
    cfg_txt = raw_stage.get('cfgText')
    stat_csv = raw_stage.get('showStatCsv')

    if not isinstance(st_doc, dict):
        return False, 'missing_or_invalid_status_json', {}
    if st_doc.get('ok') is not True or st_doc.get('sourceOK') is not True:
        return False, 'status_json_not_ok', {}
    st_gen = _positive_int_generation(st_doc.get('sourceGeneratedAt'))
    if st_gen is None:
        return False, 'status_json_missing_or_invalid_sourceGeneratedAt', {}

    selected_raw = st_doc.get('selected')
    if not isinstance(selected_raw, list) or len(selected_raw) == 0:
        return False, 'status_json_missing_or_empty_selected', {}
    selected_eps: list[str] = []
    for item in selected_raw:
        if not isinstance(item, dict):
            return False, 'status_json_invalid_selected_entry', {}
        cep = canonical_ipv4_endpoint(item.get('endpoint'))
        if cep is None:
            return False, 'status_json_invalid_selected_endpoint', {}
        selected_eps.append(cep)
    if len(set(selected_eps)) != len(selected_eps):
        return False, 'status_json_duplicate_selected_endpoints', {}

    if not isinstance(wd_doc, dict):
        return False, 'missing_or_invalid_watchdog_json', {}
    if wd_doc.get('ok') is not True:
        return False, 'watchdog_json_not_ok', {}
    wd_gen = _positive_int_generation(wd_doc.get('sourceGeneratedAt'))
    if wd_gen is None:
        return False, 'watchdog_json_missing_or_invalid_sourceGeneratedAt', {}

    wd_nodes_raw = wd_doc.get('nodes')
    if not isinstance(wd_nodes_raw, list) or len(wd_nodes_raw) == 0:
        return False, 'watchdog_json_missing_or_empty_nodes', {}
    wd_primary_map: dict[str, str] = {}
    for item in wd_nodes_raw:
        if not isinstance(item, dict) or not isinstance(item.get('name'), str) or not item['name'].strip():
            return False, 'watchdog_json_invalid_node_entry', {}
        cep = canonical_ipv4_endpoint(item.get('endpoint'))
        if cep is None:
            return False, 'watchdog_json_invalid_node_endpoint', {}
        wd_primary_map[item['name'].strip()] = cep

    has_top_bk = ('activeBackup' in wd_doc)
    bk_dec = wd_doc.get('backupDecision')
    has_dec_bk = (isinstance(bk_dec, dict) and 'active' in bk_dec)
    if not has_top_bk and not has_dec_bk:
        return False, 'watchdog_json_missing_backup_state_fields', {}

    wd_top_bk = wd_doc.get('activeBackup') if has_top_bk else None
    wd_dec_bk = bk_dec.get('active') if has_dec_bk else None
    for cand_bk in (wd_top_bk, wd_dec_bk):
        if cand_bk is not None and (not isinstance(cand_bk, str) or not cand_bk.strip()):
            return False, 'watchdog_json_invalid_activeBackup_value', {}
    if has_top_bk and has_dec_bk and wd_top_bk != wd_dec_bk:
        return False, 'watchdog_json_inconsistent_activeBackup_vs_backupDecision', {}
    wd_active_bk = wd_top_bk if has_top_bk else wd_dec_bk
    if isinstance(wd_active_bk, str):
        wd_active_bk = wd_active_bk.strip()

    cfg_parsed = parse_haproxy_backend_config(cfg_txt if isinstance(cfg_txt, str) else '')
    if not cfg_parsed.get('ok'):
        return False, f"haproxy_cfg_error:{cfg_parsed.get('error')}", {}

    stat_parsed = parse_haproxy_show_stat_csv(stat_csv if isinstance(stat_csv, str) else '')
    if not stat_parsed.get('ok'):
        return False, f"show_stat_error:{stat_parsed.get('error')}", {}

    cfg_ipv4 = cfg_parsed['ipv4Servers']
    cfg_dns = cfg_parsed['dnsFallbackBackups']
    rt_servers = stat_parsed['servers']

    if (set(cfg_ipv4.keys()) | set(cfg_dns.keys())) != set(rt_servers.keys()):
        return False, 'cfg_vs_runtime_slot_set_mismatch', {}

    role_status_signature: dict[str, tuple[Any, ...]] = {}
    for slot, cinfo in cfg_ipv4.items():
        rinfo = rt_servers[slot]
        if rinfo['rawAddr'] is None:
            return False, f'missing_runtime_ipv4_addr:{slot}', {}
        if rinfo['rawAddr'] != cinfo['endpoint']:
            return False, f'cfg_vs_runtime_addr_mismatch:{slot}', {}
        if cinfo['role'] == 'primary' and not (rinfo['act'] == 1 and rinfo['bck'] == 0):
            return False, f'runtime_primary_role_flag_mismatch:{slot}', {}
        if cinfo['role'] == 'backup' and not (rinfo['act'] == 0 and rinfo['bck'] == 1):
            return False, f'runtime_backup_role_flag_mismatch:{slot}', {}
        role_status_signature[slot] = (
            cinfo['role'],
            cinfo['anonEndpoint'],
            rinfo['statusHead'],
            rinfo['act'],
            rinfo['bck'],
            bool(cinfo['role'] == 'backup' and rinfo['scur'] > 0),
        )

    for slot, dinfo in cfg_dns.items():
        rinfo = rt_servers[slot]
        if not (rinfo['act'] == 0 and rinfo['bck'] == 1):
            return False, f'runtime_dns_backup_role_flag_mismatch:{slot}', {}
        role_status_signature[slot] = (
            'dns_fallback_backup',
            dinfo['anonTarget'],
            rinfo['statusHead'],
            rinfo['act'],
            rinfo['bck'],
            bool(rinfo['scur'] > 0),
        )

    return True, 'ok', {
        'statusGen': st_gen,
        'statusAnonGen': anon_generation(st_gen),
        'selectedOrderedEps': selected_eps,
        'selectedEpSet': frozenset(selected_eps),
        'watchdogGen': wd_gen,
        'watchdogAnonGen': anon_generation(wd_gen),
        'watchdogPrimaryMap': wd_primary_map,
        'watchdogActiveBackup': wd_active_bk,
        'watchdogUpPrimariesAfter': list(wd_doc.get('upPrimariesAfter') or []),
        'cfgSha256': cfg_parsed['cfgSha256'],
        'balance': cfg_parsed['balance'],
        'configOrderSlots': cfg_parsed['configOrderSlots'],
        'cfgIpv4Servers': cfg_ipv4,
        'cfgDnsBackups': cfg_dns,
        'runtimeServers': rt_servers,
        'runtimeBackendSummary': stat_parsed['backendSummary'],
        'roleStatusSignature': role_status_signature,
    }


# ============================================================================
# 2. Independently Verifiable Fixed-Node Evidence Chain (Proc + Config + Sockets)
# ============================================================================

def _parse_proc_net_tcp_hex_addr(hex_addr_port: str) -> str | None:
    if ':' not in hex_addr_port:
        return None
    h_ip, h_port = hex_addr_port.split(':', 1)
    if len(h_ip) != 8 or len(h_port) != 4:
        return None
    try:
        ip_int = int(h_ip, 16)
        ip_bytes = struct.pack('<I', ip_int)
        ip_str = socket.inet_ntoa(ip_bytes)
        port_int = int(h_port, 16)
    except (ValueError, struct.error, OSError):
        return None
    return f'{ip_str}:{port_int}'


def _inspect_pid_sockets_from_proc(pid: int, proc_root: Path = Path('/proc')) -> tuple[bool, str, list[dict[str, Any]]]:
    """Read `/proc/<pid>/fd` socket inodes and join with `/proc/net/tcp` to obtain exact kernel TCP sockets owned by `pid`."""
    fd_dir = proc_root / str(int(pid)) / 'fd'
    net_tcp = proc_root / str(int(pid)) / 'net' / 'tcp'
    if not net_tcp.is_file():
        net_tcp = proc_root / 'net' / 'tcp'
    if not fd_dir.is_dir() or not net_tcp.is_file():
        return False, 'proc_fd_or_net_tcp_unreadable', []

    owned_inodes: set[str] = set()
    try:
        for entry in os.listdir(fd_dir):
            try:
                target = os.readlink(str(fd_dir / entry))
            except OSError:
                continue
            if target.startswith('socket:[') and target.endswith(']'):
                owned_inodes.add(target[8:-1])
    except OSError:
        return False, 'proc_fd_list_permission_or_io_error', []

    sockets: list[dict[str, Any]] = []
    try:
        lines = net_tcp.read_text(encoding='utf-8', errors='replace').splitlines()[1:]
    except OSError:
        return False, 'proc_net_tcp_read_failed', []

    for ln in lines:
        cols = ln.split()
        if len(cols) < 10:
            continue
        inode = cols[9]
        if inode not in owned_inodes:
            continue
        loc = _parse_proc_net_tcp_hex_addr(cols[1])
        rem = _parse_proc_net_tcp_hex_addr(cols[2])
        try:
            st_code = int(cols[3], 16)
        except ValueError:
            continue
        if loc is None or rem is None:
            continue
        sockets.append({
            'inode': inode,
            'localAddr': loc,
            'remoteAddr': rem,
            'stateCode': st_code,
            'isListen': (st_code == 0x0A),
            'isEstablished': (st_code == 0x01),
        })
    return True, 'ok', sockets


def get_process_identity_info(pid: int, proc_root: Path = Path('/proc')) -> dict[str, Any]:
    """Extract PID-reuse-resistant identity `(boot_id_or_btime, pid, start_ticks)`, process start wall time,
    executable binary classification (`xray_core_binary` ELF vs `synthetic_fixture_python`), cmdline argv,
    and open regular file `(st_dev, st_ino)` set from `/proc/<pid>`."""
    try:
        pid_i = int(pid)
    except (TypeError, ValueError):
        return {'ok': False, 'reason': 'invalid_pid'}
    if isinstance(pid, bool) or pid_i <= 0:
        return {'ok': False, 'reason': 'invalid_pid'}

    proc_dir = proc_root / str(pid_i)
    stat_file = proc_dir / 'stat'
    cmdline_file = proc_dir / 'cmdline'
    exe_link = proc_dir / 'exe'
    fd_dir = proc_dir / 'fd'
    sys_stat = proc_root / 'stat'
    if not proc_dir.is_dir() or not stat_file.is_file() or not cmdline_file.is_file() or not sys_stat.is_file():
        return {'ok': False, 'reason': f'process_not_running_pid_{pid_i}'}

    try:
        raw_p = stat_file.read_text(encoding='utf-8', errors='replace').strip()
        rparen = raw_p.rfind(')')
        if rparen < 0:
            return {'ok': False, 'reason': 'malformed_proc_stat'}
        after = raw_p[rparen + 2:].split()
        state_ch = after[0]
        if state_ch in ('Z', 'X'):
            return {'ok': False, 'reason': f'process_zombie_or_dead_pid_{pid_i}'}
        start_ticks = int(after[19])
        btime = None
        for ln in sys_stat.read_text(encoding='utf-8', errors='replace').splitlines():
            if ln.startswith('btime '):
                btime = int(ln.split()[1])
                break
        if btime is None:
            return {'ok': False, 'reason': 'missing_proc_stat_btime'}
        clk_tck = float(os.sysconf('SC_CLK_TCK'))
        proc_start_wall_ts = float(btime) + (float(start_ticks) / clk_tck)
    except Exception:
        return {'ok': False, 'reason': f'proc_stat_read_failed_pid_{pid_i}'}

    boot_id_file = proc_root / 'sys' / 'kernel' / 'random' / 'boot_id'
    boot_tok = f'btime-{btime}'
    if boot_id_file.is_file():
        try:
            bid = boot_id_file.read_text(encoding='utf-8', errors='replace').strip()
            if bid:
                boot_tok = bid
        except OSError:
            pass

    try:
        argv = [tok for tok in cmdline_file.read_bytes().decode('utf-8', 'replace').split('\x00') if tok]
    except OSError:
        return {'ok': False, 'reason': 'proc_cmdline_read_failed'}

    exe_target = ''
    exe_deleted = False
    is_elf = False
    if exe_link.exists() or os.path.islink(str(exe_link)):
        try:
            exe_target = os.readlink(str(exe_link))
            if exe_target.endswith(' (deleted)'):
                exe_deleted = True
            with open(str(exe_link), 'rb') as ef:
                is_elf = (ef.read(4) == b'\x7fELF')
        except OSError:
            pass

    exe_base = Path(exe_target.replace(' (deleted)', '')).name.lower() if exe_target else (Path(argv[0]).name.lower() if argv else '')
    argv_joined_low = ' '.join(argv).lower()
    if 'loopback_single_vnext_proxy' in argv_joined_low or exe_base.startswith('python'):
        binary_kind = 'synthetic_fixture_python'
    elif is_elf and exe_base.startswith('xray') and 'run' in argv:
        binary_kind = 'xray_core_binary'
    else:
        binary_kind = f'unrecognized_binary:{exe_base or "empty"}'

    open_reg_inodes: set[tuple[int, int]] = set()
    deleted_fds: list[str] = []
    if fd_dir.is_dir():
        try:
            for entry in os.listdir(fd_dir):
                fd_p = fd_dir / entry
                try:
                    lnk = os.readlink(str(fd_p))
                    if lnk.endswith(' (deleted)') and not lnk.startswith(('socket:', 'pipe:', 'anon_inode:')):
                        deleted_fds.append(lnk)
                    fst = os.stat(str(fd_p))
                    if (fst.st_mode & 0o170000) == 0o100000:
                        open_reg_inodes.add((fst.st_dev, fst.st_ino))
                except OSError:
                    continue
        except OSError:
            pass

    return {
        'ok': True,
        'pid': pid_i,
        'bootToken': boot_tok,
        'startTicks': start_ticks,
        'processIdentityToken': f'{boot_tok}:{pid_i}:{start_ticks}',
        'procStartWallTs': proc_start_wall_ts,
        'argv': argv,
        'exeBase': exe_base,
        'exeDeleted': exe_deleted,
        'isElfBinary': is_elf,
        'processBinaryKind': binary_kind,
        'openRegularFileInodes': open_reg_inodes,
        'deletedRegularFds': deleted_fds,
    }


def _get_process_start_wall_ts(pid: int, proc_root: Path = Path('/proc')) -> tuple[bool, float]:
    info = get_process_identity_info(pid, proc_root=proc_root)
    if not info.get('ok'):
        return False, 0.0
    return True, float(info['procStartWallTs'])


def canonical_local_http_proxy_url(raw_url: Any) -> tuple[bool, str, str, int]:
    """Canonicalize and validate a strict local HTTP proxy URL (`http://127.0.0.1:<port>`)."""
    if not isinstance(raw_url, str) or not raw_url.strip():
        return False, '', '', 0
    s = raw_url.strip()
    try:
        u = urlparse(s)
        port = u.port
    except ValueError:
        return False, '', '', 0
    if (
        u.scheme != 'http'
        or u.hostname != '127.0.0.1'
        or port is None
        or not (1 <= int(port) <= 65535)
        or u.username
        or u.password
        or (u.path not in ('', '/'))
        or u.params
        or u.query
        or u.fragment
    ):
        return False, '', '', 0
    p_int = int(port)
    return True, f'http://127.0.0.1:{p_int}', f'127.0.0.1:{p_int}', p_int


def parse_worker_conn_id(conn_id: Any) -> dict[str, Any] | None:
    """Parse Go/Python worker connection identifier `pid<pid>-dial#<seq>:<localAddr>-><remoteAddr>`."""
    if not isinstance(conn_id, str) or not conn_id.strip():
        return None
    m = WORKER_CONN_ID_RE.match(conn_id.strip())
    if not m:
        return None
    return {
        'workerPid': int(m.group('pid')),
        'dialSeq': int(m.group('seq')),
        'localAddr': m.group('local'),
        'remoteAddr': m.group('remote'),
    }


def _parse_xray_local_timestamp(ts_str: str) -> float | None:
    """Parse Xray native log timestamp `YYYY/MM/DD HH:MM:SS[.ffffff]` in local OS timezone to epoch seconds."""
    s = (ts_str or '').strip()
    for fmt in ('%Y/%m/%d %H:%M:%S.%f', '%Y/%m/%d %H:%M:%S'):
        try:
            return datetime.strptime(s, fmt).timestamp()
        except ValueError:
            continue
    return None


def _read_incremental_log_slice(
    log_path: Path,
    *,
    expected_inode: tuple[int, int],
    start_offset: int,
    open_fd_inodes: set[tuple[int, int]] | None = None,
    log_label: str,
) -> tuple[bool, str, bytes, int, tuple[int, int]]:
    """Read incremental bytes `[start_offset : current_size]` while failing closed on missing file,
    inode change (log rotation), open-fd inode mismatch (unlinked rotated file), or size regression (truncation)."""
    if not log_path.is_file():
        return False, f'missing_xray_{log_label}_file', b'', start_offset, (0, 0)
    try:
        st_pre = log_path.stat()
    except OSError:
        return False, f'xray_{log_label}_stat_failed', b'', start_offset, (0, 0)

    cur_ino = (st_pre.st_dev, st_pre.st_ino)
    if expected_inode != (0, 0) and cur_ino != tuple(expected_inode):
        return False, f'xray_{log_label}_rotated_inode_changed', b'', start_offset, cur_ino
    if open_fd_inodes is not None and (log_label == 'error_log' or st_pre.st_size > 0):
        if cur_ino not in open_fd_inodes:
            return False, f'xray_{log_label}_not_held_open_by_xray_pid_rotated_or_unlinked', b'', start_offset, cur_ino
    if st_pre.st_size < int(start_offset):
        return False, f'xray_{log_label}_truncated_below_cursor:size_{st_pre.st_size}_lt_{start_offset}', b'', start_offset, cur_ino

    try:
        with log_path.open('rb') as f:
            f.seek(int(start_offset))
            delta = f.read()
            end_offset = f.tell()
        st_post = log_path.stat()
    except OSError:
        return False, f'xray_{log_label}_read_failed', b'', start_offset, cur_ino

    if (st_post.st_dev, st_post.st_ino) != cur_ino:
        return False, f'xray_{log_label}_rotated_during_read', b'', start_offset, (st_post.st_dev, st_post.st_ino)
    if st_post.st_size < end_offset:
        return False, f'xray_{log_label}_truncated_during_read', b'', start_offset, cur_ino
    return True, 'ok', delta, end_offset, cur_ino


def parse_xray_native_logs_incremental(
    *,
    access_delta_bytes: bytes,
    error_delta_bytes: bytes,
    expected_inbound_tag: str = '',
    expected_outbound_tag: str = '',
) -> dict[str, Any]:
    """Parse incremental native `xray-core` (`v26.3.27`) `access.log` and `error.log` (`loglevel: info|debug`) bytes.

    Native Xray evidence grammar:
      - `access.log`:
        `YYYY/MM/DD HH:MM:SS.ffffff from 127.0.0.1:<cport> accepted //<host>:<port> [<inTag> >> <outTag>]`
      - `error.log` (`loglevel: info` or `debug`, grouped by session `[<sid>]`):
        `YYYY/MM/DD HH:MM:SS.ffffff [Info] [<sid>] proxy/http: request to Method [CONNECT] Host [<host>:<port>] ...`
        `YYYY/MM/DD HH:MM:SS.ffffff [Info] [<sid>] transport/internet/<net>: creating connection|dialing TCP to tcp:<vnext_ip>:<vnext_port>`
        `YYYY/MM/DD HH:MM:SS.ffffff [Info] [<sid>] proxy/vless/outbound: tunneling request to tcp:<dest> via <vnext_ip>:<vnext_port>`
    """
    access_text = access_delta_bytes.decode('utf-8', 'replace')
    error_text = error_delta_bytes.decode('utf-8', 'replace')

    accepted_entries: list[dict[str, Any]] = []
    rejected_entries: list[dict[str, Any]] = []
    unparsed_access_lines: list[str] = []

    for raw_ln in access_text.splitlines():
        ln = raw_ln.strip()
        if not ln:
            continue
        if ln.startswith('{') and ln.endswith('}'):
            return {
                'ok': False,
                'reason': 'fixture_jsonl_detected_in_xray_access_log_not_valid_xray_native_format',
            }
        m = XRAY_ACCESS_LINE_RE.match(ln)
        if not m:
            unparsed_access_lines.append(ln[:120])
            continue
        ts_val = _parse_xray_local_timestamp(m.group('ts'))
        if ts_val is None:
            unparsed_access_lines.append(ln[:120])
            continue
        rt_raw = (m.group('route_tags') or '').strip()
        in_tag, out_tag = '', ''
        if '>>' in rt_raw:
            p_in, p_out = rt_raw.split('>>', 1)
            in_tag, out_tag = p_in.strip(), p_out.strip()
        elif '->' in rt_raw:
            p_in, p_out = rt_raw.split('->', 1)
            in_tag, out_tag = p_in.strip(), p_out.strip()

        rec = {
            'ts': ts_val,
            'clientAddr': m.group('client_addr'),
            'verdict': m.group('verdict'),
            'targetRaw': m.group('target'),
            'inboundTag': in_tag,
            'outboundTag': out_tag,
        }
        if m.group('verdict') == 'accepted':
            if expected_inbound_tag and in_tag != expected_inbound_tag:
                return {
                    'ok': False,
                    'reason': f'xray_access_inbound_tag_mismatch:expected_{expected_inbound_tag}_got_{in_tag}',
                }
            if expected_outbound_tag and out_tag != expected_outbound_tag:
                return {
                    'ok': False,
                    'reason': f'xray_access_outbound_tag_mismatch:expected_{expected_outbound_tag}_got_{out_tag}',
                }
            accepted_entries.append(rec)
        else:
            rejected_entries.append(rec)

    if unparsed_access_lines:
        return {
            'ok': False,
            'reason': 'unparseable_xray_access_log_line_detected',
        }

    sessions: dict[str, dict[str, Any]] = {}
    session_order: list[str] = []
    all_outbound_anon_eps: list[str] = []
    unparsed_error_lines: list[str] = []

    for raw_ln in error_text.splitlines():
        ln = raw_ln.strip()
        if not ln:
            continue
        if ln.startswith('{') and ln.endswith('}'):
            return {
                'ok': False,
                'reason': 'fixture_jsonl_detected_in_xray_error_log_not_valid_xray_native_format',
            }
        m = XRAY_ERROR_LINE_RE.match(ln)
        if not m:
            unparsed_error_lines.append(ln[:120])
            continue
        ts_val = _parse_xray_local_timestamp(m.group('ts'))
        if ts_val is None:
            unparsed_error_lines.append(ln[:120])
            continue
        sid = m.group('sid')
        msg = m.group('msg')

        m_any = XRAY_ANY_OUTBOUND_EP_MSG_RE.search(msg)
        if m_any:
            ep_c = canonical_ipv4_endpoint(m_any.group('ep'))
            if ep_c:
                all_outbound_anon_eps.append(anon_endpoint(ep_c))

        if not sid:
            continue
        if sid not in sessions:
            sessions[sid] = {
                'sessionId': sid,
                'firstTs': ts_val,
                'lastTs': ts_val,
                'connectHost': None,
                'connectTs': None,
                'transportDialAnonEps': [],
                'vlessViaAnonEps': [],
                'vlessViaTs': None,
            }
            session_order.append(sid)
        s_obj = sessions[sid]
        s_obj['lastTs'] = max(float(s_obj['lastTs']), ts_val)

        m_hc = XRAY_HTTP_CONNECT_MSG_RE.search(msg)
        if m_hc:
            s_obj['connectHost'] = m_hc.group('host').strip()
            s_obj['connectTs'] = ts_val

        m_td = XRAY_TRANSPORT_DIAL_MSG_RE.search(msg)
        if m_td:
            ep_d = canonical_ipv4_endpoint(m_td.group('dial_ep'))
            s_obj['transportDialAnonEps'].append(anon_endpoint(ep_d or m_td.group('dial_ep')))

        m_vv = XRAY_VLESS_VIA_MSG_RE.search(msg)
        if m_vv:
            ep_v = canonical_ipv4_endpoint(m_vv.group('via_ep'))
            s_obj['vlessViaAnonEps'].append(anon_endpoint(ep_v or m_vv.group('via_ep')))
            s_obj['vlessViaTs'] = ts_val

    if unparsed_error_lines:
        return {
            'ok': False,
            'reason': 'unparseable_xray_error_log_line_detected',
        }

    ordered_sessions = [sessions[sid] for sid in session_order]
    return {
        'ok': True,
        'acceptedEntries': accepted_entries,
        'rejectedEntries': rejected_entries,
        'sessions': ordered_sessions,
        'allOutboundAnonEndpoints': all_outbound_anon_eps,
    }


def verify_preflight_proxy_config_and_process(
    evidence_spec: dict[str, Any] | None,
    *,
    primary_slot_to_anon_ep: dict[str, str],
    backup_slot_to_anon_ep: dict[str, str],
    up_primaries: list[str],
    active_backup: str | None,
    active_backup_known: bool,
    current_generation: str | None,
    proc_root: Path = Path('/proc'),
    require_real_xray_evidence: bool = True,
) -> dict[str, Any]:
    """PREFLIGHT ONLY: Independently verify live proxy process identity `(boot_id, pid, start_ticks)`,
    real `xray-core` ELF binary (`require_real_xray_evidence=True`), disk config inode & byte-recomputed
    `SHA-256`, single `127.0.0.1:<port>` HTTP inbound, single literal IPv4 `vnext[0]`, `mux.enabled == false`,
    real Xray `log.access` + `log.error` (`loglevel: info|debug`) open file descriptors, kernel `LISTEN` socket
    ownership, zero rogue live outbound sockets, and generation/UP-primary/zero-backup alignment.

    STRICT SEPARATION: Preflight NEVER scans historical log lines as transfer proof and ALWAYS sets
    `postTransferConfirmed = False`!
    """
    def _fail(mode: str, reason: str, **extra: Any) -> dict[str, Any]:
        out = {
            'verified': False,
            'preflightVerified': False,
            'postTransferConfirmed': False,
            'verificationStage': 'preflight_rejected',
            'realXrayVerified': False,
            'evidenceSourceKind': 'none',
            'mode': mode,
            'reason': reason,
            'matchedSlot': None,
            'matchedAnonEndpoint': None,
        }
        out.update(extra)
        return out

    if evidence_spec is None:
        return _fail('unpinned_readonly_no_local_proxy', 'no_verifiable_fixed_target_proxy_configured')
    if not isinstance(evidence_spec, dict) or not evidence_spec:
        return _fail('invalid_spec', 'empty_or_non_dict_fixed_target_evidence_spec')

    if require_real_xray_evidence and evidence_spec.get('outboundAuditLogPath') is not None:
        return _fail(
            'rejected_fixture_audit_log_in_real_xray_mode',
            'fixture_dedicated_audit_log_not_accepted_as_real_xray_evidence',
        )

    expected_sha = evidence_spec.get('expectedConfigSha256') or evidence_spec.get('xrayConfigSha256')
    if not isinstance(expected_sha, str) or not HEX64_RE.match(expected_sha.strip()):
        return _fail('rejected_digest_format', 'invalid_expected_config_sha256_format_must_be_64_hex')
    expected_sha_up = expected_sha.strip().upper()

    pid_raw = evidence_spec.get('pid')
    cfg_path_raw = evidence_spec.get('loadedConfigPath')
    client_proxy_url = evidence_spec.get('clientProxyUrl')
    bound_gen = evidence_spec.get('boundGeneration')

    if isinstance(pid_raw, bool) or not isinstance(pid_raw, int) or pid_raw <= 0:
        return _fail('rejected_missing_process_proof', 'missing_or_invalid_proxy_process_pid')
    if not isinstance(cfg_path_raw, (str, Path)) or not str(cfg_path_raw).strip():
        return _fail('rejected_missing_loaded_config', 'missing_loadedConfigPath_for_byte_recomputation')
    url_ok, canon_proxy_url, canon_listen_ep, url_port = canonical_local_http_proxy_url(client_proxy_url)
    if not url_ok:
        return _fail('rejected_missing_client_proxy_url', 'missing_or_invalid_local_http_clientProxyUrl_binding')
    if not isinstance(bound_gen, str) or not bound_gen.strip().startswith('G-'):
        return _fail('rejected_missing_bound_generation', 'missing_or_invalid_boundGeneration')

    # 1. Live process identity `(boot_id, pid, start_ticks)` & real `xray` ELF binary verification
    pinfo = get_process_identity_info(pid_raw, proc_root=proc_root)
    if not pinfo.get('ok'):
        return _fail('rejected_dead_or_missing_process', str(pinfo.get('reason') or f'process_not_running_pid_{pid_raw}'))
    if pinfo.get('exeDeleted'):
        return _fail('rejected_deleted_executable', 'proxy_process_executable_unlinked_on_disk')

    exp_id_tok = evidence_spec.get('expectedProcessIdentityToken')
    if isinstance(exp_id_tok, str) and exp_id_tok.strip():
        if pinfo['processIdentityToken'] != exp_id_tok.strip():
            return _fail(
                'rejected_pid_reused_or_restarted',
                f"proxy_process_identity_changed_or_pid_reused:expected_{exp_id_tok}_got_{pinfo['processIdentityToken']}",
            )

    if require_real_xray_evidence and pinfo['processBinaryKind'] != 'xray_core_binary':
        return _fail(
            'rejected_non_xray_fixture_process',
            f"fixture_or_non_xray_process_rejected_real_xray_required:{pinfo['processBinaryKind']}",
        )

    argv = pinfo['argv']
    proc_start_ts = float(pinfo['procStartWallTs'])

    cmd_cfg_arg: str | None = None
    for idx, tok in enumerate(argv):
        if tok in ('-c', '-config', '--config') and idx + 1 < len(argv):
            cmd_cfg_arg = argv[idx + 1]
            break
        if tok.startswith(('--config=', '-config=', '-c=')):
            cmd_cfg_arg = tok.split('=', 1)[1]
            break
    if not cmd_cfg_arg or cmd_cfg_arg.startswith('stdin'):
        return _fail('rejected_unverifiable_cmdline_config', 'process_cmdline_lacks_verifiable_disk_config_argument')

    cfg_path = Path(cfg_path_raw).resolve(strict=False)
    cmd_cfg_resolved = Path(cmd_cfg_arg).resolve(strict=False)
    if not cfg_path.is_file() or not cmd_cfg_resolved.is_file():
        return _fail('rejected_missing_config_file', 'loaded_config_file_does_not_exist')

    # 2. Pre/Post stat sandwich & byte-for-byte SHA-256 recomputation
    try:
        st_pre = cfg_path.stat()
        st_cmd = cmd_cfg_resolved.stat()
        if (st_pre.st_dev, st_pre.st_ino) != (st_cmd.st_dev, st_cmd.st_ino):
            return _fail('rejected_config_inode_mismatch', 'loadedConfigPath_does_not_match_process_cmdline_config_inode')
        raw_cfg_bytes = cfg_path.read_bytes()
        st_post = cfg_path.stat()
    except OSError:
        return _fail('rejected_config_read_error', 'loaded_config_stat_or_read_failed')

    if (st_pre.st_dev, st_pre.st_ino, st_pre.st_size, st_pre.st_mtime_ns) != (
        st_post.st_dev, st_post.st_ino, st_post.st_size, st_post.st_mtime_ns
    ):
        return _fail('rejected_config_changed_during_read', 'loaded_config_mutated_during_hash_recomputation')

    if st_post.st_mtime > proc_start_ts + 1.5:
        return _fail('rejected_config_modified_after_proc_start', 'loaded_config_mtime_newer_than_process_start_time')

    recomputed_sha = hashlib.sha256(raw_cfg_bytes).hexdigest().upper()
    if recomputed_sha != expected_sha_up:
        return _fail(
            'rejected_config_sha256_mismatch',
            f'config_sha256_content_mismatch:expected_{expected_sha_up[:12]}_recomputed_{recomputed_sha[:12]}',
            recomputedConfigSha256=recomputed_sha,
        )

    # 3. Parse loaded JSON AST: unique loopback HTTP inbound, unique literal IPv4 vnext target, mux disabled, Xray native logs
    try:
        cfg_doc = json.loads(raw_cfg_bytes.decode('utf-8'))
    except Exception:
        return _fail('rejected_invalid_config_json', 'loaded_config_invalid_json')
    if not isinstance(cfg_doc, dict):
        return _fail('rejected_invalid_config_root', 'loaded_config_root_not_object')

    inbounds = cfg_doc.get('inbounds')
    if not isinstance(inbounds, list) or len(inbounds) != 1 or not isinstance(inbounds[0], dict):
        return _fail('rejected_inbounds_count', 'loaded_config_must_have_exactly_one_inbound')
    inb0 = inbounds[0]
    inb_listen = str(inb0.get('listen') or '').strip()
    inb_port = inb0.get('port')
    inb_tag = str(inb0.get('tag') or '').strip()
    if (
        inb0.get('protocol') != 'http'
        or inb_listen != '127.0.0.1'
        or isinstance(inb_port, bool)
        or not isinstance(inb_port, int)
        or not (1 <= inb_port <= 65535)
    ):
        return _fail('rejected_inbound_spec', 'loaded_config_inbound_must_be_http_on_127.0.0.1_valid_port')

    if url_port != inb_port:
        return _fail(
            'rejected_client_proxy_url_mismatch',
            f'clientProxyUrl_does_not_match_loaded_inbound_127.0.0.1:{inb_port}',
        )

    outbounds = cfg_doc.get('outbounds')
    if not isinstance(outbounds, list) or len(outbounds) != 1 or not isinstance(outbounds[0], dict):
        return _fail('rejected_outbounds_count', 'loaded_config_must_have_exactly_one_outbound')
    out0 = outbounds[0]
    out_tag = str(out0.get('tag') or '').strip()
    allowed_out_protos = ('vless',) if require_real_xray_evidence else ('vless', 'http_connect_pin')
    if out0.get('protocol') not in allowed_out_protos:
        return _fail('rejected_outbound_protocol', f"unsupported_outbound_protocol:{out0.get('protocol')}")

    routing_obj = cfg_doc.get('routing')
    if isinstance(routing_obj, dict):
        if routing_obj.get('balancers'):
            return _fail('rejected_balancer_configured', 'loaded_config_contains_routing_balancers')
        for r_rule in (routing_obj.get('rules') or []):
            if not isinstance(r_rule, dict):
                return _fail('rejected_invalid_routing_rule', 'loaded_config_contains_invalid_routing_rule')
            if r_rule.get('balancerTag'):
                return _fail('rejected_balancer_rule', 'loaded_config_routing_rule_uses_balancerTag')
            r_otag = str(r_rule.get('outboundTag') or '').strip()
            if r_otag and r_otag != out_tag:
                return _fail('rejected_alternate_routing_outbound', f'routing_rule_diverts_to_{r_otag}')

    mux_obj = out0.get('mux')
    if not isinstance(mux_obj, dict) or mux_obj.get('enabled') is not False:
        return _fail('rejected_mux_not_disabled', 'loaded_config_outbound_mux_must_be_explicitly_disabled')

    vnext = (out0.get('settings') or {}).get('vnext') if isinstance(out0.get('settings'), dict) else None
    if not isinstance(vnext, list) or len(vnext) != 1 or not isinstance(vnext[0], dict):
        return _fail('rejected_vnext_not_unique', 'loaded_config_outbound_must_have_unique_single_vnext_target')
    vn0 = vnext[0]
    vn_addr = vn0.get('address')
    vn_port = vn0.get('port')
    if not isinstance(vn_addr, str) or isinstance(vn_port, bool) or not isinstance(vn_port, int) or not (1 <= vn_port <= 65535):
        return _fail('rejected_vnext_target_fields', 'loaded_config_vnext_missing_literal_ipv4_or_port')
    try:
        ip_obj = ipaddress.ip_address(vn_addr.strip())
        if ip_obj.version != 4:
            raise ValueError('not ipv4')
    except ValueError:
        return _fail('rejected_vnext_non_literal_ipv4', 'loaded_config_vnext_address_must_be_literal_ipv4_no_dns')

    loaded_target_ep = f'{ip_obj}:{vn_port}'
    loaded_target_anon = anon_endpoint(loaded_target_ep)
    expected_listen_ep = canon_listen_ep

    # 4. Native Xray access & error log configuration + open FD inode verification
    acc_log_resolved: Path | None = None
    err_log_resolved: Path | None = None
    acc_ino: tuple[int, int] = (0, 0)
    err_ino: tuple[int, int] = (0, 0)
    log_obj = cfg_doc.get('log')
    if require_real_xray_evidence or (isinstance(log_obj, dict) and (log_obj.get('access') or log_obj.get('error'))):
        if not isinstance(log_obj, dict):
            return _fail('rejected_missing_xray_log_config', 'loaded_xray_config_missing_log_section')
        loglevel = str(log_obj.get('loglevel') or '').strip().lower()
        if loglevel not in ('info', 'debug'):
            return _fail(
                'rejected_insufficient_xray_loglevel',
                f'xray_config_loglevel_must_be_info_or_debug_got_{loglevel or "empty"}',
            )
        acc_raw = str(log_obj.get('access') or '').strip()
        err_raw = str(log_obj.get('error') or '').strip()
        bad_sinks = {'', 'none', '/dev/null', 'stdout', 'stderr'}
        if acc_raw.lower() in bad_sinks or err_raw.lower() in bad_sinks:
            return _fail(
                'rejected_missing_xray_log_files',
                'xray_config_must_specify_disk_access_and_error_log_files',
            )
        acc_log_resolved = Path(acc_raw).resolve(strict=False)
        err_log_resolved = Path(err_raw).resolve(strict=False)
        if not acc_log_resolved.is_file() or not err_log_resolved.is_file():
            return _fail('rejected_xray_log_file_missing_on_disk', 'configured_xray_access_or_error_log_missing_on_disk')
        try:
            acc_st = acc_log_resolved.stat()
            err_st = err_log_resolved.stat()
        except OSError:
            return _fail('rejected_xray_log_stat_failed', 'configured_xray_access_or_error_log_stat_failed')
        acc_ino = (acc_st.st_dev, acc_st.st_ino)
        err_ino = (err_st.st_dev, err_st.st_ino)

        spec_acc = evidence_spec.get('xrayAccessLogPath')
        if spec_acc is not None:
            try:
                sp_a_st = Path(spec_acc).resolve(strict=False).stat()
                if (sp_a_st.st_dev, sp_a_st.st_ino) != acc_ino:
                    return _fail('rejected_spec_access_log_mismatch', 'xrayAccessLogPath_inode_mismatch_with_loaded_config')
            except OSError:
                return _fail('rejected_spec_access_log_missing', 'xrayAccessLogPath_unreadable')

        spec_err = evidence_spec.get('xrayErrorLogPath')
        if spec_err is not None:
            try:
                sp_e_st = Path(spec_err).resolve(strict=False).stat()
                if (sp_e_st.st_dev, sp_e_st.st_ino) != err_ino:
                    return _fail('rejected_spec_error_log_mismatch', 'xrayErrorLogPath_inode_mismatch_with_loaded_config')
            except OSError:
                return _fail('rejected_spec_error_log_missing', 'xrayErrorLogPath_unreadable')

        exp_acc_ino_spec = evidence_spec.get('expectedAccessLogInode')
        if isinstance(exp_acc_ino_spec, (list, tuple)) and len(exp_acc_ino_spec) == 2:
            if acc_ino != (int(exp_acc_ino_spec[0]), int(exp_acc_ino_spec[1])):
                return _fail('rejected_xray_access_log_rotated_inode', 'xray_access_log_inode_changed_from_expected')

        exp_err_ino_spec = evidence_spec.get('expectedErrorLogInode')
        if isinstance(exp_err_ino_spec, (list, tuple)) and len(exp_err_ino_spec) == 2:
            if err_ino != (int(exp_err_ino_spec[0]), int(exp_err_ino_spec[1])):
                return _fail('rejected_xray_error_log_rotated_inode', 'xray_error_log_inode_changed_from_expected')

        if pinfo.get('deletedRegularFds'):
            return _fail('rejected_xray_unlinked_open_log_fd', 'xray_pid_holds_deleted_unlinked_log_file_descriptor')

        if pinfo['openRegularFileInodes']:
            # Real Xray 26.3.27 opens `error.log` at startup (`Xray started`), while `access.log` is created empty
            # at startup and held open once the first access entry is written (`acc_st.st_size > 0`).
            if err_ino not in pinfo['openRegularFileInodes']:
                return _fail('rejected_xray_error_log_rotated_or_unlinked', 'xray_pid_does_not_hold_current_error_log_inode')
            if acc_st.st_size > 0 and acc_ino not in pinfo['openRegularFileInodes']:
                return _fail('rejected_xray_access_log_rotated_or_unlinked', 'xray_pid_does_not_hold_current_access_log_inode')
            if acc_st.st_size == 0 and acc_st.st_mtime > proc_start_ts + 1.5:
                return _fail('rejected_xray_access_log_replaced_after_start', 'empty_xray_access_log_mtime_newer_than_proc_start')

    # 5. Kernel socket table verification (`/proc/<pid>/fd` + `/proc/net/tcp`): LISTEN ownership & outbound target check
    sock_ok, sock_rsn, pid_sockets = _inspect_pid_sockets_from_proc(pid_raw, proc_root=proc_root)
    if not sock_ok:
        return _fail('rejected_socket_inspection_failed', f'kernel_socket_verification_failed:{sock_rsn}')

    listen_matches = [s for s in pid_sockets if s['isListen'] and s['localAddr'] == expected_listen_ep]
    if not listen_matches:
        return _fail('rejected_listening_socket_missing', f'pid_{pid_raw}_does_not_own_LISTEN_socket_{expected_listen_ep}')

    outbound_live_sockets = [s for s in pid_sockets if not s['isListen'] and s['localAddr'] != expected_listen_ep]
    drifted_live = [s for s in outbound_live_sockets if s['remoteAddr'] != loaded_target_ep]
    if drifted_live:
        bad_anon = anon_endpoint(drifted_live[0]['remoteAddr'])
        return _fail(
            'rejected_live_outbound_target_drift',
            f'outbound_socket_target_drift_detected:expected_{loaded_target_anon}_observed_{bad_anon}',
        )

    # 6. Generation & in-service UP primary slot cross-check
    if not current_generation or bound_gen.strip() != current_generation.strip():
        return _fail(
            'rejected_generation_mismatch',
            f'bound_generation_mismatch:bound_{bound_gen}_current_{current_generation}',
            recomputedConfigSha256=recomputed_sha,
        )

    matching_primaries = [sl for sl, aep in primary_slot_to_anon_ep.items() if aep == loaded_target_anon]
    matching_backups = [sl for sl, aep in backup_slot_to_anon_ep.items() if aep == loaded_target_anon]
    if len(matching_primaries) != 1:
        rsn = (
            f'loaded_target_maps_to_backup_slot_not_primary:{matching_backups[0]}'
            if matching_backups
            else f'loaded_target_not_in_current_generation_primaries:{loaded_target_anon}'
        )
        return _fail('rejected_target_not_active_primary', rsn, recomputedConfigSha256=recomputed_sha)

    matched_slot = matching_primaries[0]
    if matched_slot not in up_primaries:
        return _fail(
            'rejected_pinned_primary_not_up',
            f'pinned_primary_slot_{matched_slot}_not_in_upPrimaries_{up_primaries}',
            recomputedConfigSha256=recomputed_sha,
            matchedSlot=matched_slot,
            matchedAnonEndpoint=loaded_target_anon,
        )

    if not active_backup_known or active_backup is not None:
        return _fail(
            'rejected_backup_takeover_active',
            f'backup_takeover_or_unknown_blocks_primary_pin:{active_backup}',
            recomputedConfigSha256=recomputed_sha,
            matchedSlot=matched_slot,
            matchedAnonEndpoint=loaded_target_anon,
        )

    is_real_xray = bool(pinfo['processBinaryKind'] == 'xray_core_binary' and acc_log_resolved and err_log_resolved)
    return {
        'verified': True,
        'preflightVerified': True,
        'postTransferConfirmed': False,
        'verificationStage': 'preflight_config_process_socket_only',
        'realXrayVerified': is_real_xray,
        'evidenceSourceKind': 'xray_core_native' if is_real_xray else 'synthetic_loopback_fixture_unverified',
        'mode': 'verified_preflight_single_target_xray_chain' if is_real_xray else 'verified_preflight_synthetic_fixture',
        'reason': 'preflight_fixed_target_config_process_socket_verified',
        'pid': pid_raw,
        'processIdentityToken': pinfo['processIdentityToken'],
        'procStartWallTs': round(proc_start_ts, 6),
        'processBinaryKind': pinfo['processBinaryKind'],
        'listenAddr': expected_listen_ep,
        'clientProxyUrl': canon_proxy_url,
        'loadedConfigPath': str(cfg_path),
        'configDeviceInode': [st_post.st_dev, st_post.st_ino],
        'recomputedConfigSha256': recomputed_sha,
        'inboundTag': inb_tag,
        'outboundTag': out_tag,
        'xrayAccessLogPath': str(acc_log_resolved) if acc_log_resolved else None,
        'xrayErrorLogPath': str(err_log_resolved) if err_log_resolved else None,
        'xrayAccessLogInode': list(acc_ino),
        'xrayErrorLogInode': list(err_ino),
        'muxDisabledVerified': True,
        'singleVnextVerified': True,
        'listenSocketOwnedByPidVerified': True,
        'activeOutboundSocketsToTarget': len(outbound_live_sockets),
        'boundGeneration': bound_gen.strip(),
        'matchedSlot': matched_slot,
        'matchedAnonEndpoint': loaded_target_anon,
    }


def build_unified_worker_binding(
    preflight_ev: dict[str, Any],
    *,
    target_url: str = '',
    expected_http_proto: str = 'HTTP/1.1',
) -> dict[str, Any]:
    """Generate unified worker & path binding parameters from a verified preflight evidence chain so
    coordinator CLI flags, proxy listener, PID/identity token, config SHA-256, generation, slot, and
    endpoint come from a single verified source of truth."""
    if not isinstance(preflight_ev, dict) or preflight_ev.get('preflightVerified') is not True:
        raise ValueError(f"cannot_build_unified_worker_binding_from_unverified_preflight:{(preflight_ev or {}).get('reason')}")
    return {
        'proxyUrl': preflight_ev['clientProxyUrl'],
        'proxyListenAddr': preflight_ev['listenAddr'],
        'proxyPid': int(preflight_ev['pid']),
        'processIdentityToken': preflight_ev['processIdentityToken'],
        'procStartWallTs': preflight_ev['procStartWallTs'],
        'processBinaryKind': preflight_ev['processBinaryKind'],
        'realXrayVerified': bool(preflight_ev['realXrayVerified']),
        'loadedConfigPath': preflight_ev['loadedConfigPath'],
        'configDeviceInode': list(preflight_ev['configDeviceInode']),
        'expectedConfigSha256': preflight_ev['recomputedConfigSha256'],
        'inboundTag': preflight_ev.get('inboundTag') or '',
        'outboundTag': preflight_ev.get('outboundTag') or '',
        'xrayAccessLogPath': preflight_ev.get('xrayAccessLogPath'),
        'xrayErrorLogPath': preflight_ev.get('xrayErrorLogPath'),
        'xrayAccessLogInode': list(preflight_ev.get('xrayAccessLogInode') or [0, 0]),
        'xrayErrorLogInode': list(preflight_ev.get('xrayErrorLogInode') or [0, 0]),
        'pinnedGeneration': preflight_ev['boundGeneration'],
        'pinnedPrimarySlot': preflight_ev['matchedSlot'],
        'pinnedAnonEndpoint': preflight_ev['matchedAnonEndpoint'],
        'expectedActiveBackup': None,
        'targetUrl': target_url,
        'expectedHttpProto': expected_http_proto,
        'workerCliArgs': {
            '--proxy-url': preflight_ev['clientProxyUrl'],
            '--endpoint': preflight_ev['matchedAnonEndpoint'],
            '--generation': preflight_ev['boundGeneration'],
            '--expect-proto': expected_http_proto,
        },
    }


def verify_worker_args_against_binding(
    *,
    worker_proxy_url: str,
    worker_pinned_endpoint: str,
    worker_pinned_primary_slot: str,
    worker_pinned_generation: str,
    worker_expected_active_backup: str | None,
    fixed_target_evidence_spec: dict[str, Any] | None,
    preflight_ev: dict[str, Any] | None = None,
    spawned_worker_argv: list[str] | None = None,
) -> tuple[bool, str]:
    """Cross-verify actual worker parameters (and actual spawned argv if present) against the pinned
    evidence spec and verified preflight chain. Rejects ANY mismatch BEFORE warmup with 0 requests."""
    if not isinstance(fixed_target_evidence_spec, dict) or not fixed_target_evidence_spec:
        return False, 'missing_fixed_target_evidence_spec_for_worker_binding'

    ok_w, canon_w_url, canon_w_addr, _ = canonical_local_http_proxy_url(worker_proxy_url)
    ok_s, canon_s_url, canon_s_addr, _ = canonical_local_http_proxy_url(fixed_target_evidence_spec.get('clientProxyUrl'))
    if not ok_w:
        return False, f'worker_proxy_url_invalid_local_http:{worker_proxy_url!r}'
    if not ok_s:
        return False, 'evidence_spec_clientProxyUrl_invalid_local_http'
    if canon_w_url != canon_s_url:
        return False, f'worker_proxy_url_mismatch_against_pinned_evidence_spec:worker_{canon_w_addr}_vs_spec_{canon_s_addr}'

    spec_gen = str(fixed_target_evidence_spec.get('boundGeneration') or '').strip()
    if not spec_gen or str(worker_pinned_generation or '').strip() != spec_gen:
        return False, f'worker_generation_mismatch_against_evidence_spec:{worker_pinned_generation}_vs_{spec_gen}'

    if worker_expected_active_backup is not None:
        return False, f'worker_expected_active_backup_must_be_None_for_fixed_primary:{worker_expected_active_backup}'

    if isinstance(preflight_ev, dict) and preflight_ev.get('preflightVerified') is True:
        if canon_w_url != preflight_ev.get('clientProxyUrl') or canon_w_addr != preflight_ev.get('listenAddr'):
            return False, f"worker_proxy_url_mismatch_against_loaded_xray_inbound:{canon_w_addr}_vs_{preflight_ev.get('listenAddr')}"
        if str(worker_pinned_primary_slot or '').strip() != str(preflight_ev.get('matchedSlot') or '').strip():
            return False, f"worker_slot_mismatch_against_loaded_xray_vnext:{worker_pinned_primary_slot}_vs_{preflight_ev.get('matchedSlot')}"
        if anon_endpoint(worker_pinned_endpoint) != str(preflight_ev.get('matchedAnonEndpoint') or '').strip():
            return False, (
                f"worker_endpoint_mismatch_against_loaded_xray_vnext:"
                f"{anon_endpoint(worker_pinned_endpoint)}_vs_{preflight_ev.get('matchedAnonEndpoint')}"
            )
        if str(worker_pinned_generation or '').strip() != str(preflight_ev.get('boundGeneration') or '').strip():
            return False, 'worker_generation_mismatch_against_verified_preflight'

    if spawned_worker_argv is not None:
        arg_map: dict[str, str] = {}
        for i, tok in enumerate(spawned_worker_argv):
            if tok in ('--proxy-url', '--endpoint', '--generation', '--url', '--arm') and i + 1 < len(spawned_worker_argv):
                arg_map[tok] = spawned_worker_argv[i + 1]
            elif '=' in tok and tok.startswith('--'):
                k, v = tok.split('=', 1)
                arg_map[k] = v
        ok_a, canon_a_url, _, _ = canonical_local_http_proxy_url(arg_map.get('--proxy-url', ''))
        if not ok_a or canon_a_url != canon_w_url:
            return False, 'spawned_worker_argv_proxy_url_mismatch'
        if anon_endpoint(arg_map.get('--endpoint', '')) != anon_endpoint(worker_pinned_endpoint):
            return False, 'spawned_worker_argv_endpoint_mismatch'
        if arg_map.get('--generation', '').strip() != str(worker_pinned_generation).strip():
            return False, 'spawned_worker_argv_generation_mismatch'

    return True, 'worker_args_match_unified_binding'


def capture_path_evidence_cursor(
    binding: dict[str, Any],
    *,
    proc_root: Path = Path('/proc'),
    coord_wall_ts: float | None = None,
    coord_mono_ts: float | None = None,
) -> dict[str, Any]:
    """Snapshot per-round/per-trial starting evidence cursor: process identity `(boot_id, pid, start_ticks)`,
    config `(dev, ino, sha256)`, Xray `access.log` and `error.log` `(dev, ino, byte_offset)`, open FD inodes,
    live kernel sockets, and OS + coordinator timestamps."""
    os_wall = time.time()
    os_mono = time.monotonic()
    pid = int(binding['proxyPid'])
    pinfo = get_process_identity_info(pid, proc_root=proc_root)
    if not pinfo.get('ok'):
        return {'ok': False, 'reason': f"cursor_process_dead:{pinfo.get('reason')}"}
    if pinfo['processIdentityToken'] != binding['processIdentityToken']:
        return {
            'ok': False,
            'reason': f"cursor_pid_reused_or_changed:expected_{binding['processIdentityToken']}_got_{pinfo['processIdentityToken']}",
        }

    cfg_p = Path(binding['loadedConfigPath'])
    try:
        cst = cfg_p.stat()
        cbytes = cfg_p.read_bytes()
        cst2 = cfg_p.stat()
    except OSError:
        return {'ok': False, 'reason': 'cursor_config_unreadable'}
    if [cst.st_dev, cst.st_ino] != list(binding['configDeviceInode']) or (cst.st_size, cst.st_mtime_ns) != (cst2.st_size, cst2.st_mtime_ns):
        return {'ok': False, 'reason': 'cursor_config_inode_or_mtime_changed'}
    if hashlib.sha256(cbytes).hexdigest().upper() != binding['expectedConfigSha256']:
        return {'ok': False, 'reason': 'cursor_config_sha256_drifted'}

    acc_path_s = binding.get('xrayAccessLogPath')
    err_path_s = binding.get('xrayErrorLogPath')
    if not acc_path_s or not err_path_s:
        return {'ok': False, 'reason': 'cursor_missing_xray_log_paths'}
    acc_p = Path(acc_path_s)
    err_p = Path(err_path_s)
    if not acc_p.is_file() or not err_p.is_file():
        return {'ok': False, 'reason': 'cursor_xray_log_file_missing'}
    try:
        ast = acc_p.stat()
        est = err_p.stat()
    except OSError:
        return {'ok': False, 'reason': 'cursor_xray_log_stat_failed'}

    acc_ino = (ast.st_dev, ast.st_ino)
    err_ino = (est.st_dev, est.st_ino)
    exp_acc_ino = tuple(binding.get('xrayAccessLogInode') or (0, 0))
    exp_err_ino = tuple(binding.get('xrayErrorLogInode') or (0, 0))
    if exp_acc_ino != (0, 0) and acc_ino != exp_acc_ino:
        return {'ok': False, 'reason': 'cursor_xray_access_log_rotated_inode_changed'}
    if exp_err_ino != (0, 0) and err_ino != exp_err_ino:
        return {'ok': False, 'reason': 'cursor_xray_error_log_rotated_inode_changed'}
    if pinfo.get('deletedRegularFds'):
        return {'ok': False, 'reason': 'cursor_xray_holds_deleted_log_fd'}
    if pinfo['openRegularFileInodes']:
        if err_ino not in pinfo['openRegularFileInodes']:
            return {'ok': False, 'reason': 'cursor_xray_error_log_unlinked_from_pid_fd'}
        if ast.st_size > 0 and acc_ino not in pinfo['openRegularFileInodes']:
            return {'ok': False, 'reason': 'cursor_xray_access_log_unlinked_from_pid_fd'}

    sock_ok, sock_rsn, socks = _inspect_pid_sockets_from_proc(pid, proc_root=proc_root)
    if not sock_ok:
        return {'ok': False, 'reason': f'cursor_socket_inspect_failed:{sock_rsn}'}

    return {
        'ok': True,
        'pid': pid,
        'processIdentityToken': pinfo['processIdentityToken'],
        'accessLogPath': str(acc_p),
        'accessLogInode': list(acc_ino),
        'accessOffset': int(ast.st_size),
        'errorLogPath': str(err_p),
        'errorLogInode': list(err_ino),
        'errorOffset': int(est.st_size),
        'preSocketInodes': sorted(s['inode'] for s in socks if not s['isListen']),
        'osWallTs': os_wall,
        'osMonoTs': os_mono,
        'coordWallTs': coord_wall_ts,
        'coordMonoTs': coord_mono_ts,
    }


def capture_live_proxy_socket_and_log_checkpoint(
    binding: dict[str, Any],
    start_cursor: dict[str, Any],
    *,
    proc_root: Path = Path('/proc'),
) -> dict[str, Any]:
    """Capture an in-flight / post-warmup live kernel `/proc/<pid>/fd` + `/proc/net/tcp` `ESTABLISHED`
    inbound & outbound socket snapshot AND incremental Xray `access.log` / `error.log` byte offsets
    while the worker is paused at `--gate-after-warmup=true` (holding its warmup connection open!)."""
    if not isinstance(start_cursor, dict) or not start_cursor.get('ok'):
        return {'ok': False, 'reason': f"invalid_start_cursor:{(start_cursor or {}).get('reason')}"}

    os_wall = time.time()
    os_mono = time.monotonic()
    pid = int(binding['proxyPid'])
    pinfo = get_process_identity_info(pid, proc_root=proc_root)
    if not pinfo.get('ok'):
        return {'ok': False, 'reason': f"checkpoint_process_dead:{pinfo.get('reason')}"}
    if pinfo['processIdentityToken'] != binding['processIdentityToken']:
        return {'ok': False, 'reason': 'checkpoint_pid_reused_or_changed'}

    open_fds = pinfo['openRegularFileInodes'] if pinfo['openRegularFileInodes'] else None
    ok_a, rsn_a, acc_delta, acc_end_off, _ = _read_incremental_log_slice(
        Path(start_cursor['accessLogPath']),
        expected_inode=tuple(start_cursor['accessLogInode']),
        start_offset=int(start_cursor['accessOffset']),
        open_fd_inodes=open_fds,
        log_label='access_log',
    )
    if not ok_a:
        return {'ok': False, 'reason': rsn_a}

    ok_e, rsn_e, err_delta, err_end_off, _ = _read_incremental_log_slice(
        Path(start_cursor['errorLogPath']),
        expected_inode=tuple(start_cursor['errorLogInode']),
        start_offset=int(start_cursor['errorOffset']),
        open_fd_inodes=open_fds,
        log_label='error_log',
    )
    if not ok_e:
        return {'ok': False, 'reason': rsn_e}

    sock_ok, sock_rsn, socks = _inspect_pid_sockets_from_proc(pid, proc_root=proc_root)
    if not sock_ok:
        return {'ok': False, 'reason': f'checkpoint_socket_inspect_failed:{sock_rsn}'}

    listen_ep = binding['proxyListenAddr']
    pinned_anon = binding['pinnedAnonEndpoint']
    inbound_est = [
        {'inode': s['inode'], 'localAddr': s['localAddr'], 'remoteAddr': s['remoteAddr']}
        for s in socks
        if not s['isListen'] and s['isEstablished'] and s['localAddr'] == listen_ep
    ]
    outbound_non_listen = [s for s in socks if not s['isListen'] and s['localAddr'] != listen_ep]
    drifted_out = [s for s in outbound_non_listen if anon_endpoint(s['remoteAddr']) != pinned_anon]
    if drifted_out:
        return {
            'ok': False,
            'isDrift': True,
            'reason': f"checkpoint_live_outbound_socket_drift:expected_{pinned_anon}_got_{anon_endpoint(drifted_out[0]['remoteAddr'])}",
        }
    outbound_est_pinned = [
        {'inode': s['inode'], 'localAddr': s['localAddr'], 'remoteAnonEndpoint': anon_endpoint(s['remoteAddr'])}
        for s in outbound_non_listen
        if s['isEstablished'] and anon_endpoint(s['remoteAddr']) == pinned_anon
    ]

    parsed = parse_xray_native_logs_incremental(
        access_delta_bytes=acc_delta,
        error_delta_bytes=err_delta,
        expected_inbound_tag=binding.get('inboundTag') or '',
        expected_outbound_tag=binding.get('outboundTag') or '',
    )
    if not parsed.get('ok'):
        return {'ok': False, 'reason': str(parsed.get('reason') or 'checkpoint_log_parse_failed')}

    drifted_log_eps = [ep for ep in parsed['allOutboundAnonEndpoints'] if ep != pinned_anon]
    if drifted_log_eps:
        return {
            'ok': False,
            'isDrift': True,
            'reason': f'checkpoint_xray_error_log_outbound_drift:expected_{pinned_anon}_got_{drifted_log_eps[0]}',
        }

    return {
        'ok': True,
        'osWallTs': os_wall,
        'osMonoTs': os_mono,
        'accessOffsetAfter': acc_end_off,
        'errorOffsetAfter': err_end_off,
        'accessDeltaBytes': len(acc_delta),
        'errorDeltaBytes': len(err_delta),
        'inboundEstablishedSockets': inbound_est,
        'outboundEstablishedPinnedSockets': outbound_est_pinned,
        'parsedLogs': parsed,
    }


def _correlate_single_new_connect_phase(
    *,
    phase_label: str,
    expected_client_local_addr: str,
    expected_proxy_listen_addr: str,
    actual_client_remote_addr: str,
    pinned_anon_endpoint: str,
    parsed_delta: dict[str, Any],
    win_os_start_ts: float,
    win_os_end_ts: float,
    time_tolerance_sec: float = 1.5,
) -> tuple[bool, bool, str, dict[str, Any]]:
    """Correlate a single new HTTP CONNECT tunnel across client 4-tuple, Xray `access.log` inbound accept,
    and Xray `error.log` `[<sid>]` outbound `via <vnext_ip>:<vnext_port>` within `[win_os_start_ts, win_os_end_ts]`.
    Returns `(ok, is_drift, reason, summary)`."""
    if actual_client_remote_addr != expected_proxy_listen_addr:
        return (
            False,
            True,
            f'{phase_label}_client_connected_to_wrong_proxy:{actual_client_remote_addr}_vs_{expected_proxy_listen_addr}',
            {},
        )
    if not parsed_delta.get('ok'):
        return False, False, f"{phase_label}_log_parse_failed:{parsed_delta.get('reason')}", {}

    bad_eps = [ep for ep in parsed_delta.get('allOutboundAnonEndpoints', []) if ep != pinned_anon_endpoint]
    if bad_eps:
        return (
            False,
            True,
            f'{phase_label}_outbound_target_drift_in_xray_error_log:expected_{pinned_anon_endpoint}_observed_{bad_eps[0]}',
            {},
        )

    accepted = parsed_delta.get('acceptedEntries') or []
    sessions = [
        s for s in (parsed_delta.get('sessions') or [])
        if s.get('connectHost') is not None or s.get('vlessViaAnonEps') or s.get('transportDialAnonEps')
    ]
    if len(accepted) == 0 or len(sessions) == 0:
        return (
            False,
            False,
            f'{phase_label}_empty_or_incomplete_xray_log_delta:accepted={len(accepted)},sessions={len(sessions)}',
            {},
        )

    matching_acc = [a for a in accepted if a['clientAddr'] == expected_client_local_addr]
    if len(matching_acc) != 1:
        return (
            False,
            False,
            f'{phase_label}_inbound_client_4tuple_not_matched_in_access_log:want_{expected_client_local_addr}_found_{len(matching_acc)}',
            {},
        )
    acc0 = matching_acc[0]
    lo_ts = float(win_os_start_ts) - float(time_tolerance_sec)
    hi_ts = float(win_os_end_ts) + float(time_tolerance_sec)
    if not (lo_ts <= float(acc0['ts']) <= hi_ts):
        return (
            False,
            False,
            f'{phase_label}_access_log_timestamp_outside_round_window',
            {},
        )

    # Match session `[<sid>]` whose CONNECT timestamp aligns with `acc0['ts']` and proves VLESS outbound `via` pinned target
    matched_sess = None
    for s in sessions:
        s_ts = float(s.get('connectTs') or s['firstTs'])
        v_ts = float(s.get('vlessViaTs') or s['lastTs'])
        if not (lo_ts <= s_ts <= hi_ts and lo_ts <= v_ts <= hi_ts):
            continue
        if abs(float(acc0['ts']) - s_ts) > 1.5:
            continue
        via_eps = s.get('vlessViaAnonEps') or []
        dial_eps = s.get('transportDialAnonEps') or []
        if not via_eps:
            continue
        if any(ep != pinned_anon_endpoint for ep in via_eps + dial_eps):
            return (
                False,
                True,
                f'{phase_label}_session_outbound_target_drift:expected_{pinned_anon_endpoint}',
                {},
            )
        matched_sess = s
        break

    if matched_sess is None:
        return (
            False,
            False,
            f'{phase_label}_missing_correlated_xray_outbound_vless_session_for_{expected_client_local_addr}',
            {},
        )

    return True, False, 'ok', {
        'phase': phase_label,
        'clientLocalAddr': expected_client_local_addr,
        'proxyListenAddr': expected_proxy_listen_addr,
        'inboundTag': acc0['inboundTag'],
        'outboundTag': acc0['outboundTag'],
        'xraySessionId': matched_sess['sessionId'],
        'outboundAnonEndpoint': pinned_anon_endpoint,
        'transportDialCount': len(matched_sess.get('transportDialAnonEps') or []),
        'vlessViaCount': len(matched_sess.get('vlessViaAnonEps') or []),
        'accessTs': round(float(acc0['ts']), 6),
        'vlessViaTs': round(float(matched_sess.get('vlessViaTs') or matched_sess['lastTs']), 6),
    }


def verify_post_transfer_path_confirmation(
    *,
    binding: dict[str, Any],
    start_cursor: dict[str, Any],
    trial_record: dict[str, Any],
    end_cursor: dict[str, Any] | None = None,
    post_warmup_checkpoints: list[dict[str, Any]] | None = None,
    trial_end_os_wall_ts: float | None = None,
    proc_root: Path = Path('/proc'),
) -> dict[str, Any]:
    """POST-TRANSFER PATH CONFIRMATION: Correlate client TCP connections <-> proxy inbound <-> proxy actual
    outbound using per-round start byte cursors, connection 4-tuples/IDs, live post-warmup kernel socket
    evidence, and `[t_start, t_end]` OS time windows.

    - Rejects stale/old logs, empty incremental deltas, PID reuse, missing evidence, config mutation, and
      log rotation/truncation.
    - Arm A: proves 2 distinct correlated fresh connections (`warmup` connection #1 + `formal` connection #2,
      each with its own new Xray inbound `access.log` + `[<sid>]` `via <pinned_ep>` session).
    - Arm B: proves `formal` REUSED the exact verified `warmup` connection (`formal.localAddr == warmup.localAddr`,
      `formal.connId == warmup.connId`, `reused=True`, `connectCount=0`, verified live `ESTABLISHED` inbound &
      outbound kernel sockets at `post_warmup` + non-empty warmup log delta + zero re-dial/drift during formal),
      WITHOUT requiring re-dialing on every formal request!
    """
    def _reject(reason: str, *, is_drift: bool = False, **extra: Any) -> dict[str, Any]:
        out = {
            'confirmed': False,
            'isDrift': is_drift,
            'verificationStage': 'post_transfer_rejected',
            'realXrayVerified': False,
            'reason': reason,
        }
        out.update(extra)
        return out

    if not isinstance(binding, dict) or not binding.get('realXrayVerified'):
        return _reject('missing_or_non_real_xray_unified_binding')
    if not isinstance(start_cursor, dict) or not start_cursor.get('ok'):
        return _reject(f"invalid_trial_start_cursor:{(start_cursor or {}).get('reason')}")
    if not isinstance(trial_record, dict):
        return _reject('invalid_trial_record')

    end_os_wall = float(trial_end_os_wall_ts) if trial_end_os_wall_ts is not None else time.time()
    start_os_wall = float(start_cursor['osWallTs'])
    if end_os_wall < start_os_wall - 0.5:
        return _reject('invalid_post_transfer_time_window_inversion')

    pid = int(binding['proxyPid'])
    pinfo = get_process_identity_info(pid, proc_root=proc_root)
    if not pinfo.get('ok'):
        return _reject(f"post_transfer_proxy_process_dead:{pinfo.get('reason')}", is_drift=True)
    if pinfo['processIdentityToken'] != binding['processIdentityToken'] or pinfo['processIdentityToken'] != start_cursor['processIdentityToken']:
        return _reject('post_transfer_proxy_pid_reused_or_restarted', is_drift=True)
    if pinfo['processBinaryKind'] != 'xray_core_binary':
        return _reject('post_transfer_non_xray_binary_rejected')

    # Re-verify config inode & SHA-256 did not drift mid-trial
    cfg_p = Path(binding['loadedConfigPath'])
    try:
        cst = cfg_p.stat()
        cbytes = cfg_p.read_bytes()
    except OSError:
        return _reject('post_transfer_config_unreadable', is_drift=True)
    if [cst.st_dev, cst.st_ino] != list(binding['configDeviceInode']):
        return _reject('post_transfer_config_inode_changed', is_drift=True)
    if hashlib.sha256(cbytes).hexdigest().upper() != binding['expectedConfigSha256']:
        return _reject('post_transfer_config_sha256_drifted', is_drift=True)

    # Re-verify live kernel sockets have zero drifted outbound peers
    sock_ok, sock_rsn, end_socks = _inspect_pid_sockets_from_proc(pid, proc_root=proc_root)
    if not sock_ok:
        return _reject(f'post_transfer_socket_inspect_failed:{sock_rsn}')
    listen_ep = binding['proxyListenAddr']
    pinned_anon = binding['pinnedAnonEndpoint']
    if not any(s['isListen'] and s['localAddr'] == listen_ep for s in end_socks):
        return _reject('post_transfer_listen_socket_lost', is_drift=True)
    drifted_end = [
        s for s in end_socks
        if not s['isListen'] and s['localAddr'] != listen_ep and anon_endpoint(s['remoteAddr']) != pinned_anon
    ]
    if drifted_end:
        return _reject(
            f"post_transfer_live_outbound_socket_drift:expected_{pinned_anon}_got_{anon_endpoint(drifted_end[0]['remoteAddr'])}",
            is_drift=True,
        )

    open_fds = pinfo['openRegularFileInodes'] if pinfo['openRegularFileInodes'] else None
    ok_a_tot, rsn_a_tot, acc_tot_bytes, acc_end_off, _ = _read_incremental_log_slice(
        Path(start_cursor['accessLogPath']),
        expected_inode=tuple(start_cursor['accessLogInode']),
        start_offset=int(start_cursor['accessOffset']),
        open_fd_inodes=open_fds,
        log_label='access_log',
    )
    if not ok_a_tot:
        return _reject(f'post_transfer_{rsn_a_tot}')

    ok_e_tot, rsn_e_tot, err_tot_bytes, err_end_off, _ = _read_incremental_log_slice(
        Path(start_cursor['errorLogPath']),
        expected_inode=tuple(start_cursor['errorLogInode']),
        start_offset=int(start_cursor['errorOffset']),
        open_fd_inodes=open_fds,
        log_label='error_log',
    )
    if not ok_e_tot:
        return _reject(f'post_transfer_{rsn_e_tot}')

    if isinstance(end_cursor, dict):
        if not end_cursor.get('ok'):
            return _reject(f"invalid_trial_end_cursor:{end_cursor.get('reason')}")
        bound_acc_end = int(end_cursor['accessOffset'])
        bound_err_end = int(end_cursor['errorOffset'])
        s_acc = int(start_cursor['accessOffset'])
        s_err = int(start_cursor['errorOffset'])
        if bound_acc_end < s_acc or bound_err_end < s_err:
            return _reject('post_transfer_trial_end_cursor_below_start_cursor')
        if acc_end_off < bound_acc_end or err_end_off < bound_err_end:
            return _reject('post_transfer_xray_log_truncated_below_trial_end_cursor')
        acc_tot_bytes = acc_tot_bytes[:bound_acc_end - s_acc]
        err_tot_bytes = err_tot_bytes[:bound_err_end - s_err]
        acc_end_off = bound_acc_end
        err_end_off = bound_err_end

    if len(acc_tot_bytes) == 0 or len(err_tot_bytes) == 0:
        return _reject(
            f'post_transfer_empty_xray_log_delta:accessDelta={len(acc_tot_bytes)},errorDelta={len(err_tot_bytes)}'
        )

    parsed_total = parse_xray_native_logs_incremental(
        access_delta_bytes=acc_tot_bytes,
        error_delta_bytes=err_tot_bytes,
        expected_inbound_tag=binding.get('inboundTag') or '',
        expected_outbound_tag=binding.get('outboundTag') or '',
    )
    if not parsed_total.get('ok'):
        return _reject(f"post_transfer_{parsed_total.get('reason')}")

    drifted_log_eps = [ep for ep in parsed_total['allOutboundAnonEndpoints'] if ep != pinned_anon]
    if drifted_log_eps:
        return _reject(
            f'post_transfer_outbound_target_drift_in_xray_error_log:expected_{pinned_anon}_got_{drifted_log_eps[0]}',
            is_drift=True,
        )

    arm = str(trial_record.get('assignedArm') or '').strip().upper()
    w_cid_info = parse_worker_conn_id(trial_record.get('warmupConnId'))
    f_cid_info = parse_worker_conn_id(trial_record.get('formalConnId'))
    if w_cid_info is None or f_cid_info is None:
        return _reject('post_transfer_missing_or_unparseable_worker_conn_id')

    if not trial_record.get('sameGoProcessVerified') or w_cid_info['workerPid'] != f_cid_info['workerPid']:
        return _reject('post_transfer_worker_pid_mismatch_between_warmup_and_formal')

    if not trial_record.get('formalProxyConfigured') or trial_record.get('formalProxyAddr') != listen_ep:
        return _reject(
            f"post_transfer_worker_proxy_addr_mismatch:{trial_record.get('formalProxyAddr')}_vs_{listen_ep}",
            is_drift=True,
        )

    w_local = w_cid_info['localAddr']
    w_remote = w_cid_info['remoteAddr']
    f_local = trial_record.get('formalLocalAddr') or f_cid_info['localAddr']
    f_remote = trial_record.get('formalRemoteAddr') or f_cid_info['remoteAddr']

    # Check post-warmup live kernel socket checkpoint if captured while worker paused at `--gate-after-warmup=true`
    pw_list = [cp for cp in (post_warmup_checkpoints or []) if isinstance(cp, dict)]
    bad_pw = next((cp for cp in pw_list if not cp.get('ok')), None)
    if bad_pw is not None:
        return _reject(
            f"post_warmup_checkpoint_failed:{bad_pw.get('reason')}",
            is_drift=bool(bad_pw.get('isDrift')),
        )

    pw_matched_cp = None
    s_acc_off = int(start_cursor['accessOffset'])
    for cp in pw_list:
        in_matches = [s for s in (cp.get('inboundEstablishedSockets') or []) if s['remoteAddr'] == w_local]
        out_matches = cp.get('outboundEstablishedPinnedSockets') or []
        if in_matches and out_matches:
            cand_cp = {
                'osWallTs': cp['osWallTs'],
                'accessOffsetAfter': cp['accessOffsetAfter'],
                'errorOffsetAfter': cp['errorOffsetAfter'],
                'inboundSocketInode': in_matches[0]['inode'],
                'outboundSocketInode': out_matches[0]['inode'],
                'parsedLogs': cp['parsedLogs'],
            }
            if pw_matched_cp is None or (
                int(pw_matched_cp['accessOffsetAfter']) <= s_acc_off
                and int(cand_cp['accessOffsetAfter']) > s_acc_off
            ):
                pw_matched_cp = cand_cp
            if int(pw_matched_cp['accessOffsetAfter']) > s_acc_off:
                break

    if arm == 'B':
        # Group B MUST prove the SAME connection was reused across warmup -> formal (zero formal re-dial required!)
        if not trial_record.get('formalGotConnReused') or int(trial_record.get('formalConnectCount') or 0) != 0:
            return _reject('arm_b_post_transfer_connection_was_not_reused')
        if trial_record.get('warmupConnId') != trial_record.get('formalConnId'):
            return _reject('arm_b_post_transfer_conn_id_changed')
        if w_local != f_local or w_remote != f_remote:
            return _reject('arm_b_post_transfer_4tuple_changed_between_warmup_and_formal')

        ok_w, drift_w, rsn_w, w_corr = _correlate_single_new_connect_phase(
            phase_label='arm_b_reused_tunnel',
            expected_client_local_addr=w_local,
            expected_proxy_listen_addr=listen_ep,
            actual_client_remote_addr=w_remote,
            pinned_anon_endpoint=pinned_anon,
            parsed_delta=parsed_total,
            win_os_start_ts=start_os_wall,
            win_os_end_ts=end_os_wall,
        )
        if not ok_w:
            return _reject(rsn_w, is_drift=drift_w)

        # Ensure Xray did NOT open a second hidden CONNECT or outbound session during Group B!
        if len(parsed_total['acceptedEntries']) != 1 or len(parsed_total['sessions']) != 1:
            return _reject(
                f"arm_b_unexpected_extra_proxy_sessions:accepted={len(parsed_total['acceptedEntries'])},sessions={len(parsed_total['sessions'])}"
            )

        if pw_matched_cp is None:
            return _reject('arm_b_missing_post_warmup_live_kernel_established_socket_proof')

        # Verify formal delta `[pw_offset : end_offset]` had 0 new accepts / 0 re-dials
        if acc_end_off != int(pw_matched_cp['accessOffsetAfter']):
            return _reject('arm_b_unexpected_new_access_log_connect_after_warmup')

        return {
            'confirmed': True,
            'isDrift': False,
            'verificationStage': 'post_transfer_confirmed_arm_b_connection_reuse',
            'realXrayVerified': True,
            'arm': 'B',
            'reusedSameConnectionProven': True,
            'newOutboundDialsCount': 1,
            'warmupCorrelation': w_corr,
            'formalReuseProof': {
                'reusedConnId': trial_record.get('formalConnId'),
                'reusedClientLocalAddr': f_local,
                'proxyListenAddr': listen_ep,
                'postWarmupKernelInboundSocketInode': pw_matched_cp['inboundSocketInode'],
                'postWarmupKernelOutboundSocketInode': pw_matched_cp['outboundSocketInode'],
                'xraySessionIdReused': w_corr['xraySessionId'],
                'formalConnectCount': 0,
                'formalNewProxyAccepts': 0,
            },
            'cursorSpan': {
                'accessStartOffset': int(start_cursor['accessOffset']),
                'accessEndOffset': acc_end_off,
                'errorStartOffset': int(start_cursor['errorOffset']),
                'errorEndOffset': err_end_off,
            },
            'reason': 'arm_b_same_connection_reused_and_xray_outbound_confirmed',
        }

    elif arm == 'A':
        # Group A MUST prove 2 distinct fresh connections (warmup C_1, formal C_2 != C_1), both routed to pinned vnext
        if trial_record.get('formalGotConnReused') or int(trial_record.get('formalConnectCount') or 0) < 1:
            return _reject('arm_a_post_transfer_missing_fresh_formal_dial')
        if w_local == f_local or trial_record.get('warmupConnId') == trial_record.get('formalConnId'):
            return _reject('arm_a_post_transfer_unexpectedly_reused_warmup_4tuple')
        if pw_matched_cp is None:
            return _reject('arm_a_missing_post_warmup_checkpoint_for_phase_split')

        # Split verification cleanly at `pw_matched_cp` cursor boundary!
        ok_w, drift_w, rsn_w, w_corr = _correlate_single_new_connect_phase(
            phase_label='arm_a_warmup',
            expected_client_local_addr=w_local,
            expected_proxy_listen_addr=listen_ep,
            actual_client_remote_addr=w_remote,
            pinned_anon_endpoint=pinned_anon,
            parsed_delta=pw_matched_cp['parsedLogs'],
            win_os_start_ts=start_os_wall,
            win_os_end_ts=float(pw_matched_cp['osWallTs']),
        )
        if not ok_w:
            return _reject(rsn_w, is_drift=drift_w)

        pw_acc_rel = int(pw_matched_cp['accessOffsetAfter']) - int(start_cursor['accessOffset'])
        pw_err_rel = int(pw_matched_cp['errorOffsetAfter']) - int(start_cursor['errorOffset'])
        form_acc_bytes = acc_tot_bytes[pw_acc_rel:]
        form_err_bytes = err_tot_bytes[pw_err_rel:]
        if len(form_acc_bytes) == 0 or len(form_err_bytes) == 0:
            return _reject('arm_a_empty_formal_phase_xray_log_delta')

        parsed_formal = parse_xray_native_logs_incremental(
            access_delta_bytes=form_acc_bytes,
            error_delta_bytes=form_err_bytes,
            expected_inbound_tag=binding.get('inboundTag') or '',
            expected_outbound_tag=binding.get('outboundTag') or '',
        )
        ok_f, drift_f, rsn_f, f_corr = _correlate_single_new_connect_phase(
            phase_label='arm_a_formal',
            expected_client_local_addr=f_local,
            expected_proxy_listen_addr=listen_ep,
            actual_client_remote_addr=f_remote,
            pinned_anon_endpoint=pinned_anon,
            parsed_delta=parsed_formal,
            win_os_start_ts=float(pw_matched_cp['osWallTs']),
            win_os_end_ts=end_os_wall,
        )
        if not ok_f:
            return _reject(rsn_f, is_drift=drift_f)
        if w_corr['xraySessionId'] == f_corr['xraySessionId']:
            return _reject('arm_a_formal_did_not_create_distinct_xray_session_id')

        return {
            'confirmed': True,
            'isDrift': False,
            'verificationStage': 'post_transfer_confirmed_arm_a_two_fresh_connections',
            'realXrayVerified': True,
            'arm': 'A',
            'reusedSameConnectionProven': False,
            'newOutboundDialsCount': 2,
            'warmupCorrelation': w_corr,
            'formalCorrelation': f_corr,
            'cursorSpan': {
                'accessStartOffset': int(start_cursor['accessOffset']),
                'accessPostWarmupOffset': int(pw_matched_cp['accessOffsetAfter']),
                'accessEndOffset': acc_end_off,
                'errorStartOffset': int(start_cursor['errorOffset']),
                'errorPostWarmupOffset': int(pw_matched_cp['errorOffsetAfter']),
                'errorEndOffset': err_end_off,
            },
            'reason': 'arm_a_fresh_warmup_and_formal_connections_confirmed',
        }

    return _reject(f'unsupported_arm:{arm}')


class VerifierRoundRegistry:
    """Verifier-owned independent authority holding per-round identity, expected trial manifest,
    round & per-trial start/end Xray log cursors, process/config/generation/slot bindings, and
    per-trial kernel-socket + connection correlation evidence.

    - Prevents cross-round replay of a prior round's `postTransferPathConfirmationSummary`: starting ANY
      new round immediately supersedes all earlier rounds (`supersededByRoundId`), even if the new round
      rejects pre-warmup with 0 HTTP requests.
    - Never trusts caller-supplied summary counts or booleans (`totalTrialsCount`, `confirmedTrialsCount`,
      `allTrialsPostTransferConfirmed`, `newCorrelatedOutboundDialsCount`): independently recomputes all
      counts from the verifier-held raw trial records, verifier-captured cursors, and live disk Xray logs,
      rejecting inconsistent counts, missing trials, duplicate trials, extra trials, or failed trials.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._rounds: dict[str, dict[str, Any]] = {}
        self._latest_round_id: str | None = None

    @property
    def latest_round_id(self) -> str | None:
        with self._lock:
            return self._latest_round_id

    @staticmethod
    def _capture_spec_cursor(
        evidence_spec: dict[str, Any] | None,
        *,
        proc_root: Path = Path('/proc'),
    ) -> dict[str, Any]:
        os_wall = time.time()
        os_mono = time.monotonic()
        if not isinstance(evidence_spec, dict) or not evidence_spec:
            return {'ok': False, 'reason': 'missing_evidence_spec', 'osWallTs': os_wall, 'osMonoTs': os_mono}
        pid_raw = evidence_spec.get('pid')
        if isinstance(pid_raw, bool) or not isinstance(pid_raw, int) or pid_raw <= 0:
            return {'ok': False, 'reason': 'invalid_pid', 'osWallTs': os_wall, 'osMonoTs': os_mono}
        pinfo = get_process_identity_info(pid_raw, proc_root=proc_root)
        if not pinfo.get('ok'):
            return {'ok': False, 'reason': f"process_dead:{pinfo.get('reason')}", 'osWallTs': os_wall, 'osMonoTs': os_mono}

        cfg_raw = evidence_spec.get('loadedConfigPath')
        if not isinstance(cfg_raw, str) or not cfg_raw.strip():
            return {'ok': False, 'reason': 'missing_loadedConfigPath', 'osWallTs': os_wall, 'osMonoTs': os_mono}
        cfg_p = Path(cfg_raw).resolve(strict=False)
        try:
            cst1 = cfg_p.stat()
            cbytes = cfg_p.read_bytes()
            cst2 = cfg_p.stat()
            if (cst1.st_dev, cst1.st_ino, cst1.st_size, cst1.st_mtime_ns) != (
                cst2.st_dev, cst2.st_ino, cst2.st_size, cst2.st_mtime_ns
            ):
                return {'ok': False, 'reason': 'config_mutated_during_cursor_capture', 'osWallTs': os_wall, 'osMonoTs': os_mono}
            cfg_sha = hashlib.sha256(cbytes).hexdigest().upper()
            cfg_doc = json.loads(cbytes.decode('utf-8'))
        except Exception:
            return {'ok': False, 'reason': 'config_read_or_json_failed', 'osWallTs': os_wall, 'osMonoTs': os_mono}

        log_obj = cfg_doc.get('log') if isinstance(cfg_doc, dict) else None
        acc_raw = str((log_obj or {}).get('access') or evidence_spec.get('xrayAccessLogPath') or '').strip()
        err_raw = str((log_obj or {}).get('error') or evidence_spec.get('xrayErrorLogPath') or '').strip()
        if not acc_raw or not err_raw:
            return {'ok': False, 'reason': 'missing_xray_log_paths', 'osWallTs': os_wall, 'osMonoTs': os_mono}
        acc_p = Path(acc_raw).resolve(strict=False)
        err_p = Path(err_raw).resolve(strict=False)
        if not acc_p.is_file() or not err_p.is_file():
            return {'ok': False, 'reason': 'xray_log_files_missing_on_disk', 'osWallTs': os_wall, 'osMonoTs': os_mono}
        try:
            ast = acc_p.stat()
            est = err_p.stat()
        except OSError:
            return {'ok': False, 'reason': 'xray_log_stat_failed', 'osWallTs': os_wall, 'osMonoTs': os_mono}

        inb0 = ((cfg_doc.get('inbounds') or [{}])[0]) if isinstance(cfg_doc.get('inbounds'), list) and cfg_doc.get('inbounds') else {}
        out0 = ((cfg_doc.get('outbounds') or [{}])[0]) if isinstance(cfg_doc.get('outbounds'), list) and cfg_doc.get('outbounds') else {}

        return {
            'ok': True,
            'pid': pid_raw,
            'processIdentityToken': pinfo['processIdentityToken'],
            'processBinaryKind': pinfo['processBinaryKind'],
            'openRegularFileInodes': sorted(list(pinfo.get('openRegularFileInodes') or [])),
            'deletedRegularFds': list(pinfo.get('deletedRegularFds') or []),
            'loadedConfigPath': str(cfg_p),
            'configDeviceInode': [cst2.st_dev, cst2.st_ino],
            'recomputedConfigSha256': cfg_sha,
            'inboundTag': str(inb0.get('tag') or '').strip(),
            'outboundTag': str(out0.get('tag') or '').strip(),
            'accessLogPath': str(acc_p),
            'accessLogInode': [ast.st_dev, ast.st_ino],
            'accessOffset': int(ast.st_size),
            'errorLogPath': str(err_p),
            'errorLogInode': [est.st_dev, est.st_ino],
            'errorOffset': int(est.st_size),
            'osWallTs': os_wall,
            'osMonoTs': os_mono,
        }

    def begin_round(
        self,
        *,
        expected_trials: list[dict[str, Any]],
        evidence_spec: dict[str, Any] | None,
        worker_proxy_url: str,
        pinned_generation: str,
        pinned_primary_slot: str,
        pinned_anon_endpoint: str,
        proc_root: Path = Path('/proc'),
        coord_wall_ts: float | None = None,
        coord_mono_ts: float | None = None,
    ) -> str:
        norm_expected: list[dict[str, Any]] = []
        seen_exp_keys: set[str] = set()
        for idx, item in enumerate(expected_trials or [], start=1):
            b_i = int(item['blockIndex'])
            s_i = int(item['slotInBlock'])
            arm = str(item['assignedArm']).strip().upper()
            t_key = f'B{b_i}_S{s_i}'
            if t_key in seen_exp_keys:
                raise ValueError(f'duplicate_expected_trial_slot_in_schedule:{t_key}')
            seen_exp_keys.add(t_key)
            norm_expected.append({
                'trialOrder': idx,
                'blockIndex': b_i,
                'slotInBlock': s_i,
                'trialKey': t_key,
                'assignedArm': arm,
            })

        start_snap = self._capture_spec_cursor(evidence_spec, proc_root=proc_root)
        round_id = f'rnd-{secrets.token_hex(16)}'
        seal_token = f'seal-{secrets.token_hex(16)}'
        with self._lock:
            for prev_r in self._rounds.values():
                if prev_r.get('supersededByRoundId') is None:
                    prev_r['supersededByRoundId'] = round_id
            self._latest_round_id = round_id
            self._rounds[round_id] = {
                'roundId': round_id,
                'verifierSealToken': seal_token,
                'supersededByRoundId': None,
                'sealed': False,
                'expectedTrials': norm_expected,
                'workerProxyUrl': str(worker_proxy_url or '').strip(),
                'pinnedGeneration': str(pinned_generation or '').strip(),
                'pinnedPrimarySlot': str(pinned_primary_slot or '').strip(),
                'pinnedAnonEndpoint': anon_endpoint(pinned_anon_endpoint) if pinned_anon_endpoint else '',
                'evidenceSpecSnapshot': copy.deepcopy(evidence_spec) if isinstance(evidence_spec, dict) else None,
                'roundStartCursor': start_snap,
                'roundEndCursor': None,
                'coordStartWallTs': coord_wall_ts,
                'coordStartMonoTs': coord_mono_ts,
                'activeTrialDraft': None,
                'recordedTrials': [],
                'duplicateTrialKeys': [],
            }
        return round_id

    def begin_trial_spawn(
        self,
        round_id: str,
        *,
        block_index: int,
        slot_in_block: int,
        assigned_arm: str,
        binding: dict[str, Any],
        spawned_argv: list[str],
        proc_root: Path = Path('/proc'),
        coord_wall_ts: float | None = None,
        coord_mono_ts: float | None = None,
    ) -> dict[str, Any]:
        cur = capture_path_evidence_cursor(
            binding,
            proc_root=proc_root,
            coord_wall_ts=coord_wall_ts,
            coord_mono_ts=coord_mono_ts,
        )
        t_key = f'B{int(block_index)}_S{int(slot_in_block)}'
        with self._lock:
            r_st = self._rounds.get(round_id)
            if r_st is None or r_st['sealed']:
                return {'ok': False, 'reason': 'invalid_or_sealed_verifier_round'}
            r_st['activeTrialDraft'] = {
                'trialKey': t_key,
                'blockIndex': int(block_index),
                'slotInBlock': int(slot_in_block),
                'assignedArm': str(assigned_arm).strip().upper(),
                'spawned': True,
                'spawnedArgv': list(spawned_argv),
                'binding': copy.deepcopy(binding),
                'startCursor': copy.deepcopy(cur),
                'postWarmupCheckpoints': [],
            }
        return copy.deepcopy(cur)

    def capture_trial_post_warmup(
        self,
        round_id: str,
        *,
        proc_root: Path = Path('/proc'),
    ) -> dict[str, Any] | None:
        with self._lock:
            r_st = self._rounds.get(round_id)
            draft = (r_st or {}).get('activeTrialDraft') if r_st and not r_st['sealed'] else None
            if not isinstance(draft, dict) or not draft.get('spawned'):
                return None
            binding_cp = copy.deepcopy(draft['binding'])
            cur_cp = copy.deepcopy(draft['startCursor'])

        cp = capture_live_proxy_socket_and_log_checkpoint(
            binding_cp,
            cur_cp,
            proc_root=proc_root,
        )
        with self._lock:
            r_st2 = self._rounds.get(round_id)
            draft2 = (r_st2 or {}).get('activeTrialDraft') if r_st2 and not r_st2['sealed'] else None
            if isinstance(draft2, dict):
                draft2['postWarmupCheckpoints'].append(copy.deepcopy(cp))
        return copy.deepcopy(cp)

    def complete_trial(
        self,
        round_id: str,
        *,
        block_index: int,
        slot_in_block: int,
        assigned_arm: str,
        trial_record: dict[str, Any],
        trial_end_os_wall_ts: float,
        proc_root: Path = Path('/proc'),
    ) -> dict[str, Any]:
        t_key = f'B{int(block_index)}_S{int(slot_in_block)}'
        with self._lock:
            r_st = self._rounds.get(round_id)
            if r_st is None or r_st['sealed']:
                return {
                    'confirmed': False,
                    'isDrift': False,
                    'verificationStage': 'post_transfer_rejected',
                    'realXrayVerified': False,
                    'newOutboundDialsCount': 0,
                    'reason': 'invalid_or_sealed_verifier_round',
                }
            draft = r_st.get('activeTrialDraft')
            r_st['activeTrialDraft'] = None

        if not isinstance(draft, dict) or draft.get('trialKey') != t_key or not draft.get('spawned'):
            skip_conf = {
                'confirmed': False,
                'isDrift': False,
                'verificationStage': 'skipped_before_warmup_zero_requests',
                'realXrayVerified': False,
                'newOutboundDialsCount': 0,
                'reason': str(trial_record.get('failureReason') or trial_record.get('status') or 'skipped_pre_dispatch'),
            }
            entry = {
                'trialKey': t_key,
                'blockIndex': int(block_index),
                'slotInBlock': int(slot_in_block),
                'assignedArm': str(assigned_arm).strip().upper(),
                'spawned': False,
                'binding': None,
                'startCursor': None,
                'endCursor': None,
                'postWarmupCheckpoints': [],
                'trialEndOsWallTs': float(trial_end_os_wall_ts),
                'rawTrialRecord': copy.deepcopy(trial_record),
                'initialPostConf': copy.deepcopy(skip_conf),
            }
            with self._lock:
                r_st2 = self._rounds[round_id]
                if any(x['trialKey'] == t_key for x in r_st2['recordedTrials']):
                    r_st2['duplicateTrialKeys'].append(t_key)
                r_st2['recordedTrials'].append(entry)
            return skip_conf

        end_cur = capture_path_evidence_cursor(
            draft['binding'],
            proc_root=proc_root,
            coord_wall_ts=float(trial_end_os_wall_ts),
        )
        post_conf = verify_post_transfer_path_confirmation(
            binding=draft['binding'],
            start_cursor=draft['startCursor'],
            end_cursor=end_cur,
            trial_record=trial_record,
            post_warmup_checkpoints=draft['postWarmupCheckpoints'],
            trial_end_os_wall_ts=float(trial_end_os_wall_ts),
            proc_root=proc_root,
        )
        entry = {
            'trialKey': t_key,
            'blockIndex': int(block_index),
            'slotInBlock': int(slot_in_block),
            'assignedArm': str(assigned_arm).strip().upper(),
            'spawned': True,
            'binding': draft['binding'],
            'startCursor': draft['startCursor'],
            'endCursor': copy.deepcopy(end_cur),
            'postWarmupCheckpoints': draft['postWarmupCheckpoints'],
            'trialEndOsWallTs': float(trial_end_os_wall_ts),
            'rawTrialRecord': copy.deepcopy(trial_record),
            'initialPostConf': copy.deepcopy(post_conf),
        }
        with self._lock:
            r_st2 = self._rounds[round_id]
            if any(x['trialKey'] == t_key for x in r_st2['recordedTrials']):
                r_st2['duplicateTrialKeys'].append(t_key)
            r_st2['recordedTrials'].append(entry)
        return copy.deepcopy(post_conf)

    def recompute_round_verification(
        self,
        round_id: str,
        *,
        live_preflight: dict[str, Any] | None = None,
        proc_root: Path = Path('/proc'),
    ) -> dict[str, Any]:
        with self._lock:
            r_orig = self._rounds.get(round_id)
            if r_orig is None:
                return {
                    'ok': False,
                    'allTrialsPostTransferConfirmed': False,
                    'failureReason': 'unknown_round_id',
                }
            r_st = copy.deepcopy(r_orig)

        expected_list = r_st['expectedTrials']
        expected_n = len(expected_list)
        recorded_list = r_st['recordedTrials']
        total_recorded_n = len(recorded_list)

        exp_by_key = {e['trialKey']: e for e in expected_list}
        rec_counts: dict[str, int] = {}
        rec_by_key: dict[str, dict[str, Any]] = {}
        unexpected_keys: list[str] = []
        arm_mismatch_keys: list[str] = []

        for rec in recorded_list:
            tk = rec['trialKey']
            rec_counts[tk] = rec_counts.get(tk, 0) + 1
            if tk not in exp_by_key:
                unexpected_keys.append(tk)
            else:
                if rec['assignedArm'] != exp_by_key[tk]['assignedArm']:
                    arm_mismatch_keys.append(tk)
                if tk not in rec_by_key:
                    rec_by_key[tk] = rec

        dup_keys = sorted(set(r_st.get('duplicateTrialKeys') or []) | {k for k, cnt in rec_counts.items() if cnt > 1})
        missing_keys = [e['trialKey'] for e in expected_list if e['trialKey'] not in rec_by_key]

        # Re-evaluate every recorded expected trial independently from raw cursors, checkpoints, & disk logs!
        confirmed_n = 0
        failed_recorded_n = 0
        total_dials = 0
        per_trial_dials: list[int] = []
        trial_failure_reasons: list[str] = []
        cursor_spans: list[tuple[int, int, int, int]] = []
        ref_binding: dict[str, Any] | None = None

        for exp_item in expected_list:
            tk = exp_item['trialKey']
            rec = rec_by_key.get(tk)
            if rec is None:
                per_trial_dials.append(0)
                trial_failure_reasons.append(f'missing_expected_trial:{tk}')
                continue
            if not rec.get('spawned') or rec.get('binding') is None or rec.get('startCursor') is None:
                failed_recorded_n += 1
                per_trial_dials.append(0)
                rsn_s = str((rec.get('rawTrialRecord') or {}).get('failureReason') or 'trial_not_spawned')
                trial_failure_reasons.append(f'{tk}:unspawned:{rsn_s}')
                continue
            if ref_binding is None:
                ref_binding = rec['binding']
            re_pc = verify_post_transfer_path_confirmation(
                binding=rec['binding'],
                start_cursor=rec['startCursor'],
                end_cursor=rec.get('endCursor'),
                trial_record=rec['rawTrialRecord'],
                post_warmup_checkpoints=rec['postWarmupCheckpoints'],
                trial_end_os_wall_ts=rec['trialEndOsWallTs'],
                proc_root=proc_root,
            )
            if re_pc.get('confirmed') is True and tk not in dup_keys and tk not in arm_mismatch_keys:
                confirmed_n += 1
                d_cnt = int(re_pc.get('newOutboundDialsCount') or 0)
                total_dials += d_cnt
                per_trial_dials.append(d_cnt)
                cs = re_pc['cursorSpan']
                cursor_spans.append((
                    int(cs['accessStartOffset']),
                    int(cs['accessEndOffset']),
                    int(cs['errorStartOffset']),
                    int(cs['errorEndOffset']),
                ))
            else:
                failed_recorded_n += 1
                per_trial_dials.append(0)
                trial_failure_reasons.append(f"{tk}:{re_pc.get('reason') or 'unconfirmed'}")

        # Check ordered execution & non-overlapping monotonic byte cursor progression within `[roundStart, roundEnd]`
        rec_order_keys = [r['trialKey'] for r in recorded_list]
        exp_order_keys = [e['trialKey'] for e in expected_list]
        order_exact_match = (rec_order_keys == exp_order_keys)

        r_start = r_st.get('roundStartCursor') or {}
        r_end = r_st.get('roundEndCursor') or {}
        round_cursor_ok = True
        round_cursor_reason = 'ok'

        if not r_start.get('ok') or not r_end.get('ok'):
            round_cursor_ok = False
            round_cursor_reason = f"round_start_or_end_cursor_invalid:start={r_start.get('reason')},end={r_end.get('reason')}"
        else:
            if (
                r_start['processIdentityToken'] != r_end['processIdentityToken']
                or r_start['recomputedConfigSha256'] != r_end['recomputedConfigSha256']
                or r_start['configDeviceInode'] != r_end['configDeviceInode']
                or r_start['accessLogInode'] != r_end['accessLogInode']
                or r_start['errorLogInode'] != r_end['errorLogInode']
            ):
                round_cursor_ok = False
                round_cursor_reason = 'round_start_vs_end_process_config_or_log_inode_drifted'
            elif r_end['accessOffset'] < r_start['accessOffset'] or r_end['errorOffset'] < r_start['errorOffset']:
                round_cursor_ok = False
                round_cursor_reason = 'round_xray_log_truncated_between_start_and_end'
            elif len(cursor_spans) == expected_n and expected_n > 0:
                prev_a = int(r_start['accessOffset'])
                prev_e = int(r_start['errorOffset'])
                for idx_c, (a0, a1, e0, e1) in enumerate(cursor_spans):
                    if a0 < prev_a or a1 < a0 or e0 < prev_e or e1 < e0:
                        round_cursor_ok = False
                        round_cursor_reason = f'overlapping_or_inverted_trial_log_cursors_at_idx_{idx_c}'
                        break
                    prev_a, prev_e = a1, e1
                if round_cursor_ok and (prev_a > int(r_end['accessOffset']) or prev_e > int(r_end['errorOffset'])):
                    round_cursor_ok = False
                    round_cursor_reason = 'trial_end_cursor_exceeds_round_end_cursor'
                # Also parse full round log slice `[roundStart : roundEnd]` to ensure total round accepts == `total_dials`!
                if round_cursor_ok:
                    open_fds = set(tuple(x) for x in r_end['openRegularFileInodes']) if r_end.get('openRegularFileInodes') else None
                    ok_ra, rsn_ra, ra_bytes, _, _ = _read_incremental_log_slice(
                        Path(r_start['accessLogPath']),
                        expected_inode=tuple(r_start['accessLogInode']),
                        start_offset=int(r_start['accessOffset']),
                        open_fd_inodes=open_fds,
                        log_label='round_access_log',
                    )
                    ok_re, rsn_re, re_bytes, _, _ = _read_incremental_log_slice(
                        Path(r_start['errorLogPath']),
                        expected_inode=tuple(r_start['errorLogInode']),
                        start_offset=int(r_start['errorOffset']),
                        open_fd_inodes=open_fds,
                        log_label='round_error_log',
                    )
                    if not ok_ra or not ok_re:
                        round_cursor_ok = False
                        round_cursor_reason = f'round_log_slice_read_failed:{rsn_ra};{rsn_re}'
                    else:
                        ra_slice = ra_bytes[:int(r_end['accessOffset']) - int(r_start['accessOffset'])]
                        re_slice = re_bytes[:int(r_end['errorOffset']) - int(r_start['errorOffset'])]
                        p_rnd = parse_xray_native_logs_incremental(
                            access_delta_bytes=ra_slice,
                            error_delta_bytes=re_slice,
                            expected_inbound_tag=r_start.get('inboundTag') or '',
                            expected_outbound_tag=r_start.get('outboundTag') or '',
                        )
                        if not p_rnd.get('ok'):
                            round_cursor_ok = False
                            round_cursor_reason = f"round_log_parse_failed:{p_rnd.get('reason')}"
                        elif len(p_rnd.get('acceptedEntries') or []) != total_dials:
                            round_cursor_ok = False
                            round_cursor_reason = (
                                f"round_accepted_connects_mismatch:log_{len(p_rnd.get('acceptedEntries') or [])}_vs_trials_{total_dials}"
                            )
                        elif any(ep != r_st['pinnedAnonEndpoint'] for ep in (p_rnd.get('allOutboundAnonEndpoints') or [])):
                            round_cursor_ok = False
                            round_cursor_reason = 'round_outbound_target_drift_in_full_round_slice'

        # Cross-check against live preflight identity if supplied
        live_identity_ok = True
        live_identity_reason = 'ok'
        ok_w_url, canon_w_url, _, _ = canonical_local_http_proxy_url(r_st['workerProxyUrl'])
        if not ok_w_url:
            live_identity_ok = False
            live_identity_reason = 'round_worker_proxy_url_invalid'
        elif isinstance(live_preflight, dict) and live_preflight.get('verified'):
            if (
                r_start.get('processIdentityToken') != live_preflight.get('processIdentityToken')
                or r_start.get('recomputedConfigSha256') != live_preflight.get('recomputedConfigSha256')
                or list(r_start.get('configDeviceInode') or []) != list(live_preflight.get('configDeviceInode') or [])
                or r_st['pinnedGeneration'] != str(live_preflight.get('boundGeneration') or '').strip()
                or r_st['pinnedPrimarySlot'] != str(live_preflight.get('matchedSlot') or '').strip()
                or r_st['pinnedAnonEndpoint'] != str(live_preflight.get('matchedAnonEndpoint') or '').strip()
                or canon_w_url != str(live_preflight.get('clientProxyUrl') or '').strip()
            ):
                live_identity_ok = False
                live_identity_reason = 'round_bound_identity_mismatch_against_live_preflight'

        failed_total_n = (expected_n - confirmed_n) + len(unexpected_keys) + len(dup_keys)
        all_ok = bool(
            expected_n > 0
            and confirmed_n == expected_n
            and failed_total_n == 0
            and failed_recorded_n == 0
            and len(missing_keys) == 0
            and len(dup_keys) == 0
            and len(unexpected_keys) == 0
            and len(arm_mismatch_keys) == 0
            and order_exact_match
            and total_recorded_n == expected_n
            and total_dials > 0
            and round_cursor_ok
            and live_identity_ok
            and r_start.get('processBinaryKind') == 'xray_core_binary'
        )

        if all_ok:
            fail_rsn = ''
        elif dup_keys:
            fail_rsn = f"duplicate_trials_in_round:{','.join(dup_keys)}"
        elif missing_keys and trial_failure_reasons:
            fail_rsn = f"{trial_failure_reasons[0]};missing_trials:{','.join(missing_keys)}"
        elif missing_keys:
            fail_rsn = f"missing_expected_trials:{','.join(missing_keys)}"
        elif unexpected_keys or arm_mismatch_keys or not order_exact_match:
            fail_rsn = 'unexpected_or_out_of_order_or_arm_mismatched_trials'
        elif not live_identity_ok:
            fail_rsn = live_identity_reason
        elif not round_cursor_ok:
            fail_rsn = round_cursor_reason
        elif trial_failure_reasons:
            fail_rsn = trial_failure_reasons[0]
        else:
            fail_rsn = 'no_confirmed_trials_executed'

        return {
            'roundId': round_id,
            'verifierSealToken': r_st['verifierSealToken'],
            'supersededByRoundId': r_st['supersededByRoundId'],
            'sealed': bool(r_st['sealed']),
            'allTrialsPostTransferConfirmed': all_ok,
            'expectedTrialsCount': expected_n,
            'totalTrialsCount': total_recorded_n,
            'confirmedTrialsCount': confirmed_n,
            'failedTrialsCount': failed_total_n,
            'missingTrialsCount': len(missing_keys),
            'duplicateTrialsCount': len(dup_keys),
            'unexpectedTrialsCount': len(unexpected_keys),
            'newCorrelatedOutboundDialsCount': total_dials,
            'perTrialNewOutboundDials': per_trial_dials,
            'expectedTrialKeys': exp_order_keys,
            'recordedTrialKeys': rec_order_keys,
            'processIdentityToken': r_start.get('processIdentityToken') if r_start.get('ok') else None,
            'configSha256': r_start.get('recomputedConfigSha256') if r_start.get('ok') else None,
            'boundGeneration': r_st['pinnedGeneration'] or None,
            'pinnedPrimarySlot': r_st['pinnedPrimarySlot'] or None,
            'pinnedAnonEndpoint': r_st['pinnedAnonEndpoint'] or None,
            'workerProxyUrl': canon_w_url if ok_w_url else r_st['workerProxyUrl'],
            'roundCursorSpan': {
                'accessStartOffset': r_start.get('accessOffset'),
                'accessEndOffset': r_end.get('accessOffset'),
                'errorStartOffset': r_start.get('errorOffset'),
                'errorEndOffset': r_end.get('errorOffset'),
            } if (r_start.get('ok') and r_end.get('ok')) else None,
            'realXrayVerified': bool(all_ok and r_start.get('processBinaryKind') == 'xray_core_binary'),
            'failureReason': fail_rsn,
        }

    def finalize_round(
        self,
        round_id: str,
        *,
        proc_root: Path = Path('/proc'),
    ) -> dict[str, Any]:
        with self._lock:
            r_st = self._rounds.get(round_id)
            if r_st is None:
                raise KeyError(f'unknown_round_id:{round_id}')
            spec_cp = copy.deepcopy(r_st.get('evidenceSpecSnapshot'))
        end_snap = self._capture_spec_cursor(spec_cp, proc_root=proc_root)
        with self._lock:
            r_st2 = self._rounds[round_id]
            r_st2['roundEndCursor'] = end_snap
            r_st2['sealed'] = True
        return self.recompute_round_verification(round_id, live_preflight=None, proc_root=proc_root)

    def verify_strict_post_transfer_proof(
        self,
        run_proof: Any,
        *,
        live_preflight: dict[str, Any],
        proc_root: Path = Path('/proc'),
    ) -> dict[str, Any]:
        if not isinstance(run_proof, dict):
            return {
                'verified': False,
                'mode': 'rejected_missing_or_failed_round_post_transfer_proof',
                'reason': 'strict_post_transfer_requires_verifier_bound_round_proof_no_stale_log_fallback',
            }
        round_id = str(run_proof.get('roundId') or '').strip()
        if not round_id:
            return {
                'verified': False,
                'mode': 'rejected_unregistered_round_proof',
                'reason': 'post_transfer_proof_missing_verifier_roundId',
            }
        with self._lock:
            r_exists = round_id in self._rounds
            r_sealed = bool(self._rounds[round_id]['sealed']) if r_exists else False
            r_superseded = self._rounds[round_id]['supersededByRoundId'] if r_exists else None
            r_seal_tok = self._rounds[round_id]['verifierSealToken'] if r_exists else None
            cur_latest = self._latest_round_id

        if not r_exists:
            return {
                'verified': False,
                'mode': 'rejected_unregistered_round_proof',
                'reason': f'unknown_or_forged_roundId_not_held_by_verifier:{round_id}',
            }
        if not r_sealed:
            return {
                'verified': False,
                'mode': 'rejected_unsealed_round_proof',
                'reason': f'verifier_round_not_sealed:{round_id}',
            }
        if r_superseded is not None or round_id != cur_latest:
            return {
                'verified': False,
                'mode': 'rejected_stale_previous_round_proof',
                'reason': f'stale_previous_round_proof_rejected:round_{round_id}_superseded_by_{r_superseded or cur_latest}',
            }
        if run_proof.get('verifierSealToken') != r_seal_tok:
            return {
                'verified': False,
                'mode': 'rejected_forged_verifier_seal_token',
                'reason': 'post_transfer_proof_verifier_seal_token_mismatch',
            }

        audit = self.recompute_round_verification(round_id, live_preflight=live_preflight, proc_root=proc_root)

        # Verify caller-supplied summary fields have NOT been tampered with relative to verifier's recomputed audit!
        checked_fields = (
            'expectedTrialsCount',
            'totalTrialsCount',
            'confirmedTrialsCount',
            'failedTrialsCount',
            'missingTrialsCount',
            'duplicateTrialsCount',
            'unexpectedTrialsCount',
            'newCorrelatedOutboundDialsCount',
            'perTrialNewOutboundDials',
            'expectedTrialKeys',
            'recordedTrialKeys',
            'allTrialsPostTransferConfirmed',
            'processIdentityToken',
            'configSha256',
            'boundGeneration',
            'pinnedPrimarySlot',
            'pinnedAnonEndpoint',
            'realXrayVerified',
        )
        mismatched_fields: list[str] = []
        for fk in checked_fields:
            if fk in run_proof and run_proof[fk] != audit[fk]:
                mismatched_fields.append(f'{fk}:claimed={run_proof[fk]!r}!=recomputed={audit[fk]!r}')
        if mismatched_fields:
            return {
                'verified': False,
                'mode': 'rejected_tampered_or_inconsistent_round_proof_counts',
                'reason': f"post_transfer_proof_inconsistent_with_verifier_recomputed_trials:{';'.join(mismatched_fields[:3])}",
                'recomputedRoundAudit': audit,
            }

        if not audit['allTrialsPostTransferConfirmed']:
            return {
                'verified': False,
                'mode': 'rejected_round_trials_not_confirmed',
                'reason': str(audit['failureReason'] or 'round_trials_failed_post_transfer_confirmation'),
                'recomputedRoundAudit': audit,
            }

        return {
            'verified': True,
            'mode': 'verified_preflight_and_verifier_owned_round_post_transfer_xray_chain',
            'reason': 'preflight_and_verifier_bound_round_post_transfer_confirmed',
            'recomputedRoundAudit': audit,
        }


DEFAULT_VERIFIER_ROUND_REGISTRY = VerifierRoundRegistry()


def create_verifier_round_registry() -> VerifierRoundRegistry:
    return VerifierRoundRegistry()


def verify_fixed_target_evidence_chain(
    evidence_spec: dict[str, Any] | None,
    *,
    primary_slot_to_anon_ep: dict[str, str],
    backup_slot_to_anon_ep: dict[str, str],
    up_primaries: list[str],
    active_backup: str | None,
    active_backup_known: bool,
    current_generation: str | None,
    proc_root: Path = Path('/proc'),
    require_real_xray_evidence: bool = True,
    verifier_registry: VerifierRoundRegistry | None = None,
) -> dict[str, Any]:
    """Verify fixed-target proxy evidence chain with strict separation between preflight and post-transfer:
    - Preflight (`requireEstablishedOutboundProof` not True): runs `verify_preflight_proxy_config_and_process`
      (`preflightVerified=True`, `postTransferConfirmed=False`).
    - Strict Post-Transfer (`requireEstablishedOutboundProof=True` or `requirePostTransferConfirmation=True`):
      NEVER scans cumulative historical log files from byte 0 and NEVER trusts unverified caller summary dicts!
      Independently verifies the active round in `verifier_registry` (default `DEFAULT_VERIFIER_ROUND_REGISTRY`),
      rejecting previous-round summaries, tampered/inconsistent trial counts, missing/duplicate/extra trials,
      or post-round process/config/log drift!
    """
    pre = verify_preflight_proxy_config_and_process(
        evidence_spec,
        primary_slot_to_anon_ep=primary_slot_to_anon_ep,
        backup_slot_to_anon_ep=backup_slot_to_anon_ep,
        up_primaries=up_primaries,
        active_backup=active_backup,
        active_backup_known=active_backup_known,
        current_generation=current_generation,
        proc_root=proc_root,
        require_real_xray_evidence=require_real_xray_evidence,
    )
    if not pre['verified']:
        return pre

    want_post = bool(
        isinstance(evidence_spec, dict)
        and (
            evidence_spec.get('requireEstablishedOutboundProof') is True
            or evidence_spec.get('requirePostTransferConfirmation') is True
        )
    )
    if not want_post:
        return pre

    reg = (
        verifier_registry
        if isinstance(verifier_registry, VerifierRoundRegistry)
        else (
            evidence_spec.get('verifierRegistry')
            if isinstance(evidence_spec, dict) and isinstance(evidence_spec.get('verifierRegistry'), VerifierRoundRegistry)
            else DEFAULT_VERIFIER_ROUND_REGISTRY
        )
    )
    run_proof = evidence_spec.get('postTransferRunProof') if isinstance(evidence_spec, dict) else None
    v_res = reg.verify_strict_post_transfer_proof(
        run_proof,
        live_preflight=pre,
        proc_root=proc_root,
    )
    if not v_res['verified']:
        return {
            **pre,
            'verified': False,
            'postTransferConfirmed': False,
            'verificationStage': 'post_transfer_rejected',
            'mode': v_res['mode'],
            'reason': v_res['reason'],
        }

    audit = v_res['recomputedRoundAudit']
    return {
        **pre,
        'verified': True,
        'postTransferConfirmed': True,
        'verificationStage': 'preflight_and_post_transfer_confirmed',
        'mode': v_res['mode'],
        'reason': v_res['reason'],
        'roundId': audit['roundId'],
        'expectedTrialsCount': int(audit['expectedTrialsCount']),
        'confirmedTrialsCount': int(audit['confirmedTrialsCount']),
        'failedTrialsCount': int(audit['failedTrialsCount']),
        'auditedOutboundDialsToTarget': int(audit['newCorrelatedOutboundDialsCount']),
        'newCorrelatedOutboundDialsThisRun': int(audit['newCorrelatedOutboundDialsCount']),
    }


def evaluate_proxy_readonly_sandwich(
    pre_raw: dict[str, Any],
    body_dump: dict[str, Any],
    post_raw: dict[str, Any],
    *,
    current_manifest_exists: bool = False,
    fixed_target_evidence_spec: dict[str, Any] | None = None,
    proc_root: Path = Path('/proc'),
    require_real_xray_evidence: bool = True,
) -> dict[str, Any]:
    """Cross-validate pre-fence and post-fence proxy state + `body_dump`, preserving exact semantics of the
    5 route fields and verifying fixed-target evidence chain without trusting self-asserted booleans."""
    if not isinstance(body_dump, dict) or body_dump.get('ok') is not True:
        err = (body_dump or {}).get('error') if isinstance(body_dump, dict) else 'invalid_body_dump'
        return {
            'ok': False,
            'collectionFault': True,
            'error': f'proxy_body_state_failed:{err or "not_ok"}',
            'proxyCurrentManifestExists': bool(current_manifest_exists),
            'sandwichConsistent': False,
        }

    pre_ok, pre_rsn, pre_fp = _extract_fence_fingerprint(pre_raw)
    if not pre_ok:
        return {
            'ok': True,
            'collectionFault': True,
            **{k: v for k, v in body_dump.items() if k != 'hostRole'},
            'proxyCurrentManifestExists': bool(current_manifest_exists),
            'sandwichConsistent': False,
            'routeCrossCheckOk': False,
            'routeCrossCheckReason': f'pre_fence_invalid:{pre_rsn}',
            'currentGeneration': None,
            'activePrimarySlot': None,
            'activePrimaryEndpoint': None,
            'upPrimaries': None,
            'activeBackupKnown': False,
            'fixedPathConfirmed': False,
            'fixedPathReason': f'pre_fence_invalid:{pre_rsn}',
        }

    post_ok, post_rsn, post_fp = _extract_fence_fingerprint(post_raw)
    if not post_ok:
        return {
            'ok': True,
            'collectionFault': True,
            **{k: v for k, v in body_dump.items() if k != 'hostRole'},
            'proxyCurrentManifestExists': bool(current_manifest_exists),
            'sandwichConsistent': False,
            'routeCrossCheckOk': False,
            'routeCrossCheckReason': f'post_fence_invalid:{post_rsn}',
            'currentGeneration': None,
            'activePrimarySlot': None,
            'activePrimaryEndpoint': None,
            'upPrimaries': None,
            'activeBackupKnown': False,
            'fixedPathConfirmed': False,
            'fixedPathReason': f'post_fence_invalid:{post_rsn}',
        }

    drift_reasons: list[str] = []
    if pre_fp['statusGen'] != post_fp['statusGen']:
        drift_reasons.append(f"status_gen_drift:{pre_fp['statusAnonGen']}->{post_fp['statusAnonGen']}")
    if pre_fp['watchdogGen'] != post_fp['watchdogGen']:
        drift_reasons.append(f"watchdog_gen_drift:{pre_fp['watchdogAnonGen']}->{post_fp['watchdogAnonGen']}")
    if pre_fp['cfgSha256'] != post_fp['cfgSha256']:
        drift_reasons.append('haproxy_cfg_sha256_drift')
    if pre_fp['selectedEpSet'] != post_fp['selectedEpSet']:
        drift_reasons.append('status_selected_set_drift')
    if pre_fp['watchdogActiveBackup'] != post_fp['watchdogActiveBackup']:
        drift_reasons.append(
            f"watchdog_active_backup_drift:{pre_fp['watchdogActiveBackup']}->{post_fp['watchdogActiveBackup']}"
        )
    if pre_fp['roleStatusSignature'] != post_fp['roleStatusSignature']:
        changed_slots = sorted(
            s for s in (set(pre_fp['roleStatusSignature']) | set(post_fp['roleStatusSignature']))
            if pre_fp['roleStatusSignature'].get(s) != post_fp['roleStatusSignature'].get(s)
        )
        drift_reasons.append(f"runtime_role_or_status_drift:{','.join(changed_slots)}")

    if drift_reasons:
        return {
            'ok': False,
            'collectionFault': True,
            'error': f"pre_post_state_drift_invalidated:{';'.join(drift_reasons)}",
            'proxyCurrentManifestExists': bool(current_manifest_exists),
            'sandwichConsistent': False,
            'sandwichDriftReasons': drift_reasons,
            'routeCrossCheckOk': False,
            'routeCrossCheckReason': f"pre_post_state_drift_invalidated:{';'.join(drift_reasons)}",
            'currentGeneration': None,
            'activePrimarySlot': None,
            'activePrimaryEndpoint': None,
            'upPrimaries': None,
            'activeBackupKnown': False,
            'fixedPathConfirmed': False,
            'fixedPathReason': 'pre_post_state_drift_invalidated',
        }

    cross_errors: list[str] = []
    gen_matches = (pre_fp['statusGen'] == pre_fp['watchdogGen'])
    if not gen_matches:
        cross_errors.append(
            f"status_vs_watchdog_generation_mismatch:{pre_fp['statusAnonGen']}!={pre_fp['watchdogAnonGen']}"
        )

    cfg_ipv4 = pre_fp['cfgIpv4Servers']
    cfg_dns = pre_fp['cfgDnsBackups']
    rt_servers = pre_fp['runtimeServers']

    cfg_ep_set = frozenset(info['endpoint'] for info in cfg_ipv4.values())
    if pre_fp['selectedEpSet'] != cfg_ep_set:
        cross_errors.append(
            f"status_selected_set_vs_cfg_mismatch:selected={len(pre_fp['selectedEpSet'])},cfg={len(cfg_ep_set)}"
        )

    cfg_primary_map = {s: info['endpoint'] for s, info in cfg_ipv4.items() if info['role'] == 'primary'}
    if pre_fp['watchdogPrimaryMap'] != cfg_primary_map:
        cross_errors.append('watchdog_nodes_vs_cfg_primaries_mismatch')

    cfg_ordered_ipv4_eps = [cfg_ipv4[s]['endpoint'] for s in pre_fp['configOrderSlots'] if s in cfg_ipv4]
    selected_order_differs = (pre_fp['selectedOrderedEps'] != cfg_ordered_ipv4_eps)

    primary_slots_ordered = [s for s in pre_fp['configOrderSlots'] if s in cfg_ipv4 and cfg_ipv4[s]['role'] == 'primary']
    backup_slots_ordered = [
        s for s in pre_fp['configOrderSlots']
        if (s in cfg_ipv4 and cfg_ipv4[s]['role'] == 'backup') or (s in cfg_dns)
    ]

    up_primaries = sorted(s for s in primary_slots_ordered if rt_servers[s]['isUp'])
    standby_up_backups = [s for s in backup_slots_ordered if rt_servers[s]['isUp'] and rt_servers[s]['scur'] == 0]
    traffic_bearing_backups = [s for s in backup_slots_ordered if rt_servers[s]['scur'] > 0]

    sanitized_slot_table = []
    for s in pre_fp['configOrderSlots']:
        r_row = rt_servers[s]
        if s in cfg_ipv4:
            c_row = cfg_ipv4[s]
            sanitized_slot_table.append({
                'slot': s,
                'role': c_row['role'],
                'anonEndpoint': c_row['anonEndpoint'],
                'weight': c_row['weight'],
                'runtimeStatus': r_row['statusHead'],
                'scur': r_row['scur'],
                'stot': r_row['stot'],
            })
        else:
            d_row = cfg_dns[s]
            sanitized_slot_table.append({
                'slot': s,
                'role': 'dns_fallback_backup',
                'anonEndpoint': d_row['anonTarget'],
                'weight': d_row['weight'],
                'runtimeStatus': r_row['statusHead'],
                'scur': r_row['scur'],
                'stot': r_row['stot'],
            })

    base_out: dict[str, Any] = {
        'ok': True,
        'collectionFault': False,
        **{k: v for k, v in body_dump.items() if k != 'hostRole'},
        'proxyCurrentManifestExists': bool(current_manifest_exists),
        'sandwichConsistent': True,
        'sandwichDriftReasons': [],
        'haproxyBalance': pre_fp['balance'],
        'haproxyCfgSha256': pre_fp['cfgSha256'],
        'statusRawGeneration': pre_fp['statusGen'],
        'statusAnonGeneration': pre_fp['statusAnonGen'],
        'watchdogAnonGeneration': pre_fp['watchdogAnonGen'],
        'generationCrossCheckOk': gen_matches,
        'selectedSetMatchesCfgAndRuntime': (pre_fp['selectedEpSet'] == cfg_ep_set),
        'selectedCount': len(pre_fp['selectedOrderedEps']),
        'managedIpv4ServerCount': len(cfg_ipv4),
        'runtimeServerCount': len(rt_servers),
        'selectedOrderDiffersFromCfgSlotOrder': selected_order_differs,
        'slotMappingSource': 'haproxy_cfg_and_runtime_show_stat_addr_exact_match',
        'sanitizedSlotTable': sanitized_slot_table,
    }

    if cross_errors:
        base_out.update({
            'routeCrossCheckOk': False,
            'routeCrossCheckReason': ';'.join(cross_errors),
            'currentGeneration': pre_fp['statusAnonGen'] if gen_matches else None,
            'upPrimaries': up_primaries,
            'activeBackupKnown': False,
            'activePrimarySlot': None,
            'activePrimaryEndpoint': None,
            'fixedPathConfirmed': False,
            'fixedPathReason': ';'.join(cross_errors),
        })
        return base_out

    wd_active_bk = pre_fp['watchdogActiveBackup']
    active_backup: str | None = None
    backup_traffic_state = 'idle_standby_zero_sessions'
    if wd_active_bk is not None:
        active_backup = wd_active_bk
        backup_traffic_state = f'watchdog_declared_active_backup:{wd_active_bk}'
    elif traffic_bearing_backups:
        top_bk = max(traffic_bearing_backups, key=lambda s: (rt_servers[s]['scur'], -backup_slots_ordered.index(s)))
        active_backup = top_bk
        backup_traffic_state = f"runtime_backup_scur_gt_0:{top_bk}(scur={rt_servers[top_bk]['scur']})"
    elif len(up_primaries) == 0:
        first_up_bk = next((s for s in backup_slots_ordered if rt_servers[s]['isUp']), None)
        if first_up_bk is not None:
            active_backup = first_up_bk
            backup_traffic_state = f'all_primaries_down_haproxy_failover_to_first_up_backup:{first_up_bk}'
        else:
            active_backup = None
            backup_traffic_state = 'all_primaries_and_backups_down'

    cur_gen = pre_fp['statusAnonGen']
    pri_anon_map = {s: cfg_ipv4[s]['anonEndpoint'] for s in primary_slots_ordered}
    bk_anon_map = {s: cfg_ipv4[s]['anonEndpoint'] for s in backup_slots_ordered if s in cfg_ipv4}

    ev_chain = verify_fixed_target_evidence_chain(
        fixed_target_evidence_spec,
        primary_slot_to_anon_ep=pri_anon_map,
        backup_slot_to_anon_ep=bk_anon_map,
        up_primaries=up_primaries,
        active_backup=active_backup,
        active_backup_known=True,
        current_generation=cur_gen,
        proc_root=proc_root,
        require_real_xray_evidence=require_real_xray_evidence,
    )

    if ev_chain['verified'] is True:
        active_primary_slot = ev_chain['matchedSlot']
        active_primary_ep = ev_chain['matchedAnonEndpoint']
        fixed_path_confirmed = True
        fixed_path_reason = ev_chain['reason']
    else:
        active_primary_slot = None
        active_primary_ep = None
        fixed_path_confirmed = False
        if fixed_target_evidence_spec is None:
            if len(up_primaries) == 0:
                fixed_path_reason = 'no_up_primary_in_runtime'
            elif len(up_primaries) > 1:
                fixed_path_reason = (
                    f"ambiguous_haproxy_{pre_fp['balance']}_{len(up_primaries)}_up_primaries_"
                    f"{','.join(up_primaries)}_without_verifiable_fixed_target_chain"
                )
            else:
                fixed_path_reason = (
                    f"unconfirmed_client_path_no_verifiable_fixed_target_chain_despite_single_up_primary_{up_primaries[0]}"
                )
        else:
            fixed_path_reason = f"fixed_target_evidence_chain_rejected:{ev_chain['reason']}"

    base_out.update({
        'routeCrossCheckOk': True,
        'routeCrossCheckReason': 'four_source_cross_check_ok',
        'currentGeneration': cur_gen,
        'activePrimarySlot': active_primary_slot,
        'activePrimaryEndpoint': active_primary_ep,
        'upPrimaries': up_primaries,
        'activeBackup': active_backup,
        'activeBackupKnown': True,
        'backupTrafficState': backup_traffic_state,
        'standbyUpBackups': standby_up_backups,
        'standbyUpBackupsCount': len(standby_up_backups),
        'trafficBearingBackups': traffic_bearing_backups,
        'fixedTargetEvidenceChain': ev_chain,
        'fixedPathConfirmed': fixed_path_confirmed,
        'fixedPathReason': fixed_path_reason,
    })
    return base_out


# ============================================================================
# 3. Strict 200 ms Bidirectional Client-vs-Dual-Host Clock Verification
# ============================================================================

def _finite_pos_ts(val: Any) -> float | None:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return None
    f = float(val)
    return f if (math.isfinite(f) and f > 0.0) else None


def verify_dual_host_clock_bounds(
    *,
    proxy_clock_bracket: dict[str, Any] | None,
    meas_clock_bracket: dict[str, Any] | None,
    proxy_observed_at: Any,
    meas_observed_at: Any,
    arrival_wall_ts: float,
    arrival_mono_ts: float | None = None,
    session_clock_anchor: dict[str, float] | None = None,
    clock_limit_sec: float = CLOCK_LIMIT_SEC,
    max_call_jump_sec: float = CALL_JUMP_LIMIT_SEC,
    max_session_jump_sec: float = SESSION_DRIFT_LIMIT_SEC,
    require_session_clock_anchor: bool = True,
) -> dict[str, Any]:
    """Fail-closed 200 ms clock skew, 50 ms cumulative session drift, future-timestamp, clock-jump, and
    clock-evidence verifier.

    For each remote host H in {proxy, measurement}, requires 4-timestamp causal bracket:
      - T0 (`clientSendWallTs`), M0 (`clientSendMonoTs`)
      - R0 (`remoteEnterWallTs`), R1 (`remotePyStartWallTs`), R2 (`remoteExitWallTs`), D_rem (`remotePyMonoSec`)
      - T3 (`clientRecvWallTs`), M3 (`clientRecvMonoTs`)
    True offset `theta_H = T_remote - T_client` is strictly bounded in `[theta_min, theta_max] = [R2 - T3, R0 - T0]`.
    Requires `max(|theta_min|, |theta_max|) <= clock_limit_sec` (0.200 s = 200 ms) for BOTH hosts,
    inter-server bound `<= 200 ms`, mandatory session anchor with `|sessionLocalDrift| <= 50.0 ms` (0.050 s),
    no per-call monotonic-vs-wall jump `> 50 ms`, and raw `arrivalWallTs - observedAt >= -0.200 s`.
    NEVER shifts timestamps!
    """
    reasons: list[str] = []
    p_obs = _finite_pos_ts(proxy_observed_at)
    m_obs = _finite_pos_ts(meas_observed_at)
    if p_obs is None or m_obs is None:
        return {
            'trusted': False,
            'clockLimitMs': round(clock_limit_sec * 1000.0, 1),
            'sessionDriftLimitMs': round(max_session_jump_sec * 1000.0, 1),
            'reasons': ['insufficient_clock_evidence:missing_observedAt'],
        }

    # Raw sample-age check on both observedAt timestamps (catches 1.25s future timestamp even before bracket check!)
    for label, h_obs in (('proxy', p_obs), ('measurement', m_obs)):
        raw_age = float(arrival_wall_ts) - h_obs
        if raw_age < -float(clock_limit_sec):
            reasons.append(f'future_timestamp_exceeds_200ms:{label}_age_{round(raw_age * 1000.0, 1)}ms')
        elif raw_age > 4.0:
            reasons.append(f'stale_observedAt:{label}_age_{round(raw_age * 1000.0, 1)}ms')

    # Session cumulative local monotonic-vs-wall drift check (unified 50.0 ms limit + mandatory anchor!)
    session_drift_ms: float | None = None
    has_valid_anchor = False
    if isinstance(session_clock_anchor, dict):
        a_wall = _finite_pos_ts(session_clock_anchor.get('anchorWallTs'))
        a_mono_raw = session_clock_anchor.get('anchorMonoTs')
        a_mono_ok = (
            not isinstance(a_mono_raw, bool)
            and isinstance(a_mono_raw, (int, float))
            and math.isfinite(float(a_mono_raw))
        )
        arr_mono_ok = (
            not isinstance(arrival_mono_ts, bool)
            and isinstance(arrival_mono_ts, (int, float))
            and math.isfinite(float(arrival_mono_ts))
        )
        if a_wall is not None and a_mono_ok and arr_mono_ok:
            has_valid_anchor = True
            d_mono = float(arrival_mono_ts) - float(a_mono_raw)
            if d_mono < -1e-6:
                reasons.append(f'invalid_session_monotonic_regression:{round(d_mono * 1000.0, 3)}ms')
            else:
                d_wall = float(arrival_wall_ts) - float(a_wall)
                drift_s = d_wall - d_mono
                session_drift_ms = round(drift_s * 1000.0, 3)
                # Microsecond-rounded comparison avoids IEEE-754 float64 epoch ULP (~0.24 us) false boundary jitter
                if round(abs(drift_s), 6) > round(float(max_session_jump_sec), 6):
                    reasons.append(
                        f'client_session_clock_jump_or_slew:{session_drift_ms}ms_gt_{round(max_session_jump_sec * 1000.0, 1)}ms'
                    )

    if require_session_clock_anchor and not has_valid_anchor:
        reasons.append('insufficient_clock_evidence:missing_or_incomplete_session_clock_anchor')

    leg_summaries: dict[str, dict[str, Any]] = {}
    for label, brk, h_obs in (('proxy', proxy_clock_bracket, p_obs), ('measurement', meas_clock_bracket, m_obs)):
        if not isinstance(brk, dict):
            reasons.append(f'insufficient_clock_evidence:missing_{label}_bracket')
            continue
        t0 = _finite_pos_ts(brk.get('clientSendWallTs'))
        t3 = _finite_pos_ts(brk.get('clientRecvWallTs'))
        m0 = brk.get('clientSendMonoTs')
        m3 = brk.get('clientRecvMonoTs')
        r0 = _finite_pos_ts(brk.get('remoteEnterWallTs'))
        r1 = _finite_pos_ts(brk.get('remotePyStartWallTs')) or r0
        r2 = _finite_pos_ts(brk.get('remoteExitWallTs'))
        rem_mono = brk.get('remotePyMonoSec')

        if (
            t0 is None or t3 is None or r0 is None or r1 is None or r2 is None
            or isinstance(m0, bool) or not isinstance(m0, (int, float))
            or isinstance(m3, bool) or not isinstance(m3, (int, float))
            or isinstance(rem_mono, bool) or not isinstance(rem_mono, (int, float))
        ):
            reasons.append(f'insufficient_clock_evidence:incomplete_{label}_timestamps')
            continue

        m0_f, m3_f, rem_m_f = float(m0), float(m3), float(rem_mono)
        if m3_f < m0_f or rem_m_f < 0.0:
            reasons.append(f'invalid_monotonic_interval:{label}')
            continue

        # Local call monotonic-vs-wall jump check
        call_wall_dt = t3 - t0
        call_mono_dt = m3_f - m0_f
        if abs(call_wall_dt - call_mono_dt) > float(max_call_jump_sec):
            reasons.append(
                f'client_clock_jump_during_{label}_call:{round((call_wall_dt - call_mono_dt)*1000.0, 2)}ms'
            )

        # Remote monotonic-vs-wall jump check
        rem_wall_dt = r2 - r1
        if r2 < r0 - 0.002 or abs(rem_wall_dt - rem_m_f) > float(max_call_jump_sec):
            reasons.append(
                f'remote_clock_jump_during_{label}_call:{round((rem_wall_dt - rem_m_f)*1000.0, 2)}ms'
            )

        # Verify observedAt lies causally inside [R0, R2]
        if not (r0 - 0.010 <= h_obs <= r2 + 0.010):
            reasons.append(f'observedAt_outside_remote_bracket:{label}')

        theta_min = r2 - t3
        theta_max = r0 - t0
        if theta_min > theta_max + 0.003:
            reasons.append(f'causal_clock_bracket_inversion:{label}')
            continue

        midpoint = 0.5 * (theta_min + theta_max)
        half_unc = max(0.0, 0.5 * (theta_max - theta_min))
        worst_abs = max(abs(theta_min), abs(theta_max))

        leg_summaries[label] = {
            'offsetMinMs': round(theta_min * 1000.0, 2),
            'offsetMidpointMs': round(midpoint * 1000.0, 2),
            'offsetMaxMs': round(theta_max * 1000.0, 2),
            'halfUncertaintyMs': round(half_unc * 1000.0, 2),
            'worstCaseAbsOffsetMs': round(worst_abs * 1000.0, 2),
            'within200msProven': worst_abs <= float(clock_limit_sec),
        }
        if worst_abs > float(clock_limit_sec):
            if abs(midpoint) <= float(clock_limit_sec) and half_unc > 0:
                reasons.append(
                    f'clock_uncertainty_exceeds_200ms:{label}_bracket_[{round(theta_min*1000,1)},{round(theta_max*1000,1)}]ms'
                )
            else:
                reasons.append(
                    f'client_vs_{label}_clock_offset_exceeds_200ms:midpoint_{round(midpoint*1000,1)}ms_worst_{round(worst_abs*1000,1)}ms'
                )

    inter_server_summary: dict[str, Any] | None = None
    if 'proxy' in leg_summaries and 'measurement' in leg_summaries:
        # True `(T_proxy - T_meas) = theta_proxy - theta_meas` (client clock cancels out when calls are concurrent
        # without local jump!): bounded in `[theta_min_p - theta_max_m, theta_max_p - theta_min_m]`
        p_min = leg_summaries['proxy']['offsetMinMs'] / 1000.0
        p_max = leg_summaries['proxy']['offsetMaxMs'] / 1000.0
        m_min = leg_summaries['measurement']['offsetMinMs'] / 1000.0
        m_max = leg_summaries['measurement']['offsetMaxMs'] / 1000.0
        srv_diff_min = p_min - m_max
        srv_diff_max = p_max - m_min
        srv_diff_mid = 0.5 * (srv_diff_min + srv_diff_max)
        srv_worst = max(abs(srv_diff_min), abs(srv_diff_max))
        inter_server_summary = {
            'proxyMinusMeasMinMs': round(srv_diff_min * 1000.0, 2),
            'proxyMinusMeasMidpointMs': round(srv_diff_mid * 1000.0, 2),
            'proxyMinusMeasMaxMs': round(srv_diff_max * 1000.0, 2),
            'worstCaseAbsServerDiffMs': round(srv_worst * 1000.0, 2),
            'within200msProven': srv_worst <= float(clock_limit_sec),
        }
        if srv_worst > float(clock_limit_sec):
            reasons.append(f'inter_server_clock_diff_exceeds_200ms:worst_{round(srv_worst*1000,1)}ms')

    return {
        'trusted': len(reasons) == 0,
        'clockLimitMs': round(clock_limit_sec * 1000.0, 1),
        'sessionDriftLimitMs': round(max_session_jump_sec * 1000.0, 1),
        'sessionAnchorPresent': has_valid_anchor,
        'sessionLocalDriftMs': session_drift_ms,
        'proxyVsClient': leg_summaries.get('proxy'),
        'measurementVsClient': leg_summaries.get('measurement'),
        'interServerBounds': inter_server_summary,
        'reasons': reasons,
    }


# ============================================================================
# 4. Dynamic 900s Schedule, Delayed-Retest, Publication, & Watchdog Budget Engine
# ============================================================================

_VALID_WEEKDAYS = {'mon', 'tue', 'wed', 'thu', 'fri', 'sat', 'sun', 'monday', 'tuesday', 'wednesday', 'thursday', 'friday', 'saturday', 'sunday'}


def _resolve_tz_strict(tz_name: str | None) -> tuple[bool, timezone | ZoneInfo]:
    s = (tz_name or '').strip()
    if not s or s.upper() in ('CST', 'ASIA/SHANGHAI', 'HKT'):
        return True, CST
    if s.upper() in ('UTC', 'GMT', 'Z'):
        return True, timezone.utc
    try:
        return True, ZoneInfo(s)
    except Exception:
        return False, CST


def _resolve_tz(tz_name: str | None) -> timezone | ZoneInfo:
    ok, tz = _resolve_tz_strict(tz_name)
    return tz if ok else CST


def _validate_weekday_token(tok: str) -> bool:
    for part in tok.split(','):
        part = part.strip()
        if not part:
            return False
        if part == '*':
            continue
        segs = part.split('..', 1) if '..' in part else (part.split('-', 1) if '-' in part else [part])
        if any(sg.strip().lower() not in _VALID_WEEKDAYS for sg in segs):
            return False
    return True


def _expand_int_field(expr: str, lo_bound: int, hi_bound: int) -> list[int] | None:
    s = expr.strip()
    if s == '*':
        return list(range(lo_bound, hi_bound + 1))
    vals: set[int] = set()
    for part in s.split(','):
        part = part.strip()
        if not part:
            return None
        step = 1
        if '/' in part:
            base, step_s = part.split('/', 1)
            if not step_s.isdigit() or int(step_s) <= 0:
                return None
            step = int(step_s)
        else:
            base = part
        if base == '*':
            a, b = lo_bound, hi_bound
        elif '..' in base:
            a_s, b_s = base.split('..', 1)
            if not (a_s.isdigit() and b_s.isdigit()):
                return None
            a, b = int(a_s), int(b_s)
        elif base.isdigit():
            a = int(base)
            b = hi_bound if '/' in part else a
        else:
            return None
        if not (lo_bound <= a <= hi_bound and lo_bound <= b <= hi_bound and a <= b):
            return None
        vals.update(range(a, b + 1, step))
    return sorted(vals) if vals else None


def parse_and_expand_oncalendar_strict(
    oncal_spec: Any,
    win_start_ts: float,
    win_end_ts: float,
) -> tuple[bool, str, list[float]]:
    """Strictly validate and expand a systemd `OnCalendar` specification across `[win_start_ts, win_end_ts]`.
    NEVER silently falls back on invalid date, invalid time, or invalid timezone tokens!"""
    if not isinstance(oncal_spec, str) or not oncal_spec.strip():
        return False, 'empty_oncalendar_spec', []
    tokens = oncal_spec.strip().split()
    idx = 0

    if idx < len(tokens) and ':' not in tokens[idx] and not any(ch.isdigit() for ch in tokens[idx]) and tokens[idx] != '*-*-*':
        if not _validate_weekday_token(tokens[idx]):
            return False, f'invalid_weekday_token:{tokens[idx]}', []
        idx += 1

    years_filter: set[int] | None = None
    months_filter: set[int] | None = None
    days_filter: set[int] | None = None
    if idx < len(tokens) and '-' in tokens[idx] and ':' not in tokens[idx]:
        d_parts = tokens[idx].split('-')
        if len(d_parts) != 3:
            return False, f'invalid_date_token:{tokens[idx]}', []
        y_s, m_s, day_s = d_parts
        if y_s != '*':
            ys = _expand_int_field(y_s, 1970, 2100)
            if not ys:
                return False, f'invalid_year_field:{y_s}', []
            years_filter = set(ys)
        ms = _expand_int_field(m_s, 1, 12)
        ds = _expand_int_field(day_s, 1, 31)
        if not ms or not ds:
            return False, f'invalid_month_or_day_field:{tokens[idx]}', []
        months_filter = set(ms)
        days_filter = set(ds)
        idx += 1

    if idx >= len(tokens):
        return False, 'missing_time_token', []

    time_tok = tokens[idx]
    tz_tok = ' '.join(tokens[idx + 1:]).strip() if idx + 1 < len(tokens) else ''
    tz_ok, tz_obj = _resolve_tz_strict(tz_tok)
    if not tz_ok:
        return False, f'invalid_timezone:{tz_tok}', []

    t_parts = time_tok.split(':')
    if len(t_parts) not in (2, 3):
        return False, f'invalid_time_token:{time_tok}', []
    hrs = _expand_int_field(t_parts[0], 0, 23)
    mins = _expand_int_field(t_parts[1], 0, 59)
    secs = _expand_int_field(t_parts[2] if len(t_parts) == 3 else '00', 0, 59)
    if not hrs or not mins or not secs:
        return False, f'invalid_hms_fields:{time_tok}', []

    span_sec = max(0.0, float(win_end_ts) - float(win_start_ts))
    if len(hrs) * len(mins) * len(secs) > 240 and span_sec > 7200.0:
        return True, 'high_frequency_valid', []

    out: list[float] = []
    d0 = datetime.fromtimestamp(float(win_start_ts) - 86400.0, tz_obj).date()
    d1 = datetime.fromtimestamp(float(win_end_ts) + 86400.0, tz_obj).date()
    cur_d = d0
    while cur_d <= d1:
        if (
            (years_filter is None or cur_d.year in years_filter)
            and (months_filter is None or cur_d.month in months_filter)
            and (days_filter is None or cur_d.day in days_filter)
        ):
            for h in hrs:
                for m in mins:
                    for sc in secs:
                        try:
                            ts = datetime(cur_d.year, cur_d.month, cur_d.day, h, m, sc, tzinfo=tz_obj).timestamp()
                        except ValueError:
                            continue
                        if win_start_ts <= ts <= win_end_ts:
                            out.append(round(ts, 3))
        cur_d += timedelta(days=1)
    return True, 'ok', sorted(set(out))


def expand_oncalendar_occurrences_in_window(
    oncal_spec: str,
    win_start_ts: float,
    win_end_ts: float,
    parse_realtime_fn: Callable[[str | None], float | None] | None = None,
) -> list[float]:
    ok, _, out = parse_and_expand_oncalendar_strict(oncal_spec, win_start_ts, win_end_ts)
    return out if ok else []


def parse_systemd_multi_timers_show(
    stdout_txt: str,
    *,
    parse_realtime_fn: Callable[[str | None], float | None],
    parse_duration_fn: Callable[[str | None], float | None],
    host_uptime_sec: float | None = None,
    host_wall_ts: float | None = None,
) -> dict[str, dict[str, Any]]:
    """Parse `systemctl show <unit1.timer> <unit2.timer> ...` blocks into structured dynamic timer metadata."""
    units: dict[str, dict[str, Any]] = {}
    blocks = re.split(r'\n\s*\n', (stdout_txt or '').strip())
    for blk in blocks:
        if not blk.strip():
            continue
        kv: dict[str, str] = {}
        cal_lines: list[str] = []
        mono_lines: list[str] = []
        for ln in blk.splitlines():
            if '=' not in ln:
                continue
            k, v = ln.split('=', 1)
            k, v = k.strip(), v.strip()
            if k == 'TimersCalendar':
                cal_lines.append(v)
            elif k == 'TimersMonotonic':
                mono_lines.append(v)
            else:
                kv[k] = v
        uid = kv.get('Id')
        if not uid:
            continue
        nxt_rt = parse_realtime_fn(kv.get('NextElapseUSecRealtime'))
        last_trig = parse_realtime_fn(kv.get('LastTriggerUSec'))
        rand_sec = parse_duration_fn(kv.get('RandomizedDelayUSec')) or 0.0

        cal_rules = []
        for rc in cal_lines:
            body = rc.strip().strip('{}').strip()
            on_cal = None
            ne_ts = None
            for seg in body.split(';'):
                seg = seg.strip()
                if seg.startswith('OnCalendar='):
                    on_cal = seg.split('=', 1)[1].strip()
                elif seg.startswith('next_elapse='):
                    ne_ts = parse_realtime_fn(seg.split('=', 1)[1].strip())
            if on_cal:
                cal_rules.append({'onCalendar': on_cal, 'nextElapseTs': ne_ts})

        nxt_mono_wall: float | None = None
        nxt_mono_raw = kv.get('NextElapseUSecMonotonic')
        if nxt_mono_raw and host_uptime_sec is not None and host_wall_ts is not None:
            mono_el_sec = parse_duration_fn(nxt_mono_raw)
            if mono_el_sec is not None and mono_el_sec > 0.0:
                boot_wall = float(host_wall_ts) - float(host_uptime_sec)
                cand_wall = round(boot_wall + mono_el_sec, 3)
                if cand_wall > float(host_wall_ts) - 60.0:
                    nxt_mono_wall = cand_wall

        mono_period_sec: float | None = None
        for rm in mono_lines:
            body = rm.strip().strip('{}').strip()
            for seg in body.split(';'):
                seg = seg.strip()
                if seg.startswith('OnUnitActiveUSec='):
                    mono_period_sec = parse_duration_fn(seg.split('=', 1)[1].strip())

        units[uid] = {
            'id': uid,
            'loadState': kv.get('LoadState', ''),
            'activeState': kv.get('ActiveState', ''),
            'subState': kv.get('SubState', ''),
            'active': kv.get('ActiveState') == 'active',
            'nextElapseRealtimeTs': nxt_rt,
            'nextElapseFromMonotonicTs': nxt_mono_wall,
            'lastTriggerTs': last_trig,
            'randomizedDelaySec': rand_sec,
            'calendarRules': cal_rules,
            'monotonicPeriodSec': mono_period_sec,
        }
    return units


def evaluate_dynamic_900s_schedule_and_budgets(
    obs_state: dict[str, Any],
    *,
    ref_wall_ts: float,
    v3_coordinator_mod: Any,
    cf_controlled_probe_mod: Any,
    session_elapsed_mono_sec: float = 0.0,
    block_elapsed_mono_sec: float = 0.0,
    remaining_blocks_needed: int = 5,
    session_budget_sec: float = 900.0,
    block_soft_budget_sec: float = 75.0,
    block_hard_budget_sec: float = 90.0,
    timer_cushion_sec: float = 18.0,
    min_clear_sec: float = 16.0,
) -> dict[str, Any]:
    """Dynamically check NSB, HK-Watch, delayed Retest (including >30min Stage 0/1 retests), and Proxy
    Publication conflicts across the entire remaining `900 s` budget horizon, AND recompute `18 s` watchdog
    protection, `16 s` minimum clear time, and `75 / 90 / 900 s` budgets."""
    conflicts: list[str] = []
    rem_session_sec = max(0.0, float(session_budget_sec) - float(session_elapsed_mono_sec))
    horizon_end_ts = float(ref_wall_ts) + rem_session_sec

    dyn_sched = obs_state.get('dynamicScheduleEvidence')
    if not isinstance(dyn_sched, dict) or dyn_sched.get('scheduleEvidenceComplete') is not True:
        conflicts.append('missing_or_incomplete_dynamic_schedule_evidence')
        dyn_sched = {}

    # 1. Dynamic NSB schedule + active/interrupted state + recent slot pipeline shadow
    nsb_cfg = dyn_sched.get('nsbScheduleConfig')
    nsb_state = dyn_sched.get('nsbScheduleState') or {}
    pq_meta = dyn_sched.get('proxyQualityMeta') or {}
    retest_pend = dyn_sched.get('retestPending')
    retest_act = dyn_sched.get('retestActive') or {}
    meas_timers = dyn_sched.get('measurementTimers') or {}
    proxy_timers = dyn_sched.get('proxyTimers') or {}
    meas_ledger_tail = dyn_sched.get('measLedgerTailByCategory') or {}

    proxy_status_gen = _positive_int_generation(obs_state.get('statusRawGeneration'))

    # 1a. Active or recovering NSB run
    if nsb_state.get('status') == 'in_flight':
        conflicts.append(f"nsb_scan_in_flight:{nsb_state.get('slotKey') or 'active'}({nsb_state.get('phase') or 'run'})")
    elif nsb_state.get('status') == 'interrupted' and not nsb_state.get('hasPublishedGen'):
        slot_u = float(nsb_state.get('slotUnix') or 0.0)
        if slot_u > 0 and (ref_wall_ts - slot_u) <= 4500.0:
            conflicts.append(f"nsb_scan_interrupted_recovery_pending:{nsb_state.get('slotKey')}")

    # 1b. Delayed Retest (Stage 0 10MB +300s, Stage 1 20MB +420s, MAX_DEFER_AGE_SEC=2100s) & Pending Publication
    # Covers 19:55:37, 20:41:37, 22:04:37–22:06:21+ deterministically!
    if isinstance(retest_pend, dict) and retest_pend:
        conflicts.append(
            f"delayed_retest_pending_in_pipeline:gen={retest_pend.get('manifestAnonGen')}"
            f"(s0={retest_pend.get('stage0DoneCount')},s1={retest_pend.get('stage1DoneCount')})"
        )

    pq_gen = _positive_int_generation(pq_meta.get('generatedAt'))
    act_gen = _positive_int_generation(retest_act.get('generatedAt'))
    if pq_gen is not None:
        if act_gen != pq_gen or retest_act.get('hasCandidateReview') is not True:
            conflicts.append(f"retest_not_yet_completed_for_exported_manifest:{anon_generation(pq_gen)}")
        elif proxy_status_gen is not None and pq_gen > proxy_status_gen:
            conflicts.append(
                f"proxy_publication_pending_after_retest:meas_{anon_generation(pq_gen)}_gt_proxy_{anon_generation(proxy_status_gen)}"
            )

    # Cross-check measurement download-ledger tail: if `nsb-scan` wrote records for a generation not yet published on proxy,
    # or `retest` ran within last 90s while proxy update is still catching up
    last_nsb_rec = meas_ledger_tail.get('nsb-scan')
    if isinstance(last_nsb_rec, dict):
        nsb_rec_gen = str(last_nsb_rec.get('anonGen') or '')
        nsb_rec_end = float(last_nsb_rec.get('taskEndTs') or 0.0)
        cur_p_anon = str(obs_state.get('currentGeneration') or '')
        if (
            nsb_rec_gen.startswith('G-')
            and nsb_rec_gen not in ('G-00000000', cur_p_anon)
            and (ref_wall_ts - nsb_rec_end) <= 3000.0
        ):
            conflicts.append(f'ledger_unsettled_nsb_generation_not_on_proxy:{nsb_rec_gen}')

    last_retest_rec = meas_ledger_tail.get('retest')
    if isinstance(last_retest_rec, dict):
        rt_end = float(last_retest_rec.get('taskEndTs') or 0.0)
        rt_gen = str(last_retest_rec.get('anonGen') or '')
        if (ref_wall_ts - rt_end) <= 45.0:
            conflicts.append(f'recent_retest_transfer_within_45s_cooldown:{rt_gen}')

    # 1c. Upcoming NSB slots across `[ref_wall_ts - 60s, horizon_end_ts + 30s]`
    next_nsb_ts: float | None = None
    if not isinstance(nsb_cfg, dict):
        conflicts.append('nsb_schedule_config_missing')
    elif nsb_cfg.get('enabled') is True:
        tz_nsb = _resolve_tz(nsb_cfg.get('timezone'))
        times_list = nsb_cfg.get('times') or []
        if not isinstance(times_list, list) or not times_list:
            conflicts.append('nsb_schedule_times_empty')
        else:
            nsb_occ: list[tuple[float, str]] = []
            d_start = datetime.fromtimestamp(ref_wall_ts - 86400.0, tz_nsb).date()
            d_end = datetime.fromtimestamp(horizon_end_ts + 86400.0, tz_nsb).date()
            cd = d_start
            while cd <= d_end:
                for t_str in times_list:
                    if not isinstance(t_str, str) or ':' not in t_str:
                        continue
                    hh_s, mm_s = t_str.strip().split(':', 1)[:2]
                    if hh_s.isdigit() and mm_s.isdigit():
                        dt_slot = datetime(cd.year, cd.month, cd.day, int(hh_s), int(mm_s), 0, tzinfo=tz_nsb)
                        nsb_occ.append((dt_slot.timestamp(), f"{cd.isoformat()} {t_str.strip()}"))
                cd += timedelta(days=1)
            nsb_occ.sort()
            future_nsb = [ts for ts, _ in nsb_occ if ts >= ref_wall_ts - 5.0]
            if future_nsb:
                next_nsb_ts = round(future_nsb[0], 3)
            for slot_ts, slot_lbl in nsb_occ:
                # Forward collision inside remaining 900s session budget (+30s pre-slot buffer)
                if (ref_wall_ts - 60.0) <= slot_ts <= (horizon_end_ts + 30.0):
                    conflicts.append(
                        f"nsb_scheduled_within_900s_budget:{slot_lbl}(in_{round(slot_ts - ref_wall_ts, 1)}s)"
                    )
                # Trailing pipeline guard: if a slot started within the last 45 minutes AND its `slotKey` has NOT
                # been both published & reviewed & applied on proxy `status.json`, block!
                elif (ref_wall_ts - 2700.0) <= slot_ts < (ref_wall_ts - 60.0):
                    slot_settled = (
                        nsb_state.get('slotKey') == slot_lbl
                        and nsb_state.get('status') == 'published'
                        and pq_gen is not None
                        and act_gen == pq_gen
                        and retest_act.get('hasCandidateReview') is True
                        and proxy_status_gen is not None
                        and proxy_status_gen >= pq_gen
                        and not retest_pend
                    )
                    if not slot_settled:
                        conflicts.append(f"nsb_pipeline_not_yet_settled_since_{slot_lbl}")

    # 2. Dynamic `cfdata-hk-watch.timer` across `[ref_wall_ts, horizon_end_ts]` (Fail-Closed P0 Fix)
    hk_timer = meas_timers.get('cfdata-hk-watch.timer')
    next_hk_ts: float | None = None
    if not isinstance(hk_timer, dict) or hk_timer.get('active') is not True:
        conflicts.append('hk_watch_timer_state_unknown_or_inactive')
    else:
        if hk_timer.get('subState') == 'running':
            conflicts.append('hk_watch_timer_currently_running')

        hk_rand = float(hk_timer.get('randomizedDelaySec') or 0.0)
        hk_candidates: set[float] = set()
        usable_future_hk: set[float] = set()

        has_nxt_field = ('nextElapseRealtimeTs' in hk_timer)
        has_cal_field = ('calendarRules' in hk_timer and isinstance(hk_timer.get('calendarRules'), list))
        if not has_nxt_field or not has_cal_field:
            conflicts.append('hk_watch_timer_missing_schedule_fields')

        if has_nxt_field and hk_timer.get('nextElapseRealtimeTs') is not None:
            nxt_raw = hk_timer.get('nextElapseRealtimeTs')
            nxt_val = _finite_pos_ts(nxt_raw)
            if nxt_val is None:
                conflicts.append('hk_watch_next_elapse_parse_invalid')
            elif nxt_val <= float(ref_wall_ts):
                conflicts.append(f'hk_watch_next_elapse_in_past:{round(nxt_val - float(ref_wall_ts), 3)}s')
                hk_candidates.add(nxt_val)
            else:
                hk_candidates.add(nxt_val)
                usable_future_hk.add(nxt_val)

        if has_cal_field:
            for rule in hk_timer['calendarRules']:
                if not isinstance(rule, dict):
                    conflicts.append('hk_watch_calendar_rule_not_dict')
                    continue
                has_rule_source = False
                if 'nextElapseTs' in rule and rule.get('nextElapseTs') is not None:
                    rne_val = _finite_pos_ts(rule.get('nextElapseTs'))
                    if rne_val is None:
                        conflicts.append('hk_watch_rule_next_elapse_parse_invalid')
                    elif rne_val <= float(ref_wall_ts):
                        conflicts.append(f'hk_watch_rule_next_elapse_in_past:{round(rne_val - float(ref_wall_ts), 3)}s')
                        hk_candidates.add(rne_val)
                    else:
                        has_rule_source = True
                        hk_candidates.add(rne_val)
                        usable_future_hk.add(rne_val)

                if 'onCalendar' in rule:
                    oc_raw = rule.get('onCalendar')
                    oc_ok, oc_err, oc_win = parse_and_expand_oncalendar_strict(
                        oc_raw, float(ref_wall_ts) - 300.0, float(horizon_end_ts) + 300.0
                    )
                    if not oc_ok:
                        conflicts.append(f'hk_watch_calendar_rule_parse_failed:{oc_err}')
                    else:
                        has_rule_source = True
                        for occ in oc_win:
                            hk_candidates.add(occ)
                        _, _, oc_future_8d = parse_and_expand_oncalendar_strict(
                            oc_raw, float(ref_wall_ts) + 0.001, float(ref_wall_ts) + 8.0 * 86400.0
                        )
                        if not oc_future_8d:
                            conflicts.append('hk_watch_calendar_rule_produces_no_future_occurrence')
                        else:
                            usable_future_hk.update(oc_future_8d)

                if not has_rule_source and 'onCalendar' not in rule:
                    conflicts.append('hk_watch_calendar_rule_empty_entry')

        if not usable_future_hk:
            conflicts.append('hk_watch_active_without_usable_next_elapse_or_valid_calendar_rules')
        else:
            next_hk_ts = round(min(usable_future_hk), 3)

        for h_ts in sorted(hk_candidates):
            # Each hk-watch run spans ~100–160s; reject if a recent trigger is still in its 160s window or
            # if an upcoming trigger starts within `[ref_wall_ts, horizon_end_ts + 20s]`!
            if (h_ts - 20.0) <= horizon_end_ts and (h_ts + 160.0 + hk_rand) >= ref_wall_ts:
                if h_ts >= ref_wall_ts:
                    conflicts.append(f"hk_watch_scheduled_within_900s_budget:in_{round(h_ts - ref_wall_ts, 1)}s")
                else:
                    last_hk = meas_ledger_tail.get('hk-watch') or {}
                    hk_last_end = float(last_hk.get('taskEndTs') or 0.0)
                    if obs_state.get('measurementBusy') or hk_last_end < h_ts:
                        conflicts.append(f"hk_watch_recently_triggered_active_or_settling:{round(ref_wall_ts - h_ts, 1)}s_ago")

    # 3. Dynamic `cfdata-retest.timer` & `cf-haproxy-update.timer` health check
    rt_timer = meas_timers.get('cfdata-retest.timer')
    if not isinstance(rt_timer, dict) or rt_timer.get('active') is not True:
        conflicts.append('retest_timer_state_unknown_or_inactive')
    upd_timer = proxy_timers.get('cf-haproxy-update.timer')
    if not isinstance(upd_timer, dict) or upd_timer.get('active') is not True:
        conflicts.append('proxy_update_timer_state_unknown_or_inactive')

    # 4. Watchdog `18 s` protection cushion, `16 s` min clear, & per-block `75 / 90 / 900 s` dynamic budget accounting
    t_ok, wd_clear, rem_tick, in_prot, t_rsn = v3_coordinator_mod.validate_and_compute_watchdog_clear_time_sec(
        obs_state, float(ref_wall_ts), float(timer_cushion_sec)
    )
    wd_period = int(obs_state.get('watchdogTimerPeriodSec') or 0) if t_ok else 0
    wd_rand = float(obs_state.get('watchdogRandomizedDelaySec') or 5.0) if t_ok else 5.0

    rem_block_soft = max(0.0, float(block_soft_budget_sec) - float(block_elapsed_mono_sec))
    rem_block_hard = max(0.0, float(block_hard_budget_sec) - float(block_elapsed_mono_sec))
    eff_clear_now = max(0.0, wd_clear) if (t_ok and not in_prot) else 0.0

    eff_soft_now = round(min(rem_block_soft, rem_session_sec, eff_clear_now), 3)
    eff_hard_now = round(min(rem_block_hard, rem_session_sec, eff_clear_now), 3)
    meets_min_clear_16s = bool(t_ok and (not in_prot) and (wd_clear >= float(min_clear_sec)) and (rem_session_sec >= float(min_clear_sec)))

    # Multi-cycle clear-time capacity inside `rem_session_sec`:
    # Each full watchdog cycle of period P has usable clear time `~(P - wd_rand - timer_cushion_sec - 6.0s_wd_exec)`.
    est_watchdog_exec_sec = 6.0
    per_full_cycle_clear = max(0.0, float(wd_period) - wd_rand - float(timer_cushion_sec) - est_watchdog_exec_sec) if wd_period > 0 else 0.0
    after_cur_tick_rem = max(0.0, rem_session_sec - max(0.0, rem_tick)) if t_ok else 0.0
    full_future_cycles = int(after_cur_tick_rem // wd_period) if wd_period > 0 else 0
    tail_rem = (after_cur_tick_rem - full_future_cycles * wd_period) if wd_period > 0 else 0.0
    tail_clear = max(0.0, min(per_full_cycle_clear, tail_rem - wd_rand - est_watchdog_exec_sec))
    total_clear_capacity_in_900s = round(eff_clear_now + (full_future_cycles * per_full_cycle_clear) + tail_clear, 2)

    # Check if remaining blocks can fit inside remaining 900s clear capacity (at least 16s * 4 = 64s min or 75s soft per block?
    # Note: 5 blocks * 75s soft ceiling = 375s <= ~670s total clear capacity across seven 120s cycles in 900s!)
    min_required_clear_for_remaining_blocks = float(max(0, int(remaining_blocks_needed))) * float(block_soft_budget_sec)
    budget_900s_feasible = (total_clear_capacity_in_900s >= min_required_clear_for_remaining_blocks) if remaining_blocks_needed > 0 else True
    if not budget_900s_feasible:
        conflicts.append(
            f'insufficient_cumulative_clear_capacity_in_remaining_900s:'
            f'cap_{total_clear_capacity_in_900s}s_need_{round(min_required_clear_for_remaining_blocks,1)}s'
        )

    return {
        'horizonClear900s': len(conflicts) == 0,
        'conflictReasons': conflicts,
        'nextScheduledNsbTs': next_nsb_ts,
        'nextScheduledHkWatchTs': next_hk_ts,
        'budgetAccounting': {
            'watchdogTimerTrusted': t_ok,
            'watchdogTimerPeriodSec': wd_period if t_ok else None,
            'remToWatchdogTickSec': round(rem_tick, 3) if t_ok else None,
            'watchdogProtectionCushionSec': float(timer_cushion_sec),
            'inWatchdog18sProtectionZone': in_prot if t_ok else True,
            'usableWatchdogClearSecNow': round(wd_clear, 3) if t_ok else None,
            'minClearRequiredBeforeDispatchSec': float(min_clear_sec),
            'meetsMinClear16sNow': meets_min_clear_16s,
            'remainingSessionWallBudgetSec': round(rem_session_sec, 3),
            'effectiveBlockSoftBudgetNowSec': eff_soft_now,
            'effectiveBlockHardBudgetNowSec': eff_hard_now,
            'full75sSoftBlockFitsCurrentCycle': bool(eff_clear_now >= float(block_soft_budget_sec)),
            'estimatedPerCycleClearSec': round(per_full_cycle_clear, 2),
            'totalClearCapacityInRemainingSessionSec': total_clear_capacity_in_900s,
            'remainingBlocksNeeded': int(remaining_blocks_needed),
            'cumulative900sBudgetFeasible': budget_900s_feasible,
        },
    }


# ============================================================================
# 5. Dual-Host Merge, 3-Gate Evaluator, & Fault vs Expected-Rejection Classifier
# ============================================================================

def apply_executor_local_path_verification(
    obs_doc: dict[str, Any],
    local_fixed_target_evidence_spec: dict[str, Any] | None,
    *,
    proc_root: Path = Path('/proc'),
    require_real_xray_evidence: bool = True,
) -> dict[str, Any]:
    """Integrate executor-local Xray path verification onto a dual-host SSH observation result
    (`proxy_bundle` returned from remote SSH with `fixed_target_evidence_spec=None`)."""
    if not isinstance(obs_doc, dict) or obs_doc.get('ok') is not True or obs_doc.get('routeCrossCheckOk') is not True:
        return obs_doc
    if local_fixed_target_evidence_spec is None:
        obs_doc['localPathVerificationIntegrated'] = False
        return obs_doc

    pri_anon_map = {
        row['slot']: row['anonEndpoint']
        for row in (obs_doc.get('sanitizedSlotTable') or [])
        if isinstance(row, dict) and row.get('role') == 'primary'
    }
    bk_anon_map = {
        row['slot']: row['anonEndpoint']
        for row in (obs_doc.get('sanitizedSlotTable') or [])
        if isinstance(row, dict) and row.get('role') == 'backup'
    }
    up_primaries = list(obs_doc.get('upPrimaries') or [])
    active_backup = obs_doc.get('activeBackup')
    active_backup_known = bool(obs_doc.get('activeBackupKnown'))
    cur_gen = obs_doc.get('currentGeneration')

    ev_chain = verify_fixed_target_evidence_chain(
        local_fixed_target_evidence_spec,
        primary_slot_to_anon_ep=pri_anon_map,
        backup_slot_to_anon_ep=bk_anon_map,
        up_primaries=up_primaries,
        active_backup=active_backup,
        active_backup_known=active_backup_known,
        current_generation=cur_gen,
        proc_root=proc_root,
        require_real_xray_evidence=require_real_xray_evidence,
    )
    if ev_chain['verified'] is True:
        obs_doc['activePrimarySlot'] = ev_chain['matchedSlot']
        obs_doc['activePrimaryEndpoint'] = ev_chain['matchedAnonEndpoint']
        obs_doc['fixedPathConfirmed'] = True
        obs_doc['fixedPathReason'] = ev_chain['reason']
    else:
        obs_doc['activePrimarySlot'] = None
        obs_doc['activePrimaryEndpoint'] = None
        obs_doc['fixedPathConfirmed'] = False
        obs_doc['fixedPathReason'] = f"fixed_target_evidence_chain_rejected:{ev_chain['reason']}"
    obs_doc['fixedTargetEvidenceChain'] = ev_chain
    obs_doc['localPathVerificationIntegrated'] = True
    return obs_doc


def is_strict_bool_true(val: Any) -> bool:
    """Return True ONLY when `val` is explicitly boolean `True` (rejecting None, 0, 1, 'true', 'false', False)."""
    return type(val) is bool and val is True


def is_strict_nonneg_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool) and val >= 0


def _compute_v3_ledger_hash_readonly(rec: dict[str, Any]) -> str:
    ts_ms = int(round(float(rec.get('taskStartTs') or 0.0) * 1000.0))
    te_ms = int(round(float(rec.get('taskEndTs') or 0.0) * 1000.0))
    canonical = (
        f"{int(rec['seq'])}|{rec['prevHash']}|{rec['hostScope']}|{rec['category']}|"
        f"{int(rec.get('roundIndex') or 0)}|{ts_ms}|{te_ms}|"
        f"{int(rec.get('requestedBytes') or 0)}|{int(rec.get('receivedBytes') or 0)}|"
        f"{int(rec.get('httpStatus') or 0)}|{int(rec.get('exitCode') or 0)}|"
        f"{rec.get('status') or ''}|{rec.get('anonEndpoint') or 'EP-none'}|{rec.get('anonGen') or 'G-00000000'}"
    )
    return hashlib.sha256(canonical.encode('utf-8')).hexdigest()[:16]


def capture_explicit_ledger_snapshot_readonly(
    state_dir: Path,
    host_scope: str,
    *,
    since_seq: int | None = None,
    max_retries: int = 3,
    retry_sleep_sec: float = 0.008,
) -> dict[str, Any]:
    """Strictly read-only 3-step (`meta_pre -> jsonl -> meta_post`) ledger snapshot fence.

    Establishes an explicit, closed snapshot boundary under concurrent appends without writing
    any files or acquiring exclusive locks:
    - Retries up to `max_retries` if a writer is caught mid-append (torn trailing line without `\\n`,
      `jsonl` committed ahead of `meta.json`, or `meta_pre != meta_post`).
    - Fails closed (`ledgerSnapshotConsistent=False`) whenever the snapshot boundary cannot be
      unambiguously closed, if `lastSeq` regresses, if any record hash/chain is invalid, or if
      concurrent compaction evicted unread sequence numbers above `since_seq`.
    - Never substitutes an old cursor or `0` for missing/corrupt sequence metadata.
    """
    if since_seq is not None and not is_strict_nonneg_int(since_seq):
        return {
            'ledgerReadable': False,
            'ledgerHealthy': False,
            'ledgerSnapshotConsistent': False,
            'ledgerSnapshotBoundaryMode': 'invalid_since_seq',
            'ledgerSnapshotReason': 'invalid_since_seq_argument',
            'ledgerSeq': None,
            'ledgerWatermarkTs': None,
            'newLedgerRecords': None,
        }

    meta_path = state_dir / 'download-ledger-meta.json'
    ledger_path = state_dir / 'download-ledger.jsonl'
    anomaly_path = state_dir / 'download-ledger-anomaly.json'
    if not state_dir.is_dir() or not meta_path.is_file() or not ledger_path.is_file():
        return {
            'ledgerReadable': False,
            'ledgerHealthy': False,
            'ledgerSnapshotConsistent': False,
            'ledgerSnapshotBoundaryMode': 'missing_files',
            'ledgerSnapshotReason': 'missing_ledger_or_meta_file',
            'ledgerSeq': None,
            'ledgerWatermarkTs': None,
            'newLedgerRecords': None,
        }

    last_ambiguous_reason = 'unsettled_concurrent_append'
    tries = max(1, int(max_retries))
    for attempt_idx in range(tries):
        try:
            meta_pre = json.loads(meta_path.read_text(encoding='utf-8'))
            raw_bytes = ledger_path.read_bytes()
            meta_post = json.loads(meta_path.read_text(encoding='utf-8'))
            has_anomaly_sidecar = anomaly_path.is_file()
        except Exception as exc:
            last_ambiguous_reason = f'read_or_json_error:{type(exc).__name__}'
            if attempt_idx + 1 < tries:
                time.sleep(retry_sleep_sec)
                continue
            return {
                'ledgerReadable': False,
                'ledgerHealthy': False,
                'ledgerSnapshotConsistent': False,
                'ledgerSnapshotBoundaryMode': 'io_or_parse_error',
                'ledgerSnapshotReason': last_ambiguous_reason,
                'ledgerSeq': None,
                'ledgerWatermarkTs': None,
                'newLedgerRecords': None,
            }

        if not isinstance(meta_pre, dict) or not isinstance(meta_post, dict):
            return {
                'ledgerReadable': False,
                'ledgerHealthy': False,
                'ledgerSnapshotConsistent': False,
                'ledgerSnapshotBoundaryMode': 'invalid_meta_dict',
                'ledgerSnapshotReason': 'meta_not_json_object',
                'ledgerSeq': None,
                'ledgerWatermarkTs': None,
                'newLedgerRecords': None,
            }

        pre_seq = meta_pre.get('lastSeq')
        post_seq = meta_post.get('lastSeq')
        if not is_strict_nonneg_int(pre_seq) or not is_strict_nonneg_int(post_seq):
            return {
                'ledgerReadable': True,
                'ledgerHealthy': False,
                'ledgerSnapshotConsistent': False,
                'ledgerSnapshotBoundaryMode': 'invalid_meta_lastSeq',
                'ledgerSnapshotReason': 'meta_lastSeq_missing_or_non_integer',
                'ledgerSeq': None,
                'ledgerWatermarkTs': None,
                'newLedgerRecords': None,
            }

        wm_raw = meta_post.get('lastHeartbeatTs') if meta_post.get('lastHeartbeatTs') is not None else meta_post.get('watermarkTs')
        wm_val = float(wm_raw) if isinstance(wm_raw, (int, float)) and not isinstance(wm_raw, bool) else None
        meta_healthy = (
            bool(meta_post.get('initialized'))
            and meta_post.get('collectorHealthy') is True
            and not meta_post.get('anomalyReasons')
            and not has_anomaly_sidecar
            and int(meta_post.get('corruptDroppedCount') or 0) == 0
            and int(meta_post.get('duplicateSeqConflictCount') or 0) == 0
        )

        if post_seq < pre_seq:
            return {
                'ledgerReadable': True,
                'ledgerHealthy': False,
                'ledgerSnapshotConsistent': False,
                'ledgerSnapshotBoundaryMode': 'meta_seq_regressed',
                'ledgerSnapshotReason': f'meta_lastSeq_regressed_during_read:{pre_seq}->{post_seq}',
                'ledgerSeq': post_seq,
                'ledgerWatermarkTs': wm_val,
                'newLedgerRecords': None,
            }

        # Torn trailing line without terminating newline -> writer mid-write!
        if raw_bytes and not raw_bytes.endswith(b'\n'):
            last_ambiguous_reason = 'concurrent_append_torn_trailing_line_without_newline'
            if attempt_idx + 1 < tries:
                time.sleep(retry_sleep_sec)
                continue
            return {
                'ledgerReadable': True,
                'ledgerHealthy': meta_healthy,
                'ledgerSnapshotConsistent': False,
                'ledgerSnapshotBoundaryMode': 'ambiguous_torn_tail',
                'ledgerSnapshotReason': last_ambiguous_reason,
                'ledgerSeq': post_seq,
                'ledgerWatermarkTs': wm_val,
                'newLedgerRecords': None,
            }

        ordered_recs: list[dict[str, Any]] = []
        parse_corrupt = False
        prev_s: int | None = None
        prev_h: str | None = None
        for ln in raw_bytes.decode('utf-8', errors='strict').splitlines() if raw_bytes else []:
            s_ln = ln.strip()
            if not s_ln:
                continue
            try:
                rec = json.loads(s_ln)
            except Exception:
                parse_corrupt = True
                break
            r_seq = rec.get('seq')
            if not is_strict_nonneg_int(r_seq) or r_seq <= 0:
                parse_corrupt = True
                break
            r_hash = str(rec.get('recordHash') or '')
            r_prev = str(rec.get('prevHash') or '')
            if not r_hash or _compute_v3_ledger_hash_readonly(rec) != r_hash:
                parse_corrupt = True
                break
            if prev_s is not None and (r_seq != prev_s + 1 or r_prev != prev_h):
                parse_corrupt = True
                break
            prev_s = r_seq
            prev_h = r_hash
            ordered_recs.append(rec)

        if parse_corrupt or not meta_healthy:
            return {
                'ledgerReadable': True,
                'ledgerHealthy': False,
                'ledgerSnapshotConsistent': False,
                'ledgerSnapshotBoundaryMode': 'corrupt_or_unhealthy_ledger',
                'ledgerSnapshotReason': 'corrupt_jsonl_chain_or_unhealthy_meta',
                'ledgerSeq': post_seq,
                'ledgerWatermarkTs': wm_val,
                'newLedgerRecords': None,
            }

        post_hash = str(meta_post.get('lastHash') or '')
        if post_seq == 0:
            if len(ordered_recs) == 0 and post_hash == 'GENESIS':
                new_recs: list[dict[str, Any]] | None = None
                if since_seq is not None:
                    if since_seq > 0:
                        return {
                            'ledgerReadable': True,
                            'ledgerHealthy': True,
                            'ledgerSnapshotConsistent': False,
                            'ledgerSnapshotBoundaryMode': 'snapshot_behind_since_seq',
                            'ledgerSnapshotReason': f'snapshot_seq_0_lt_since_seq_{since_seq}',
                            'ledgerSeq': 0,
                            'ledgerWatermarkTs': wm_val,
                            'newLedgerRecords': None,
                        }
                    new_recs = []
                return {
                    'ledgerReadable': True,
                    'ledgerHealthy': True,
                    'ledgerSnapshotConsistent': True,
                    'ledgerSnapshotBoundaryMode': 'quiescent_genesis',
                    'ledgerSnapshotReason': 'ok',
                    'ledgerSeq': 0,
                    'ledgerWatermarkTs': wm_val,
                    'newLedgerRecords': new_recs,
                }
            last_ambiguous_reason = f'concurrent_append_jsonl_nonempty_len_{len(ordered_recs)}_while_meta_seq_0'
            if attempt_idx + 1 < tries:
                time.sleep(retry_sleep_sec)
                continue
            break

        # post_seq > 0
        if not ordered_recs:
            return {
                'ledgerReadable': True,
                'ledgerHealthy': False,
                'ledgerSnapshotConsistent': False,
                'ledgerSnapshotBoundaryMode': 'empty_jsonl_with_positive_meta',
                'ledgerSnapshotReason': f'empty_jsonl_with_meta_lastSeq_{post_seq}',
                'ledgerSeq': post_seq,
                'ledgerWatermarkTs': wm_val,
                'newLedgerRecords': None,
            }

        tail_seq = int(ordered_recs[-1]['seq'])
        tail_hash = str(ordered_recs[-1]['recordHash'])
        if tail_seq != post_seq or tail_hash != post_hash:
            last_ambiguous_reason = f'concurrent_append_meta_jsonl_mismatch:jsonlTail={tail_seq},metaPost={post_seq}'
            if attempt_idx + 1 < tries:
                time.sleep(retry_sleep_sec)
                continue
            break

        # Closed, hash-verified snapshot at `snapshotSeq == post_seq == tail_seq`!
        # If `pre_seq < post_seq` on an early attempt, retry once if attempts remain so quiescent `pre == post` is preferred;
        # even on final attempt, `tail_seq == post_seq` and `tail_hash == post_hash` proves Step W1 + Step W2 both committed cleanly!
        if pre_seq < post_seq and attempt_idx + 1 < tries:
            time.sleep(retry_sleep_sec)
            continue

        boundary_mode = 'quiescent_exact' if pre_seq == post_seq else 'concurrent_append_settled_at_meta_post'
        new_recs_out: list[dict[str, Any]] | None = None
        if since_seq is not None:
            if post_seq < since_seq:
                return {
                    'ledgerReadable': True,
                    'ledgerHealthy': True,
                    'ledgerSnapshotConsistent': False,
                    'ledgerSnapshotBoundaryMode': 'snapshot_behind_since_seq',
                    'ledgerSnapshotReason': f'snapshot_seq_{post_seq}_lt_since_seq_{since_seq}',
                    'ledgerSeq': post_seq,
                    'ledgerWatermarkTs': wm_val,
                    'newLedgerRecords': None,
                }
            sliced = [r for r in ordered_recs if int(r['seq']) > since_seq]
            exp_n = post_seq - since_seq
            if len(sliced) != exp_n or [int(r['seq']) for r in sliced] != list(range(since_seq + 1, post_seq + 1)):
                return {
                    'ledgerReadable': True,
                    'ledgerHealthy': True,
                    'ledgerSnapshotConsistent': False,
                    'ledgerSnapshotBoundaryMode': 'concurrent_compaction_evicted_unread_seq',
                    'ledgerSnapshotReason': f'missing_contiguous_records_between_{since_seq}_and_{post_seq}',
                    'ledgerSeq': post_seq,
                    'ledgerWatermarkTs': wm_val,
                    'newLedgerRecords': None,
                }
            new_recs_out = sliced

        return {
            'ledgerReadable': True,
            'ledgerHealthy': True,
            'ledgerSnapshotConsistent': True,
            'ledgerSnapshotBoundaryMode': boundary_mode,
            'ledgerSnapshotReason': 'ok',
            'ledgerSeq': post_seq,
            'ledgerWatermarkTs': wm_val,
            'newLedgerRecords': new_recs_out,
        }

    return {
        'ledgerReadable': True,
        'ledgerHealthy': True,
        'ledgerSnapshotConsistent': False,
        'ledgerSnapshotBoundaryMode': 'ambiguous_concurrent_append_unsettled',
        'ledgerSnapshotReason': last_ambiguous_reason,
        'ledgerSeq': None,
        'ledgerWatermarkTs': None,
        'newLedgerRecords': None,
    }


def merge_dual_host_and_map_route(
    proxy_bundle: dict[str, Any],
    meas_dump: dict[str, Any],
    *,
    arrival_wall_ts: float,
    arrival_mono_ts: float | None = None,
    call_elapsed_sec: float,
    proxy_clock_bracket: dict[str, Any] | None = None,
    meas_clock_bracket: dict[str, Any] | None = None,
    session_clock_anchor: dict[str, float] | None = None,
    clock_limit_sec: float = CLOCK_LIMIT_SEC,
    max_session_jump_sec: float = SESSION_DRIFT_LIMIT_SEC,
    require_session_clock_anchor: bool = True,
    local_fixed_target_evidence_spec: dict[str, Any] | None = None,
    proc_root: Path = Path('/proc'),
    require_real_xray_evidence: bool = True,
) -> dict[str, Any]:
    meta_timing = {
        'arrivalWallTs': round(float(arrival_wall_ts), 6),
        'arrivalMonoTs': round(float(arrival_mono_ts), 6) if isinstance(arrival_mono_ts, (int, float)) and not isinstance(arrival_mono_ts, bool) else None,
        'observerCallElapsedSec': round(float(call_elapsed_sec), 4),
        'observerCallElapsedMs': round(float(call_elapsed_sec) * 1000.0, 2),
    }
    if not isinstance(proxy_bundle, dict) or proxy_bundle.get('ok') is not True:
        err = (proxy_bundle or {}).get('error') if isinstance(proxy_bundle, dict) else 'proxy_invalid_response'
        out = {
            'ok': False,
            'collectionFault': True,
            'error': str(err or 'proxy_not_ok'),
            **meta_timing,
        }
        if isinstance(proxy_bundle, dict):
            for k in ('sandwichConsistent', 'sandwichDriftReasons', 'proxyCurrentManifestExists', 'routeCrossCheckReason'):
                if k in proxy_bundle:
                    out[k] = proxy_bundle[k]
        return out

    if not isinstance(meas_dump, dict) or meas_dump.get('ok') is not True:
        err = (meas_dump or {}).get('error') if isinstance(meas_dump, dict) else 'meas_invalid_response'
        return {
            'ok': False,
            'collectionFault': True,
            'error': f"measurement_host_error:{err or 'not_ok'}",
            **meta_timing,
        }

    p_obs = _finite_pos_ts(proxy_bundle.get('observedAt'))
    m_obs = _finite_pos_ts(meas_dump.get('observedAt'))
    if p_obs is None or m_obs is None:
        return {
            'ok': False,
            'collectionFault': True,
            'error': 'missing_host_observedAt',
            **meta_timing,
        }

    clock_check = verify_dual_host_clock_bounds(
        proxy_clock_bracket=proxy_clock_bracket,
        meas_clock_bracket=meas_clock_bracket,
        proxy_observed_at=p_obs,
        meas_observed_at=m_obs,
        arrival_wall_ts=float(arrival_wall_ts),
        arrival_mono_ts=arrival_mono_ts,
        session_clock_anchor=session_clock_anchor,
        clock_limit_sec=clock_limit_sec,
        max_session_jump_sec=max_session_jump_sec,
        require_session_clock_anchor=require_session_clock_anchor,
    )

    eff_obs = min(p_obs, m_obs)
    sample_age = float(arrival_wall_ts) - eff_obs
    inter_skew = abs(p_obs - m_obs)

    # Combine dynamic schedule evidence from both hosts
    p_dyn = proxy_bundle.get('proxySchedulePart') or {}
    m_dyn = meas_dump.get('measSchedulePart') or {}
    sched_complete = bool(p_dyn.get('ok') is True and m_dyn.get('ok') is True)
    dynamic_schedule_evidence = {
        'scheduleEvidenceComplete': sched_complete,
        'proxyTimers': p_dyn.get('proxyTimers') or {},
        'proxyLedgerTailByCategory': p_dyn.get('proxyLedgerTailByCategory') or {},
        'proxyRefreshStatus': p_dyn.get('refreshStatus'),
        'measurementTimers': m_dyn.get('measurementTimers') or {},
        'nsbScheduleConfig': m_dyn.get('nsbScheduleConfig'),
        'nsbScheduleState': m_dyn.get('nsbScheduleState'),
        'proxyQualityMeta': m_dyn.get('proxyQualityMeta'),
        'retestPending': m_dyn.get('retestPending'),
        'retestActive': m_dyn.get('retestActive'),
        'measLedgerTailByCategory': m_dyn.get('measLedgerTailByCategory') or {},
    }

    p_seq_val = proxy_bundle.get('proxyLedgerSeq')
    m_seq_val = meas_dump.get('measLedgerSeq')
    p_raw_marker = proxy_bundle.get('proxyLedgerSnapshotConsistent')
    m_raw_marker = meas_dump.get('measLedgerSnapshotConsistent')
    p_snap_ok = (
        is_strict_bool_true(p_raw_marker)
        and proxy_bundle.get('proxyLedgerReadable') is True
        and proxy_bundle.get('proxyLedgerHealthy') is True
        and is_strict_nonneg_int(p_seq_val)
    )
    m_snap_ok = (
        is_strict_bool_true(m_raw_marker)
        and meas_dump.get('measLedgerReadable') is True
        and meas_dump.get('measLedgerHealthy') is True
        and is_strict_nonneg_int(m_seq_val)
    )

    merged = dict(proxy_bundle)
    merged.pop('proxySchedulePart', None)
    merged.update({
        'ok': True,
        'collectionFault': bool(proxy_bundle.get('collectionFault', False) or not p_snap_ok or not m_snap_ok),
        'observedAt': eff_obs,
        'proxyObservedAt': p_obs,
        'measObservedAt': m_obs,
        'interHostObservationDiffSec': round(inter_skew, 4),
        'signedProxyMinusMeasObsSec': round(p_obs - m_obs, 4),
        'sampleAgeOnArrivalSec': round(sample_age, 4),
        'clockBoundsCheck': clock_check,
        '_proxyClockBracket': proxy_clock_bracket,
        '_measClockBracket': meas_clock_bracket,
        'dynamicScheduleEvidence': dynamic_schedule_evidence,
        'proxyLedgerSnapshotConsistent': p_snap_ok,
        'proxyLedgerSnapshotBoundaryMode': proxy_bundle.get('proxyLedgerSnapshotBoundaryMode', 'verified' if p_snap_ok else 'ambiguous_or_invalid'),
        'proxyLedgerSnapshotReason': proxy_bundle.get('proxyLedgerSnapshotReason', 'ok' if p_snap_ok else 'invalid_or_ambiguous_proxy_ledger_snapshot'),
        'measurementBusy': meas_dump.get('measurementBusy'),
        'measurementBusyReason': meas_dump.get('measurementBusyReason', ''),
        'measLedgerReadable': meas_dump.get('measLedgerReadable'),
        'measLedgerHealthy': meas_dump.get('measLedgerHealthy'),
        'measLedgerSeq': m_seq_val,
        'measLedgerWatermarkTs': meas_dump.get('measLedgerWatermarkTs'),
        'measLedgerSnapshotConsistent': m_snap_ok,
        'measLedgerSnapshotBoundaryMode': meas_dump.get('measLedgerSnapshotBoundaryMode', 'verified' if m_snap_ok else 'ambiguous_or_invalid'),
        'measLedgerSnapshotReason': meas_dump.get('measLedgerSnapshotReason', 'ok' if m_snap_ok else 'invalid_or_ambiguous_meas_ledger_snapshot'),
        **meta_timing,
    })
    merged.pop('hostRole', None)
    merged.pop('newLedgerRecords', None)
    if local_fixed_target_evidence_spec is not None:
        apply_executor_local_path_verification(
            merged,
            local_fixed_target_evidence_spec,
            proc_root=proc_root,
            require_real_xray_evidence=require_real_xray_evidence,
        )
    elif 'localPathVerificationIntegrated' not in merged:
        merged['localPathVerificationIntegrated'] = bool(
            isinstance(merged.get('fixedTargetEvidenceChain'), dict)
            and merged['fixedTargetEvidenceChain'].get('mode') != 'unpinned_readonly_no_local_proxy'
        )
    return merged


def evaluate_three_gate_admission(
    obs_state: dict[str, Any] | None,
    *,
    arrival_wall_ts: float,
    v3_coordinator_mod: Any,
    cf_controlled_probe_mod: Any,
    pinned_generation: str | None = None,
    pinned_primary_slot: str | None = None,
    pinned_endpoint: str | None = None,
    session_elapsed_mono_sec: float = 0.0,
    block_elapsed_mono_sec: float = 0.0,
    remaining_blocks_needed: int = 5,
    observer_timeout_sec: float = 0.75,
    max_observer_age_sec: float = 4.0,
    timer_cushion_sec: float = 18.0,
    min_clear_sec: float = 16.0,
    link_idle_max_bps: float = 62_500.0,
) -> dict[str, Any]:
    """Evaluate zero-download readiness across Gate 1, Gate 2, and Gate 3, enforcing:
    - Independently verified 7-link fixed-target evidence chain (Gate 2),
    - Strict <= 200 ms client-vs-dual-host clock offset & jump check (Gate 1 & Gate 3),
    - Dynamic 900s schedule/retest/publication horizon & per-poll 18s/16s/75s/90s/900s budgets (Gate 3),
    - Explicit classification into `COLLECTION_FAULT` vs `EXPECTED_REJECTION` vs `TECHNICAL_GATES_READY_AWAITING_AUTH`.
    """
    st = obs_state if isinstance(obs_state, dict) else {}

    v3_contract = v3_coordinator_mod.evaluate_observer_experiment_contract(
        obs_state,
        wall_now=float(arrival_wall_ts),
        timer_cushion_sec=float(timer_cushion_sec),
        max_observer_age_sec=float(max_observer_age_sec),
    )

    g1_reasons: list[str] = []
    collection_fault_reasons: list[str] = []

    call_elapsed = st.get('observerCallElapsedSec')
    timed_out_vs_075 = False
    if st.get('observerTimedOut') is True:
        timed_out_vs_075 = True
        rsn = f'observer_call_timed_out_gt_{observer_timeout_sec}s'
        g1_reasons.append(rsn)
        collection_fault_reasons.append(rsn)
    elif isinstance(call_elapsed, (int, float)) and float(call_elapsed) > float(observer_timeout_sec):
        timed_out_vs_075 = True
        rsn = f'observer_call_elapsed_{round(float(call_elapsed), 4)}s_exceeds_{observer_timeout_sec}s'
        g1_reasons.append(rsn)
        collection_fault_reasons.append(rsn)

    if st.get('ok') is not True:
        rsn = str(st.get('error') or 'observer_not_ok')
        g1_reasons.append(rsn)
        collection_fault_reasons.append(rsn)
    elif st.get('sandwichConsistent') is False or st.get('collectionFault') is True:
        rsn = str(st.get('error') or st.get('routeCrossCheckReason') or 'collection_or_sandwich_fault')
        g1_reasons.append(rsn)
        collection_fault_reasons.append(rsn)

    # Strict 200 ms clock bounds check (NEVER bypassed or shifted!)
    clk_chk = st.get('clockBoundsCheck')
    if not isinstance(clk_chk, dict):
        g1_reasons.append('clock_bounds_missing')
        collection_fault_reasons.append('clock_bounds_missing')
        clk_trusted = False
    else:
        clk_trusted = bool(clk_chk.get('trusted') is True)
        if not clk_trusted:
            for cr in (clk_chk.get('reasons') or ['clock_bounds_untrusted']):
                g1_reasons.append(f'clock_200ms_gate:{cr}')
                if str(cr).startswith('insufficient_clock_evidence:'):
                    collection_fault_reasons.append(str(cr))

    # Identify normal live operational transitions so Gate 1/2/3 stay fail-closed (REJECT) without
    # misclassifying normal systemd in-flight service execution or post-update generation rollover as SSH/collector fault:
    dyn_sched_dict = st.get('dynamicScheduleEvidence') if isinstance(st.get('dynamicScheduleEvidence'), dict) else {}
    p_timers_ev = (dyn_sched_dict.get('proxyTimers') or {}) if isinstance(dyn_sched_dict, dict) else {}
    m_timers_ev = (dyn_sched_dict.get('measurementTimers') or {}) if isinstance(dyn_sched_dict, dict) else {}
    wd_tmr_ev = p_timers_ev.get('cf-haproxy-watchdog.timer') if isinstance(p_timers_ev, dict) else None
    wd_svc_ev = p_timers_ev.get('cf-haproxy-watchdog.service') if isinstance(p_timers_ev, dict) else None
    upd_tmr_ev = p_timers_ev.get('cf-haproxy-update.timer') if isinstance(p_timers_ev, dict) else None
    hk_tmr_ev = m_timers_ev.get('cfdata-hk-watch.timer') if isinstance(m_timers_ev, dict) else None
    rt_tmr_ev = m_timers_ev.get('cfdata-retest.timer') if isinstance(m_timers_ev, dict) else None

    def _unit_substate_summary(u_doc: Any) -> dict[str, Any]:
        if not isinstance(u_doc, dict):
            return {'present': False, 'activeState': None, 'subState': None, 'active': False}
        return {
            'present': True,
            'activeState': u_doc.get('activeState') or ('active' if u_doc.get('active') else None),
            'subState': u_doc.get('subState') or None,
            'active': bool(u_doc.get('active')),
        }

    timer_substates = {
        'cf-haproxy-watchdog.timer': _unit_substate_summary(wd_tmr_ev),
        'cf-haproxy-watchdog.service': _unit_substate_summary(wd_svc_ev),
        'cf-haproxy-update.timer': _unit_substate_summary(upd_tmr_ev),
        'cfdata-hk-watch.timer': _unit_substate_summary(hk_tmr_ev),
        'cfdata-retest.timer': _unit_substate_summary(rt_tmr_ev),
    }

    wd_tick_in_progress = bool(
        st.get('ok') is True
        and st.get('sandwichConsistent') is True
        and isinstance(wd_tmr_ev, dict)
        and wd_tmr_ev.get('active') is True
        and (
            st.get('watchdogActive') is True
            or wd_tmr_ev.get('subState') == 'running'
            or (isinstance(wd_svc_ev, dict) and wd_svc_ev.get('activeState') in ('activating', 'active', 'deactivating'))
        )
    )
    gen_rollover_pending_watchdog = bool(
        st.get('ok') is True
        and st.get('sandwichConsistent') is True
        and st.get('collectionFault') is False
        and 'status_vs_watchdog_generation_mismatch' in str(st.get('routeCrossCheckReason') or '')
    )

    pq_m = dyn_sched_dict.get('proxyQualityMeta') if isinstance(dyn_sched_dict, dict) else None
    rt_a = dyn_sched_dict.get('retestActive') if isinstance(dyn_sched_dict, dict) else None
    rt_p = dyn_sched_dict.get('retestPending') if isinstance(dyn_sched_dict, dict) else None
    generation_rollover_state = {
        'statusAnonGeneration': st.get('statusAnonGeneration'),
        'watchdogAnonGeneration': st.get('watchdogAnonGeneration'),
        'verifiedCurrentGeneration': st.get('currentGeneration'),
        'measExportedAnonGen': pq_m.get('anonGen') if isinstance(pq_m, dict) else None,
        'retestActiveAnonGen': rt_a.get('anonGen') if isinstance(rt_a, dict) else None,
        'retestPendingAnonGen': rt_p.get('manifestAnonGen') if isinstance(rt_p, dict) else None,
        'proxyStatusVsWatchdogRolloverInProgress': gen_rollover_pending_watchdog,
        'measToProxyPublicationPending': bool(
            isinstance(pq_m, dict)
            and pq_m.get('anonGen')
            and st.get('statusAnonGeneration')
            and pq_m.get('anonGen') != st.get('statusAnonGeneration')
        ),
    }
    raw_fault_candidates_suppressed: list[str] = []
    reclassification_basis: list[str] = []

    base_ok, base_rsn = cf_controlled_probe_mod.validate_observer_snapshot(
        obs_state, float(arrival_wall_ts), max_age_sec=float(max_observer_age_sec)
    )
    if not base_ok:
        g1_reasons.append(f'base_observer:{base_rsn}')
        if base_rsn.startswith('observer_clock_skew_') or base_rsn.startswith('observer_stale_'):
            pass
        elif base_rsn == 'watchdog_timer_state_unknown' and wd_tick_in_progress:
            raw_fault_candidates_suppressed.append(f'base_observer:{base_rsn}')
            reclassification_basis.append('watchdog_timer_substate_running_or_service_active')
        else:
            collection_fault_reasons.append(f'base_observer:{base_rsn}')

    t_ok, wd_clear, rem_tick, in_prot, t_rsn = v3_coordinator_mod.validate_and_compute_watchdog_clear_time_sec(
        st, float(arrival_wall_ts), float(timer_cushion_sec)
    )
    if not t_ok:
        g1_reasons.append(f'timer_completeness:{t_rsn}')
        if not clk_trusted and 'expired_nextWatchdogTimerTs' in t_rsn:
            raw_fault_candidates_suppressed.append(f'timer_completeness:{t_rsn}')
            reclassification_basis.append('clock_offset_exceeded_200ms_causing_apparent_timer_expiry')
        elif wd_tick_in_progress and 'watchdogTimerStateKnown_missing_or_false' in t_rsn:
            raw_fault_candidates_suppressed.append(f'timer_completeness:{t_rsn}')
            if 'watchdog_timer_substate_running_or_service_active' not in reclassification_basis:
                reclassification_basis.append('watchdog_timer_substate_running_or_service_active')
        else:
            collection_fault_reasons.append(f'timer_completeness:{t_rsn}')

    if not isinstance(st.get('upPrimaries'), list):
        g1_reasons.append('missing_upPrimaries_list')
        collection_fault_reasons.append('missing_upPrimaries_list')
    if 'activeBackup' not in st or st.get('activeBackupKnown') is not True:
        g1_reasons.append('missing_or_unverified_activeBackup')
        if not gen_rollover_pending_watchdog:
            collection_fault_reasons.append('missing_or_unverified_activeBackup')
        else:
            raw_fault_candidates_suppressed.append('missing_or_unverified_activeBackup')
            reclassification_basis.append('post_update_status_vs_watchdog_generation_rollover')
    elif st.get('activeBackup') is not None and (not isinstance(st.get('activeBackup'), str) or not st['activeBackup'].strip()):
        g1_reasons.append('invalid_activeBackup_value')
        collection_fault_reasons.append('invalid_activeBackup_value')

    if not isinstance(st.get('statusAnonGeneration'), str) or st.get('statusAnonGeneration') in ('', 'G-00000000'):
        if not isinstance(st.get('currentGeneration'), str) or not st.get('currentGeneration', '').strip():
            g1_reasons.append('missing_observed_generation')
            collection_fault_reasons.append('missing_observed_generation')

    if not is_strict_bool_true(st.get('proxyLedgerSnapshotConsistent')) or not is_strict_nonneg_int(st.get('proxyLedgerSeq')):
        rsn_ps = f"proxy_ledger_snapshot_boundary_untrusted:{st.get('proxyLedgerSnapshotReason') or 'missing_or_non_true_marker_or_seq'}"
        g1_reasons.append(rsn_ps)
        collection_fault_reasons.append(rsn_ps)
    if not is_strict_bool_true(st.get('measLedgerSnapshotConsistent')) or not is_strict_nonneg_int(st.get('measLedgerSeq')):
        rsn_ms = f"meas_ledger_snapshot_boundary_untrusted:{st.get('measLedgerSnapshotReason') or 'missing_or_non_true_marker_or_seq'}"
        g1_reasons.append(rsn_ms)
        collection_fault_reasons.append(rsn_ms)

    dyn_ev = st.get('dynamicScheduleEvidence')
    if not isinstance(dyn_ev, dict) or dyn_ev.get('scheduleEvidenceComplete') is not True:
        g1_reasons.append('missing_or_incomplete_dynamic_schedule_evidence')
        collection_fault_reasons.append('missing_or_incomplete_dynamic_schedule_evidence')

    gate1_ok = (len(g1_reasons) == 0)

    # ---------------- GATE 2: Fixed-Endpoint & Generation Consistency ----------------
    g2_reasons: list[str] = []
    if st.get('sandwichConsistent') is not True:
        g2_reasons.append('pre_post_sandwich_not_consistent')
    if st.get('routeCrossCheckOk') is not True:
        g2_reasons.append(str(st.get('routeCrossCheckReason') or 'four_source_route_cross_check_failed'))
    if not isinstance(st.get('currentGeneration'), str) or not st.get('currentGeneration', '').strip():
        g2_reasons.append('missing_verified_currentGeneration')
    elif pinned_generation is not None and st['currentGeneration'].strip() != pinned_generation.strip():
        g2_reasons.append(f"pinned_generation_mismatch:{pinned_generation}->{st['currentGeneration']}")

    if st.get('activeBackupKnown') is not True or 'activeBackup' not in st:
        g2_reasons.append('backup_state_unverified')
    elif st.get('activeBackup') is not None:
        g2_reasons.append(
            f"active_backup_takeover_detected:{st['activeBackup']}({st.get('backupTrafficState') or 'active'})"
        )

    up_p = st.get('upPrimaries') if isinstance(st.get('upPrimaries'), list) else []
    if len(up_p) == 0:
        g2_reasons.append('zero_up_primaries')

    if st.get('fixedPathConfirmed') is not True:
        g2_reasons.append(str(st.get('fixedPathReason') or 'fixed_single_endpoint_path_unconfirmed'))

    act_slot = st.get('activePrimarySlot')
    act_ep = st.get('activePrimaryEndpoint')
    if not isinstance(act_slot, str) or not act_slot.strip():
        g2_reasons.append('activePrimarySlot_unconfirmed_or_ambiguous')
    else:
        if act_slot.strip() not in up_p:
            g2_reasons.append(f'activePrimarySlot_{act_slot}_not_in_upPrimaries')
        if pinned_primary_slot is not None and act_slot.strip() != pinned_primary_slot.strip():
            g2_reasons.append(f'pinned_primary_slot_mismatch:{pinned_primary_slot}->{act_slot}')

    if not isinstance(act_ep, str) or not act_ep.strip():
        g2_reasons.append('activePrimaryEndpoint_unconfirmed_or_ambiguous')
    elif pinned_endpoint is not None and act_ep.strip() != anon_endpoint(pinned_endpoint).strip():
        g2_reasons.append(f'pinned_endpoint_mismatch:{anon_endpoint(pinned_endpoint)}->{act_ep}')

    gate2_ok = (len(g2_reasons) == 0)

    # ---------------- GATE 3: Safe Execution Window & Dynamic 900s Horizon ----------------
    g3_reasons: list[str] = []
    if not clk_trusted:
        g3_reasons.append('client_clock_untrusted_exceeds_200ms_bound')
    if not base_ok:
        g3_reasons.append(f'observer_untrusted_for_window:{base_rsn}')

    sched_eval = evaluate_dynamic_900s_schedule_and_budgets(
        st,
        ref_wall_ts=float(arrival_wall_ts),
        v3_coordinator_mod=v3_coordinator_mod,
        cf_controlled_probe_mod=cf_controlled_probe_mod,
        session_elapsed_mono_sec=session_elapsed_mono_sec,
        block_elapsed_mono_sec=block_elapsed_mono_sec,
        remaining_blocks_needed=remaining_blocks_needed,
        timer_cushion_sec=timer_cushion_sec,
        min_clear_sec=min_clear_sec,
    )
    b_acc = sched_eval['budgetAccounting']

    if not t_ok:
        g3_reasons.append(f'timer_untrusted_for_window:{t_rsn}')
    else:
        if in_prot:
            g3_reasons.append(f'inside_watchdog_18s_protection_zone:{t_rsn}')
        elif not b_acc['meetsMinClear16sNow']:
            g3_reasons.append(
                f"insufficient_usable_clear_time:{b_acc['usableWatchdogClearSecNow']}s_lt_min_{min_clear_sec}s"
            )

    if st.get('watchdogActive') is True:
        g3_reasons.append('watchdog_active_now')
    if st.get('updaterActive') is True:
        g3_reasons.append('updater_active_now')
    if st.get('measurementBusy') is True:
        g3_reasons.append(f"measurement_busy_now:{st.get('measurementBusyReason') or 'lease'}")

    link_bps = st.get('linkDeltaBytes1s')
    if not isinstance(link_bps, (int, float)) or isinstance(link_bps, bool) or not math.isfinite(float(link_bps)):
        g3_reasons.append('link_rate_unknown')
    elif float(link_bps) > float(link_idle_max_bps):
        g3_reasons.append(f'link_not_idle:{round(float(link_bps), 1)}Bps_gt_{int(link_idle_max_bps)}Bps')

    for c_rsn in sched_eval['conflictReasons']:
        g3_reasons.append(c_rsn)

    gate3_ok = (len(g3_reasons) == 0)
    all_three_ok = bool(gate1_ok and gate2_ok and gate3_ok)

    is_collection_fault = (len(collection_fault_reasons) > 0)
    if is_collection_fault:
        outcome_classification = 'COLLECTION_FAULT'
    elif not all_three_ok:
        outcome_classification = 'EXPECTED_REJECTION'
    else:
        outcome_classification = 'TECHNICAL_GATES_READY_AWAITING_AUTH'

    if is_collection_fault or len(raw_fault_candidates_suppressed) > 0:
        raw_outcome_label = 'RAW_COLLECTION_FAULT_CANDIDATE'
    elif not all_three_ok:
        raw_outcome_label = 'RAW_EXPECTED_REJECTION'
    else:
        raw_outcome_label = 'RAW_TECHNICAL_GATES_PASS'

    reclassification_applied = bool(not is_collection_fault and len(raw_fault_candidates_suppressed) > 0)

    return {
        'outcomeClassification': outcome_classification,
        'rawOutcomeLabel': raw_outcome_label,
        'reclassificationApplied': reclassification_applied,
        'reclassificationBasis': reclassification_basis,
        'suppressedRawFaultCandidates': raw_fault_candidates_suppressed,
        'timerSubStates': timer_substates,
        'generationRolloverState': generation_rollover_state,
        'isCollectionFault': is_collection_fault,
        'collectionFaultReasons': collection_fault_reasons,
        'gate1_fieldCompleteness': {
            'passed': gate1_ok,
            'timedOutAgainst075s': timed_out_vs_075,
            'clock200msTrusted': clk_trusted,
            'reasons': g1_reasons,
        },
        'gate2_fixedEndpointAndGeneration': {
            'passed': gate2_ok,
            'generationCrossCheckOk': bool(st.get('generationCrossCheckOk')),
            'fixedPathConfirmed': bool(st.get('fixedPathConfirmed')),
            'activeBackup': st.get('activeBackup') if 'activeBackup' in st else '<MISSING_KEY>',
            'reasons': g2_reasons,
        },
        'gate3_safeExecutionWindow': {
            'passed': gate3_ok,
            'horizonClear900s': sched_eval['horizonClear900s'],
            'budgetAccounting': b_acc,
            'nextScheduledNsbTs': sched_eval['nextScheduledNsbTs'],
            'nextScheduledHkWatchTs': sched_eval['nextScheduledHkWatchTs'],
            'linkDeltaBytes1s': link_bps,
            'reasons': g3_reasons,
        },
        'v3ObserverContractComparison': {
            'v3ExperimentAllowed': bool(v3_contract.get('experimentAllowed')),
            'v3ExplicitlyDisabled': bool(v3_contract.get('explicitlyDisabled')),
            'v3DisableReason': v3_contract.get('disableReason', ''),
            'v3AllowedWhileThreeGatesBlocked': bool(v3_contract.get('experimentAllowed') and not all_three_ok),
        },
        'technicalThreeGatesAllPass': all_three_ok,
        'onlineExperimentAuthorized': False,
        'finalAdmissionDecision': 'HOLD_ZERO_DOWNLOAD_ONLY',
    }


# ============================================================================
# 6. Runtime Coordinator Subclass Enforcing 200ms Clock + Evidence Chain + 900s Schedule Across All 4 Phases
# ============================================================================

def make_v4_rev3_experiment_runner(
    v3_rec_mod: Any,
    *,
    fixed_target_evidence_spec: dict[str, Any] | None = None,
    unified_worker_binding: dict[str, Any] | None = None,
    verifier_registry: VerifierRoundRegistry | None = None,
    proc_root: Path = Path('/proc'),
    clock_limit_sec: float = CLOCK_LIMIT_SEC,
    max_session_jump_sec: float = SESSION_DRIFT_LIMIT_SEC,
    require_real_xray_evidence: bool = True,
    **runner_kwargs: Any,
) -> Any:
    """Subclass `v3.ReuseExperimentRunner` without modifying `v3` files, enforcing across all 4 phases:
    1) Pre-dispatch round identity & expected trial set registration in `verifier_registry` (`DEFAULT_VERIFIER_ROUND_REGISTRY`),
       independently holding round/trial start & end cursors, process/config/generation/slot bindings, and per-trial
       connection correlation evidence so old summaries, tampered counts, and missing/duplicate trials are fail-closed.
    2) Unified worker parameter binding: pre-warmup parameter mismatch rejects with ZERO HTTP requests (`0`);
       mid-run drift aborts immediately and disqualifies the block.
    3) `200 ms` bidirectional clock-offset bound + `50 ms` cumulative session drift ceiling + mandatory anchor.
    4) Dynamic `900 s` schedule (including fail-closed `cfdata-hk-watch.timer`), delayed-retest, & publication guard.
    """
    reg = verifier_registry if isinstance(verifier_registry, VerifierRoundRegistry) else DEFAULT_VERIFIER_ROUND_REGISTRY
    eff_kwargs = dict(runner_kwargs)
    if isinstance(unified_worker_binding, dict) and unified_worker_binding:
        eff_kwargs.setdefault('proxy_url', unified_worker_binding['proxyUrl'])
        eff_kwargs.setdefault('pinned_endpoint', unified_worker_binding['pinnedAnonEndpoint'])
        eff_kwargs.setdefault('pinned_primary_slot', unified_worker_binding['pinnedPrimarySlot'])
        eff_kwargs.setdefault('pinned_generation', unified_worker_binding['pinnedGeneration'])
        eff_kwargs.setdefault('expected_active_backup', unified_worker_binding.get('expectedActiveBackup'))
        if fixed_target_evidence_spec is None:
            fixed_target_evidence_spec = {
                'pid': unified_worker_binding['proxyPid'],
                'expectedProcessIdentityToken': unified_worker_binding['processIdentityToken'],
                'loadedConfigPath': unified_worker_binding['loadedConfigPath'],
                'expectedConfigSha256': unified_worker_binding['expectedConfigSha256'],
                'clientProxyUrl': unified_worker_binding['proxyUrl'],
                'boundGeneration': unified_worker_binding['pinnedGeneration'],
                'xrayAccessLogPath': unified_worker_binding.get('xrayAccessLogPath'),
                'xrayErrorLogPath': unified_worker_binding.get('xrayErrorLogPath'),
            }

    BaseRunner = v3_rec_mod.ReuseExperimentRunner

    class V4Rev3ReuseExperimentRunner(BaseRunner):
        def __init__(self, **kw: Any) -> None:
            super().__init__(**kw)
            self._verifier_registry = reg
            self._active_round_id: str | None = None
            self._v4_session_anchor = {
                'anchorWallTs': float(self.clock_fn()),
                'anchorMonoTs': float(self.mono_fn()),
            }
            self._v4_session_start_mono = float(self.mono_fn())
            self._pinned_process_identity_token: str | None = (
                fixed_target_evidence_spec.get('expectedProcessIdentityToken')
                if isinstance(fixed_target_evidence_spec, dict)
                else None
            )
            self._latest_verified_binding: dict[str, Any] | None = None
            self._active_trial_in_progress = False
            self._active_trial_binding: dict[str, Any] | None = None
            self._active_trial_cursor: dict[str, Any] | None = None
            self._active_trial_pw_checkpoints: list[dict[str, Any]] = []
            self._active_trial_spawned_argv: list[str] | None = None
            self._run_trial_confirmations: list[dict[str, Any]] = []
            self.last_run_path_confirmation: dict[str, Any] = {
                'allTrialsPostTransferConfirmed': False,
                'confirmedTrialsCount': 0,
                'totalTrialsCount': 0,
                'newCorrelatedOutboundDialsCount': 0,
                'failureReason': 'experiment_not_yet_run',
            }

        def _effective_evidence_spec(self) -> dict[str, Any] | None:
            if not isinstance(fixed_target_evidence_spec, dict):
                return fixed_target_evidence_spec
            spec = dict(fixed_target_evidence_spec)
            if self._pinned_process_identity_token:
                spec['expectedProcessIdentityToken'] = self._pinned_process_identity_token
            return spec

        def _validate_completed_observation(
            self,
            raw_st: Any,
            exc: BaseException | None,
            *,
            wall_after: float,
        ) -> tuple[bool, str, str, dict]:
            ok_v3, kind_v3, rsn_v3, st = super()._validate_completed_observation(
                raw_st, exc, wall_after=wall_after
            )
            mono_after = float(self.mono_fn())

            # 1. Enforce 200 ms clock bounds & 50 ms cumulative session drift on EVERY phase
            p_brk = st.get('_proxyClockBracket') if isinstance(st, dict) else None
            m_brk = st.get('_measClockBracket') if isinstance(st, dict) else None
            clk_res = verify_dual_host_clock_bounds(
                proxy_clock_bracket=p_brk,
                meas_clock_bracket=m_brk,
                proxy_observed_at=st.get('proxyObservedAt') if isinstance(st, dict) else None,
                meas_observed_at=st.get('measObservedAt') if isinstance(st, dict) else None,
                arrival_wall_ts=float(wall_after),
                arrival_mono_ts=mono_after,
                session_clock_anchor=self._v4_session_anchor,
                clock_limit_sec=clock_limit_sec,
                max_session_jump_sec=max_session_jump_sec,
                require_session_clock_anchor=True,
            )
            if not clk_res['trusted']:
                return (
                    False,
                    'untrusted_state',
                    f"untrusted_timer_state:clock_200ms_or_50ms_drift_violation:{';'.join(clk_res['reasons'])}",
                    st,
                )

            if isinstance(st, dict) and st.get('routeCrossCheckOk') is True and st.get('fixedPathConfirmed') is False:
                fp_rsn = str(st.get('fixedPathReason') or 'fixed_path_unconfirmed')
                fk = 'topology_changed' if any(k in fp_rsn for k in ('drift', 'generation', 'backup', 'not_up', 'pid_reused')) else 'untrusted_state'
                pref = '' if fk == 'topology_changed' else 'untrusted_route_state:'
                return False, fk, f'{pref}{fp_rsn}', st

            if not ok_v3:
                return ok_v3, kind_v3, rsn_v3, st

            # 2. Live preflight re-verification + unified worker parameter match check
            eff_spec = self._effective_evidence_spec()
            pri_map = {
                row['slot']: row['anonEndpoint']
                for row in (st.get('sanitizedSlotTable') or [])
                if row.get('role') == 'primary'
            }
            bk_map = {
                row['slot']: row['anonEndpoint']
                for row in (st.get('sanitizedSlotTable') or [])
                if row.get('role') == 'backup'
            }
            ev = verify_preflight_proxy_config_and_process(
                eff_spec,
                primary_slot_to_anon_ep=pri_map,
                backup_slot_to_anon_ep=bk_map,
                up_primaries=list(st.get('upPrimaries') or []),
                active_backup=st.get('activeBackup'),
                active_backup_known=bool(st.get('activeBackupKnown')),
                current_generation=st.get('currentGeneration'),
                proc_root=proc_root,
                require_real_xray_evidence=require_real_xray_evidence,
            )
            if not ev['verified']:
                fail_kind = (
                    'topology_changed'
                    if any(k in ev['reason'] for k in ('drift', 'generation', 'backup', 'not_up', 'pid_reused', 'sha256', 'inode'))
                    else 'untrusted_state'
                )
                pref_ev = '' if fail_kind == 'topology_changed' else 'untrusted_route_state:'
                return False, fail_kind, f"{pref_ev}fixed_target_preflight_failed:{ev['reason']}", st

            if self._pinned_process_identity_token is None:
                self._pinned_process_identity_token = ev['processIdentityToken']

            arg_ok, arg_rsn = verify_worker_args_against_binding(
                worker_proxy_url=self.proxy_url,
                worker_pinned_endpoint=self.pinned_endpoint,
                worker_pinned_primary_slot=self.pinned_primary_slot,
                worker_pinned_generation=self.pinned_generation,
                worker_expected_active_backup=self.expected_active_backup,
                fixed_target_evidence_spec=eff_spec,
                preflight_ev=ev,
                spawned_worker_argv=self._active_trial_spawned_argv,
            )
            if not arg_ok:
                return False, 'untrusted_state', f'untrusted_route_state:worker_parameter_miswired:{arg_rsn}', st

            self._latest_verified_binding = build_unified_worker_binding(
                ev,
                target_url=self.target_url,
                expected_http_proto=self.expected_http_proto,
            )

            # 2b. At synchronous `post_warmup` gate (while trial is running), have verifier capture live sockets & log checkpoint!
            if self._active_trial_in_progress and self._active_round_id is not None:
                cp = self._verifier_registry.capture_trial_post_warmup(
                    self._active_round_id,
                    proc_root=proc_root,
                )
                if isinstance(cp, dict):
                    self._active_trial_pw_checkpoints.append(cp)
                    if not cp.get('ok'):
                        fk_cp = 'topology_changed' if cp.get('isDrift') else 'untrusted_state'
                        return False, fk_cp, f"mid_run_proxy_evidence_failure:{cp.get('reason')}", st

            # 3. Enforce dynamic 900s schedule / fail-closed hk-watch / delayed-retest / pending-publication check
            sess_el = max(0.0, mono_after - self._v4_session_start_mono)
            sched_res = evaluate_dynamic_900s_schedule_and_budgets(
                st,
                ref_wall_ts=float(wall_after),
                v3_coordinator_mod=v3_rec_mod,
                cf_controlled_probe_mod=self.cf_controlled_probe,
                session_elapsed_mono_sec=sess_el,
                remaining_blocks_needed=1,
                timer_cushion_sec=self.timer_cushion_sec,
                min_clear_sec=self.min_clear_sec,
            )
            if not sched_res['horizonClear900s']:
                c0 = sched_res['conflictReasons'][0]
                fk = 'untrusted_state' if ('unknown' in c0 or 'missing' in c0 or 'parse' in c0 or 'without_usable' in c0 or 'in_past' in c0) else 'conflict'
                return False, fk, f'dynamic_schedule_conflict:{c0}', st

            return True, 'ok', 'ok', st

        def _rewrite_last_trial_jsonl(self, updated_rec: dict[str, Any]) -> None:
            if not self.trials_jsonl_path.is_file():
                return
            lines = self.trials_jsonl_path.read_text(encoding='utf-8').splitlines()
            if not lines:
                return
            lines[-1] = json.dumps(updated_rec, ensure_ascii=False)
            self.trials_jsonl_path.write_text('\n'.join(lines) + '\n', encoding='utf-8')

        def _run_single_trial(self, **trial_kw: Any) -> dict[str, Any]:
            b_idx = int(trial_kw['block_idx'])
            s_idx = int(trial_kw['slot_idx'])
            t_arm = str(trial_kw['arm']).strip().upper()

            self._active_trial_pw_checkpoints = []
            self._active_trial_spawned_argv = None
            self._active_trial_cursor = None
            self._active_trial_binding = None
            self._active_trial_in_progress = False

            orig_popen = v3_rec_mod.subprocess.Popen
            outer_self = self

            def _guarded_popen(cmd_arg: Any, *p_args: Any, **p_kw: Any) -> Any:
                cmd_list = list(cmd_arg) if isinstance(cmd_arg, (list, tuple)) else [str(cmd_arg)]
                is_worker_spawn = (
                    len(cmd_list) >= len(outer_self.worker_cmd_prefix)
                    and cmd_list[:len(outer_self.worker_cmd_prefix)] == outer_self.worker_cmd_prefix
                )
                if is_worker_spawn:
                    outer_self._active_trial_spawned_argv = cmd_list
                    arg_ok, arg_rsn = verify_worker_args_against_binding(
                        worker_proxy_url=outer_self.proxy_url,
                        worker_pinned_endpoint=outer_self.pinned_endpoint,
                        worker_pinned_primary_slot=outer_self.pinned_primary_slot,
                        worker_pinned_generation=outer_self.pinned_generation,
                        worker_expected_active_backup=outer_self.expected_active_backup,
                        fixed_target_evidence_spec=outer_self._effective_evidence_spec(),
                        preflight_ev=None,
                        spawned_worker_argv=cmd_list,
                    )
                    if not arg_ok or outer_self._latest_verified_binding is None or outer_self._active_round_id is None:
                        raise RuntimeError(f'pre_spawn_worker_binding_rejected:{arg_rsn}')
                    outer_self._active_trial_binding = dict(outer_self._latest_verified_binding)
                    cur = outer_self._verifier_registry.begin_trial_spawn(
                        outer_self._active_round_id,
                        block_index=b_idx,
                        slot_in_block=s_idx,
                        assigned_arm=t_arm,
                        binding=outer_self._active_trial_binding,
                        spawned_argv=cmd_list,
                        proc_root=proc_root,
                        coord_wall_ts=float(outer_self.clock_fn()),
                        coord_mono_ts=float(outer_self.mono_fn()),
                    )
                    if not cur.get('ok'):
                        raise RuntimeError(f"pre_spawn_cursor_capture_failed:{cur.get('reason')}")
                    outer_self._active_trial_cursor = cur
                    outer_self._active_trial_in_progress = True
                return orig_popen(cmd_arg, *p_args, **p_kw)

            v3_rec_mod.subprocess.Popen = _guarded_popen
            try:
                t_rec = super()._run_single_trial(**trial_kw)
            finally:
                v3_rec_mod.subprocess.Popen = orig_popen
                self._active_trial_in_progress = False

            trial_end_os_wall = float(self.clock_fn())
            assert self._active_round_id is not None
            post_conf = self._verifier_registry.complete_trial(
                self._active_round_id,
                block_index=b_idx,
                slot_in_block=s_idx,
                assigned_arm=t_arm,
                trial_record=t_rec,
                trial_end_os_wall_ts=trial_end_os_wall,
                proc_root=proc_root,
            )
            t_rec['postTransferPathConfirmation'] = post_conf

            if not post_conf.get('confirmed'):
                if t_rec.get('validCleanAttempt') or t_rec.get('completeFormal206') or t_rec.get('reuseExpectationMet') or t_rec.get('status') == 'ok':
                    is_dr = bool(post_conf.get('isDrift'))
                    inv_rsn = f"post_transfer_path_unconfirmed:{post_conf.get('reason')}"
                    t_rec['validCleanAttempt'] = False
                    t_rec['completeFormal206'] = False
                    t_rec['reuseExpectationMet'] = False
                    t_rec['status'] = 'aborted_topology_changed' if is_dr else 'aborted_untrusted_state'
                    t_rec['abortKind'] = 'topology_changed' if is_dr else 'untrusted_state'
                    if is_dr:
                        t_rec['topologyAbortReason'] = inv_rsn
                    t_rec['failureReason'] = inv_rsn
                    t_rec['reuseMismatchReason'] = inv_rsn
                    t_rec['fullMbps'] = 0.0
                    t_rec['bodyMbps'] = None
            self._rewrite_last_trial_jsonl(t_rec)
            self._run_trial_confirmations.append(post_conf)
            return t_rec

        def run_experiment(self) -> dict[str, Any]:
            self._run_trial_confirmations = []
            expected_trials = [
                {
                    'blockIndex': bi,
                    'slotInBlock': si,
                    'assignedArm': str(arm).strip().upper(),
                }
                for bi, blk_arms in enumerate(self.block_schedule, start=1)
                for si, arm in enumerate(blk_arms, start=1)
            ]
            self._active_round_id = self._verifier_registry.begin_round(
                expected_trials=expected_trials,
                evidence_spec=self._effective_evidence_spec(),
                worker_proxy_url=self.proxy_url,
                pinned_generation=self.pinned_generation,
                pinned_primary_slot=self.pinned_primary_slot,
                pinned_anon_endpoint=self.pinned_endpoint,
                proc_root=proc_root,
                coord_wall_ts=float(self.clock_fn()),
                coord_mono_ts=float(self.mono_fn()),
            )
            try:
                res = super().run_experiment()
            finally:
                sealed_summary = self._verifier_registry.finalize_round(
                    self._active_round_id,
                    proc_root=proc_root,
                )
            self.last_run_path_confirmation = sealed_summary
            res['postTransferPathConfirmationSummary'] = sealed_summary
            return res

    return V4Rev3ReuseExperimentRunner(**eff_kwargs)


make_v4_rev5_experiment_runner = make_v4_rev3_experiment_runner
make_v4_rev4_experiment_runner = make_v4_rev3_experiment_runner
make_v4_rev2_experiment_runner = make_v4_rev3_experiment_runner
make_v4_rev1_experiment_runner = make_v4_rev3_experiment_runner



# ============================================================================
# 6b. Per-Field Permission Matrix, Trusted-Side Sanitized Route Emitter & Consumer
# ============================================================================

TRUSTED_SANITIZED_ROUTE_SCHEMA = 'cf_v4_trusted_sanitized_proxy_route_v1'
_TRUSTED_EMITTER_IPV4_RE = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')

PROXY_AND_MEAS_FIELD_PERMISSION_MATRIX: tuple[dict[str, Any], ...] = (
    # --- Host-Proxy-CT: root-restricted upstream sources (exported ONLY via sanitized trusted emitter) ---
    {
        'host': 'proxy',
        'field': 'currentGeneration',
        'type': 'str (G-<8hex>)',
        'rawUpstreamSource': '/var/lib/cf-haproxy/status.json + /var/lib/cf-haproxy/watchdog.json',
        'productionOwnerAndMode': 'root:root 0600',
        'directUnprivilegedReadable': False,
        'readerIdentityInMinimalDesign': 'root trusted emitter -> /run/cf-haproxy-readonly/route-snapshot.sock (0660 root:cf-v4-ro)',
        'missingOrUnreadablePolicy': 'COLLECTION_FAULT + Gate-1 reject (never filled with expected value)',
    },
    {
        'host': 'proxy',
        'field': 'activePrimarySlot',
        'type': 'str | None',
        'rawUpstreamSource': '/etc/haproxy/haproxy.cfg + /run/haproxy/admin.sock (show stat) + watchdog.json',
        'productionOwnerAndMode': 'root:root 0640 + root:haproxy 0660 (level admin) + root:root 0600',
        'directUnprivilegedReadable': False,
        'readerIdentityInMinimalDesign': 'root trusted emitter -> /run/cf-haproxy-readonly/route-snapshot.sock (0660 root:cf-v4-ro)',
        'missingOrUnreadablePolicy': 'COLLECTION_FAULT + Gate-1 reject',
    },
    {
        'host': 'proxy',
        'field': 'activePrimaryEndpoint',
        'type': 'str (EP-<12hex>) | None',
        'rawUpstreamSource': '/etc/haproxy/haproxy.cfg + /run/haproxy/admin.sock (show stat) + status.json',
        'productionOwnerAndMode': 'root:root 0640 + root:haproxy 0660 (level admin) + root:root 0600',
        'directUnprivilegedReadable': False,
        'readerIdentityInMinimalDesign': 'root trusted emitter (HMAC-anonymized in memory before socket write)',
        'missingOrUnreadablePolicy': 'COLLECTION_FAULT + Gate-1 reject',
    },
    {
        'host': 'proxy',
        'field': 'upPrimaries',
        'type': 'list[str]',
        'rawUpstreamSource': '/run/haproxy/admin.sock (show stat) cross-checked with haproxy.cfg & watchdog.json',
        'productionOwnerAndMode': 'root:haproxy 0660 (level admin) + root:root 0640 + root:root 0600',
        'directUnprivilegedReadable': False,
        'readerIdentityInMinimalDesign': 'root trusted emitter -> /run/cf-haproxy-readonly/route-snapshot.sock',
        'missingOrUnreadablePolicy': 'COLLECTION_FAULT + Gate-1 reject',
    },
    {
        'host': 'proxy',
        'field': 'activeBackup / activeBackupKnown',
        'type': '(str | None) / bool(True)',
        'rawUpstreamSource': '/run/haproxy/admin.sock (show stat) + watchdog.json backupDecision',
        'productionOwnerAndMode': 'root:haproxy 0660 (level admin) + root:root 0600',
        'directUnprivilegedReadable': False,
        'readerIdentityInMinimalDesign': 'root trusted emitter -> /run/cf-haproxy-readonly/route-snapshot.sock',
        'missingOrUnreadablePolicy': 'COLLECTION_FAULT + Gate-1 reject (distinguishes missing field from explicit None)',
    },
    {
        'host': 'proxy',
        'field': 'sanitizedSlotTable / haproxyBalance / haproxyCfgSha256 / statusAnonGeneration / watchdogAnonGeneration / generationCrossCheckOk / sandwichConsistent',
        'type': 'list[dict] / str / str(64hex) / str(G-*) / str(G-*) / bool / bool(True)',
        'rawUpstreamSource': 'Pre/Post sandwich over status.json + watchdog.json + haproxy.cfg + admin.sock',
        'productionOwnerAndMode': 'root:root 0600/0640 + root:haproxy 0660',
        'directUnprivilegedReadable': False,
        'readerIdentityInMinimalDesign': 'root trusted emitter (inner sandwich) + dedicated_ro_user (outer pre/post snapshot check)',
        'missingOrUnreadablePolicy': 'COLLECTION_FAULT + Gate-1 reject',
    },
    {
        'host': 'proxy',
        'field': 'proxySchedulePart.refreshStatus',
        'type': 'dict{ok:bool, inProgress:bool, anonGen:G-*, checkedAt:num}',
        'rawUpstreamSource': '/var/lib/cf-haproxy/refresh-status.json',
        'productionOwnerAndMode': 'root:root 0600',
        'directUnprivilegedReadable': False,
        'readerIdentityInMinimalDesign': 'root trusted emitter -> /run/cf-haproxy-readonly/route-snapshot.sock',
        'missingOrUnreadablePolicy': 'COLLECTION_FAULT + Gate-1/Gate-3 reject',
    },
    # --- Host-Proxy-CT: world-readable / unprivileged sources read directly by <dedicated-ro-user> ---
    {
        'host': 'proxy',
        'field': 'proxyLedgerReadable / proxyLedgerHealthy / proxyLedgerSeq / proxyLedgerSnapshotConsistent / proxyLedgerWatermarkTs / newLedgerRecords',
        'type': 'bool(True) / bool(True) / int>=0 / bool(True) / float / list[dict]',
        'rawUpstreamSource': '/var/lib/cf-haproxy/download-ledger.jsonl + download-ledger-meta.json',
        'productionOwnerAndMode': 'root:root 0644 (parent /var/lib/cf-haproxy 0755, records already EP-*/G-* anonymized)',
        'directUnprivilegedReadable': True,
        'readerIdentityInMinimalDesign': 'dedicated_ro_user direct read-only via capture_explicit_ledger_snapshot_readonly',
        'missingOrUnreadablePolicy': 'COLLECTION_FAULT + 4-checkpoint strict bool(True) & 4-point cursor reject',
    },
    {
        'host': 'proxy',
        'field': 'watchdogBeaconPresent / watchdogBeaconFresh / watchdogActive / watchdogLastStartedTs / watchdogLastFinishedTs',
        'type': 'bool / bool / bool / float / float',
        'rawUpstreamSource': '/var/lib/cf-haproxy/watchdog-active.json',
        'productionOwnerAndMode': 'root:root 0644',
        'directUnprivilegedReadable': True,
        'readerIdentityInMinimalDesign': 'dedicated_ro_user direct read-only',
        'missingOrUnreadablePolicy': 'COLLECTION_FAULT + Gate-1/Gate-3 reject',
    },
    {
        'host': 'proxy',
        'field': 'updaterStateKnown / updaterActive / linkRateKnown / linkDeltaBytes1s',
        'type': 'bool(True) / bool / bool(True) / float',
        'rawUpstreamSource': '/var/lib/cf-haproxy/update-active.json (0644 when present, absent when idle) + /proc/net/dev (0444)',
        'productionOwnerAndMode': 'root:root 0644 (or absent) + procfs 0444',
        'directUnprivilegedReadable': True,
        'readerIdentityInMinimalDesign': 'dedicated_ro_user direct read-only',
        'missingOrUnreadablePolicy': 'COLLECTION_FAULT + Gate-1 reject',
    },
    {
        'host': 'proxy',
        'field': 'watchdogTimerStateKnown / nextWatchdogTimerTs / watchdogTimerPeriodSec / proxySchedulePart.proxyTimers',
        'type': 'bool(True) / float / int / dict',
        'rawUpstreamSource': 'systemctl show cf-haproxy-watchdog.timer cf-haproxy-watchdog.service cf-haproxy-update.timer + /proc/uptime',
        'productionOwnerAndMode': 'systemd D-Bus read-only property query + procfs 0444',
        'directUnprivilegedReadable': True,
        'readerIdentityInMinimalDesign': 'dedicated_ro_user direct read-only (no sudo)',
        'missingOrUnreadablePolicy': 'COLLECTION_FAULT + Gate-3 fail-closed timer horizon reject',
    },
    # --- Host-Meas-DockerHost: local unprivileged read-only sources ---
    {
        'host': 'measurement',
        'field': 'measLedgerReadable / measLedgerHealthy / measLedgerSeq / measLedgerSnapshotConsistent / measLedgerWatermarkTs / newLedgerRecords / measurementBusy',
        'type': 'bool(True) / bool(True) / int>=0 / bool(True) / float / list[dict] / bool',
        'rawUpstreamSource': '/opt/cfdata/runtime/.cfdata-leases/{download-ledger.jsonl,download-ledger-meta.json,lease-files}',
        'productionOwnerAndMode': 'service:service 0755 dir + 0644 ledger/meta files',
        'directUnprivilegedReadable': True,
        'readerIdentityInMinimalDesign': 'local collector user on Host-Meas-DockerHost (zero SSH)',
        'missingOrUnreadablePolicy': 'COLLECTION_FAULT + 4-checkpoint strict bool(True) & 4-point cursor reject',
    },
    {
        'host': 'measurement',
        'field': 'measSchedulePart.{measurementTimers,nsbScheduleConfig,nsbScheduleState,proxyQualityMeta,retestPending,retestActive}',
        'type': 'dict',
        'rawUpstreamSource': 'systemctl show cfdata-{hk-watch,retest}.timer + cfdata-schedule*.json + cfdata-proxy-quality.json + retest/{active,pending}.json',
        'productionOwnerAndMode': 'systemd D-Bus read-only + 0644 runtime/retest JSONs',
        'directUnprivilegedReadable': True,
        'readerIdentityInMinimalDesign': 'local collector user on Host-Meas-DockerHost (zero SSH)',
        'missingOrUnreadablePolicy': 'COLLECTION_FAULT + dynamic 900s schedule gate fail-closed reject',
    },
)


def _read_unix_stream_all(sock_path: str, *, payload: bytes = b'', timeout_sec: float = 2.5) -> str:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s.settimeout(timeout_sec)
        s.connect(sock_path)
        if payload:
            s.sendall(payload)
        try:
            s.shutdown(socket.SHUT_WR)
        except OSError:
            pass
        chunks: list[bytes] = []
        while True:
            c = s.recv(8192)
            if not c:
                break
            chunks.append(c)
        return b''.join(chunks).decode('utf-8', 'replace')
    finally:
        try:
            s.close()
        except OSError:
            pass


def emit_trusted_sanitized_proxy_route_snapshot(
    *,
    state_dir: str | Path = '/var/lib/cf-haproxy',
    cfg_path: str | Path = '/etc/haproxy/haproxy.cfg',
    admin_sock: str | Path = '/run/haproxy/admin.sock',
    now_wall_fn: Callable[[], float] = time.time,
    mono_fn: Callable[[], float] = time.monotonic,
) -> dict[str, Any]:
    """Trusted root-side read-only snapshot producer on `Host-Proxy-CT`:
    Reads `0600` `status.json`, `0600` `watchdog.json`, `0600` `refresh-status.json`, `0640` `haproxy.cfg`,
    and `0660` `admin.sock` (`show stat` ONLY, zero arguments accepted from caller), performs Pre/Post
    sandwich verification, and emits ONLY HMAC-anonymized (`EP-*` / `G-*`) route & refresh status fields."""
    sdir = Path(state_dir)
    cpath = Path(cfg_path)
    asock = str(admin_sock)
    m0 = mono_fn()

    def _capture_raw_fence() -> dict[str, Any]:
        return {
            'statusDoc': json.loads((sdir / 'status.json').read_text(encoding='utf-8')),
            'watchdogDoc': json.loads((sdir / 'watchdog.json').read_text(encoding='utf-8')),
            'cfgText': cpath.read_text(encoding='utf-8'),
            'showStatCsv': _read_unix_stream_all(asock, payload=b'show stat\n', timeout_sec=2.5),
        }

    try:
        t_pre0 = mono_fn()
        pre_raw = _capture_raw_fence()
        pre_ms = round((mono_fn() - t_pre0) * 1000.0, 2)

        ref_path = sdir / 'refresh-status.json'
        if not ref_path.is_file():
            return {
                'schema': TRUSTED_SANITIZED_ROUTE_SCHEMA,
                'ok': False,
                'collectionFault': True,
                'error': 'missing_refresh_status_json',
                'emittedAtWallTs': round(float(now_wall_fn()), 6),
            }
        raw_ref = json.loads(ref_path.read_text(encoding='utf-8'))
        if (
            not isinstance(raw_ref, dict)
            or type(raw_ref.get('ok')) is not bool
            or type(raw_ref.get('inProgress')) is not bool
            or raw_ref.get('sourceGeneratedAt') is None
            or not isinstance(raw_ref.get('checkedAt'), (int, float))
            or isinstance(raw_ref.get('checkedAt'), bool)
        ):
            return {
                'schema': TRUSTED_SANITIZED_ROUTE_SCHEMA,
                'ok': False,
                'collectionFault': True,
                'error': 'incomplete_or_invalid_refresh_status_json',
                'emittedAtWallTs': round(float(now_wall_fn()), 6),
            }
        sanitized_refresh = {
            'ok': raw_ref['ok'],
            'inProgress': raw_ref['inProgress'],
            'anonGen': anon_generation(raw_ref['sourceGeneratedAt']),
            'checkedAt': raw_ref['checkedAt'],
        }

        mid_wall = round(float(now_wall_fn()), 6)
        t_post0 = mono_fn()
        post_raw = _capture_raw_fence()
        post_ms = round((mono_fn() - t_post0) * 1000.0, 2)
    except Exception as exc:
        return {
            'schema': TRUSTED_SANITIZED_ROUTE_SCHEMA,
            'ok': False,
            'collectionFault': True,
            'error': f'trusted_emitter_read_failed:{type(exc).__name__}',
            'emittedAtWallTs': round(float(now_wall_fn()), 6),
        }

    sw = evaluate_proxy_readonly_sandwich(
        pre_raw,
        {'ok': True, 'hostRole': 'proxy', 'observedAt': mid_wall},
        post_raw,
        current_manifest_exists=(sdir / 'current-manifest.json').exists(),
        fixed_target_evidence_spec=None,
    )
    out_snap = {
        'schema': TRUSTED_SANITIZED_ROUTE_SCHEMA,
        'ok': bool(sw.get('ok') is True and not sw.get('collectionFault')),
        'collectionFault': bool(sw.get('collectionFault')),
        'emittedAtWallTs': mid_wall,
        'proxyCurrentManifestExists': bool(sw.get('proxyCurrentManifestExists')),
        'sandwichConsistent': sw.get('sandwichConsistent'),
        'sandwichDriftReasons': list(sw.get('sandwichDriftReasons') or []),
        'routeCrossCheckOk': sw.get('routeCrossCheckOk'),
        'routeCrossCheckReason': sw.get('routeCrossCheckReason'),
        'haproxyBalance': sw.get('haproxyBalance'),
        'haproxyCfgSha256': sw.get('haproxyCfgSha256'),
        'statusAnonGeneration': sw.get('statusAnonGeneration'),
        'watchdogAnonGeneration': sw.get('watchdogAnonGeneration'),
        'generationCrossCheckOk': sw.get('generationCrossCheckOk'),
        'selectedSetMatchesCfgAndRuntime': sw.get('selectedSetMatchesCfgAndRuntime'),
        'selectedCount': sw.get('selectedCount'),
        'managedIpv4ServerCount': sw.get('managedIpv4ServerCount'),
        'runtimeServerCount': sw.get('runtimeServerCount'),
        'selectedOrderDiffersFromCfgSlotOrder': sw.get('selectedOrderDiffersFromCfgSlotOrder'),
        'slotMappingSource': sw.get('slotMappingSource'),
        'currentGeneration': sw.get('currentGeneration'),
        'activePrimarySlot': sw.get('activePrimarySlot'),
        'activePrimaryEndpoint': sw.get('activePrimaryEndpoint'),
        'upPrimaries': sw.get('upPrimaries'),
        'activeBackup': sw.get('activeBackup'),
        'activeBackupKnown': sw.get('activeBackupKnown'),
        'backupTrafficState': sw.get('backupTrafficState'),
        'standbyUpBackups': sw.get('standbyUpBackups'),
        'standbyUpBackupsCount': sw.get('standbyUpBackupsCount'),
        'trafficBearingBackups': sw.get('trafficBearingBackups'),
        'fixedTargetEvidenceChain': sw.get('fixedTargetEvidenceChain'),
        'fixedPathConfirmed': sw.get('fixedPathConfirmed'),
        'fixedPathReason': sw.get('fixedPathReason'),
        'sanitizedSlotTable': sw.get('sanitizedSlotTable'),
        'refreshStatus': sanitized_refresh,
        'emitterTimingMs': {
            'preFenceMs': pre_ms,
            'postFenceMs': post_ms,
            'totalEmitterMs': round((mono_fn() - m0) * 1000.0, 2),
        },
    }
    serialized = json.dumps(out_snap, separators=(',', ':'))
    for m_ip in _TRUSTED_EMITTER_IPV4_RE.finditer(serialized):
        try:
            ip_v = ipaddress.ip_address(m_ip.group(0))
            if not ip_v.is_loopback:
                return {
                    'schema': TRUSTED_SANITIZED_ROUTE_SCHEMA,
                    'ok': False,
                    'collectionFault': True,
                    'error': 'trusted_emitter_raw_ip_guard_triggered',
                    'emittedAtWallTs': mid_wall,
                }
        except ValueError:
            continue
    return out_snap


def validate_single_trusted_sanitized_route_snapshot(
    snap: Any,
    *,
    ref_wall_ts: float,
    max_age_sec: float = 2.5,
) -> tuple[bool, str]:
    """Fail-closed field-completeness, type, freshness, and OPSEC validation for a trusted route snapshot."""
    if not isinstance(snap, dict):
        return False, 'trusted_snapshot_not_dict'
    if snap.get('schema') != TRUSTED_SANITIZED_ROUTE_SCHEMA:
        return False, f"trusted_snapshot_bad_schema:{snap.get('schema')}"
    if snap.get('ok') is not True or snap.get('collectionFault') is True:
        return False, f"trusted_snapshot_fault:{snap.get('error') or snap.get('routeCrossCheckReason') or 'not_ok'}"
    if not is_strict_bool_true(snap.get('sandwichConsistent')):
        return False, 'trusted_snapshot_inner_sandwich_inconsistent'
    if not is_strict_bool_true(snap.get('routeCrossCheckOk')):
        return False, f"trusted_snapshot_route_crosscheck_failed:{snap.get('routeCrossCheckReason')}"

    em_ts = _finite_pos_ts(snap.get('emittedAtWallTs'))
    if em_ts is None:
        return False, 'trusted_snapshot_missing_emittedAtWallTs'
    age_s = float(ref_wall_ts) - em_ts
    if age_s < -0.200 or age_s > float(max_age_sec):
        return False, f'trusted_snapshot_stale_or_future:age={round(age_s, 3)}s'

    req_keys = (
        'currentGeneration',
        'activePrimarySlot',
        'activePrimaryEndpoint',
        'upPrimaries',
        'activeBackup',
        'activeBackupKnown',
        'haproxyBalance',
        'haproxyCfgSha256',
        'statusAnonGeneration',
        'watchdogAnonGeneration',
        'generationCrossCheckOk',
        'sanitizedSlotTable',
        'proxyCurrentManifestExists',
        'refreshStatus',
    )
    missing_k = [k for k in req_keys if k not in snap]
    if missing_k:
        return False, f"trusted_snapshot_missing_required_fields:{','.join(missing_k)}"

    cur_gen = snap.get('currentGeneration')
    if not isinstance(cur_gen, str) or not cur_gen.startswith('G-') or cur_gen in ('G-none', 'G-00000000'):
        return False, 'trusted_snapshot_invalid_currentGeneration'
    for gk in ('statusAnonGeneration', 'watchdogAnonGeneration'):
        gv = snap.get(gk)
        if not isinstance(gv, str) or not gv.startswith('G-') or gv in ('G-none', 'G-00000000'):
            return False, f'trusted_snapshot_invalid_{gk}'
    if not is_strict_bool_true(snap.get('generationCrossCheckOk')):
        return False, 'trusted_snapshot_generation_crosscheck_not_true'
    up_pri = snap.get('upPrimaries')
    if not isinstance(up_pri, list) or any(not isinstance(x, str) or not x for x in up_pri):
        return False, 'trusted_snapshot_invalid_upPrimaries'
    if not is_strict_bool_true(snap.get('activeBackupKnown')):
        return False, 'trusted_snapshot_activeBackupKnown_not_true'
    act_bk = snap.get('activeBackup')
    if act_bk is not None and (not isinstance(act_bk, str) or not act_bk):
        return False, 'trusted_snapshot_invalid_activeBackup'
    act_slot = snap.get('activePrimarySlot')
    if act_slot is not None and (not isinstance(act_slot, str) or not act_slot):
        return False, 'trusted_snapshot_invalid_activePrimarySlot'
    act_ep = snap.get('activePrimaryEndpoint')
    if act_ep is not None and (not isinstance(act_ep, str) or not act_ep.startswith('EP-') or act_ep == 'EP-none'):
        return False, 'trusted_snapshot_invalid_activePrimaryEndpoint'
    bal = snap.get('haproxyBalance')
    if not isinstance(bal, str) or not bal.strip():
        return False, 'trusted_snapshot_missing_haproxyBalance'
    cfg_sha = snap.get('haproxyCfgSha256')
    if not isinstance(cfg_sha, str) or len(cfg_sha) != 64:
        return False, 'trusted_snapshot_invalid_haproxyCfgSha256'

    slots = snap.get('sanitizedSlotTable')
    if not isinstance(slots, list) or len(slots) == 0:
        return False, 'trusted_snapshot_empty_sanitizedSlotTable'
    for sr in slots:
        if not isinstance(sr, dict):
            return False, 'trusted_snapshot_invalid_slot_row'
        for sk in ('slot', 'role', 'anonEndpoint', 'runtimeStatus'):
            if not isinstance(sr.get(sk), str) or not sr.get(sk):
                return False, f'trusted_snapshot_slot_missing_{sk}'
        ep_val = str(sr['anonEndpoint'])
        role_val = str(sr['role'])
        if role_val == 'dns_fallback_backup':
            if not ep_val.startswith(('EP-', 'DNS-')) or ep_val in ('EP-none', 'DNS-none'):
                return False, 'trusted_snapshot_dns_slot_not_anonymized'
        else:
            if not ep_val.startswith('EP-') or ep_val == 'EP-none':
                return False, 'trusted_snapshot_slot_endpoint_not_anonymized'

    ref_st = snap.get('refreshStatus')
    if (
        not isinstance(ref_st, dict)
        or type(ref_st.get('ok')) is not bool
        or type(ref_st.get('inProgress')) is not bool
        or not isinstance(ref_st.get('anonGen'), str)
        or not str(ref_st['anonGen']).startswith('G-')
        or not isinstance(ref_st.get('checkedAt'), (int, float))
        or isinstance(ref_st.get('checkedAt'), bool)
    ):
        return False, 'trusted_snapshot_invalid_refreshStatus'

    # Final raw-IP OPSEC guard on received snapshot
    blob = json.dumps(snap, separators=(',', ':'))
    for m_ip in _TRUSTED_EMITTER_IPV4_RE.finditer(blob):
        try:
            if not ipaddress.ip_address(m_ip.group(0)).is_loopback:
                return False, f'trusted_snapshot_contains_raw_ip:{m_ip.group(0)}'
        except ValueError:
            continue
    return True, 'ok'


def _trusted_snapshot_route_fingerprint(snap: dict[str, Any]) -> tuple[Any, ...]:
    slot_fp = tuple(
        (r.get('slot'), r.get('role'), r.get('anonEndpoint'), r.get('runtimeStatus'))
        for r in (snap.get('sanitizedSlotTable') or [])
        if isinstance(r, dict)
    )
    return (
        snap.get('currentGeneration'),
        snap.get('statusAnonGeneration'),
        snap.get('watchdogAnonGeneration'),
        snap.get('haproxyCfgSha256'),
        tuple(snap.get('upPrimaries') or []),
        snap.get('activeBackup'),
        snap.get('activePrimarySlot'),
        snap.get('activePrimaryEndpoint'),
        snap.get('haproxyBalance'),
        slot_fp,
    )


def merge_trusted_sanitized_route_sandwich_with_body(
    pre_snap: Any,
    body_dump: dict[str, Any],
    post_snap: Any,
    *,
    now_wall_ts: float,
    max_snapshot_age_sec: float = 2.5,
) -> dict[str, Any]:
    """Combine pre- and post-observation sanitized route snapshots with unprivileged `body_dump` (`0644`
    download ledger, `0644` watchdog beacon, `/proc/net/dev`). Fails closed on any missing field, stale
    timestamp, or pre-vs-post route/generation drift."""
    if not isinstance(body_dump, dict) or body_dump.get('ok') is not True:
        err = (body_dump or {}).get('error') if isinstance(body_dump, dict) else 'invalid_body_dump'
        return {
            'ok': False,
            'collectionFault': True,
            'error': f'proxy_body_state_failed:{err or "not_ok"}',
            'sandwichConsistent': False,
        }

    ok_pre, rsn_pre = validate_single_trusted_sanitized_route_snapshot(
        pre_snap, ref_wall_ts=now_wall_ts, max_age_sec=max_snapshot_age_sec
    )
    if not ok_pre:
        return {
            'ok': False,
            'collectionFault': True,
            'error': f'pre_trusted_snapshot_invalid:{rsn_pre}',
            'sandwichConsistent': False,
            'routeCrossCheckOk': False,
            'routeCrossCheckReason': f'pre_trusted_snapshot_invalid:{rsn_pre}',
        }

    ok_post, rsn_post = validate_single_trusted_sanitized_route_snapshot(
        post_snap, ref_wall_ts=now_wall_ts, max_age_sec=max_snapshot_age_sec
    )
    if not ok_post:
        return {
            'ok': False,
            'collectionFault': True,
            'error': f'post_trusted_snapshot_invalid:{rsn_post}',
            'sandwichConsistent': False,
            'routeCrossCheckOk': False,
            'routeCrossCheckReason': f'post_trusted_snapshot_invalid:{rsn_post}',
        }

    if float(post_snap['emittedAtWallTs']) < float(pre_snap['emittedAtWallTs']) - 0.002:
        return {
            'ok': False,
            'collectionFault': True,
            'error': 'trusted_snapshot_timestamp_regressed_between_pre_and_post',
            'sandwichConsistent': False,
            'routeCrossCheckOk': False,
        }

    if _trusted_snapshot_route_fingerprint(pre_snap) != _trusted_snapshot_route_fingerprint(post_snap):
        return {
            'ok': False,
            'collectionFault': True,
            'error': 'pre_post_state_drift_invalidated:trusted_route_snapshot_changed_between_pre_and_post_read',
            **{k: v for k, v in body_dump.items() if k != 'hostRole'},
            'proxyCurrentManifestExists': bool(post_snap['proxyCurrentManifestExists']),
            'sandwichConsistent': False,
            'sandwichDriftReasons': ['trusted_route_snapshot_changed_between_pre_and_post_read'],
            'routeCrossCheckOk': False,
            'routeCrossCheckReason': 'pre_post_state_drift_invalidated:trusted_route_snapshot_changed_mid_read',
            'haproxyBalance': post_snap['haproxyBalance'],
            'haproxyCfgSha256': post_snap['haproxyCfgSha256'],
            'currentGeneration': None,
            'activePrimarySlot': None,
            'activePrimaryEndpoint': None,
            'upPrimaries': None,
            'activeBackupKnown': False,
            'sanitizedSlotTable': post_snap['sanitizedSlotTable'],
            'fixedPathConfirmed': False,
            'fixedPathReason': 'pre_post_state_drift_invalidated',
            '_trustedRefreshStatus': post_snap['refreshStatus'],
        }

    return {
        'ok': True,
        'collectionFault': False,
        **{k: v for k, v in body_dump.items() if k != 'hostRole'},
        'proxyCurrentManifestExists': bool(post_snap['proxyCurrentManifestExists']),
        'sandwichConsistent': True,
        'sandwichDriftReasons': [],
        'haproxyBalance': post_snap['haproxyBalance'],
        'haproxyCfgSha256': post_snap['haproxyCfgSha256'],
        'statusAnonGeneration': post_snap['statusAnonGeneration'],
        'watchdogAnonGeneration': post_snap['watchdogAnonGeneration'],
        'generationCrossCheckOk': bool(post_snap['generationCrossCheckOk']),
        'selectedSetMatchesCfgAndRuntime': bool(post_snap.get('selectedSetMatchesCfgAndRuntime')),
        'selectedCount': post_snap.get('selectedCount'),
        'managedIpv4ServerCount': post_snap.get('managedIpv4ServerCount'),
        'runtimeServerCount': post_snap.get('runtimeServerCount'),
        'selectedOrderDiffersFromCfgSlotOrder': bool(post_snap.get('selectedOrderDiffersFromCfgSlotOrder')),
        'slotMappingSource': str(post_snap.get('slotMappingSource') or 'trusted_sanitized_route_emitter'),
        'sanitizedSlotTable': list(post_snap['sanitizedSlotTable']),
        'routeCrossCheckOk': True,
        'routeCrossCheckReason': 'four_source_cross_check_ok_via_trusted_sanitized_emitter',
        'currentGeneration': post_snap['currentGeneration'],
        'activePrimarySlot': post_snap['activePrimarySlot'],
        'activePrimaryEndpoint': post_snap['activePrimaryEndpoint'],
        'upPrimaries': list(post_snap['upPrimaries']),
        'activeBackup': post_snap['activeBackup'],
        'activeBackupKnown': True,
        'backupTrafficState': str(post_snap.get('backupTrafficState') or 'idle_standby_zero_sessions'),
        'standbyUpBackups': list(post_snap.get('standbyUpBackups') or []),
        'standbyUpBackupsCount': int(post_snap.get('standbyUpBackupsCount') or 0),
        'trafficBearingBackups': list(post_snap.get('trafficBearingBackups') or []),
        'fixedTargetEvidenceChain': post_snap.get('fixedTargetEvidenceChain'),
        'fixedPathConfirmed': bool(post_snap.get('fixedPathConfirmed')),
        'fixedPathReason': str(post_snap.get('fixedPathReason') or 'unconfirmed_client_path_no_verifiable_fixed_target_chain'),
        '_trustedRefreshStatus': dict(post_snap['refreshStatus']),
    }


# ============================================================================
# 7. Remote Read-Only SSH Payloads (Proxy & Measurement) with [R0, R1, R2] Clock Brackets & Dynamic Timers
# ============================================================================

def build_remote_proxy_readonly_script(
    *,
    state_dir: str = '/var/lib/cf-haproxy',
    cfg_path: str = '/etc/haproxy/haproxy.cfg',
    admin_sock: str = '/run/haproxy/admin.sock',
    probe_script: str = '/usr/local/sbin/cf_controlled_probe.py',
    since_seq: int | None = None,
) -> str:
    """Self-contained read-only Python payload for proxy host (`sh -c 'R0=$(date +%s.%6N); R0="$R0" exec python3 -'`).
    Performs Pre-Fence -> `--dump-host-state` -> Dynamic Timers & Ledger Tail -> Post-Fence, anonymizing all
    endpoints and generations in memory before stdout."""
    adapter_src = Path(__file__).resolve().read_text(encoding='utf-8')
    marker = "\n# --- REMOTE SCRIPT BOUNDARY ---\n"
    base_code = adapter_src.split(marker, 1)[0]
    since_repr = 'None' if since_seq is None else str(int(since_seq))
    tail = f"""

def _read_show_stat_readonly(sock_path: str) -> str:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(2.5)
    s.connect(sock_path)
    s.sendall(b'show stat\\n')
    s.shutdown(socket.SHUT_WR)
    chunks = []
    while True:
        c = s.recv(8192)
        if not c:
            break
        chunks.append(c)
    s.close()
    return b''.join(chunks).decode('utf-8', 'replace')


def _capture_fence(sdir: Path, cpath: Path, sock_path: str) -> dict:
    return {{
        'statusDoc': json.loads((sdir / 'status.json').read_text(encoding='utf-8')),
        'watchdogDoc': json.loads((sdir / 'watchdog.json').read_text(encoding='utf-8')),
        'cfgText': cpath.read_text(encoding='utf-8'),
        'showStatCsv': _read_show_stat_readonly(sock_path),
    }}


def _read_ledger_tail_by_cat(ledger_path: Path, max_bytes: int = 65536) -> dict:
    if not ledger_path.is_file():
        return {{}}
    sz = ledger_path.stat().st_size
    if sz <= 0:
        return {{}}
    with ledger_path.open('rb') as f:
        if sz > max_bytes:
            f.seek(sz - max_bytes)
        raw = f.read().decode('utf-8', 'replace')
    lines = raw.splitlines()
    if sz > max_bytes and lines:
        lines = lines[1:]
    by_cat = {{}}
    for ln in lines:
        s = ln.strip()
        if not s:
            continue
        try:
            r = json.loads(s)
            cat = str(r.get('category') or '')
            if cat:
                by_cat[cat] = {{
                    'seq': r.get('seq'),
                    'taskStartTs': r.get('taskStartTs'),
                    'taskEndTs': r.get('taskEndTs'),
                    'status': r.get('status'),
                    'anonGen': r.get('anonGen'),
                }}
        except Exception:
            pass
    return by_cat


def _remote_proxy_main() -> None:
    r1_wall = time.time()
    m1 = time.monotonic()
    r0_env = os.environ.get('CF_R0_TS', '').strip()
    try:
        r0_wall = float(r0_env) if r0_env else r1_wall
    except ValueError:
        r0_wall = r1_wall

    sdir = Path({state_dir!r})
    cpath = Path({cfg_path!r})
    sock_path = {admin_sock!r}
    pscript = Path({probe_script!r})
    if not pscript.is_file():
        alt = Path('/usr/local/libexec/cf_controlled_probe.py')
        if alt.is_file():
            pscript = alt

    import sys as _sys
    for _d in (str(pscript.parent), '/usr/local/sbin', '/usr/local/libexec'):
        if _d not in _sys.path and Path(_d).is_dir():
            _sys.path.insert(0, _d)
    import cf_controlled_probe as _ccp

    cur_manifest = (sdir / 'current-manifest.json').exists()
    try:
        t_pre0 = time.monotonic()
        pre_raw = _capture_fence(sdir, cpath, sock_path)
        pre_ms = round((time.monotonic() - t_pre0) * 1000.0, 2)

        t_body0 = time.monotonic()
        body_dump = _ccp.collect_single_host_state(
            'proxy',
            sdir,
            since_seq=None,
            query_systemd=True,
        )
        lsnap = capture_explicit_ledger_snapshot_readonly(sdir, 'proxy', since_seq={since_repr})
        body_dump['proxyLedgerReadable'] = lsnap['ledgerReadable']
        body_dump['proxyLedgerHealthy'] = lsnap['ledgerHealthy']
        body_dump['proxyLedgerSeq'] = lsnap['ledgerSeq']
        body_dump['proxyLedgerSnapshotConsistent'] = lsnap['ledgerSnapshotConsistent']
        body_dump['proxyLedgerSnapshotBoundaryMode'] = lsnap['ledgerSnapshotBoundaryMode']
        body_dump['proxyLedgerSnapshotReason'] = lsnap['ledgerSnapshotReason']
        if lsnap['ledgerWatermarkTs'] is not None:
            body_dump['proxyLedgerWatermarkTs'] = lsnap['ledgerWatermarkTs']
        if not is_strict_bool_true(lsnap['ledgerSnapshotConsistent']):
            body_dump['ok'] = False
            body_dump['error'] = f"proxy_ledger_snapshot_ambiguous:{{lsnap['ledgerSnapshotReason']}}"
        elif {since_repr} is not None:
            body_dump['newLedgerRecords'] = lsnap['newLedgerRecords']
        body_ms = round((time.monotonic() - t_body0) * 1000.0, 2)

        # Dynamic proxy timers + uptime + refresh-status + ledger tail
        up_sec = float(Path('/proc/uptime').read_text().split()[0])
        tm_p = subprocess.run(
            ['systemctl', 'show', 'cf-haproxy-watchdog.timer', 'cf-haproxy-watchdog.service', 'cf-haproxy-update.timer',
             '-p', 'Id', '-p', 'LoadState', '-p', 'ActiveState', '-p', 'SubState', '-p', 'NextElapseUSecRealtime',
             '-p', 'NextElapseUSecMonotonic', '-p', 'LastTriggerUSec', '-p', 'RandomizedDelayUSec',
             '-p', 'TimersCalendar', '-p', 'TimersMonotonic'],
            capture_output=True, text=True, timeout=1.5, check=False,
        )
        now_w = time.time()
        p_timers = parse_systemd_multi_timers_show(
            tm_p.stdout if tm_p.returncode == 0 else '',
            parse_realtime_fn=_ccp.parse_systemd_realtime_timestamp,
            parse_duration_fn=_ccp.parse_systemd_duration_sec,
            host_uptime_sec=up_sec,
            host_wall_ts=now_w,
        )
        ref_doc = None
        ref_p = sdir / 'refresh-status.json'
        if ref_p.is_file():
            raw_ref = json.loads(ref_p.read_text(encoding='utf-8'))
            if isinstance(raw_ref, dict):
                ref_doc = {{
                    'ok': raw_ref.get('ok'),
                    'inProgress': raw_ref.get('inProgress'),
                    'anonGen': anon_generation(raw_ref.get('sourceGeneratedAt')),
                    'checkedAt': raw_ref.get('checkedAt'),
                }}

        t_post0 = time.monotonic()
        post_raw = _capture_fence(sdir, cpath, sock_path)
        post_ms = round((time.monotonic() - t_post0) * 1000.0, 2)
    except Exception as exc:
        r2_err = time.time()
        print(json.dumps({{
            'ok': False,
            'collectionFault': True,
            'error': f'remote_proxy_readonly_exc:{{type(exc).__name__}}',
            'remoteClock': {{
                'remoteEnterWallTs': r0_wall,
                'remotePyStartWallTs': r1_wall,
                'remoteExitWallTs': r2_err,
                'remotePyMonoSec': round(time.monotonic() - m1, 6),
            }},
        }}), flush=True)
        return

    res = evaluate_proxy_readonly_sandwich(
        pre_raw,
        body_dump,
        post_raw,
        current_manifest_exists=cur_manifest,
        fixed_target_evidence_spec=None,
    )
    res['proxySchedulePart'] = {{
        'ok': tm_p.returncode == 0,
        'proxyTimers': p_timers,
        'refreshStatus': ref_doc,
        'proxyLedgerTailByCategory': _read_ledger_tail_by_cat(sdir / 'download-ledger.jsonl'),
    }}
    res['proxyLedgerSnapshotConsistent'] = body_dump.get('proxyLedgerSnapshotConsistent')
    res['proxyLedgerSnapshotBoundaryMode'] = body_dump.get('proxyLedgerSnapshotBoundaryMode')
    res['proxyLedgerSnapshotReason'] = body_dump.get('proxyLedgerSnapshotReason')
    if body_dump.get('ok') is False:
        res['ok'] = False
        res['collectionFault'] = True
        res['error'] = body_dump.get('error') or 'proxy_body_dump_failed'
    if 'newLedgerRecords' in body_dump and body_dump['newLedgerRecords'] is not None:
        res['newLedgerRecords'] = body_dump['newLedgerRecords']
    r2_wall = time.time()
    m2 = time.monotonic()
    res['remoteTimingMs'] = {{
        'preFenceMs': pre_ms,
        'dumpHostStateMs': body_ms,
        'postFenceMs': post_ms,
        'totalRemotePyMs': round((m2 - m1) * 1000.0, 2),
    }}
    res['remoteClock'] = {{
        'remoteEnterWallTs': r0_wall,
        'remotePyStartWallTs': r1_wall,
        'remoteExitWallTs': r2_wall,
        'remotePyMonoSec': round(m2 - m1, 6),
    }}
    print(json.dumps(res, separators=(',', ':')), flush=True)


_remote_proxy_main()
"""
    return base_code + tail


# --- REMOTE SCRIPT BOUNDARY ---

def build_remote_measurement_readonly_script(
    *,
    lease_dir: str = '/opt/cfdata/runtime/.cfdata-leases',
    runtime_dir: str = '/opt/cfdata/runtime',
    retest_dir: str = '/var/lib/cfdata-retest',
    probe_script: str = '/usr/local/libexec/cf_controlled_probe.py',
    since_seq: int | None = None,
) -> str:
    """Self-contained read-only Python payload for measurement host collecting `--dump-host-state`,
    dynamic timers (`cfdata-hk-watch.timer`, `cfdata-retest.timer`), `cfdata-schedule.json`,
    `cfdata-schedule-state.json`, `cfdata-proxy-quality.json` metadata, `pending.json` & `active.json`,
    ledger category tails, and `[R0, R1, R2]` clock brackets. Zero raw IPs/tokens ever leave the host."""
    since_repr = 'None' if since_seq is None else str(int(since_seq))
    adapter_src = Path(__file__).resolve().read_text(encoding='utf-8')
    base_code = adapter_src.split("\n# --- REMOTE SCRIPT BOUNDARY ---\n", 1)[0]
    return base_code + f"""
import pathlib, sys
os.environ['PYTHONDONTWRITEBYTECODE'] = '1'
sys.dont_write_bytecode = True

r1_wall = time.time()
m1 = time.monotonic()
r0_env = os.environ.get('CF_R0_TS', '').strip()
try:
    r0_wall = float(r0_env) if r0_env else r1_wall
except ValueError:
    r0_wall = r1_wall

pscript = pathlib.Path({probe_script!r})
for _d in (str(pscript.parent), '/usr/local/libexec', '/usr/local/sbin'):
    if _d not in sys.path and pathlib.Path(_d).is_dir():
        sys.path.insert(0, _d)

import cf_controlled_probe as _ccp

def anon_gen(g):
    try:
        gi = int(g or 0)
    except Exception:
        return 'G-00000000'
    return 'G-' + hashlib.sha256(f'cfdata-gen:{{gi}}'.encode('utf-8')).hexdigest()[:8] if gi > 0 else 'G-00000000'

def read_tail_by_cat(lpath, max_b=65536):
    if not lpath.is_file():
        return {{}}
    sz = lpath.stat().st_size
    if sz <= 0:
        return {{}}
    with lpath.open('rb') as f:
        if sz > max_b:
            f.seek(sz - max_b)
        raw = f.read().decode('utf-8', 'replace')
    lines = raw.splitlines()
    if sz > max_b and lines:
        lines = lines[1:]
    out = {{}}
    for ln in lines:
        s = ln.strip()
        if not s:
            continue
        try:
            r = json.loads(s)
            c = str(r.get('category') or '')
            if c:
                out[c] = {{
                    'seq': r.get('seq'),
                    'taskStartTs': r.get('taskStartTs'),
                    'taskEndTs': r.get('taskEndTs'),
                    'status': r.get('status'),
                    'anonGen': r.get('anonGen'),
                }}
        except Exception:
            pass
    return out

def parse_timers(txt):
    units = {{}}
    for blk in re.split(r'\\n\\s*\\n', (txt or '').strip()):
        if not blk.strip():
            continue
        kv, cals = {{}}, []
        for ln in blk.splitlines():
            if '=' not in ln:
                continue
            k, v = ln.split('=', 1)
            k, v = k.strip(), v.strip()
            if k == 'TimersCalendar':
                cals.append(v)
            else:
                kv[k] = v
        uid = kv.get('Id')
        if not uid:
            continue
        rules = []
        for rc in cals:
            body = rc.strip().strip('{{}}').strip()
            oc, ne = None, None
            for seg in body.split(';'):
                seg = seg.strip()
                if seg.startswith('OnCalendar='):
                    oc = seg.split('=', 1)[1].strip()
                elif seg.startswith('next_elapse='):
                    ne = _ccp.parse_systemd_realtime_timestamp(seg.split('=', 1)[1].strip())
            if oc:
                rules.append({{'onCalendar': oc, 'nextElapseTs': ne}})
        units[uid] = {{
            'id': uid,
            'loadState': kv.get('LoadState', ''),
            'activeState': kv.get('ActiveState', ''),
            'subState': kv.get('SubState', ''),
            'active': kv.get('ActiveState') == 'active',
            'nextElapseRealtimeTs': _ccp.parse_systemd_realtime_timestamp(kv.get('NextElapseUSecRealtime')),
            'lastTriggerTs': _ccp.parse_systemd_realtime_timestamp(kv.get('LastTriggerUSec')),
            'randomizedDelaySec': _ccp.parse_systemd_duration_sec(kv.get('RandomizedDelayUSec')) or 0.0,
            'calendarRules': rules,
        }}
    return units

ldir = pathlib.Path({lease_dir!r})
rt = pathlib.Path({runtime_dir!r})
rdir = pathlib.Path({retest_dir!r})

snap = _ccp.collect_single_host_state('measurement', ldir, since_seq=None)
lsnap_m = capture_explicit_ledger_snapshot_readonly(ldir, 'measurement', since_seq={since_repr})
snap['measLedgerReadable'] = lsnap_m['ledgerReadable']
snap['measLedgerHealthy'] = lsnap_m['ledgerHealthy']
snap['measLedgerSeq'] = lsnap_m['ledgerSeq']
snap['measLedgerSnapshotConsistent'] = lsnap_m['ledgerSnapshotConsistent']
snap['measLedgerSnapshotBoundaryMode'] = lsnap_m['ledgerSnapshotBoundaryMode']
snap['measLedgerSnapshotReason'] = lsnap_m['ledgerSnapshotReason']
if lsnap_m['ledgerWatermarkTs'] is not None:
    snap['measLedgerWatermarkTs'] = lsnap_m['ledgerWatermarkTs']
if not is_strict_bool_true(lsnap_m['ledgerSnapshotConsistent']):
    snap['ok'] = False
    snap['error'] = f"meas_ledger_snapshot_ambiguous:{{lsnap_m['ledgerSnapshotReason']}}"
elif {since_repr} is not None:
    snap['newLedgerRecords'] = lsnap_m['newLedgerRecords']

tm_p = subprocess.run(
    ['systemctl', 'show', 'cfdata-hk-watch.timer', 'cfdata-hk-watch.service', 'cfdata-retest.timer', 'cfdata-retest.service',
     '-p', 'Id', '-p', 'LoadState', '-p', 'ActiveState', '-p', 'SubState', '-p', 'NextElapseUSecRealtime',
     '-p', 'LastTriggerUSec', '-p', 'RandomizedDelayUSec', '-p', 'TimersCalendar'],
    capture_output=True, text=True, timeout=1.5, check=False,
)

sched_clean = None
if (rt / 'cfdata-schedule.json').is_file():
    sc = json.loads((rt / 'cfdata-schedule.json').read_text(encoding='utf-8'))
    if isinstance(sc, dict):
        sched_clean = {{
            'enabled': sc.get('enabled'),
            'times': sc.get('times'),
            'timezone': sc.get('timezone'),
            'mode': sc.get('mode'),
        }}

sched_st_clean = None
if (rt / 'cfdata-schedule-state.json').is_file():
    ss = json.loads((rt / 'cfdata-schedule-state.json').read_text(encoding='utf-8'))
    if isinstance(ss, dict):
        sched_st_clean = {{
            'slotKey': ss.get('slotKey'),
            'slotUnix': ss.get('slotUnix'),
            'status': ss.get('status'),
            'phase': ss.get('phase'),
            'attempt': ss.get('attempt'),
            'startedAt': ss.get('startedAt'),
            'updatedAt': ss.get('updatedAt'),
            'publishedAnonGen': anon_gen(ss.get('publishedGeneration')),
            'hasPublishedGen': bool(ss.get('publishedGeneration')),
        }}

pq_clean = None
if (rt / 'cfdata-proxy-quality.json').is_file():
    pq = json.loads((rt / 'cfdata-proxy-quality.json').read_text(encoding='utf-8'))
    if isinstance(pq, dict):
        pq_clean = {{
            'generatedAt': pq.get('generatedAt'),
            'anonGen': anon_gen(pq.get('generatedAt')),
            'scheduleSlot': pq.get('scheduleSlot'),
            'nodeCount': len(pq.get('nodes') or []),
        }}

pend_clean = None
if (rdir / 'pending.json').is_file():
    pd = json.loads((rdir / 'pending.json').read_text(encoding='utf-8'))
    if isinstance(pd, dict):
        rr = pd.get('rounds') or {{}}
        s0 = [rows[0].get('startedAt') for rows in rr.values() if isinstance(rows, list) and len(rows) >= 1]
        s1_n = sum(1 for rows in rr.values() if isinstance(rows, list) and len(rows) >= 2)
        pend_clean = {{
            'startedAt': pd.get('startedAt'),
            'manifestAnonGen': anon_gen((pd.get('manifest') or {{}}).get('generatedAt')),
            'trackedCandidates': len(rr),
            'stage0DoneCount': len(s0),
            'stage0FirstStartedAt': min(s0) if s0 else None,
            'stage1DoneCount': s1_n,
        }}

act_clean = None
if (rdir / 'active.json').is_file():
    ac = json.loads((rdir / 'active.json').read_text(encoding='utf-8'))
    if isinstance(ac, dict):
        cr = ac.get('candidateReview') or {{}}
        act_clean = {{
            'generatedAt': ac.get('generatedAt'),
            'anonGen': anon_gen(ac.get('generatedAt')),
            'hasCandidateReview': bool(cr),
            'reviewStartedAt': cr.get('startedAt'),
            'reviewFinishedAt': cr.get('finishedAt'),
        }}

snap['measSchedulePart'] = {{
    'ok': tm_p.returncode == 0 and sched_clean is not None,
    'measurementTimers': parse_timers(tm_p.stdout if tm_p.returncode == 0 else ''),
    'nsbScheduleConfig': sched_clean,
    'nsbScheduleState': sched_st_clean,
    'proxyQualityMeta': pq_clean,
    'retestPending': pend_clean,
    'retestActive': act_clean,
    'measLedgerTailByCategory': read_tail_by_cat(ldir / 'download-ledger.jsonl'),
}}
r2_wall = time.time()
m2 = time.monotonic()
snap['remoteTimingMs'] = {{'totalRemotePyMs': round((m2 - m1) * 1000.0, 2)}}
snap['remoteClock'] = {{
    'remoteEnterWallTs': r0_wall,
    'remotePyStartWallTs': r1_wall,
    'remoteExitWallTs': r2_wall,
    'remotePyMonoSec': round(m2 - m1, 6),
}}
print(json.dumps(snap, separators=(',', ':')), flush=True)
"""


def execute_readonly_dual_ssh_sample(
    *,
    proxy_ssh_argv: list[str],
    meas_ssh_argv: list[str],
    ssh_env: dict[str, str] | None = None,
    cmd_timeout_sec: float = 3.5,
    since_proxy_seq: int | None = None,
    since_meas_seq: int | None = None,
    session_clock_anchor: dict[str, float] | None = None,
    clock_limit_sec: float = CLOCK_LIMIT_SEC,
    max_session_jump_sec: float = SESSION_DRIFT_LIMIT_SEC,
    require_session_clock_anchor: bool = True,
    local_fixed_target_evidence_spec: dict[str, Any] | None = None,
    proc_root: Path = Path('/proc'),
    require_real_xray_evidence: bool = True,
    proxy_script_kwargs: dict[str, Any] | None = None,
    meas_script_kwargs: dict[str, Any] | None = None,
    clock_fn: Callable[[], float] = time.time,
    mono_fn: Callable[[], float] = time.monotonic,
) -> dict[str, Any]:
    """Execute one bounded, strictly read-only parallel dual-host SSH sample (or `--since-seq` readback)
    with immediate shell `R0=$(date +%s.%6N)` timestamp capture for tight `~10-20 ms` causal clock brackets,
    then integrate executor-local real-Xray preflight path verification onto the merged dual-host state."""
    proxy_py = build_remote_proxy_readonly_script(since_seq=since_proxy_seq, **(proxy_script_kwargs or {}))
    meas_py = build_remote_measurement_readonly_script(since_seq=since_meas_seq, **(meas_script_kwargs or {}))
    remote_entry = 'PYTHONDONTWRITEBYTECODE=1 CF_R0_TS=$(date +%s.%6N) exec python3 -B -'

    results: list[dict[str, Any]] = [{}, {}]

    def _run_leg(idx: int, argv: list[str], py_payload: str, new_sess: bool) -> None:
        t0_w = clock_fn()
        m0 = mono_fn()
        try:
            p = subprocess.run(
                list(argv) + [remote_entry],
                input=py_payload,
                capture_output=True,
                text=True,
                env=ssh_env,
                timeout=cmd_timeout_sec,
                check=False,
                start_new_session=new_sess,
            )
            m3 = mono_fn()
            t3_w = clock_fn()
            dt = m3 - m0
            if p.returncode != 0 or not p.stdout.strip():
                results[idx] = {'ok': False, 'err': f'rc_{p.returncode}', 'elapsedSec': dt, 'doc': {}, 'bracket': None}
                return
            doc = json.loads(p.stdout)
            r_clk = doc.get('remoteClock') or {}
            bracket = {
                'clientSendWallTs': t0_w,
                'clientSendMonoTs': m0,
                'clientRecvWallTs': t3_w,
                'clientRecvMonoTs': m3,
                'remoteEnterWallTs': r_clk.get('remoteEnterWallTs'),
                'remotePyStartWallTs': r_clk.get('remotePyStartWallTs'),
                'remoteExitWallTs': r_clk.get('remoteExitWallTs'),
                'remotePyMonoSec': r_clk.get('remotePyMonoSec'),
            }
            results[idx] = {'ok': True, 'err': 'ok', 'elapsedSec': dt, 'doc': doc, 'bracket': bracket}
        except subprocess.TimeoutExpired:
            results[idx] = {'ok': False, 'err': 'ssh_timeout', 'elapsedSec': mono_fn() - m0, 'doc': {}, 'bracket': None}
        except Exception as exc:
            results[idx] = {'ok': False, 'err': f'exc:{type(exc).__name__}', 'elapsedSec': mono_fn() - m0, 'doc': {}, 'bracket': None}

    t_start_mono = mono_fn()
    tp = threading.Thread(target=_run_leg, args=(0, proxy_ssh_argv, proxy_py, False), daemon=True)
    tm = threading.Thread(target=_run_leg, args=(1, meas_ssh_argv, meas_py, True), daemon=True)
    tp.start()
    tm.start()
    tp.join(timeout=cmd_timeout_sec + 0.5)
    tm.join(timeout=cmd_timeout_sec + 0.5)
    total_elapsed_sec = mono_fn() - t_start_mono
    arrival_mono = mono_fn()
    arrival_wall = clock_fn()

    r_p = results[0] or {'ok': False, 'err': 'thread_join_timeout', 'elapsedSec': total_elapsed_sec, 'doc': {}, 'bracket': None}
    r_m = results[1] or {'ok': False, 'err': 'thread_join_timeout', 'elapsedSec': total_elapsed_sec, 'doc': {}, 'bracket': None}

    if not r_p['ok']:
        merged: dict[str, Any] = {
            'ok': False,
            'collectionFault': True,
            'error': f"proxy_ssh_failed:{r_p['err']}",
            'arrivalWallTs': round(arrival_wall, 6),
            'observerCallElapsedSec': round(total_elapsed_sec, 4),
            'observerCallElapsedMs': round(total_elapsed_sec * 1000.0, 2),
            'observerTimedOut': (r_p['err'] == 'ssh_timeout' or total_elapsed_sec > 0.75),
        }
    elif not r_m['ok']:
        merged = {
            'ok': False,
            'collectionFault': True,
            'error': f"measurement_ssh_failed:{r_m['err']}",
            'arrivalWallTs': round(arrival_wall, 6),
            'observerCallElapsedSec': round(total_elapsed_sec, 4),
            'observerCallElapsedMs': round(total_elapsed_sec * 1000.0, 2),
            'observerTimedOut': (r_m['err'] == 'ssh_timeout' or total_elapsed_sec > 0.75),
        }
    else:
        merged = merge_dual_host_and_map_route(
            r_p['doc'],
            r_m['doc'],
            arrival_wall_ts=arrival_wall,
            arrival_mono_ts=arrival_mono,
            call_elapsed_sec=total_elapsed_sec,
            proxy_clock_bracket=r_p['bracket'],
            meas_clock_bracket=r_m['bracket'],
            session_clock_anchor=session_clock_anchor,
            clock_limit_sec=clock_limit_sec,
            max_session_jump_sec=max_session_jump_sec,
            require_session_clock_anchor=require_session_clock_anchor,
            local_fixed_target_evidence_spec=local_fixed_target_evidence_spec,
            proc_root=proc_root,
            require_real_xray_evidence=require_real_xray_evidence,
        )

    merged['sshLegMetrics'] = {
        'proxyLegOk': bool(r_p['ok']),
        'proxyLegErr': r_p['err'],
        'proxySshElapsedMs': round(float(r_p.get('elapsedSec') or 0.0) * 1000.0, 2),
        'proxyRemoteTimingMs': (r_p.get('doc') or {}).get('remoteTimingMs'),
        'measLegOk': bool(r_m['ok']),
        'measLegErr': r_m['err'],
        'measSshElapsedMs': round(float(r_m.get('elapsedSec') or 0.0) * 1000.0, 2),
        'measRemoteTimingMs': (r_m.get('doc') or {}).get('remoteTimingMs'),
        'endToEndDualSshMs': round(total_elapsed_sec * 1000.0, 2),
    }

    if since_proxy_seq is not None and since_meas_seq is not None and r_p['ok'] and r_m['ok']:
        p_doc = r_p.get('doc') or {}
        m_doc = r_m.get('doc') or {}
        p_new = p_doc.get('newLedgerRecords')
        m_new = m_doc.get('newLedgerRecords')
        snap_both_ok = (
            is_strict_bool_true(p_doc.get('proxyLedgerSnapshotConsistent'))
            and is_strict_bool_true(m_doc.get('measLedgerSnapshotConsistent'))
            and is_strict_bool_true(merged.get('proxyLedgerSnapshotConsistent'))
            and is_strict_bool_true(merged.get('measLedgerSnapshotConsistent'))
            and is_strict_nonneg_int(merged.get('proxyLedgerSeq'))
            and is_strict_nonneg_int(merged.get('measLedgerSeq'))
        )
        merged['ledgerReadbackOk'] = (snap_both_ok and isinstance(p_new, list) and isinstance(m_new, list))
        merged['newProxyRecords'] = p_new if isinstance(p_new, list) else []
        merged['newMeasRecords'] = m_new if isinstance(m_new, list) else []
        merged['newLedgerRecordsCount'] = len(merged['newProxyRecords']) + len(merged['newMeasRecords'])
    return merged


# ============================================================================
# 8. v4_rev4 Offline-Rehearsable Execution Plan: tmpfs Guard, In-Place Key &
#    Known-Hosts Verification, Local Read-Only Measurement, Constrained Proxy Channel
# ============================================================================

def _unescape_proc_mounts_path(raw_mount: str) -> str:
    return (
        raw_mount
        .replace('\\040', ' ')
        .replace('\\011', '\t')
        .replace('\\012', '\n')
        .replace('\\134', '\\')
    )


def inspect_mount_fstype_for_path(
    target_path: Path,
    *,
    mounts_file: Path = Path('/proc/mounts'),
) -> tuple[bool, str, str]:
    """Resolve longest-prefix mountpoint for `target_path` in `mounts_file` (`/proc/mounts`).
    Returns `(found, mount_point, fstype)`."""
    if not mounts_file.is_file():
        return False, '', 'mounts_unreadable'
    resolved_str = str(Path(os.path.abspath(str(target_path))))
    best_mp = ''
    best_fs = ''
    for ln in mounts_file.read_text(encoding='utf-8', errors='replace').splitlines():
        cols = ln.split()
        if len(cols) < 3:
            continue
        mp = _unescape_proc_mounts_path(cols[1])
        fs = cols[2]
        if mp == '/':
            match = resolved_str.startswith('/')
        else:
            mp_clean = mp.rstrip('/')
            match = (resolved_str == mp_clean or resolved_str.startswith(mp_clean + '/'))
        if match and len(mp) >= len(best_mp):
            best_mp = mp
            best_fs = fs
    if not best_mp:
        return False, '', 'no_matching_mount'
    return True, best_mp, best_fs


def verify_tmpfs_runtime_directory(
    dir_path: Path,
    *,
    mounts_file: Path = Path('/proc/mounts'),
    expected_uid: int | None = None,
) -> tuple[bool, str, dict[str, Any]]:
    """Verify `dir_path` is a real non-symlink `0700` directory owned by `expected_uid` on `tmpfs`
    (explicitly rejecting `ext4` `/tmp` or any persistent/non-tmpfs filesystem!)."""
    uid_want = os.getuid() if expected_uid is None else int(expected_uid)
    p = Path(dir_path)
    if os.path.islink(str(p)):
        return False, 'runtime_dir_is_symlink_rejected', {'path': str(p)}
    if not p.is_dir():
        return False, 'runtime_dir_missing_or_not_directory', {'path': str(p)}
    try:
        st = os.lstat(str(p))
    except OSError:
        return False, 'runtime_dir_lstat_failed', {'path': str(p)}
    mode_oct = st.st_mode & 0o777
    if st.st_uid != uid_want:
        return False, f'runtime_dir_uid_mismatch:got_{st.st_uid}_want_{uid_want}', {'mode': oct(mode_oct)}
    if mode_oct != 0o700:
        return False, f'runtime_dir_permissions_must_be_0700:got_{oct(mode_oct)}', {'mode': oct(mode_oct)}
    ok_m, mp, fstype = inspect_mount_fstype_for_path(p, mounts_file=mounts_file)
    if not ok_m:
        return False, f'runtime_dir_mount_lookup_failed:{fstype}', {'mountPoint': mp, 'fsType': fstype}
    if fstype != 'tmpfs':
        return False, f'runtime_dir_not_on_tmpfs:mount={mp},fstype={fstype}', {'mountPoint': mp, 'fsType': fstype}
    return True, 'ok', {'mountPoint': mp, 'fsType': fstype, 'mode': '0700', 'uid': st.st_uid}


FORBIDDEN_TEMP_CREDENTIAL_PREFIXES: tuple[str, ...] = (
    '/tmp',
    '/var/tmp',
    '/dev/shm',
    '/run',
    '/var/run',
)


def _path_is_under_any_prefix(candidate: Path, prefixes: list[str] | tuple[str, ...]) -> str | None:
    for raw_cand in (os.path.abspath(str(candidate)), os.path.realpath(str(candidate))):
        c_clean = raw_cand.rstrip('/') or '/'
        for pref in prefixes:
            p_clean = os.path.abspath(pref).rstrip('/')
            if not p_clean:
                continue
            if c_clean == p_clean or c_clean.startswith(p_clean + '/'):
                return p_clean
            rp_clean = os.path.realpath(pref).rstrip('/')
            if rp_clean and (c_clean == rp_clean or c_clean.startswith(rp_clean + '/')):
                return rp_clean
    return None


def verify_minimal_execution_bundle(
    *,
    collector_dir: Path,
    prod_libexec_dir: Path,
    collector_script_name: str = 'run_live_zero_download_rehearsal.py',
    adapter_script_name: str = 'readonly_route_admission_adapter.py',
) -> tuple[bool, str, dict[str, Any]]:
    """Verify the complete minimal zero-download collector execution bundle in `collector_dir`
    plus read-only production modules (`cf_busy.py`, `cf_controlled_probe.py`) in `prod_libexec_dir`.
    Explicitly checks `reuse_experiment_coordinator.py` presence, byte length, and pinned `v3` SHA-256."""
    cdir = Path(collector_dir)
    pdir = Path(prod_libexec_dir)
    if not cdir.is_dir():
        return False, f'collector_dir_missing:{cdir}', {}
    if not pdir.is_dir():
        return False, f'prod_libexec_dir_missing:{pdir}', {}

    required_staged = (
        collector_script_name,
        adapter_script_name,
        PINNED_REUSE_COORDINATOR_FILENAME,
    )
    staged_hashes: dict[str, dict[str, Any]] = {}
    for fname in required_staged:
        fp = cdir / fname
        if os.path.islink(str(fp)) or not fp.is_file():
            return False, f'missing_or_symlink_staged_bundle_file:{fname}', {}
        raw = fp.read_bytes()
        sha = hashlib.sha256(raw).hexdigest().upper()
        staged_hashes[fname] = {'bytes': len(raw), 'sha256': sha}

    coord_meta = staged_hashes[PINNED_REUSE_COORDINATOR_FILENAME]
    if (
        coord_meta['bytes'] != PINNED_REUSE_COORDINATOR_BYTES
        or coord_meta['sha256'] != PINNED_REUSE_COORDINATOR_SHA256
    ):
        return (
            False,
            (
                f"pinned_reuse_experiment_coordinator_version_or_sha256_mismatch:"
                f"got_{coord_meta['bytes']}B_{coord_meta['sha256'][:16]}_want_{PINNED_REUSE_COORDINATOR_BYTES}B_{PINNED_REUSE_COORDINATOR_SHA256[:16]}"
            ),
            {'stagedFiles': staged_hashes},
        )

    prod_hashes: dict[str, dict[str, Any]] = {}
    for pmod in ('cf_busy.py', 'cf_controlled_probe.py'):
        mp = pdir / pmod
        if not mp.is_file():
            return False, f'missing_readonly_production_module:{pmod}_in_{pdir}', {'stagedFiles': staged_hashes}
        try:
            mraw = mp.read_bytes()
        except OSError:
            return False, f'unreadable_readonly_production_module:{pmod}', {'stagedFiles': staged_hashes}
        prod_hashes[pmod] = {
            'bytes': len(mraw),
            'sha256': hashlib.sha256(mraw).hexdigest().upper(),
        }

    return True, 'ok', {
        'bundleVersion': ADAPTER_BUNDLE_VERSION,
        'pinnedCoordinatorVersion': PINNED_REUSE_COORDINATOR_VERSION,
        'pinnedCoordinatorSha256': PINNED_REUSE_COORDINATOR_SHA256,
        'bytecodeDisabled': bool(_sys_init.dont_write_bytecode and os.environ.get('PYTHONDONTWRITEBYTECODE') == '1'),
        'moduleSearchPathOrder': [str(cdir.resolve()), str(pdir.resolve())],
        'stagedBundleFiles': staged_hashes,
        'readonlyProductionModules': prod_hashes,
    }


def verify_inplace_readonly_ssh_credentials(
    *,
    known_hosts_file: Path | None,
    key_file: Path | None,
    expected_host_token: str | None = None,
    forbid_inside_dirs: list[Path] | None = None,
    mounts_file: Path = Path('/proc/mounts'),
    expected_uid: int | None = None,
) -> tuple[bool, str, dict[str, Any]]:
    """Strictly verify MANDATORY dedicated read-only SSH identity (`key_file`) and pinned `known_hosts_file`:
    - Refuses startup when `key_file` or `known_hosts_file` is missing/None (NEVER falls back to default `~/.ssh` keys!).
    - Verifies owner UID (`st_uid == expected_uid` for key; `expected_uid` or `0` for `known_hosts` and parent dirs),
      parent directory permissions (`key_file.parent` must be `0700`/`0500` owner-only; `known_hosts.parent` not group/world-writable),
      and exact file permissions (`key_file` strictly `0400` or `0600`, non-executable; `known_hosts` non-executable and not group/world-writable).
    - Enforces out-of-temporary-directory & non-tmpfs in-place key placement: rejects keys under `/tmp`, `/var/tmp`,
      `/dev/shm`, `/run`, `/var/run`, any `forbid_inside_dirs`, or any `tmpfs`/`ramfs` mount in `/proc/mounts`!
    - Verifies OpenSSH private-key header format on first line, rejecting dummy placeholder files.
    """
    uid_want = os.geteuid() if expected_uid is None else int(expected_uid)

    if known_hosts_file is None or not str(known_hosts_file).strip():
        return False, 'missing_required_pinned_known_hosts_file', {}
    if key_file is None or not str(key_file).strip():
        return False, 'missing_required_dedicated_ssh_identity', {}

    kh = Path(known_hosts_file)
    if os.path.islink(str(kh)) or not kh.is_file():
        return False, 'known_hosts_missing_or_symlink', {}
    kh_parent = kh.parent
    if os.path.islink(str(kh_parent)) or not kh_parent.is_dir():
        return False, 'known_hosts_parent_missing_or_symlink', {}
    try:
        kh_st = os.lstat(str(kh))
        kh_pst = os.lstat(str(kh_parent))
        kh_txt = kh.read_text(encoding='utf-8')
    except OSError:
        return False, 'known_hosts_unreadable', {}
    if kh_st.st_uid not in (uid_want, 0):
        return False, f'known_hosts_owner_uid_mismatch:got_{kh_st.st_uid}_want_{uid_want}_or_0', {}
    if kh_pst.st_uid not in (uid_want, 0):
        return False, f'known_hosts_parent_uid_mismatch:got_{kh_pst.st_uid}_want_{uid_want}_or_0', {}
    if (kh_pst.st_mode & 0o022) != 0:
        return False, f'known_hosts_parent_group_or_world_writable:{oct(kh_pst.st_mode & 0o777)}', {}
    if (kh_st.st_mode & 0o133) != 0 or (kh_st.st_mode & 0o400) == 0:
        return False, f'known_hosts_invalid_permissions:{oct(kh_st.st_mode & 0o777)}', {}

    kh_entries = [ln.strip() for ln in kh_txt.splitlines() if ln.strip() and not ln.strip().startswith('#')]
    if not kh_entries:
        return False, 'known_hosts_empty', {}
    for ln in kh_entries:
        parts = ln.split()
        if len(parts) < 3 or not parts[1].startswith(('ssh-', 'ecdsa-')):
            return False, 'known_hosts_malformed_entry', {}
    if expected_host_token:
        tok = expected_host_token.strip()
        if not any(tok == ln.split()[0] or tok in ln.split()[0].split(',') for ln in kh_entries if ln.split()):
            return False, 'known_hosts_missing_expected_host_entry', {}

    kp = Path(key_file)
    if os.path.islink(str(kp)) or not kp.is_file():
        return False, 'readonly_ssh_key_missing_or_symlink', {}
    kp_parent = kp.parent
    if os.path.islink(str(kp_parent)) or not kp_parent.is_dir():
        return False, 'readonly_ssh_key_parent_missing_or_symlink', {}
    try:
        kp_st = os.lstat(str(kp))
        kp_pst = os.lstat(str(kp_parent))
        kp_head = kp.read_bytes()[:96]
    except OSError:
        return False, 'readonly_ssh_key_stat_or_read_failed', {}

    if kp_st.st_uid != uid_want:
        return False, f'readonly_ssh_key_owner_uid_mismatch:got_{kp_st.st_uid}_want_{uid_want}', {}
    if kp_pst.st_uid not in (uid_want, 0):
        return False, f'readonly_ssh_key_parent_uid_mismatch:got_{kp_pst.st_uid}_want_{uid_want}_or_0', {}
    if (kp_pst.st_mode & 0o077) != 0:
        return False, f'insecure_key_parent_dir_permissions_must_be_owner_only:{oct(kp_pst.st_mode & 0o777)}', {}
    if (kp_st.st_mode & 0o177) != 0 or (kp_st.st_mode & 0o400) == 0:
        return False, f'insecure_key_permissions_must_be_0400_or_0600:{oct(kp_st.st_mode & 0o777)}', {}

    all_forbidden_prefixes = list(FORBIDDEN_TEMP_CREDENTIAL_PREFIXES) + [str(d) for d in (forbid_inside_dirs or [])]
    hit_temp_pref = _path_is_under_any_prefix(kp, all_forbidden_prefixes)
    if hit_temp_pref is not None:
        return False, f'key_inside_temporary_or_ephemeral_directory_forbidden:{hit_temp_pref}', {}

    ok_km, k_mp, k_fstype = inspect_mount_fstype_for_path(Path(os.path.realpath(str(kp))), mounts_file=mounts_file)
    if not ok_km:
        return False, f'key_mount_lookup_failed:{k_fstype}', {}
    if k_fstype in ('tmpfs', 'ramfs', 'devtmpfs'):
        return False, f'key_on_ephemeral_filesystem_forbidden:mount={k_mp},fstype={k_fstype}', {}

    kp_first_line = kp_head.decode('utf-8', errors='replace').lstrip().splitlines()[0] if kp_head.strip() else ''
    expected_openssh_hdr = ('-' * 5) + 'BEGIN ' + 'OPENSSH ' + 'PRIVATE' + ' KEY' + ('-' * 5)
    if kp_first_line.strip() != expected_openssh_hdr:
        return False, 'readonly_ssh_key_not_valid_openssh_key_header', {}

    return True, 'ok', {
        'knownHostsEntriesCount': len(kh_entries),
        'knownHostsMode': oct(kh_st.st_mode & 0o777),
        'knownHostsOwnerUid': kh_st.st_uid,
        'dedicatedIdentityRequired': True,
        'defaultIdentityFallbackDisabled': True,
        'keyFileUsedInPlace': True,
        'keyCopied': False,
        'keyOwnerUid': kp_st.st_uid,
        'keyParentMode': oct(kp_pst.st_mode & 0o777),
        'keyMode': oct(kp_st.st_mode & 0o777),
        'keyInode': [kp_st.st_dev, kp_st.st_ino],
        'keyMountPoint': k_mp,
        'keyFsType': k_fstype,
    }


def build_verified_proxy_ssh_mux_argv(
    *,
    proxy_target: str,
    control_sock: Path,
    known_hosts_file: Path,
    key_file: Path,
    port: int | None = None,
) -> list[str]:
    """Construct `ssh -MNf` ControlMaster argv pinned strictly to `-F /dev/null`, `StrictHostKeyChecking=yes`,
    pinned `UserKnownHostsFile`, `IdentitiesOnly=yes`, `IdentityAgent=none`, `ForwardAgent=no`, and MANDATORY
    dedicated `-i <key_file>`. Never falls back to default `~/.ssh` identities or SSH agent."""
    if key_file is None or not str(key_file).strip():
        raise ValueError('SECURITY FENCE: dedicated SSH key_file is mandatory (no default identity fallback)')
    if known_hosts_file is None or not str(known_hosts_file).strip():
        raise ValueError('SECURITY FENCE: pinned known_hosts_file is mandatory')
    argv = [
        'ssh', '-F', '/dev/null', '-MNf',
        '-o', 'BatchMode=yes',
        '-o', 'StrictHostKeyChecking=yes',
        '-o', f'UserKnownHostsFile={known_hosts_file}',
        '-o', 'GlobalKnownHostsFile=/dev/null',
        '-o', 'IdentitiesOnly=yes',
        '-o', 'IdentityAgent=none',
        '-o', 'ForwardAgent=no',
        '-o', 'ClearAllForwardings=yes',
        '-o', 'PasswordAuthentication=no',
        '-o', 'KbdInteractiveAuthentication=no',
        '-o', 'GSSAPIAuthentication=no',
        '-o', 'ServerAliveInterval=15',
        '-o', 'ServerAliveCountMax=3',
        '-o', f'ControlPath={control_sock}',
        '-i', str(key_file),
    ]
    if port is not None:
        argv.extend(['-p', str(int(port))])
    argv.append(proxy_target)
    return argv


def build_verified_proxy_ssh_call_argv(
    *,
    proxy_target: str,
    control_sock: Path,
    known_hosts_file: Path,
    key_file: Path,
    port: int | None = None,
) -> list[str]:
    """Construct per-call `ssh -T` argv pinned strictly to `-F /dev/null`, verified `known_hosts_file`,
    mandatory dedicated `-i <key_file>`, `IdentitiesOnly=yes`, `IdentityAgent=none`, and `ControlPath`."""
    if key_file is None or not str(key_file).strip():
        raise ValueError('SECURITY FENCE: dedicated SSH key_file is mandatory (no default identity fallback)')
    if known_hosts_file is None or not str(known_hosts_file).strip():
        raise ValueError('SECURITY FENCE: pinned known_hosts_file is mandatory')
    argv = [
        'ssh', '-F', '/dev/null', '-T',
        '-o', 'BatchMode=yes',
        '-o', 'StrictHostKeyChecking=yes',
        '-o', f'UserKnownHostsFile={known_hosts_file}',
        '-o', 'GlobalKnownHostsFile=/dev/null',
        '-o', 'IdentitiesOnly=yes',
        '-o', 'IdentityAgent=none',
        '-o', 'ForwardAgent=no',
        '-o', 'ClearAllForwardings=yes',
        '-o', 'PasswordAuthentication=no',
        '-o', 'KbdInteractiveAuthentication=no',
        '-o', 'GSSAPIAuthentication=no',
        '-o', f'ControlPath={control_sock}',
        '-i', str(key_file),
    ]
    if port is not None:
        argv.extend(['-p', str(int(port))])
    argv.append(proxy_target)
    return argv

def parse_constrained_proxy_original_command(raw_cmd: str | None) -> tuple[bool, str, int | None]:
    """Validate `SSH_ORIGINAL_COMMAND` for `Host-Proxy-CT`'s forced-command read-only responder.
    Accepts ONLY:
      - `""` or `"observe"` -> `(True, 'observe', None)`
      - `"readback --since-seq <nonneg_uint>"` -> `(True, 'readback', int(seq))`
    Rejects any other command, shell metacharacter, flag, or negative/non-numeric sequence!"""
    s = (raw_cmd or '').strip()
    if s in ('', 'observe'):
        return True, 'observe', None
    toks = s.split()
    if len(toks) == 3 and toks[0] == 'readback' and toks[1] == '--since-seq' and toks[2].isdigit():
        return True, 'readback', int(toks[2])
    return False, 'rejected_disallowed_command', None


def build_trusted_root_sanitized_route_emitter_script(
    *,
    state_dir: str = '/var/lib/cf-haproxy',
    cfg_path: str = '/etc/haproxy/haproxy.cfg',
    admin_sock: str = '/run/haproxy/admin.sock',
    listen_sock: str = '/run/cf-haproxy-readonly/route-snapshot.sock',
    sock_mode: int = 0o660,
) -> str:
    """Generate the Stage A minimal root-side read-only UNIX socket emitter script for `Host-Proxy-CT`.
    Reads `0600`/`0640`/`0660` proxy files internally as `root`, accepts ZERO client input arguments,
    and writes ONLY HMAC-anonymized (`EP-*`/`G-*`) route & refresh JSON snapshots to `listen_sock`."""
    adapter_src = Path(__file__).resolve().read_text(encoding='utf-8')
    marker = "\n# --- REMOTE SCRIPT BOUNDARY ---\n"
    base_code = adapter_src.split(marker, 1)[0]
    clean_base = base_code.split('\n', 1)[1] if base_code.startswith('#!') else base_code
    return (
        "#!/usr/bin/python3 -B\n"
        + clean_base
        + f"""

def _emitter_daemon_main() -> int:
    import socketserver as _ss
    lp = Path({listen_sock!r})
    lp.parent.mkdir(parents=True, mode=0o750, exist_ok=True)
    if lp.exists():
        lp.unlink()

    class _UnixSrv(_ss.ThreadingMixIn, _ss.UnixStreamServer):
        daemon_threads = True

    class _Handler(_ss.BaseRequestHandler):
        def handle(self) -> None:
            snap = emit_trusted_sanitized_proxy_route_snapshot(
                state_dir={state_dir!r},
                cfg_path={cfg_path!r},
                admin_sock={admin_sock!r},
            )
            try:
                self.request.sendall((json.dumps(snap, separators=(',', ':')) + '\\n').encode('utf-8'))
            except OSError:
                pass

    srv = _UnixSrv(str(lp), _Handler)
    os.chmod(str(lp), {int(sock_mode)})
    try:
        srv.serve_forever(poll_interval=0.1)
    finally:
        srv.server_close()
        lp.unlink(missing_ok=True)
    return 0


if __name__ == '__main__':
    import sys as _s
    _s.exit(_emitter_daemon_main())
"""
    )


class TrustedSanitizedRouteSocketServer:
    """In-process / loopback `AF_UNIX` read-only sanitized route emitter server for offline simulation & Stage A testing."""

    def __init__(
        self,
        *,
        listen_sock: Path,
        state_dir: Path,
        cfg_path: Path,
        admin_sock: Path,
        sock_mode: int = 0o660,
        snapshot_mutator_fn: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
    ) -> None:
        self.listen_sock = Path(listen_sock)
        self.state_dir = Path(state_dir)
        self.cfg_path = Path(cfg_path)
        self.admin_sock = Path(admin_sock)
        self.sock_mode = int(sock_mode)
        self.snapshot_mutator_fn = snapshot_mutator_fn
        self._srv: Any = None
        self.requests_served: int = 0

    def start(self) -> None:
        import socketserver as _ss
        outer = self
        self.listen_sock.parent.mkdir(parents=True, exist_ok=True)
        if os.path.lexists(str(self.listen_sock)):
            self.listen_sock.unlink()

        class _UnixSrv(_ss.ThreadingMixIn, _ss.UnixStreamServer):
            daemon_threads = True

        class _Handler(_ss.BaseRequestHandler):
            def handle(self) -> None:
                # Unidirectional read-only contract: never execute or parse client bytes!
                outer.requests_served += 1
                snap = emit_trusted_sanitized_proxy_route_snapshot(
                    state_dir=outer.state_dir,
                    cfg_path=outer.cfg_path,
                    admin_sock=outer.admin_sock,
                )
                if outer.snapshot_mutator_fn is not None:
                    snap = outer.snapshot_mutator_fn(copy.deepcopy(snap))
                try:
                    self.request.sendall((json.dumps(snap, separators=(',', ':')) + '\n').encode('utf-8'))
                except OSError:
                    pass

        self._srv = _UnixSrv(str(self.listen_sock), _Handler)
        os.chmod(str(self.listen_sock), self.sock_mode)
        threading.Thread(target=self._srv.serve_forever, kwargs={'poll_interval': 0.02}, daemon=True).start()

    def stop(self) -> None:
        if self._srv is not None:
            self._srv.shutdown()
            self._srv.server_close()
            self._srv = None
        if os.path.lexists(str(self.listen_sock)):
            self.listen_sock.unlink()


def audit_dedicated_readonly_permission_invariants(
    *,
    dedicated_uid: int,
    dedicated_gids: list[int] | set[int],
    dedicated_ro_gid: int,
    forbidden_management_gids: list[int] | set[int],
    file_owner_group_modes: dict[str, tuple[int, int, int]],
) -> dict[str, Any]:
    """Verify Stage A least-privilege invariants against production security constraints:
      1. `<dedicated-ro-user>` MUST NOT be root (`uid != 0`) and MUST NOT belong to `root` (`0`),
         `admin.sock`'s group (`haproxy`), or any management group (`sudo`, `adm`).
      2. `/run/haproxy/admin.sock` MUST NOT be world-accessible (`mode & 0o007 == 0`) or readable by `<dedicated-ro-user>`.
      3. `status.json`, `watchdog.json`, and `refresh-status.json` MUST remain `0600` (`root:root`, `mode & 0o077 == 0`);
         `/etc/haproxy/haproxy.cfg` MUST remain `<= 0640` (`root:root`, `mode & 0o007 == 0`, group not in `dedicated_gids`).
      4. `/run/cf-haproxy-readonly/route-snapshot.sock` MUST be `0660` (`root:<dedicated-ro-group>`, `mode & 0o007 == 0`).
      5. `download-ledger.jsonl`, `download-ledger-meta.json`, and `watchdog-active.json` are `0644` world-readable (no write bits for group/other).
    `file_owner_group_modes` maps logical name -> `(st_uid, st_gid, st_mode_octal)`."""
    violations: list[str] = []
    d_gids = {int(g) for g in dedicated_gids}
    mgmt_gids = {0} | {int(g) for g in forbidden_management_gids}

    if int(dedicated_uid) == 0:
        violations.append('dedicated_account_must_not_be_root_uid_0')
    overlap_mgmt = sorted(d_gids & mgmt_gids)
    if overlap_mgmt:
        violations.append(f'dedicated_account_in_forbidden_management_group:{overlap_mgmt}')
    if int(dedicated_ro_gid) in mgmt_gids:
        violations.append('dedicated_ro_group_overlaps_management_group')

    if 'admin.sock' not in file_owner_group_modes:
        violations.append('missing_file_spec:admin.sock')
    else:
        a_uid, a_gid, a_mode = file_owner_group_modes['admin.sock']
        a_perm = a_mode & 0o777
        if (a_perm & 0o007) != 0:
            violations.append(f'admin_sock_exposed_to_world:{oct(a_perm)}')
        if a_uid == int(dedicated_uid) or (a_gid in d_gids and (a_perm & 0o070) != 0):
            violations.append('admin_sock_accessible_to_dedicated_readonly_account')

    for f600 in ('status.json', 'watchdog.json', 'refresh-status.json'):
        if f600 not in file_owner_group_modes:
            violations.append(f'missing_file_spec:{f600}')
            continue
        f_uid, f_gid, f_mode = file_owner_group_modes[f600]
        f_perm = f_mode & 0o777
        if f_uid != 0 or f_gid != 0 or (f_perm & 0o077) != 0:
            violations.append(f'protected_file_permissions_relaxed:{f600}:{f_uid}:{f_gid}:{oct(f_perm)}')

    if 'haproxy.cfg' not in file_owner_group_modes:
        violations.append('missing_file_spec:haproxy.cfg')
    else:
        c_uid, c_gid, c_mode = file_owner_group_modes['haproxy.cfg']
        c_perm = c_mode & 0o777
        if c_uid != 0 or c_gid != 0 or (c_perm & 0o007) != 0 or (c_perm & 0o020) != 0 or c_gid in d_gids:
            violations.append(f'haproxy_cfg_permissions_relaxed:{c_uid}:{c_gid}:{oct(c_perm)}')

    if 'route-snapshot.sock' not in file_owner_group_modes:
        violations.append('missing_file_spec:route-snapshot.sock')
    else:
        s_uid, s_gid, s_mode = file_owner_group_modes['route-snapshot.sock']
        s_perm = s_mode & 0o777
        if s_uid != 0 or s_gid != int(dedicated_ro_gid) or s_perm != 0o660:
            violations.append(f'trusted_route_sock_bad_owner_or_mode:{s_uid}:{s_gid}:{oct(s_perm)}')

    for f644 in ('download-ledger.jsonl', 'download-ledger-meta.json', 'watchdog-active.json'):
        if f644 not in file_owner_group_modes:
            violations.append(f'missing_file_spec:{f644}')
            continue
        _, _, m644 = file_owner_group_modes[f644]
        p644 = m644 & 0o777
        if (p644 & 0o022) != 0 or (p644 & 0o004) == 0:
            violations.append(f'unprivileged_readonly_file_bad_mode:{f644}:{oct(p644)}')

    return {
        'ok': len(violations) == 0,
        'violations': violations,
    }


def build_constrained_proxy_forced_command_script(
    *,
    state_dir: str = '/var/lib/cf-haproxy',
    cfg_path: str = '/etc/haproxy/haproxy.cfg',
    admin_sock: str = '/run/haproxy/admin.sock',
    probe_script: str = '/usr/local/sbin/cf_controlled_probe.py',
    trusted_route_sock: str | None = None,
) -> str:
    """Generate the self-contained forced-command read-only Python responder for `Host-Proxy-CT`
    (`authorized_keys`: `command="/usr/local/libexec/cf-v4-proxy-readonly-dump",restrict`).
    - When `trusted_route_sock` is set (Stage A unprivileged `<dedicated-ro-user>` deployment, e.g.
      `'/run/cf-haproxy-readonly/route-snapshot.sock'`), queries ONLY the sanitized read-only emitter
      socket + `0644` ledger/beacon/`systemctl` without ever opening `admin.sock`, `status.json`,
      `watchdog.json`, `refresh-status.json`, or `haproxy.cfg`, and NEVER falls back to direct/privileged reads.
    - Fails closed with structured `{"ok": false, "collectionFault": true, ...}` JSON on any `PermissionError`,
      missing file, or missing field."""
    adapter_src = Path(__file__).resolve().read_text(encoding='utf-8')
    marker = "\n# --- REMOTE SCRIPT BOUNDARY ---\n"
    base_code = adapter_src.split(marker, 1)[0]
    clean_base = base_code.split('\n', 1)[1] if base_code.startswith('#!') else base_code
    return (
        "#!/usr/bin/python3 -B\n"
        + clean_base
        + f"""

def _parse_orig_cmd(raw_s: str):
    s = (raw_s or '').strip()
    if s in ('', 'observe'):
        return True, None
    toks = s.split()
    if len(toks) == 3 and toks[0] == 'readback' and toks[1] == '--since-seq' and toks[2].isdigit():
        return True, int(toks[2])
    return False, None


def _forced_proxy_entry() -> int:
    import sys as _sys
    ok_cmd, since_val = _parse_orig_cmd(os.environ.get('SSH_ORIGINAL_COMMAND', ''))
    if not ok_cmd:
        _sys.stderr.write('error: disallowed SSH_ORIGINAL_COMMAND\\n')
        return 64
    r0_wall = time.time()
    r1_wall = r0_wall
    m1 = time.monotonic()
    sdir = Path({state_dir!r})
    cpath = Path({cfg_path!r})
    sock_path = {admin_sock!r}
    trusted_sock = {trusted_route_sock!r}
    pscript = Path({probe_script!r})

    def _tail_by_cat(lp: Path, max_b: int = 65536) -> dict:
        if not lp.is_file() or lp.stat().st_size <= 0:
            return {{}}
        sz = lp.stat().st_size
        with lp.open('rb') as f:
            if sz > max_b:
                f.seek(sz - max_b)
            raw = f.read().decode('utf-8', 'replace')
        lines = raw.splitlines()[1:] if (sz > max_b and raw.splitlines()) else raw.splitlines()
        by_c = {{}}
        for ln in lines:
            if ln.strip():
                try:
                    r = json.loads(ln)
                    if r.get('category'):
                        by_c[str(r['category'])] = {{'seq': r.get('seq'), 'taskStartTs': r.get('taskStartTs'), 'taskEndTs': r.get('taskEndTs'), 'status': r.get('status'), 'anonGen': r.get('anonGen')}}
                except Exception:
                    pass
        return by_c

    try:
        for _d in (str(pscript.parent), '/usr/local/sbin', '/usr/local/libexec'):
            if _d not in _sys.path and Path(_d).is_dir():
                _sys.path.insert(0, _d)
        import cf_controlled_probe as _ccp

        t_pre0 = time.monotonic()
        if trusted_sock is not None:
            pre_snap = json.loads(_read_unix_stream_all(str(trusted_sock), payload=b'', timeout_sec=2.5))
            pre_raw = None
        else:
            pre_snap = None
            pre_raw = {{
                'statusDoc': json.loads((sdir / 'status.json').read_text(encoding='utf-8')),
                'watchdogDoc': json.loads((sdir / 'watchdog.json').read_text(encoding='utf-8')),
                'cfgText': cpath.read_text(encoding='utf-8'),
                'showStatCsv': _read_unix_stream_all(sock_path, payload=b'show stat\\n', timeout_sec=2.5),
            }}
        pre_ms = round((time.monotonic() - t_pre0) * 1000.0, 2)

        t_b0 = time.monotonic()
        body_dump = _ccp.collect_single_host_state('proxy', sdir, since_seq=None, query_systemd=True)
        lsnap = capture_explicit_ledger_snapshot_readonly(sdir, 'proxy', since_seq=since_val)
        body_dump['proxyLedgerReadable'] = lsnap['ledgerReadable']
        body_dump['proxyLedgerHealthy'] = lsnap['ledgerHealthy']
        body_dump['proxyLedgerSeq'] = lsnap['ledgerSeq']
        body_dump['proxyLedgerSnapshotConsistent'] = lsnap['ledgerSnapshotConsistent']
        body_dump['proxyLedgerSnapshotBoundaryMode'] = lsnap['ledgerSnapshotBoundaryMode']
        body_dump['proxyLedgerSnapshotReason'] = lsnap['ledgerSnapshotReason']
        if lsnap['ledgerWatermarkTs'] is not None:
            body_dump['proxyLedgerWatermarkTs'] = lsnap['ledgerWatermarkTs']
        body_ms = round((time.monotonic() - t_b0) * 1000.0, 2)

        up_sec = float(Path('/proc/uptime').read_text().split()[0])
        tm_p = subprocess.run(
            ['systemctl', 'show', 'cf-haproxy-watchdog.timer', 'cf-haproxy-watchdog.service', 'cf-haproxy-update.timer',
             '-p', 'Id', '-p', 'LoadState', '-p', 'ActiveState', '-p', 'SubState', '-p', 'NextElapseUSecRealtime',
             '-p', 'NextElapseUSecMonotonic', '-p', 'LastTriggerUSec', '-p', 'RandomizedDelayUSec',
             '-p', 'TimersCalendar', '-p', 'TimersMonotonic'],
            capture_output=True, text=True, timeout=1.5, check=False,
        )
        p_timers = parse_systemd_multi_timers_show(
            tm_p.stdout if tm_p.returncode == 0 else '',
            parse_realtime_fn=_ccp.parse_systemd_realtime_timestamp,
            parse_duration_fn=_ccp.parse_systemd_duration_sec,
            host_uptime_sec=up_sec,
            host_wall_ts=time.time(),
        )

        t_post0 = time.monotonic()
        if trusted_sock is not None:
            post_snap = json.loads(_read_unix_stream_all(str(trusted_sock), payload=b'', timeout_sec=2.5))
            post_ms = round((time.monotonic() - t_post0) * 1000.0, 2)
            res = merge_trusted_sanitized_route_sandwich_with_body(
                pre_snap,
                body_dump,
                post_snap,
                now_wall_ts=time.time(),
            )
            ref_doc = res.pop('_trustedRefreshStatus', None)
        else:
            rr = json.loads((sdir / 'refresh-status.json').read_text(encoding='utf-8'))
            if not isinstance(rr, dict) or type(rr.get('ok')) is not bool or type(rr.get('inProgress')) is not bool or rr.get('sourceGeneratedAt') is None:
                raise ValueError('incomplete_refresh_status_json')
            ref_doc = {{'ok': rr.get('ok'), 'inProgress': rr.get('inProgress'), 'anonGen': anon_generation(rr.get('sourceGeneratedAt')), 'checkedAt': rr.get('checkedAt')}}
            post_raw = {{
                'statusDoc': json.loads((sdir / 'status.json').read_text(encoding='utf-8')),
                'watchdogDoc': json.loads((sdir / 'watchdog.json').read_text(encoding='utf-8')),
                'cfgText': cpath.read_text(encoding='utf-8'),
                'showStatCsv': _read_unix_stream_all(sock_path, payload=b'show stat\\n', timeout_sec=2.5),
            }}
            post_ms = round((time.monotonic() - t_post0) * 1000.0, 2)
            res = evaluate_proxy_readonly_sandwich(
                pre_raw,
                body_dump,
                post_raw,
                current_manifest_exists=(sdir / 'current-manifest.json').exists(),
                fixed_target_evidence_spec=None,
            )

        res['proxySchedulePart'] = {{
            'ok': bool(tm_p.returncode == 0 and isinstance(ref_doc, dict)),
            'proxyTimers': p_timers,
            'refreshStatus': ref_doc,
            'proxyLedgerTailByCategory': _tail_by_cat(sdir / 'download-ledger.jsonl'),
        }}
        if not isinstance(ref_doc, dict):
            res['ok'] = False
            res['collectionFault'] = True
            res['error'] = res.get('error') or 'missing_refresh_status'

        res['proxyLedgerSnapshotConsistent'] = lsnap['ledgerSnapshotConsistent']
        res['proxyLedgerSnapshotBoundaryMode'] = lsnap['ledgerSnapshotBoundaryMode']
        res['proxyLedgerSnapshotReason'] = lsnap['ledgerSnapshotReason']
        if not is_strict_bool_true(lsnap['ledgerSnapshotConsistent']):
            res['ok'] = False
            res['collectionFault'] = True
            res['error'] = f"proxy_ledger_snapshot_ambiguous:{{lsnap['ledgerSnapshotReason']}}"
        elif since_val is not None:
            res['newLedgerRecords'] = lsnap['newLedgerRecords']
    except Exception as exc:
        r2_err = time.time()
        m2_err = time.monotonic()
        err_doc = {{
            'ok': False,
            'collectionFault': True,
            'error': f'forced_proxy_responder_read_failed:{{type(exc).__name__}}',
            'remoteClock': {{
                'remoteEnterWallTs': r0_wall,
                'remotePyStartWallTs': r1_wall,
                'remoteExitWallTs': r2_err,
                'remotePyMonoSec': round(m2_err - m1, 6),
            }},
        }}
        print(json.dumps(err_doc, separators=(',', ':')), flush=True)
        return 0

    r2_wall = time.time()
    m2 = time.monotonic()
    res['remoteTimingMs'] = {{'preFenceMs': pre_ms, 'dumpHostStateMs': body_ms, 'postFenceMs': post_ms, 'totalRemotePyMs': round((m2 - m1) * 1000.0, 2)}}
    res['remoteClock'] = {{'remoteEnterWallTs': r0_wall, 'remotePyStartWallTs': r1_wall, 'remoteExitWallTs': r2_wall, 'remotePyMonoSec': round(m2 - m1, 6)}}
    print(json.dumps(res, separators=(',', ':')), flush=True)
    return 0


if __name__ == '__main__':
    import sys as _s
    _s.exit(_forced_proxy_entry())
"""
    )


def collect_local_measurement_readonly_state(
    *,
    lease_dir: str | Path = '/opt/cfdata/runtime/.cfdata-leases',
    runtime_dir: str | Path = '/opt/cfdata/runtime',
    retest_dir: str | Path = '/var/lib/cfdata-retest',
    probe_script: str | Path = '/usr/local/libexec/cf_controlled_probe.py',
    since_seq: int | None = None,
    env: dict[str, str] | None = None,
    cmd_timeout_sec: float = 2.5,
    clock_fn: Callable[[], float] = time.time,
    mono_fn: Callable[[], float] = time.monotonic,
) -> tuple[bool, str, float, dict[str, Any], dict[str, Any] | None]:
    """Read measurement host state LOCALLY and read-only on `Host-Meas-DockerHost` (zero SSH, zero keys, zero passwords)."""
    t0_w = clock_fn()
    m0 = mono_fn()
    py_code = build_remote_measurement_readonly_script(
        lease_dir=str(lease_dir),
        runtime_dir=str(runtime_dir),
        retest_dir=str(retest_dir),
        probe_script=str(probe_script),
        since_seq=None,
    )
    run_env = dict(os.environ if env is None else env)
    run_env['PYTHONDONTWRITEBYTECODE'] = '1'
    run_env['CF_R0_TS'] = f'{t0_w:.6f}'
    import sys as _sys
    try:
        p = subprocess.run(
            [_sys.executable, '-B', '-'],
            input=py_code,
            capture_output=True,
            text=True,
            env=run_env,
            timeout=cmd_timeout_sec,
            check=False,
        )
        lsnap = capture_explicit_ledger_snapshot_readonly(Path(lease_dir), 'measurement', since_seq=since_seq)
        m3 = mono_fn()
        t3_w = clock_fn()
        dt = m3 - m0
        if p.returncode != 0 or not p.stdout.strip():
            return False, f'local_meas_rc_{p.returncode}', dt, {}, None
        doc = json.loads(p.stdout)
        doc['measLedgerReadable'] = lsnap['ledgerReadable']
        doc['measLedgerHealthy'] = lsnap['ledgerHealthy']
        doc['measLedgerSeq'] = lsnap['ledgerSeq']
        doc['measLedgerSnapshotConsistent'] = lsnap['ledgerSnapshotConsistent']
        doc['measLedgerSnapshotBoundaryMode'] = lsnap['ledgerSnapshotBoundaryMode']
        doc['measLedgerSnapshotReason'] = lsnap['ledgerSnapshotReason']
        if lsnap['ledgerWatermarkTs'] is not None:
            doc['measLedgerWatermarkTs'] = lsnap['ledgerWatermarkTs']
        if not is_strict_bool_true(lsnap['ledgerSnapshotConsistent']):
            doc['ok'] = False
            doc['error'] = f"meas_ledger_snapshot_ambiguous:{lsnap['ledgerSnapshotReason']}"
        elif since_seq is not None:
            doc['newLedgerRecords'] = lsnap['newLedgerRecords']
        r_clk = doc.get('remoteClock') or {}
        brk = {
            'clientSendWallTs': t0_w,
            'clientSendMonoTs': m0,
            'clientRecvWallTs': t3_w,
            'clientRecvMonoTs': m3,
            'remoteEnterWallTs': r_clk.get('remoteEnterWallTs', t0_w),
            'remotePyStartWallTs': r_clk.get('remotePyStartWallTs', t0_w),
            'remoteExitWallTs': r_clk.get('remoteExitWallTs', t3_w),
            'remotePyMonoSec': r_clk.get('remotePyMonoSec', dt),
        }
        return True, 'ok', dt, doc, brk
    except subprocess.TimeoutExpired:
        return False, 'local_meas_timeout', mono_fn() - m0, {}, None
    except Exception as exc:
        return False, f'local_meas_exc:{type(exc).__name__}', mono_fn() - m0, {}, None


def execute_hybrid_local_meas_constrained_proxy_sample(
    *,
    proxy_channel_argv: list[str],
    proxy_env: dict[str, str] | None = None,
    meas_local_kwargs: dict[str, Any] | None = None,
    meas_env: dict[str, str] | None = None,
    cmd_timeout_sec: float = 3.5,
    since_proxy_seq: int | None = None,
    since_meas_seq: int | None = None,
    session_clock_anchor: dict[str, float] | None = None,
    clock_limit_sec: float = CLOCK_LIMIT_SEC,
    max_session_jump_sec: float = SESSION_DRIFT_LIMIT_SEC,
    require_session_clock_anchor: bool = True,
    local_fixed_target_evidence_spec: dict[str, Any] | None = None,
    proc_root: Path = Path('/proc'),
    require_real_xray_evidence: bool = True,
    clock_fn: Callable[[], float] = time.time,
    mono_fn: Callable[[], float] = time.monotonic,
) -> dict[str, Any]:
    """Recommended `v4_rev4` execution-host sample method on `Host-Meas-DockerHost`:
    - Measurement leg: local read-only state & explicit ledger snapshot fence (zero SSH, zero credentials).
    - Proxy leg: host-identity-verified constrained read-only channel passing ONLY `observe` or
      `readback --since-seq <uint>` (zero arbitrary remote shell/stdin code, zero private key copying)."""
    if any(tok == 'StrictHostKeyChecking=no' for tok in proxy_channel_argv):
        raise ValueError('SECURITY FENCE: StrictHostKeyChecking=no is forbidden on proxy channel')

    proxy_cmd_str = 'observe' if since_proxy_seq is None else f'readback --since-seq {int(since_proxy_seq)}'
    results: list[dict[str, Any]] = [{}, {}]

    def _run_proxy_leg() -> None:
        t0_w = clock_fn()
        m0 = mono_fn()
        try:
            p_env = dict(os.environ if proxy_env is None else proxy_env)
            p_env['SSH_ORIGINAL_COMMAND'] = proxy_cmd_str
            p = subprocess.run(
                list(proxy_channel_argv) + [proxy_cmd_str],
                capture_output=True,
                text=True,
                env=p_env,
                timeout=cmd_timeout_sec,
                check=False,
            )
            m3 = mono_fn()
            t3_w = clock_fn()
            dt = m3 - m0
            if p.returncode != 0 or not p.stdout.strip():
                results[0] = {'ok': False, 'err': f'rc_{p.returncode}', 'elapsedSec': dt, 'doc': {}, 'bracket': None}
                return
            doc = json.loads(p.stdout)
            r_clk = doc.get('remoteClock') or {}
            brk = {
                'clientSendWallTs': t0_w,
                'clientSendMonoTs': m0,
                'clientRecvWallTs': t3_w,
                'clientRecvMonoTs': m3,
                'remoteEnterWallTs': r_clk.get('remoteEnterWallTs'),
                'remotePyStartWallTs': r_clk.get('remotePyStartWallTs'),
                'remoteExitWallTs': r_clk.get('remoteExitWallTs'),
                'remotePyMonoSec': r_clk.get('remotePyMonoSec'),
            }
            results[0] = {'ok': True, 'err': 'ok', 'elapsedSec': dt, 'doc': doc, 'bracket': brk}
        except subprocess.TimeoutExpired:
            results[0] = {'ok': False, 'err': 'proxy_channel_timeout', 'elapsedSec': mono_fn() - m0, 'doc': {}, 'bracket': None}
        except Exception as exc:
            results[0] = {'ok': False, 'err': f'exc:{type(exc).__name__}', 'elapsedSec': mono_fn() - m0, 'doc': {}, 'bracket': None}

    def _run_meas_local_leg() -> None:
        ok_m, err_m, dt_m, doc_m, brk_m = collect_local_measurement_readonly_state(
            since_seq=since_meas_seq,
            env=meas_env,
            cmd_timeout_sec=cmd_timeout_sec,
            clock_fn=clock_fn,
            mono_fn=mono_fn,
            **(meas_local_kwargs or {}),
        )
        results[1] = {'ok': ok_m, 'err': err_m, 'elapsedSec': dt_m, 'doc': doc_m, 'bracket': brk_m}

    t_start_m = mono_fn()
    tp = threading.Thread(target=_run_proxy_leg, daemon=True)
    tm = threading.Thread(target=_run_meas_local_leg, daemon=True)
    tp.start()
    tm.start()
    tp.join(timeout=cmd_timeout_sec + 0.5)
    tm.join(timeout=cmd_timeout_sec + 0.5)
    total_elapsed_sec = mono_fn() - t_start_m
    arr_mono = mono_fn()
    arr_wall = clock_fn()

    r_p = results[0] or {'ok': False, 'err': 'thread_join_timeout', 'elapsedSec': total_elapsed_sec, 'doc': {}, 'bracket': None}
    r_m = results[1] or {'ok': False, 'err': 'thread_join_timeout', 'elapsedSec': total_elapsed_sec, 'doc': {}, 'bracket': None}

    if not r_p['ok']:
        merged: dict[str, Any] = {
            'ok': False,
            'collectionFault': True,
            'error': f"proxy_constrained_channel_failed:{r_p['err']}",
            'arrivalWallTs': round(arr_wall, 6),
            'arrivalMonoTs': round(arr_mono, 6),
            'observerCallElapsedSec': round(total_elapsed_sec, 4),
            'observerCallElapsedMs': round(total_elapsed_sec * 1000.0, 2),
            'observerTimedOut': ('timeout' in str(r_p['err']) or total_elapsed_sec > 0.75),
        }
    elif not r_m['ok']:
        merged = {
            'ok': False,
            'collectionFault': True,
            'error': f"local_measurement_read_failed:{r_m['err']}",
            'arrivalWallTs': round(arr_wall, 6),
            'arrivalMonoTs': round(arr_mono, 6),
            'observerCallElapsedSec': round(total_elapsed_sec, 4),
            'observerCallElapsedMs': round(total_elapsed_sec * 1000.0, 2),
            'observerTimedOut': ('timeout' in str(r_m['err']) or total_elapsed_sec > 0.75),
        }
    else:
        merged = merge_dual_host_and_map_route(
            r_p['doc'],
            r_m['doc'],
            arrival_wall_ts=arr_wall,
            arrival_mono_ts=arr_mono,
            call_elapsed_sec=total_elapsed_sec,
            proxy_clock_bracket=r_p['bracket'],
            meas_clock_bracket=r_m['bracket'],
            session_clock_anchor=session_clock_anchor,
            clock_limit_sec=clock_limit_sec,
            max_session_jump_sec=max_session_jump_sec,
            require_session_clock_anchor=require_session_clock_anchor,
            local_fixed_target_evidence_spec=local_fixed_target_evidence_spec,
            proc_root=proc_root,
            require_real_xray_evidence=require_real_xray_evidence,
        )

    merged['sshLegMetrics'] = {
        'channelTopology': 'local_readonly_measurement_plus_constrained_readonly_proxy',
        'proxyLegOk': bool(r_p['ok']),
        'proxyLegErr': r_p['err'],
        'proxySshElapsedMs': round(float(r_p.get('elapsedSec') or 0.0) * 1000.0, 2),
        'proxyRemoteTimingMs': (r_p.get('doc') or {}).get('remoteTimingMs'),
        'measLegOk': bool(r_m['ok']),
        'measLegErr': r_m['err'],
        'measSshElapsedMs': round(float(r_m.get('elapsedSec') or 0.0) * 1000.0, 2),
        'measRemoteTimingMs': (r_m.get('doc') or {}).get('remoteTimingMs'),
        'endToEndDualSshMs': round(total_elapsed_sec * 1000.0, 2),
    }

    if since_proxy_seq is not None and since_meas_seq is not None and r_p['ok'] and r_m['ok']:
        p_doc = r_p.get('doc') or {}
        m_doc = r_m.get('doc') or {}
        p_new = p_doc.get('newLedgerRecords')
        m_new = m_doc.get('newLedgerRecords')
        snap_both_ok = (
            is_strict_bool_true(p_doc.get('proxyLedgerSnapshotConsistent'))
            and is_strict_bool_true(m_doc.get('measLedgerSnapshotConsistent'))
            and is_strict_bool_true(merged.get('proxyLedgerSnapshotConsistent'))
            and is_strict_bool_true(merged.get('measLedgerSnapshotConsistent'))
            and is_strict_nonneg_int(merged.get('proxyLedgerSeq'))
            and is_strict_nonneg_int(merged.get('measLedgerSeq'))
        )
        merged['ledgerReadbackOk'] = (snap_both_ok and isinstance(p_new, list) and isinstance(m_new, list))
        merged['newProxyRecords'] = p_new if isinstance(p_new, list) else []
        merged['newMeasRecords'] = m_new if isinstance(m_new, list) else []
        merged['newLedgerRecordsCount'] = len(merged['newProxyRecords']) + len(merged['newMeasRecords'])
    return merged
