# 专用受限身份逐字段读权限矩阵与可信侧最小只读状态导出方案

> **状态声明**：本方案仅作代码与离线模拟验证交付（关联 `readonly_route_admission_adapter.py` 中的 `PROXY_AND_MEAS_FIELD_PERMISSION_MATRIX`、`emit_trusted_sanitized_proxy_route_snapshot`、`TrustedSanitizedRouteSocketServer` 与 `audit_dedicated_readonly_permission_invariants`）。任何新增只读导出单元（阶段 A）与晚高峰连续采样（阶段 B）**均需另行单独提请变更批准，未经批准绝不在现网部署或执行**。

## 1. 现网文件与套接字真实属主/权限基线（核对事实）

在代理端（`Host-Proxy-CT`）与测速端（`Host-Meas-DockerHost`）只读核实的实际权限如下：

| 端别 | 路径 | 实际属主:属组 | 实际权限 | 非特权专用账号 `<dedicated-ro-user>` 能否直读 |
| :--- | :--- | :--- | :--- | :--- |
| 代理端 | `/var/lib/cf-haproxy` | `root:root` | `0755` | 可穿越目录 |
| 代理端 | `/var/lib/cf-haproxy/download-ledger.jsonl` | `root:root` | `0644` | **可直接只读**（内容已为 `EP-*` / `G-*` 脱敏记录） |
| 代理端 | `/var/lib/cf-haproxy/download-ledger-meta.json` | `root:root` | `0644` | **可直接只读** |
| 代理端 | `/var/lib/cf-haproxy/watchdog-active.json` | `root:root` | `0644` | **可直接只读** |
| 代理端 | `/var/lib/cf-haproxy/update-active.json` | `root:root` | `0644`（空闲时不存在） | **可直接只读 / 判不存在** |
| 代理端 | `/var/lib/cf-haproxy/status.json` | `root:root` | **`0600`** | **不可直读**（`EACCES`，且含真实节点 IP:Port） |
| 代理端 | `/var/lib/cf-haproxy/watchdog.json` | `root:root` | **`0600`** | **不可直读**（`EACCES`，且含真实节点 IP:Port） |
| 代理端 | `/var/lib/cf-haproxy/refresh-status.json` | `root:root` | **`0600`** | **不可直读**（`EACCES`） |
| 代理端 | `/etc/haproxy/haproxy.cfg` | `root:root` | **`0640`** | **不可直读**（`EACCES`，属组亦为 `root`，且含真实节点 IP:Port） |
| 代理端 | `/run/haproxy` | `haproxy:haproxy` | `02775` | 无 `readonly.sock` |
| 代理端 | `/run/haproxy/admin.sock` | `root:haproxy` | **`0660`（`level admin`）** | **严禁直连**（管理级套接字，含停用后端等写能力） |
| 代理端 | `/proc/uptime`、`/proc/net/dev`、`systemctl show` | 内核 / `systemd` D-Bus | `0444` / 只读查询 | **可直接只读** |
| 测速端 | `/opt/cfdata/runtime/.cfdata-leases/download-ledger*.json*` | 服务账号 | `0755` 目录 + `0644` 文件 | **本地采集账号可直接只读**（零 SSH） |
| 测速端 | `cfdata-schedule*.json`、`cfdata-proxy-quality.json`、`retest/*.json`、`systemctl show` | 服务账号 / D-Bus | `0644` / 只读查询 | **本地采集账号可直接只读**（零 SSH） |

## 2. 四项明确禁止的越权捷径（由 `audit_dedicated_readonly_permission_invariants` 强校验）

1. **禁止将 `<dedicated-ro-user>` 加入 `haproxy`、`root`、`sudo`、`adm` 等管理组**：`/run/haproxy/admin.sock` 为 `level admin`，加入 `haproxy` 组等同于授予生产流量切换与摘流写权限。
2. **禁止放宽 `/run/haproxy/admin.sock` 权限**。
3. **禁止放宽 `status.json`、`watchdog.json`、`refresh-status.json`（`0600`）与 `/etc/haproxy/haproxy.cfg`（`0640`）原文件权限**：原文件包含未脱敏真实端点与配置。
4. **禁止回退至 `root@` 管理 SSH 连接**；同时避免为新增 HAProxy `readonly.sock` 修改 `/etc/haproxy/haproxy.cfg` 并触发 HAProxy reload。

## 3. 逐字段来源、读取身份与缺字段拒收矩阵

| 端别 | 验收/门控所需输出字段 | 原始上游来源 | 现网权限 | 最小方案读取身份与通道 | 缺字段/不可读/过期处置 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 代理端 | `currentGeneration`（`G-<8hex>`） | `status.json` + `watchdog.json` | `0600 root:root` | `root` 可信只读导出器 → `/run/cf-haproxy-readonly/route-snapshot.sock`（`0660 root:cf-v4-ro`） | `COLLECTION_FAULT` + Gate 1 拒收（严禁用预期代次回填） |
| 代理端 | `activePrimarySlot` | `haproxy.cfg` + `admin.sock (show stat)` + `watchdog.json` | `0640` + `0660 admin` + `0600` | 同上（单向无参输出） | `COLLECTION_FAULT` + Gate 1 拒收 |
| 代理端 | `activePrimaryEndpoint`（`EP-<12hex>`） | `haproxy.cfg` + `admin.sock` + `status.json` | `0640` + `0660 admin` + `0600` | 同上（导出器内存内完成 `EP-*` HMAC 脱敏，专用账号永不接触明文 IP） | `COLLECTION_FAULT` + Gate 1 拒收 |
| 代理端 | `upPrimaries` | `admin.sock (show stat)` 交叉核对 `haproxy.cfg` & `watchdog.json` | `0660 admin` + `0640` + `0600` | 同上 | `COLLECTION_FAULT` + Gate 1 拒收 |
| 代理端 | `activeBackup` / `activeBackupKnown` | `admin.sock (show stat)` + `watchdog.json` | `0660 admin` + `0600` | 同上 | `COLLECTION_FAULT` + Gate 1 拒收（严格区分缺字段与显式 `null`） |
| 代理端 | `sanitizedSlotTable` / `haproxyBalance` / `haproxyCfgSha256` / `statusAnonGeneration` / `watchdogAnonGeneration` / `sandwichConsistent` | 上述四源 Pre/Post 三明治快照 | `0600`/`0640`/`0660` | 导出器内层三明治 + 响应器外层 `pre_snap`/`post_snap` 指纹一致性复核 | `COLLECTION_FAULT` + Gate 1 拒收 |
| 代理端 | `proxySchedulePart.refreshStatus` | `refresh-status.json` | `0600 root:root` | 同上（仅导出 `{ok, inProgress, anonGen, checkedAt}`） | `COLLECTION_FAULT` + Gate 1/3 拒收 |
| 代理端 | `proxyLedgerReadable` / `proxyLedgerHealthy` / `proxyLedgerSeq` / `proxyLedgerSnapshotConsistent` / `proxyLedgerWatermarkTs` / `newLedgerRecords` | `download-ledger.jsonl` + `download-ledger-meta.json` | `0644 root:root` | `<dedicated-ro-user>` 直接原位只读（`capture_explicit_ledger_snapshot_readonly`） | `COLLECTION_FAULT` + 4 处显式布尔 `true` 与四点游标拒收 |
| 代理端 | `watchdogBeacon*` / `watchdogActive` / `updaterStateKnown` / `updaterActive` | `watchdog-active.json` / `update-active.json` | `0644 root:root` | `<dedicated-ro-user>` 直接原位只读 | `COLLECTION_FAULT` + Gate 1/3 拒收 |
| 代理端 | `linkRateKnown` / `linkDeltaBytes1s` | `/proc/net/dev` | `0444` | `<dedicated-ro-user>` 直接只读 | `COLLECTION_FAULT` + Gate 1 拒收 |
| 代理端 | `watchdogTimerStateKnown` / `nextWatchdogTimerTs` / `watchdogTimerPeriodSec` / `proxyTimers` | `systemctl show` + `/proc/uptime` | D-Bus 只读 + `0444` | `<dedicated-ro-user>` 直接只读（无需 `sudo`） | `COLLECTION_FAULT` + Gate 3 拒收 |
| 测速端 | `measLedger*` / `measLedgerSnapshotConsistent` / `newLedgerRecords` / `measurementBusy` | `.cfdata-leases/download-ledger*.json*` | `0755` + `0644` | `Host-Meas-DockerHost` 本地采集账号直接只读（零 SSH） | `COLLECTION_FAULT` + 4 处显式布尔 `true` 与四点游标拒收 |
| 测速端 | `measSchedulePart.*`（`hk-watch`、`retest`、`nsb` 计划与发布状态） | `systemctl show` + `cfdata-*.json` + `retest/*.json` | D-Bus 只读 + `0644` | `Host-Meas-DockerHost` 本地采集账号直接只读 | `COLLECTION_FAULT` + 900s 动态日程门控拒收 |

## 4. 可信侧最小只读状态导出方案评估与阶段 A 独立变更申请说明

### 4.1 方案对比

- **方案 A1（推荐 · 单向无参只读脱敏 UNIX 套接字导出器 `/run/cf-haproxy-readonly/route-snapshot.sock`）**：
  - 由可信 `root` 侧轻量只读服务监听 `/run/cf-haproxy-readonly/route-snapshot.sock`（属主 `root`，属组为单一用途隔离组 `cf-v4-ro`，权限 `0660`；`<dedicated-ro-user>` 仅属于 `cf-v4-ro` 组）。
  - 导出器**不接收客户端任何命令字节**，每次连接固定执行内部 `Pre-Fence -> refresh-status.json -> Post-Fence` 只读采样（硬编码向 `admin.sock` 发送 `b"show stat\n"`），在内存中把全部节点端点和代次转换为 `EP-<12hex>` / `G-<8hex>` 并通过无明文 IP 守卫后单向写出固定 schema JSON。
  - `<dedicated-ro-user>` 的 SSH 强制命令响应器 `/usr/local/libexec/cf-v4-proxy-readonly-dump` 在读取 `0644` 账本/信标/`systemctl` 前后各读取一次 `route-snapshot.sock`（`pre_snap` 与 `post_snap`），既满足 **`4.0 s` 采样周期下的实时 HAProxy `show stat` 三明治核验**，又保证：**零 HAProxy 配置改动、零 HAProxy reload、零 `admin.sock` 暴露、零 `0600`/`0640` 原文件放宽、专用账号零明文端点接触**。
- **方案 A2（备选 · 复用既有 `cf-haproxy-watchdog` / `cf-haproxy-update` 顺带落盘 `/run/cf-haproxy-readonly/route-snapshot.json`）**：
  - 优点：不新增常驻导出器进程；
  - 局限：晚高峰看门狗周期为 `120 s`（平峰 `300 s`），两次看门狗之间的 HAProxy 探活状态变化无法在 `4.0 s` 采样间隔中实时反映，也无法在单次采样前后做实时 `show stat` 三明治比对。因此推荐采用**方案 A1**。

### 4.2 阶段 A 临时变更申请范围（待单独审批，本轮零实施）

因方案 A1 需在 `Host-Proxy-CT` 临时放置一个只读导出组件（不改 `haproxy.cfg`、不重载 HAProxy），按流程**单独列明阶段 A 变更范围等待审批**：
1. `Host-Proxy-CT` 创建无管理组权限的单一用途系统用户/组 `cf-v4-ro:cf-v4-ro`（核验 `id cf-v4-ro` 不含 `root`/`sudo`/`adm`/`haproxy`）。
2. 临时放置只读导出脚本 `/usr/local/libexec/cf-v4-proxy-route-emitter`（`root:root 0755`，`#!/usr/bin/python3 -B`，`ProtectSystem=strict` 只读运行）及受限响应器 `/usr/local/libexec/cf-v4-proxy-readonly-dump`（配置 `trusted_route_sock='/run/cf-haproxy-readonly/route-snapshot.sock'`）。
3. 阶段 A 仅做**单次静态自检与撤销演练**（严禁连续采样）；阶段 B `960 s` 晚高峰采样须待阶段 A 验收通过后另行批准；结束后停止并移除该临时导出器、套接字、受限公钥与专用账号，核验 `0600`/`0640`/`0660` 原文件零变化且零残留。
