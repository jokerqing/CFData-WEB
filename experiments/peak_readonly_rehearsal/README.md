# 晚高峰只读零下载连续采样与 HTTP/1.1 连接复用离线验证工具集（实验隔离目录）

> **状态声明**：本目录位于 `experiments/peak_readonly_rehearsal/`，默认**不启用**、不接入任何生产 `systemd` 服务或定时器，`onlineExperimentAuthorized = false`。阶段 A 静态只读自检与阶段 B 晚高峰 `960 s` 零下载连续采样均需另行单独授权。

## 目录与既有模块复用

- 直接复用仓库既有模块：`ops/haproxy/cf_busy.py`、`ops/haproxy/cf_controlled_probe.py`（不重复拷贝生产模块，不携带任何二进制、私钥、`known_hosts`、真实端点、生产配置、原始账本或本地历史实验目录）。
- 本目录源码组成：
  - `run_live_zero_download_rehearsal.py`：晚高峰只读零下载连续采样器与四点双端游标核验器（禁写 `.pyc`）。
  - `readonly_route_admission_adapter.py`：双端只读状态合并、Pre/Post 三明治一致性、三门控准入、200 ms / 50 ms 时钟边界与固定目标后验核验适配器。
  - `recalculate_rehearsal_metrics.py` / `verify_rehearsal_json.py`：独立复算器与独立单文件只读验收入口（支持 `--rehearsal-json <path>`，不依赖历史目录自动发现）。
  - `reuse_experiment_coordinator.py`：HTTP/1.1 连接复用实验协调器（固定 `v3` `111,750` 字节基线）。
  - `py_single_proc_http_pool_worker.py` / `go_reuse_client/`：Python 与纯标准库 Go 单进程连接池测试工作器源码。
  - `loopback_single_vnext_proxy.py` / `loopback_test_harness.py` / `run_verification.py`：合成回环夹具与统一离线测试入口。

## 晚高峰只读零下载采样环境变量与独立单文件验收命令（仅占位符，需单独获批后方可在现网执行）

```bash
# 1. 采集端必需与可选环境变量（全部为占位符；缺失任一必需项或端口非法均立即以 rc=2 拒绝启动，绝不回退默认 ~/.ssh 身份）
CF_V4_PROXY_SSH_TARGET="<dedicated-ro-user>@<Host-Proxy-LAN-IP>" \
CF_V4_PROXY_KNOWN_HOSTS_FILE="/etc/cf-v4-rehearsal/proxy_known_hosts" \
CF_V4_PROXY_SSH_KEY_FILE="/etc/cf-v4-rehearsal/id_proxy_ro" \
CF_V4_PROXY_SSH_PORT="<optional-tcp-port>" \
CF_V4_PROXY_EXPECTED_HOST_TOKEN="<optional-host-or-[host]:port>" \
CF_V4_PROD_LIBEXEC_DIR="/usr/local/libexec" \
CF_V4_DISABLE_SCRATCH_FALLBACK="1" \
PYTHONDONTWRITEBYTECODE=1 python3 -B run_live_zero_download_rehearsal.py \
  --duration-sec 960 \
  --cycle-interval-sec 4.0 \
  --runtime-tmpfs-parent /dev/shm \
  --output-json /dev/shm/evening_peak_960s_rehearsal.json

# 2. 独立单文件只读复算验收（仅当脱敏合规、延迟汇总精确一致，且 reportedAcceptancePassed 与 independentAcceptancePassed 均严格为布尔 true 时返回 0；两者同为 false、短自测、缺字段、篡改或不连续输入一律非零退出）
PYTHONDONTWRITEBYTECODE=1 python3 -B experiments/peak_readonly_rehearsal/verify_rehearsal_json.py \
  --rehearsal-json /path/to/evening_peak_960s_rehearsal.json

# 等价复算器入口（无需任何历史目录）：
PYTHONDONTWRITEBYTECODE=1 python3 -B experiments/peak_readonly_rehearsal/recalculate_rehearsal_metrics.py \
  --rehearsal-json /path/to/evening_peak_960s_rehearsal.json
```

## 干净检出单条验证命令

从干净 Git 检出根目录直接执行一条命令（自动分层执行常规单测与 `unshare -Urn` 仅回环网络集成测试，并披露环境版本、重试与未执行项）：

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B experiments/peak_readonly_rehearsal/run_verification.py
```

若测试机额外准备了可信版本的外部程序，可通过环境变量启用对应扩展集成测试（不向仓库提交二进制）：

```bash
CF_REHEARSAL_SSHD_BIN=/usr/sbin/sshd \
CF_REHEARSAL_XRAY_BIN=/path/to/xray \
CF_REHEARSAL_GO_BIN=/path/to/go \
PYTHONDONTWRITEBYTECODE=1 python3 -B experiments/peak_readonly_rehearsal/run_verification.py --require-all-external-binaries
```

## 首推基线（`rev5` 迁入）待后续小步提交依次关闭的三项工作

1. **受限身份的读权限与逐字段权限矩阵**：现网代理端 `status.json`、`watchdog.json`、`refresh-status.json` 为 `root` `0600`，`haproxy.cfg` 为 `root:root` `0640`，且仅有管理级 `admin.sock`（`0660` `level admin`，无 `readonly.sock`）。需补齐逐字段来源、读取身份与权限矩阵，并实现由可信侧只输出脱敏必要状态的最小方案，严禁将专用账号加入管理组、开放管理套接字、放宽原文件权限或回退管理连接。
2. **[已关闭] SSH 主进程查询与退出清理超时保护**：`ManagedReadOnlyHybridChannel` 已为 `_query_mux_master_pid`（默认 `2.0 s`）与 `ssh -O exit`（默认 `3.0 s`）设置有界超时，异常/超时必进入收尾；实现 `idle / cleaning / verified_complete / retryable_failure` 状态机，发信号前通过 `/proc/<pid>`（`uid`、`starttimeTicks`、`cmdline` 会话套接字路径）核实会话归属，物理核验进程、套接字与临时目录实际消失，身份不明或残留时明确失败（`ChannelCleanupError`）并支持重复调用重试清理。
3. **[已关闭] 采集环境变量说明与独立单文件复算验收入口**：已补齐 `CF_V4_PROXY_SSH_TARGET`、`CF_V4_PROXY_KNOWN_HOSTS_FILE`、`CF_V4_PROXY_SSH_KEY_FILE`（及可选端口/主机标识）占位符文档与启动校验，并新增独立单文件只读复算入口 `verify_rehearsal_json.py --rehearsal-json <path>` 与 `recalculate_rehearsal_metrics.py --rehearsal-json <path>`，仅当 `reportedAcceptancePassed` 与 `independentAcceptancePassed` 均严格为布尔 `true` 且一致时返回 `0`（两者同为 `false`、短自测、缺字段、篡改及不连续输入均非零退出，不依赖历史目录自动发现）。
