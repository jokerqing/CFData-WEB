# 从 CFData 测速到 HAProxy 切换

本目录包含两个主机角色的完整 Python 脚本。原 `primary-diversity.patch` 的选点规则已合入更新器，部署时无需再打补丁。Go 测速程序和 Xray 依赖见 [Google 代理测速](../../combined_refactor/GOOGLE_PROXY_SPEED.md)。

| 位置 | 程序 | 触发方式与职责 |
| --- | --- | --- |
| 测速端 | CFData-WEB | 非标定时任务完成后，用三轮 Google 文件下载结果原子发布 schema 3 清单 |
| 测速端 | `cfdata-export-haproxy` | SSH 强制命令读取清单和地区标签，最多输出 20 个节点 |
| 测速端 | `cfdata-push.path` 和同名服务 | 文件更新时通过独立 SSH 密钥通知代理端立即拉取，可选 |
| 代理端 | `cf-haproxy-update` | 开机约 30 秒后启动，每 15 分钟拉取一次。验证证据、渲染、校验并按需重载 |
| 代理端 | `cf-haproxy-watchdog` | 北京时间高峰每 2 分钟探测，平峰每 5 分钟探测，通过本机管理套接字切换节点 |

## 上线前

使用 Linux、systemd、Python 3.10+（含 sqlite3）、OpenSSH。代理端还需 curl、CA 证书及带 OpenSSL 和 Prometheus 导出功能的 HAProxy 3.0。下列安装命令在各自主机的本目录以管理员身份执行。先备份已有脚本、单元和覆盖文件、环境文件、SSH 限制规则、HAProxy 配置及模板，记录当前启用的定时器。升级时先停用旧触发器，避免新旧配置混用。

所有例子使用文档地址或回环地址。保留了程序依赖的公共下载地址和 Cloudflare 公共 IPv4 网段表。上线前核对网段表。不要提交部署环境文件、SSH 密钥、主机指纹、用户节点、订阅、清单或运行报告。

## 测速端

1. 按 Go 文档启用真实代理测速，将程序目录映射到宿主机 `/opt/cfdata/runtime`。在 **CFData 进程** 的环境中设置 `CFDATA_SOURCE_IP`，例如 `192.0.2.10`。容器部署需显式传入。该值标识测速实例，可与 SSH 宿主机地址不同。代理端必须配置相同值。它不控制出站路由。
2. 使用 `nsb`、三次 WS 握手、平均上限 1–1200 ms、`speedMin` 至少 4 MiB/s，并指定 Go 文档中的 Google URL。间隔应短于清单有效期 16 小时，预留任务失败和重试时间。至少三个合格 IP 才发布。可将自管候选写入程序目录下的 `cfdata-curated-candidates.txt`，通过已有认证策略下的 `/curated-candidates.txt` 读取，最大 64 KiB。
3. 安装并检查导出器。专用导出账号应能遍历目录并只读访问 `cfdata-proxy-quality.json` 和可选的 `scheduled-nsb-results.txt`。注意原子替换后的文件权限。若用运行账号授权，务必限制 SSH 密钥的命令。不要对整个目录开放读取。

```sh
install -Dm755 cfdata-export-haproxy /usr/local/libexec/cfdata-export-haproxy
/usr/local/libexec/cfdata-export-haproxy >/dev/null
```

导出器按 `IP:端口#机房-国家` 解析标签。常规组优先选择非官方网段，不足六个时用官方网段补足。亚太和北美组各优先取十个，再按最低轮速填充余位。输出上限 40,000 字节，原始清单上限 500,000 字节。

### 可选的香港独立观察组

普通测速在满足数量目标后结束，延迟排序靠后的地址可能没有机会下载。独立观察命令直接读取本地名单，逐一核对指定域名的 TLS、实际 HKG 机房、三次 WS 握手和三次 Google 文件下载。它不会启动 Web 服务，也不改动常规调度、普通测速清单或公开上传结果。

1. 用当前版本的 `combined_refactor` 构建 Linux 版，另存为运行目录中的 `cfdata-hk-watch`，无需替换 Web 主程序。该命令使用同目录已有的调度和代理配置、Xray、证书。容器必须已启用 NSB 定时任务，使用三次 WS、最多 1200 ms 平均延迟与固定下载目标。
2. 在运行目录创建权限 0600 的 `cfdata-hk-watch.json`，归容器运行用户所有。内容为 1–6 个互不重复的、自行核实且可供测试的官方 IPv4 字符串组成的 JSON 数组，不含端口。固定使用 443。不要把真实名单放入仓库。观察进程只读这个文件，导出器按本地官方段表二次筛选。
3. 核对容器名、用户、挂载与定时器。示例按下文五轮计划各提前 12 分钟，使用 Asia/Shanghai。调整常规测速时间时同步调整定时器。避免同时跑两轮。每次最多下载 900 MB 有效负载，单次下载达到 8 秒即无法再超过 50 Mbps，提前终止该候选。每日五轮上限约 4.5 GB，未计协议开销。

```sh
# 在仓库根目录执行构建，随后在测速主机安装
(cd combined_refactor && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o ../release_assets/cfdata-test .)
install -m 755 release_assets/cfdata-test /opt/cfdata/runtime/cfdata-hk-watch
install -m 644 ops/haproxy/systemd/cfdata-hk-watch.* /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now cfdata-hk-watch.timer
systemctl list-timers cfdata-hk-watch.timer
```

每次写入私有目录 `cfdata-hk-history/`，运行时清理超过 14 天的观察记录。每个候选分别记录机房、握手次数、时延和判定。三轮完整下载均超过 50 Mbps 才能入围。高延迟样本仍可留存吞吐供分析，不能绕过 WS 门槛。导出器读取清单生成前最近一批已完成的观察，开始时间须在生成前一小时内。新观察不会改变已发布代次的选人。缺失、过期、握手证据不全或入口漂移时不占独立名额。

独立组按最低轮速度优先，最多保留两个地址，使用原有导出 20 个、入选 10 个的容量，按 IP 去重。保留位标注 `hkWatch`，只进入备机层，仍须通过清单完整性、吞吐、时效和 WS 校验。常规组可补足空位。通过 `status.json` 中的 `hkReserved` 和实际渲染的备机清单验证。仅查看计数和匿名代号，勿把报告原文放入公开日志。

可通过停用观察定时器、移走私有名单并在下一代清单恢复普通选点来撤回独立组。需要立即回退时，同时还原已备份的导出器、更新器、看门狗和配置，校验配置后平滑重载，核对服务和长连接。不要把旧清单伪装成新代次。

### 受控发布与候选延迟复测

在测速端把当前 Go 版本的 Linux 可执行文件另存为 `/opt/cfdata/runtime/cfdata-retest`，权限 0755。它使用现有容器的代理配置和 Xray，独立于日常测速、Challenge 复核与香港观察进程。导出器和下面的服务必须访问同一台主机的私有状态目录。请先备份两端脚本、单元、状态及 SQLite 一致性副本。

```sh
install -d -m 700 /var/lib/cfdata-retest
install -m 644 cf_busy.py cf_retest.py /usr/local/libexec/
install -m 755 cf_controlled_probe.py /usr/local/libexec/cf_controlled_probe.py
install -m 644 systemd/cfdata-retest.service systemd/cfdata-retest.timer /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now cfdata-retest.timer
```

- 复测服务每分钟检查进度，按清单生成时间计时。首次上线若需对当前清单重新计时，先把已验证的原导出结果保存在私有目录的 `active.json`，再将同一份清单、当前整数时间和空的轮次表写入 `pending.json` 的 `manifest`、`startedAt`、`rounds`。保留原清单代次。全新部署等第一份复测完成再启用代理端更新器。
- 范围为原导出清单中最多 8 个常规候选，优先平均 WS 不超过 800 ms 的节点，按原吞吐与 WS 综合分排序。香港独立名额仍仅用于备机。第一次最早第 5 分钟下载 10 MB，第二次最早第 12 分钟下载 20 MB，两次起点至少相隔 7 分钟。依次执行，逐节点保存进度。每代最多 240 MB 有效载荷，超时分别为 8 秒和 16 秒。使用完整 HTTP 206 范围和含建连的耗时。
- 复测期间继续导出上一个已完成版本。两轮完成后原子发布并触发已有的 `cfdata-push.service`，使用独立受限 SSH 通道通知更新器。拉取定时器仍可兜底。上代清单在有效期内可供已加载的 Challenge 检查核实端点。不要让普通导出账号获得交互式 shell。复测明细保存在 `/var/lib/cfdata-retest/review-*.json`，只在本机按代次与端点关联。
- 切换版本时先安装测速端脚本、单元和导出器，随后安装代理端模块与更新器。回退时先恢复代理端更新器和选点模块，再停止复测定时器与服务并恢复导出器。保留快照、复测记录及数据库用于排查。

## 代理端

```sh
install -d -m 700 /etc/cf-haproxy /var/lib/cf-haproxy
install -m 644 cf_busy.py cf_challenge.py cf_stability.py cf_candidates.py /usr/local/sbin/
install -m 755 cf-haproxy-update cf-haproxy-watchdog cf-haproxy-telemetry cf_controlled_probe.py /usr/local/sbin/
/usr/local/sbin/cf-haproxy-watchdog --check-deps
/usr/local/sbin/cf_controlled_probe.py --check-deps
install -m 644 systemd/cf-haproxy-*.service systemd/cf-haproxy-*.timer /etc/systemd/system/
install -Dm644 systemd/cf-haproxy-update.service.d/override.conf /etc/systemd/system/cf-haproxy-update.service.d/override.conf
install -Dm644 systemd/cf-haproxy-watchdog.service.d/override.conf /etc/systemd/system/cf-haproxy-watchdog.service.d/override.conf
install -m 640 haproxy.cfg.template /etc/haproxy/haproxy.cfg.template
test -e /etc/cf-haproxy/update.env || install -m 600 update.env.example /etc/cf-haproxy/update.env
```

- 编辑 `update.env` 中的来源 IPv4 和 `用户@主机`。覆盖文件默认将节点数限制为 10，可设 3–32，实际还受导出上限约束。
- 在 `/etc/cf-haproxy/` 安全配置独立的 `source_ed25519` 私钥（0600）和已核实的 `source_known_hosts`。在测速端为相应公钥添加 `restrict,command="/usr/local/libexec/cfdata-export-haproxy"` 前缀。限制来源地址，禁止通用 shell 和转发。更新器始终校验主机身份。
- 修改已安装模板的 TLS 监听地址、可用 DNS 服务器和健康检查 SNI。保留唯一的 `# MANAGED_CLOUDFLARE_SERVERS` 标记及其四个前导空格。统计页和指标端口默认只绑定回环。管理套接字具有断开会话的权限，仅允许可信管理进程使用。
- 现有部署先确认当前 `/etc/haproxy/haproxy.cfg` 可用并仅承载该服务，更新器会用整个模板替换它。新装时可先将已编辑的模板作为初始配置，执行 `haproxy -c -f /etc/haproxy/haproxy.cfg` 后启动 HAProxy。未写入测速节点时仅有 DNS 备用服务器。

```sh
systemctl daemon-reload
systemctl start cf-haproxy-update.service
systemctl show cf-haproxy-update.service -p Result
haproxy -c -f /etc/haproxy/haproxy.cfg
```

检查 `/var/lib/cf-haproxy/status.json` 的 `ok`、`healthyCount` 和 `sourceGeneratedAt`，确认实际客户端连通、出口和 SNI。核对节点和监听配置后，执行 `systemctl enable --now cf-haproxy-update.timer cf-haproxy-watchdog.timer`。

## 可选的即时通知

测速端单独配置 `/etc/cf-haproxy/push_ed25519`（0600）和核实后的 `push_known_hosts`。在代理端为这把公钥设置 `restrict,command="/usr/bin/systemctl start --no-block cf-haproxy-update.service"`，账号仅授予启动此服务所需的权限。不要复用拉取私钥。通知本身不传输节点。

```sh
install -d -m 700 /etc/cf-haproxy
test -e /etc/cf-haproxy/push.env || install -m 600 push.env.example /etc/cf-haproxy/push.env
install -m 644 systemd/cfdata-push.* /etc/systemd/system/
systemctl daemon-reload
# 先编辑 push.env，填写代理端的 SSH 目标
systemctl start cfdata-push.service
systemctl enable --now cfdata-push.path
```

在代理端核对更新器实际执行结果。通知失败时，15 分钟定时拉取仍可独立工作。

### 主节点资格与严重故障

更新器只接收带绑定代次和完整复测结果的清单。按端点跨高峰和平峰读取复测完成前 24 小时的有效历史，先排除严重故障，再运行原有分时评分、网段去重和主备选择。计量服务不可用的样本不当作低速，明确 Challenge 以实际代理复核为准。符合任意一项即从本次可用池剔除。

- 有 6 条有效记录，最近 6 条中至少 4 条低于 10 Mbps。
- 6 小时内至少两次停用，并至少两次有非零且低于 10 Mbps 的吞吐或已确认的代理下载失败。旧库含义不明的零值不能单独佐证这条规则。
- 24 小时至少 12 条有效样本，低于 20 Mbps 的比例超过一半。

两轮复测都达到 20 Mbps 才可竞争主节点。这个下限用于排除失速，50 Mbps 仍是性能目标。已确认失败或低速的复测端点不投入本代；未入围复测或测量服务不可用的端点最多作为备机。若没有合格主节点、总量不足三个或历史库无法读取，保留上一份配置及有效状态。代理端 `candidates-*.json` 记录每代的原因、实际复测速率、决策及统计值。复测档案与决策文件保留约七天，仅限本机。对比时按端点关联，槽位序号会随重选变动。

## 选点与晚高峰排查

更新器逐轮核对 HTTP 206、50,000,000 字节、耗时及 Mbps，按 `最低轮 Mbps / max(100, 平均握手毫秒数)^0.35` 排序。每个 /24 优先最多两台，节点不足三台时允许补回同段节点。地区分组用于统计，模板只生成一个后端。

主层优先考虑平均握手不超过 800 ms 的节点，全部超限时回退到已通过清单验证的集合。通常按最高分的 65% 和每个 /24 一台选出最多四台。候选至少三台而主层仅一台时，尝试补一台不同 /24、最低轮至少 60 Mbps、平均握手不超过 800 ms、得分至少为最高分 50% 的节点。否则保留原门槛内的第二台。不同 /24 仍可能共享出口。

看门狗用 Cloudflare 的 4 MB 或 6 MB 下载独立抽查。纯传输速度扣除首字节等待，表观速度包含等待。正常判定要求 HTTP 200、至少 3 MB、首字节不超过 3.5 秒、纯传输至少 20 Mbps。主节点未达标时等待两秒复测，停用后现有会话可继续传输。最后一个主节点会先与备机比较。常规恢复需连续两次达到 32 Mbps，全部降速时另有保底选择。仓库版在清单换代时保留同名同端点的停用记录，并跳过非本程序停用的备机和已下线备机。

对照同一时段的 `status.json`、`watchdog.json`、`watchdog-state.json` 和客户端吞吐。记录实际选中节点、初测与复测、首字节、主备切换及客户端速率分布。报告只保留最近一次，需在本地按时采样。Google 代理下载、看门狗直连抽查和客户端实际吞吐的路径与计时口径不同。

### 真实代理下载辅助判据

常规辅助判据读取更新器已验证的本地证据，按完整 IP 与端口匹配。以节点实际检查时间计，最多使用 45 分钟。必须是有效代次、完整三次 WS、三轮 HTTP 206、每轮 50,000,000 字节且各自超过 50 Mbps。缺失、超时或证据不一致时按原有直连规则执行。过期证据不因同一代次再次拉取而续期。

- 主节点只有在首测和复测均正常返回、满足字节数与首字节要求，且两次纯传输均在 10 至不足 20 Mbps 时，才可凭同一份证据多观察一轮。仅允许一次，记录在节点状态的 `proxyGraceAt`。超时、不可用和低于 10 Mbps 不会获得宽限。
- 首次从主机切换到备机时，直连至少 20 Mbps 且达到最快可用备机 90% 的候选可以比较代理最低轮速。无合格证据则保持原选择。已在备机模式时不改变驻留、连续胜出、增益和紧急切换逻辑。
- `watchdog.json` 和日志的 `proxyAssist` 给出新鲜证据数量、获得宽限的主机代号和因代理成绩调整的首次备机。未触发时分别为空数组或 null。应同时复核实际活跃备机和客户端数据。

### HTTP 403 Challenge 的独立复核

仅在 curl 成功返回 HTTP 403 且响应头为 `cf-mitigated: challenge` 时触发。代理端 curl 必须支持 `%header{cf-mitigated}`。普通 403、超时、TLS 失败、HTTP 200 低速和人工停用均沿用原规则。保留直连原始报告，日志中该次直连纯传输速度显示为 null。`challengeChecks` 给出最终复核结果。

测速端将同一版本的 Linux Go 程序另装为 `/opt/cfdata/runtime/cfdata-challenge`，权限 0755。示例使用容器 `cfdata`、映射目录 `/app` 和非特权用户 `65532:65532`。导出器需有执行这条固定容器命令的权限，保留原 SSH 强制命令，禁止开放任意命令执行。代理端安装看门狗的环境文件覆盖项后执行 `systemctl daemon-reload`。密钥、代理配置和待测地址均不写入仓库。

- 只复核当前清单中的同一端点，要求清单 WS 校验通过。校验代次、端点摘要和单次随机数，拒绝超过 5 分钟的响应。每次复测和每轮恢复都重新下载，不能复用定时测速的三轮成绩。
- 沿用现有真实代理和固定 Google 文件，8 秒内要求 HTTP 206、正确的 Content-Range 和完整 10,000,000 字节。计时包含请求建连，不能与直连纯传输或三轮长下载直接等同。达到 50 Mbps 标记为 fast，达到 20 Mbps 可保留，恢复仍须连续两轮达到 32 Mbps。低于 20 Mbps 沿用复测、停用与最后可用线路保护，完整但慢的备机仍遵守原驻留和紧急切换阈值。
- 每轮只按最终结果计分。成功写入实际 Mbps，下载失败记零。复核服务不可用或证据无效时不放行，不把测量缺失计为低速或节点停用惩罚，HAProxy 独立健康失败仍计分。`challenge_checks` 与观测同时保留七天。旧的零值不能仅靠速度反推 Challenge。当前代次的权重快照保持固定。
- 回滚先恢复代理端脚本、模块及服务覆盖项并重新加载 systemd，再恢复导出器、移除独立程序。回滚前保存最新历史库，避免覆盖后续有效观测。

### 备机切换与长连接

保持模板默认的单活备机顺序。最后一个主节点需要让位时，首次启用备机无需等待。已经由备机承载流量时，普通换机须同时满足以下条件。

- 当前备机已驻留至少 360 秒。
- 同一候选连续两轮达到当前备机速度的 130% 或以上。驻留期间可积累胜出记录。
- 候选仍可用。连续性按端点判断，换候选、优势消失或样本间隔过长时重新计数。

当前备机不可用或低于 10 Mbps 时，有更好的可用替代就绕过防抖。恢复本程序停用的备机后先查运行状态，目标未达 `UP` 时保留旧路径。外部健康检查和更新器重载也可能改变活动节点。

看门狗使用 `MAINT` 停止分配新连接，保留已有会话。即使紧急切换也不批量关闭连接。旧流仍经过原端点，可能因链路故障、对端断开或超时结束。不要在自定义配置中启用会在切换时批量断开会话的策略。启用前核对 HAProxy 实际行为。

查看 `watchdog.json` 或服务日志的 `sessionPolicy`、`backupDecision`。其中 `previous`、`candidate` 和 `active` 分别表示原备机、本轮候选和事后按配置顺序得到的活动备机，`wins` 和 `dwellSec` 记录连续胜出次数与驻留秒数。按 `reason` 区分防抖等待、正常换机和紧急绕过。结合 HAProxy 日志、连接数及客户端证据判断是否中断，切换时的活跃会话数不能直接当作断线数。

在装有 HAProxy 的 Linux 上运行 `python3 -B -m unittest test_live_handoff -v`。测试启动私有实例，用模拟探测速率触发主备切换，使用真实 TCP 长连接持续验证原有会话。机器未安装 HAProxy 时此项跳过。

## 晚高峰策略

以下计划使用北京时间。既有部署在 CFData 的定时任务设置中只更新 `times`，保存后重新打开确认。此示例不改变程序默认值，也不需要替换完整的私有调度文件。

```json
{"times":["02:30","12:30","19:25","20:10","21:30"]}
```

20:10 是一次独立补测。若上一轮或其他测速仍在运行，调度器会跳过重叠任务。对照实际完成时间和 `status.json` 的清单生成时间，确认补测赶上拥堵窗口。

### 近七天的稳定性

看门狗在本机 `/var/lib/cf-haproxy/stability.sqlite3` 中按 IPv4 与端口保存观测，创建权限 0600，每轮写入清理超过七天的记录。只对实际探测过的端点记录速度，优先采用复测值。只做健康检查的备机也能积累健康状态。未探测的人工停用节点不计入失败。

更新器按清单生成时间选择高峰或平峰样本。高峰为 19:00 至 23:00，含起点、不含终点。历史系数只降低分数，同时影响候选排序、主备选取和权重。原始分和调整后的分数均须满足对应的比例要求。每份清单首次计算后固定系数，避免每次拉取时因新观测而重载。

| 信号 | 扣分规则 |
|---|---|
| 同时段低速 | 低于 20 Mbps 的轮次除以测速轮次加 5，乘 14% |
| 健康异常 | DOWN 或十分钟内相邻采样间失败计数上升的轮次除以观测数加 5，乘 10% |
| 看门狗停用 | 停用次数乘 10，再除以观测数加 10，比值最高为 1，乘 8% |
| 高峰衰减 | 高峰和平峰各有至少 5 个速度样本时，用高峰中位数相对平峰的下降比例乘 8%，仅在高峰扣分 |

总扣分上限 30%。新端点从系数 1 开始。历史数据库不可用时使用当前测量值，并在状态中标记 `historyOK=false`。检查更新器的 `historyRated` 了解有该时段观测的入选节点数量，`selected[].stability` 包含样本、扣分依据和系数。不要把数据库、状态文件或真实清单提交到仓库。

### 定时器与流量

19:00–23:00 每两分钟探测一次，每次请求 4 MB。其他时间每五分钟一次，每次请求 6 MB。两种模式共用 3 MB 的正常判定下限。定时器有最多五秒随机延迟，同一服务运行中不会并发启动另一轮。按四个主节点且不发生复测估算，高峰四小时共请求约 1.92 GB，比原五分钟一次、每次 6 MB 多约 768 MB，实际流量还取决于复测及备机探测。

升级时先将 `cf_busy.py`、`cf_challenge.py`、`cf_stability.py` 与各主脚本一起安装到 `/usr/local/sbin/`（测速端同步安装 `cf_busy.py`、`cf_retest.py` 与 `cf_controlled_probe.py` 到 `/usr/local/libexec/`），执行 `/usr/local/sbin/cf-haproxy-watchdog --check-deps` 与 `/usr/local/sbin/cf_controlled_probe.py --check-deps` 确认依赖与记账模块完整，确认 `update.env` 与覆盖文件存在。首次启用统一下载账本前，若状态目录存在历史测试残留，先在维护窗口执行 `python3 /usr/local/sbin/cf_busy.py --quarantine-and-init --state-dir /var/lib/cf-haproxy --quarantine-dir /root/cf-haproxy-test-ledger-quarantine-<timestamp> --host-scope proxy --source watchdog --entrypoint-path /usr/local/sbin/cf-haproxy-watchdog --dry-run > /tmp/quarantine-dry-run.json` 核对校验和，再以 `--expected-dry-run-json /tmp/quarantine-dry-run.json`（代理端默认同时持锁复核已审计的 `21` 条记录、`18` 个窗口及三项原始 `SHA-256`）在单一互斥锁下完成 `0700` 隔离备份、`QUARANTINE_MANIFEST.json` 落盘与全新 Genesis 账本原子切换（schema 3，代理端心跳与活动信标新鲜度阈值 `330s`，测速端独立阈值 `300s`；严禁覆盖已有隔离目录）。跨机受控补测通过 `--proxy-observer-cmd` 与 `--meas-observer-cmd` 分别调用代理端 `/usr/local/sbin/cf_controlled_probe.py --dump-host-state --host-role proxy --state-dir /var/lib/cf-haproxy` 和测速端 `/usr/local/libexec/cf_controlled_probe.py --dump-host-state --host-role measurement --state-dir /opt/cfdata/runtime/.cfdata-leases`，任一端状态失联、超时或账本新增序号不连续即自动闭锁拒跑或作废样本。离线或现网只读事件时间切片使用 `/usr/local/sbin/cf-haproxy-telemetry --freeze-slice --journal-json <path> [--events-jsonl /var/lib/cf-haproxy/telemetry-events.jsonl] --start <start_epoch> --end <end_epoch>`（或 `--journal-live`）。重新加载 systemd 后执行 `systemctl restart cf-haproxy-watchdog.timer`，再用 `systemctl list-timers 'cf-haproxy-*'` 和 `systemctl show cf-haproxy-watchdog.timer -p TimersCalendar` 核对。回滚时同时恢复原时间列表、定时器和脚本，保留历史库备查。

## 离线验证与回滚

在本目录运行 `python3 -B -m unittest discover -v`。所有单元测试默认启用生产路径写入禁止断言（`ProductionPathWriteError` / Go `assertNotProductionPathInTests`），即使未使用 `unshare` 也会拦截对 `/var/lib/cf-haproxy`、`/opt/cfdata`、`/var/lib/cfdata-retest`、`/etc/haproxy`、`/etc/cf-haproxy` 及 `/run/lock/cf-haproxy*` 的任何写入或加锁。测试直接加载三个程序，网络、管理套接字及重载使用模拟对象。安装脚本后可运行 `systemd-analyze verify systemd/*.service systemd/*.timer systemd/*.path`。Go 部分在 `combined_refactor/` 运行 `go test ./...`。

更新器在配置变更前执行语法校验，重载失败时尝试恢复 `/etc/haproxy/haproxy.cfg.quality-rollback` 并再次重载。该文件只保存上次替换前的版本。手工回滚时先在测速端停用可选的 `cfdata-push.path`，再在代理端停用两个 timer，确认一次性服务已结束。恢复备份的模板、环境、程序、单元和已知可用配置，执行 `systemctl daemon-reload` 和 `haproxy -c -f /etc/haproxy/haproxy.cfg`。验证成功后执行 `systemctl reload haproxy`，核对节点运行状态与连接，再恢复原触发器。已中断的连接需要客户端重连。

## 三晚 100 Mbps 候选试验

这是独立的并行评估。正式策略继续读取原始 10/20 MB 复测证据、生成配置和分配连接。试验服务只读生产历史和 HAProxy 状态，系统服务的可写路径只允许私有试验目录。新策略没有自动转正逻辑。P3 等级不参与选择。

### 策略和口径

1. P0 仍执行跨时段严重故障过滤，跳过人工维护、离线和证据不合格的节点。试验导出最多 20 个候选，香港官方段最多占 6 个，含独立观察组。相同地址有本代常规证据时优先用于常规竞争，独立观察专用地址保持仅备机身份。主节点 WS 上限 1050 ms，1050 至 1200 ms 的候选仅供探索。先取 4 个常规高分节点（同代可用时保留一个健康主节点作对照），再补 3 个香港官方段和 1 个探索地址，优先分散网段，不足再回填。
2. P1 在正式复测后取同代 10 MB 证据，优先复用约第 5 分钟的数据。缺少时从第 6 分钟起独立补测。成功且至少 20 Mbps 才进入 50 MB 复测。第二轮最早在发布后 12 分钟启动，且距第一轮起点至少 7 分钟。原始 50 MB 需要 HTTP 206、精确范围及完整字节数。试验 50 MB 最长 20 秒，记录首字节、总时长和失败原因。正式的 10 MB 复核及 20 MB 复测仍为 8 秒和 16 秒。实际时刻以记录为准。正式扫描、香港观察或生产复测繁忙时试验推迟。检查单次服务时将启动中也视为繁忙，提前 32 秒避让已知扫描与香港观察起点。复测中检测到任务重叠的记录保留原值并标记 overlap，不计入有效对照和高速确认。
3. P2 只对通过两轮检查且当前未被停用的节点评分。综合分为（延迟 50 MB 速度 × 0.60 + 常规三轮中位数 × 0.25 + 最低轮 × 0.15）乘分时稳定性系数。每次在最高分 95% 以内优先较低 WS 和现有健康连接，选最多三个不同 /24。无合格节点时报告空名单，不改变现网。`priority100` 标出延迟 50 MB 达 100 且最低轮不低于 80 Mbps 的入围者。
4. 第 20 分钟后且距离选点至少 3 分钟，对新旧名单交错下载同一 50 MB 文件。共同端点只测一次。每代试验最多预留 630 MB 额外有效载荷，原策略流量另计。若新旧名单均有独有地址，在复测前各选首个独有地址作为替换对照，交替测量顺序。两者成功且起点差不超过 120 秒才单列替换对照变化，不能代替两组全量中位数。其余预算尽量确认新策略前三名。未测完的端点单列，不能当成成功。P3 观察等级以 150、100、80、50、20 Mbps 为界，依次标为 S+、S、A、B、C、D。S 及以上至少需要两次达标；只有一次高速记录为未确认。
5. `v2-*.json` 含原始端点，权限应限制为管理员读取。`small`、`large` 用于筛选和排名，`follow` 单独作验证。`summary.json` 按晚汇总。只有两组均有观测、名单不同、无失败或缺测且复测开始时间跨度不超过 300 秒时，才计算批次中位数相对变化。每晚再取可比批次相对变化的中位数。检查时同时报告未入统计的批次、共同端点、失败率及缺测率。试验测量的是代理下载，不能用作新策略接管用户连接后的实际吞吐、切换或断流证据。

### 部署和结束

先备份两端。以下步骤要求已部署常规版本、代理配置和受限 SSH。以北京时间首日晚间所在日期的零点为 `START`（Unix 秒）。两端配置相同的起点。先安装代理端接收程序，再开启测速端试验命令。

- 代理端安装 `cf_peak_trial.py` 到 `/usr/local/sbin/`，安装对应的 service 和 timer 到 `/etc/systemd/system/`。创建 `/var/lib/cf-haproxy/trial`（0700），将 `CF_TRIAL_START=` 加上起点整数写到 `/etc/cf-haproxy/peak-trial.env`（0600）。建立 `cf-haproxy-trial.timer.d/period.conf`，在 `[Timer]` 下先写空的 `OnCalendar=` 清除默认时间，再逐日写三行 `OnCalendar=YYYY-MM-DD 19..22:*:22 Asia/Shanghai`，将日期替换为连续三个实际日期。先以 `systemd-analyze verify` 校验。两端程序都独立限制三晚窗口。
- 测速端安装 `cf_trial_export.py` 与新版强制导出器到 `/usr/local/libexec/`，将本版 Linux Go 程序单独安装到 `/opt/cfdata/runtime/cfdata-trial`（0755）。原 Web、Challenge 和常规复测进程均无需替换。将起点整数写入 `/etc/cf-haproxy/peak-trial-start`（0600）。受限导出器只接受固定试验命令、当前代次候选及受控对照，使用随机数和摘要绑定响应，沿用已有主机密钥检查。
- 代理端执行 `systemctl daemon-reload`、`systemctl enable --now cf-haproxy-trial.timer`。检查排期、试验服务和旧版清单拉取。第三晚结束后没有下一次排期。回退时先禁用试验定时器和服务，恢复原强制导出器，再撤下独立程序及时间配置。保留私有试验记录供复盘。不得提交实际代次、地址、私有报告、凭据或本机设置。

### 大文件持续吞吐对照（v3）

启用前在两台主机各自的私有目录中备份现有试验程序、强制导出器、环境文件、定时器和试验记录，并核对校验和。用同一提交构建 Linux 程序，仅原子替换测速端的 `cfdata-trial` 和两个导出文件。代理端将 `cf_sustain.py` 与 `cf_peak_trial.py` 一起安装。最后在代理端的 `peak-trial.env` 中设置 `CF_SUSTAIN_START` 为首个允许参与的清单生成时间下限（Unix 秒）。沿用已有三晚试验窗口、只读 SSH 出口和同一个计时器。未设置该变量时仅执行原试验。回退时先移除该变量，等当前服务完成，再按备份还原上述文件。无需替换 Web 服务、正式复测程序、看门狗或重载 HAProxy。

* 仅扩展试验清单，保留 v2 顺序，从本代已通过常规三轮检查的香港官方段候选中补充不同 /24，清单总量上限为 26。每批轮换最多两个地址，在第 6 至 10 分钟附近补测 10 MB，至少 7 分钟后再测 50 MB。常规候选复用同代 10 和 50 MB 证据。待 v2 关闭且正式候选审查通过才继续。跳过离线、观察专用、严重故障、已知复测不合格、WS 超过 1050 ms 或任一轮低于 20 Mbps 的节点。
* 按 v2 的初评分取前六名，各做一次 100 MB 代理下载。按完整吞吐取不同 /24 的前三名，各做一次 200 MB 下载。两个大小都使用同一公开 Android NDK 文件的起始字节范围，单连接、无压缩，分别限时 25 和 40 秒。仅接受 HTTP 206、匹配范围和完整字节数。记录首字节、传完一半和结束的时间，完整速率包含首字节，正文速率扣除首字节，后半程单列。超时只算失败，不推断具体速率。
* 两次下载均有效且均至少 20 Mbps 才能排名。总分中 35 分按 100 MB 完整速率线性计至 200 Mbps，30 分按 200 MB 正文速率线性计至 300 Mbps。20 分乘原七天同时间段稳定系数。10 分按历史低速或失败比例扣减，分母为有效探测数加 5，沿用历史库的失败零值和复核不可用缺测规则。余下 5 分按两次首字节均值从 0 到 5 秒线性递减至零。后半程速率仅用于诊断。
* 选定后至少等 60 秒，对当时同代健康主节点、v2 名单和 v3 名单交错进行独立 100 MB 复测，共享地址只下载一次。另对生产与 v3 的首个独有地址反序做 200 MB 配对。100 MB 全组变化要求名单不同、全部成功且起测跨度不超过 300 秒。首选替换及 200 MB 单对变化要求起测差不超过 120 秒。名单规模、重合及未测情况需一并报告。
* 一次只运行一项试验下载。每次先预留流量，忙时释放并延期，SSH 结果不明时保留预留。每批新增预算上限 2720 MB。强制导出端检查任务锁、清单代次、排期与服务状态。大文件启动前按最长耗时避开偶数分钟看门狗、定时扫描和提前 12 分钟的香港观察。正式候选复测优先。检测到重叠的样本排除，窗口结束时未完成的清单保留为缺测。
* 私有试验目录的 `v3-*.json` 记录逐项证据，`sustained-summary.json` 按晚汇总。区分用于排名的 `train100`、`train200` 和独立的 `follow100`、`follow200`。检查服务状态和两端日志，核对成功下载字节数、保护策略、选点差异、对照覆盖率和排期。三晚结束后不会自动接管流量。
