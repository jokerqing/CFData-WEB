# Google 文件真实代理测速

此分支将 Google 文件下载集成到 CFData 原有测速和定时任务中。启用后，下载流量通过候选节点的 VLESS + TLS + WebSocket 代理，不再使用 Cloudflare 文件进行下载测速。TCP 和 WebSocket 探测仍用于检查候选节点的连通性。

## 部署

在 `combined_refactor/` 中构建 Linux amd64 可执行文件：

```sh
go test ./...
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags='-s -w' -o ../release_assets/cfdata-test .
```

将以下文件放在可执行文件所在目录，确保运行用户能够读取配置、执行 Xray，并写入测速结果：

```text
cfdata
cfdata-proxy-speed.json
proxy-speed/xray
proxy-speed/ca-certificates.crt
```

`xray` 使用与部署平台匹配的静态可执行文件，已验证版本为 26.3.27。证书文件可使用仓库内的 `ca-certificates.crt`；scratch 容器尤其需要此文件，TLS 证书校验保持开启。

在服务器上创建私密配置 `cfdata-proxy-speed.json`：

```json
{
  "enabled": true,
  "uri": "vless://YOUR_UUID@proxy.example:443?security=tls&type=ws&sni=worker.example&host=worker.example&path=%2Fproxyip%3Drelay.example%3A443&fp=chrome&alpn=http%2F1.1"
}
```

将示例替换为实际生产代理参数，并限制文件读取权限。测速时仅将 URI 中的连接地址和端口替换为候选节点，保留 UUID、SNI、Host、WebSocket 路径和 ProxyIP 等传输参数。配置通过标准输入传给 Xray，凭据不写入日志。真实配置、令牌和运行文件均不应提交到 GitHub。

配置缺失或 `enabled` 为 `false` 时使用原有测速方式；配置不可读或格式错误时，代理测速返回错误。

## 测速规则与定时设置

- 下载地址固定为 `https://dl.google.com/linux/direct/google-chrome-stable_current_amd64.deb`。
- 每个节点连续下载三轮，每轮请求前 50,000,000 字节；必须收到 HTTP 206、正确的 Content-Range 和完整字节数。较大范围减少连接建立对短下载的影响。
- 每轮超时最多 15 秒，三轮均须达到 `max(20 Mbps, speedMin)`。按完整字节数与速度门槛计算更短的截止时间：5 MiB/s 时约 9.54 秒，超过后已经不可能达到门槛。返回三轮中的最低速度，计时包含连接与下载过程。
- 非标模式按公网 IPv4 分组，同一 IP 的不同端口保留为备用；前一端口下载失败或速度不足时，测试下一端口，成功后仅计为一个合格 IP，并保留成功端口对应的 WS 证据。
- 示例定时任务设置 `mode: "nsb"`、`speedTest: 1`、`speedMin: 5`、`speedLimit: 10`，并显式填写上述 `speedURL`。`speedMin` 按 MiB/s 计算，5 MiB/s 约为 41.94 Mbps。
- `sourceURLs` 可填写多个候选地址列表。代理测速模式下单个来源临时失败会跳过，所有来源失败则任务失败。
- 如需每小时执行，在 `times` 中配置每天 24 个整点 `HH:00`（Asia/Shanghai）。已有任务仍在运行时不会启动重叠批次。

## 发布给 HAProxy

非标定时任务完成筛选后，将本轮合格节点和三轮下载证据原子写入 `cfdata-proxy-quality.json`（schema 3）。至少三个合格 IP 才替换文件，未达到时保留上一次结果。`speedLimit` 是搜索目标，独立于发布下限。

接入 [HAProxy 工具链](../ops/haproxy/README.md) 时，在测速进程环境中设置 `CFDATA_SOURCE_IP`，例如 `192.0.2.10`。升级旧版时也需要设置。未配置时清单的 `sourceIP` 为空，代理端会拒绝。代理端需要至少 4 MiB/s 的门槛、三次 WS 握手及大于 0 且不超过 1200 ms 的平均延迟上限。

## 平均 WS 延迟筛选

`wsProbe.maxLatencyMs` 是连续成功握手的平均延迟上限，与 `wsProbe.timeoutMs` 的单次握手超时分开设置。例：`attempts: 3`、`maxLatencyMs: 800`、`timeoutMs: 3000` 要求三次均成功且平均延迟不超过 800 毫秒。CLI 对应参数为 `-nsbwsmaxlatency=800 -nsbwstimeout=3000`；平均上限为 0 时不限制。第一次握手失败后立即结束该节点探测。

将定时任务 `speedMin` 设为 5 时，三轮 Google 下载均须达到 5 MiB/s（约 41.94 Mbps），任一轮不足会提前结束该节点测试。发布清单记录实际速度门槛、WS 平均延迟与握手次数；不足三个合格节点时继续保留上次结果。
