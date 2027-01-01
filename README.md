# x-nd

纯 Xray 内核、无面板的一键节点脚本。

- 节点：XHTTP+REALITY（TCP，shortId 8 位随机）/ Hysteria2（UDP），可单选或全选，端口可同可双，灰云直连
- 出口默认 warp-masque（脚本直连 Cloudflare 注册 WARP 设备），完整 9 条路由，Geodata 每天 04:00 自动更新
- 内置订阅短链服务：自定义端口和路径，v2rayN / Clash 两条，有真证书走 HTTPS（单 XHTTP 开短链也会签证书）；未知路径返回空 404，Server 头伪装 nginx
- XHTTP+REALITY 可选上下行分离（上行 IPv4 / 下行 IPv6，同机，默认关）
- Hy2 可选端口跳跃（默认关，端口段可自定义）
- IP 模式自动申请 Let's Encrypt IP 证书并自动续期；域名模式用 Cloudflare DNS 验证
- 安装成功后自动清理残余：/tmp 临时/下载文件、/root 与 /tmp 的 wget 副本（*.sh.1 等）、旧备份目录（仅自己的 xray-node-backup-*）；汇总、Clash 配置、证书、配置不动

## 使用

```bash
curl -fsSL https://raw.githubusercontent.com/hello-y4/x-nd/main/install-xray-node.sh -o /tmp/install-xray-node.sh && sudo bash /tmp/install-xray-node.sh
```

首菜单：系统更新 / 安装 BBR / 安装节点（默认）/ 卸载节点 / 系统重启 / 退出。交互输入，每项回车用默认值。重跑默认全新安装，凭据重新生成，旧链接作废。

汇总写 `/usr/x-nd-summary.txt`，Clash 配置写 `/usr/x-nd-clash.yaml`。

## 卸载

```bash
curl -fsSL https://raw.githubusercontent.com/hello-y4/x-nd/main/uninstall.sh -o /tmp/uninstall.sh && sudo bash /tmp/uninstall.sh
```

列清单确认后删除服务和配置，保留 acme.sh 证书；安装时记录的 ufw 放行规则一并删除。

## 运维

```bash
xnode info     # 查看汇总 + 短链二维码
xnode restart  # 重启节点与订阅服务
xnode log      # 查看节点日志（log -f 实时，log 100 最近 100 行）
xnode status   # 查看服务状态
```

可选环境变量：`XHTTP_PATH`（XHTTP 路径，默认随机 8 位）、`WARP_ENDPOINT`（WARP 端点 IP）、`UPDATE_MODE=on`（安装前系统升级）。

自检：`bash install-xray-node.sh --self-test`（配置/YAML/跳跃脚本，有 Xray/Mihomo 二进制时做内核校验）；WARP 真实注册测试：`bash install-xray-node.sh --self-test-warp`。
