# x-nd

纯 Xray 内核、无面板的一键节点脚本。

- 节点：XHTTP+REALITY（TCP）/ Hysteria2（UDP），可单选或全选，端口可同可双，灰云直连
- 出口默认 warp-masque（脚本直连 Cloudflare 注册 WARP 设备），完整 9 条路由，Geodata 每天 04:00 自动更新
- 内置订阅短链服务：自定义端口和路径，v2rayN / Clash 两条，有真证书走 HTTPS
- XHTTP+REALITY 可选上下行分离（上行 IPv4 / 下行 IPv6，同机，默认关）
- Hy2 可选端口跳跃（默认关，端口段可自定义）
- IP 模式自动申请 Let's Encrypt IP 证书并自动续期；域名模式用 Cloudflare DNS 验证

## 使用

```bash
curl -fsSL https://raw.githubusercontent.com/hello-y4/x-nd/main/install-xray-node.sh -o /tmp/install-xray-node.sh && sudo bash /tmp/install-xray-node.sh
```

首菜单：系统更新 / 安装 BBR / 安装节点（默认）/ 卸载节点 / 系统重启 / 退出。交互输入，每项回车用默认值。重跑默认全新安装，凭据重新生成，旧链接作废。

汇总写 `/root/xray-node-summary.txt`，Clash 配置写 `/root/xray-node-clash.yaml`。

## 卸载

```bash
curl -fsSL https://raw.githubusercontent.com/hello-y4/x-nd/main/uninstall.sh -o /tmp/uninstall.sh && sudo bash /tmp/uninstall.sh
```

列清单确认后删除服务和配置，保留 acme.sh 证书和备份目录。
