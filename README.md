# x-nd

纯 Xray 内核、无面板的一键节点脚本。

- 节点：XHTTP+REALITY（TCP，shortId 8 位随机）/ Hysteria2（UDP），可单选或全选，端口可同可双，灰云直连
- 出口默认 warp-masque（脚本直连 Cloudflare 注册 WARP 设备），完整 9 条路由，Geodata 每天 04:00 自动更新
- 内置订阅短链服务：自定义端口和路径，Sub / Clash / JSON（sing-box 配置）三条，有真证书走 HTTPS（单 XHTTP 开短链也会签证书）；未知路径返回空 404，Server 头伪装 nginx。JSON 为 sing-box 完整配置：Hy2 通用，XHTTP 需支持 XHTTP transport 的 sing-box 客户端（上游 sing-box 无 XHTTP transport，且 VLESS encryption 无对应字段未写入，加密开启时 XHTTP 在 sing-box 下可能不可用）
- XHTTP+REALITY 可选上下行分离（上行 IPv4 / 下行 IPv6，同机，默认关）
- Hy2 可选端口跳跃（默认关，端口段可自定义）
- IP 模式自动申请 Let's Encrypt IP 证书并自动续期；域名模式用 Cloudflare DNS 验证
- 安装成功后自动清理本脚本临时目录（不通配删用户文件）；汇总、Clash/JSON 配置、证书、配置不动

## 使用

```bash
curl -fsSL https://raw.githubusercontent.com/hello-y4/x-nd/main/install-xray-node.sh -o /tmp/install-xray-node.sh && sudo bash /tmp/install-xray-node.sh
```

首菜单：系统更新 / 安装 BBR / 安装节点（默认）/ 卸载节点 / 系统重启 / 退出。交互输入，每项回车用默认值。重跑默认全新安装，凭据重新生成，旧链接作废。

汇总写 `/usr/x-nd-summary.txt`，Clash 配置写 `/usr/x-nd-clash.yaml`，sing-box 配置写 `/usr/x-nd-sing-box.json`。

## 卸载

```bash
curl -fsSL https://raw.githubusercontent.com/hello-y4/x-nd/main/uninstall.sh -o /tmp/uninstall.sh && sudo bash /tmp/uninstall.sh
```

与安装脚本菜单卸载同一套逻辑：列清单确认后删除服务和配置，恢复安装前原 unit/xnode/BBR，只删脚本记录的 ufw 放行规则，保留 acme.sh 证书与 xnd-sub 用户。同目录有 `install-xray-node.sh` 时直接转交它，没有则从仓库下载后转交。

## 运维

```bash
xnode info     # 查看汇总 + 短链二维码
xnode restart  # 重启节点与订阅服务
xnode log      # 查看节点日志（log -f 实时，log 100 最近 100 行）
xnode status   # 查看服务状态
```

可选环境变量：`XHTTP_PATH`（XHTTP 路径，默认随机 8 位）、`WARP_ENDPOINT`（WARP 端点 IP）、`UPDATE_MODE=on`（安装前系统升级）、`SUB_PATH` / `CLASH_SUB_PATH` / `JSON_SUB_PATH`（三条短链路径，后两条默认 `<SUB_PATH>-clash` / `<SUB_PATH>-json`）。

自检：`bash install-xray-node.sh --self-test`（配置/YAML/跳跃脚本，有 Xray/Mihomo 二进制时做内核校验）；WARP 真实注册测试：`bash install-xray-node.sh --self-test-warp`。
