#!/usr/bin/env bash
# 3x-nd 一键卸载：列清单，输入 yes 才删。保留 acme.sh 证书和备份目录。
set -u
[[ $EUID -eq 0 ]] || { echo "请用 root 运行：sudo bash $0"; exit 1; }
echo "将删除："
echo "  服务 xray-node / xray-node-sub / xray-node-hop"
echo "  /usr/local/xray-node  /etc/xray-node"
echo "  /root/xray-node-summary.txt  /root/xray-node-clash.yaml"
echo "  BBR sysctl 配置、Hy2 跳跃 iptables 规则"
echo "保留：acme.sh 及其证书、/root/xray-node-backup-* 备份"
read -r -p "输入 yes 确认删除: " ans
[[ "$ans" == yes ]] || { echo "已取消"; exit 0; }
for s in xray-node xray-node-sub xray-node-hop; do
  systemctl disable --now "$s" >/dev/null 2>&1 || true
  rm -f "/etc/systemd/system/$s.service"
done
systemctl daemon-reload
# 清跳跃规则
for IPT in iptables ip6tables; do
  command -v "$IPT" >/dev/null || continue
  "$IPT" -t nat -D PREROUTING -p udp -j XRAY_NODE_HOP 2>/dev/null || true
  "$IPT" -t nat -F XRAY_NODE_HOP 2>/dev/null || true
  "$IPT" -t nat -X XRAY_NODE_HOP 2>/dev/null || true
done
rm -f /etc/sysctl.d/99-xray-node-bbr.conf
rm -rf /usr/local/xray-node /etc/xray-node
rm -f /root/xray-node-summary.txt /root/xray-node-clash.yaml
echo "卸载完成。acme.sh 证书和备份目录保留，未动。"
