#!/usr/bin/env bash
# x-nd 一键卸载：与安装脚本菜单 / --ops uninstall 同一套逻辑（列清单确认后删除，
# 恢复安装前原 unit/xnode/BBR，只删脚本记录的 ufw 规则，保留 acme.sh 证书与
# xnd-sub 用户）。此处只定位同目录安装脚本、没有则从仓库下载后转交，
# 不再维护第二份卸载逻辑，避免两边漂移误删用户文件。
set -u
[[ $EUID -eq 0 ]] || { echo "请用 root 运行：sudo bash $0"; exit 1; }
# 终端交互时由安装脚本列清单确认；管道输入时先在此读 yes 再转交（非交互无确认不删）
if [[ ! -t 0 && "${ASSUME_YES:-}" != 1 ]]; then
  read -r -p "输入 yes 确认删除: " _ans || true
  [[ "${_ans:-}" == yes ]] || { echo "已取消"; exit 0; }
  export ASSUME_YES=1
fi
_dir="$(cd "$(dirname "$0")" 2>/dev/null && pwd)"
if [[ -n "$_dir" && -f "$_dir/install-xray-node.sh" ]]; then
  exec bash "$_dir/install-xray-node.sh" --ops uninstall
fi
_tmp="$(mktemp /tmp/x-nd-install.XXXXXX.sh)" || { echo "临时文件创建失败，未卸载"; exit 1; }
trap 'rm -f "$_tmp"' EXIT
curl -fsSL https://raw.githubusercontent.com/hello-y4/x-nd/main/install-xray-node.sh -o "$_tmp" \
  || { echo "下载 install-xray-node.sh 失败，未卸载；联网后重试，或手动运行安装脚本菜单卸载"; exit 1; }
bash "$_tmp" --ops uninstall
