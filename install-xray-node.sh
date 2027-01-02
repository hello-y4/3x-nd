#!/usr/bin/env bash
# =============================================================================
# Xray 内核一键节点脚本（无面板版）
#
#   节点：XHTTP+REALITY（TCP）/ Hysteria2（UDP），可单选或全选，各自端口，灰云直连
#   出口默认 warp-masque（脚本直连 Cloudflare 注册 WARP 设备，无需面板）；
#   完整路由 9 条：国内 DNS/HTTPDNS 拦截 -> 私有 IP/广告/BT 拦截 ->
#   CN 域名/IP 直连 -> STUN/TURN 走 warp-masque -> TCP+UDP 兜底走 warp-masque。
#   出口选直连时兜底改 direct。Geodata 每天 04:00 自动更新（Loyalsoldier）。
#   装完打印订阅：v2rayN 链接 + Clash/Mihomo 完整配置（含分流规则）+
#   sing-box JSON 完整配置，并内置订阅短链服务（自定义端口+路径，
#   Sub/Clash/JSON 三条，有真证书走 HTTPS）。
#   没有面板；汇总写 /usr/x-nd-summary.txt（600），
#   Clash 配置写 /usr/x-nd-clash.yaml，sing-box 配置写 /usr/x-nd-sing-box.json。
#
# 用法：
#   sudo bash install-xray-node.sh            # 交互输入
#   sudo bash install-xray-node.sh --dry-run  # 只打印计划
#   sudo bash install-xray-node.sh --ops update|bbr|add-json  # 非交互运维（不进菜单/安装）
#   add-json：旧版节点补生成 JSON（sing-box）订阅，不重装、不换凭据；需订阅已开启
#   sudo bash install-xray-node.sh --ops uninstall  # 卸载（交互确认；非交互须 ASSUME_YES=1）
#   bash install-xray-node.sh --self-test     # 本地自检（需 jq）
# 无人值守示例：
#   DOMAIN=example.com CF_API_TOKEN=xxx ASSUME_YES=1 \
#   sudo -E bash install-xray-node.sh
#
# 环境变量：
#   DOMAIN        根域名（回车/不填 = 用公网 IP 直连，自动申请 IP 证书）
#   NODE_MODE     both | xhttp | hy2，默认 both（菜单可选单节点）
#   XHTTP_PORT    XHTTP 端口（TCP），默认 443
#   HY2_PORT      Hy2 端口（UDP），默认与 XHTTP 同端口；填别的就是双端口
#   XHTTP_SPLIT   XHTTP 上下行分离 on | off，默认 off（上行 IPv4 入口，下行 IPv6 入口，同机同入站）
#   XHTTP_DOWNLOAD_HOST 下行入口地址（本机 IPv6 地址或 AAAA 域名，回车自动检测本机 IPv6）
#   HY2_HOPPING   Hy2 端口跳跃 on | off，默认 off
#   HY2_HOP_RANGE 跳跃端口段，默认 28000-29000（不能包含 HY2_PORT）
#   HY2_HOP_INTERVAL 跳跃间隔秒数，默认 30（写入 Clash hop-interval）
#   XHTTP_PATH    XHTTP 路径（不带 /），默认随机 8 位
#   WARP_ENDPOINT WARP MASQUE 端点 IP，默认注册返回的端点
#   UPDATE_MODE   on 时安装前 apt-get upgrade，默认 off（菜单可手动更新）
#   REALITY_SNI   只填 SNI 域名，目标自动识别为 域名:443（填 域名:端口 可改目标端口）
#   REALITY_DEST  可选，预设目标 域名:端口（给了就不再问 SNI）
#   WARP_MODE     出口 warp-masque | direct（直连），默认 warp-masque（注册复用，存 /etc/xray-node/warp-reg.json）
#   BBR_MODE      BBR 拥塞控制 on | off，默认 on
#   ROUTING_MODE  full | none，默认 full
#   XRAY_VERSION  默认 latest，可填 v26.12.22
#   XRAY_SHA256   可选，Xray 安装包 zip 的预期 sha256（64 位 hex）；设了则强制校验，不匹配停装
#   ACME_SHA256   可选，acme.sh 下载包 tar.gz 的预期 sha256（64 位 hex）；设了则强制校验，不匹配停装
#                 （两者为用户自备可信预期值时的额外钉死；不设仍只有同源哈希/记录，非独立签名认证）
#   SUB_MODE      订阅短链服务 on | off，默认 on
#   SUB_PORT      订阅端口（回车随机分配）
#   SUB_PATH      Sub 短链路径（自定义 / 回车随机 16 位）
#   CLASH_SUB_PATH Clash 短链路径（自定义 / 回车默认 <SUB_PATH>-clash）
#   JSON_SUB_PATH JSON 短链路径（sing-box 配置，自定义 / 回车默认 <SUB_PATH>-json）
#   CF_API_TOKEN  Cloudflare API token（可跳过）。权限 Zone Read + DNS Edit；
#                 给了就自动建灰云 A 记录 + DNS 验证签证书
#   ACME_EMAIL/PUBLIC_IP/ASSUME_YES
#   ALLOW_NON_GLOBAL_IP=1 允许 PUBLIC_IP 为私有/保留地址（特殊部署，默认只收公网地址）
#   测试钩子（UNIT_DIR/XNODE_BIN/BBR_CONF/BBR_PREV/BBR_ORIG/XND_LOCK_FILE/
#   XND_ROLLBACK_FAILED_DIR）默认忽略环境值防 sudo -E 静默改道；仅
#   XND_TEST_HOOKS=1 时才采纳，生产环境不要设置
#
# 仍需手动：云安全组放行节点端口 TCP+UDP（无 token 且用域名时还要放行
# TCP 80 给证书验证；域名 A 记录灰云指向本机）。
# =============================================================================
set -Eeuo pipefail

SCRIPT_VERSION="0.9.39"
DRY_RUN=0
SELF_TEST=0
SELF_TEST_WARP=0
SELF_TEST_SCENARIOS=0
SELF_TEST_LIFECYCLE=0
OPS=""
while [[ $# -gt 0 ]]; do
  arg="$1"; shift
  case "$arg" in
    --dry-run) DRY_RUN=1 ;;
    --self-test) SELF_TEST=1 ;;
    --self-test-warp) SELF_TEST_WARP=1 ;;
    --self-test-scenarios) SELF_TEST_SCENARIOS=1 ;;
    --self-test-lifecycle) SELF_TEST_LIFECYCLE=1 ;;
    --ops)
      [[ -z "$OPS" ]] || { echo "--ops 只能指定一次（--help 查看用法）" >&2; exit 2; }
      [[ $# -gt 0 ]] || { echo "--ops 缺参数：update|bbr|add-json|uninstall（--help 查看用法）" >&2; exit 2; }
      OPS="$1"; shift
      case "$OPS" in
        update|bbr|add-json|uninstall) ;;
        *) echo "--ops 参数不对: $OPS（只能 update|bbr|add-json|uninstall）" >&2; exit 2 ;;
      esac ;;
    -h|--help) awk 'NR<=2{next} /^# ===/{exit} {sub(/^# ?/,""); print}' "$0"; exit 0 ;;
    *) echo "未知参数: $arg（--help 查看用法）" >&2; exit 2 ;;
  esac
done
if [[ -n "$OPS" && ( "$DRY_RUN" == 1 || "$SELF_TEST" == 1 || "$SELF_TEST_WARP" == 1 || "$SELF_TEST_SCENARIOS" == 1 || "$SELF_TEST_LIFECYCLE" == 1 ) ]]; then
  echo "--ops 不能与 --dry-run/--self-test* 同时使用" >&2; exit 2
fi

# ---------- 工具函数（日志 / 界面 / 随机数） ----------
log()  { printf '\033[1;32m[+]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[!]\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31m[x]\033[0m %s\n' "$*" >&2; exit 1; }
require_root() { [[ $EUID -eq 0 ]] || die "请用 root 运行：sudo bash $0${1:+ $1}"; } # $1=可选参数后缀
detect_public_ip() { # $1=1 时 IPv4 探测失败再试 IPv6；输出公网 IP（失败输出空）
  local _ip
  _ip="$(curl -4 -fsS --connect-timeout 5 --max-time 10 https://api.ipify.org || true)"
  [[ -n "$_ip" ]] || _ip="$(curl -4 -fsS --connect-timeout 5 --max-time 10 https://icanhazip.com || true)"
  if [[ -z "$_ip" && "${1:-0}" == 1 ]]; then
    _ip="$(curl -6 -fsS --connect-timeout 5 --max-time 10 https://api64.ipify.org || true)"
  fi
  printf '%s' "$_ip"
}

# 安装状态机：EXIT trap 统一入口。die 的显式 exit 不触发 ERR trap，
# 故回滚挂 EXIT：INSTALL_STARTED=1 后失败/信号退出必回滚；成功置 INSTALL_OK=1；
# 菜单退出/确认取消发生在 INSTALL_STARTED 置位前，不回滚；ROLLBACK_DONE 防重复。
INSTALL_STARTED=0; INSTALL_OK=0; ROLLBACK_DONE=0; ERR_LINE=""
install_exit() { # $1=退出码
  local _rc="$1" _rb_rc=0
  trap - EXIT ERR; trap '' INT TERM # 回滚期间忽略二次信号，防快照恢复被打断
  if [[ "$INSTALL_STARTED" == 1 && "$INSTALL_OK" == 0 && "$ROLLBACK_DONE" == 0 ]]; then
    ROLLBACK_DONE=1
    if declare -F on_install_error >/dev/null; then
      on_install_error "${ERR_LINE:-?}" "$_rc" || _rb_rc=1
    else
      warn "安装在回滚函数就绪前失败，无快照可恢复"
      _rb_rc=1
    fi
  fi
  if [[ "$_rb_rc" == 1 && -n "${TMPDIR_WORK:-}" && -d "$TMPDIR_WORK" ]]; then
    # 回滚有失败项：保留快照供人工二次恢复，不随临时目录删除（token 配置文件先删防凭据留存）
    rm -f "$TMPDIR_WORK/cf-curl.cfg"
    local _keep="${XND_ROLLBACK_FAILED_DIR:-/root/x-nd-rollback-failed-$(date +%Y%m%d%H%M%S)-$$}"
    if mv "$TMPDIR_WORK" "$_keep" 2>/dev/null; then
      chmod 700 "$_keep" 2>/dev/null || true
      warn "回滚未完全成功，快照已保留到 $_keep（700 权限，含 manifest/原文件/DNS 记录；CF token 配置已删除），手动恢复后自行删除该目录"
    else
      warn "回滚未完全成功且快照移动失败，临时目录保留在 $TMPDIR_WORK，请立即手动处理"
    fi
  else
    # 只删本脚本 mktemp 记录在案的临时目录（CF token 配置文件也在其中，一并删除）
    [[ -n "${TMPDIR_WORK:-}" && "$TMPDIR_WORK" == /tmp/* && -d "$TMPDIR_WORK" ]] && rm -rf "$TMPDIR_WORK"
  fi
  exit "$_rc"
}

# 安装成功后清理残余：只删记录在案的本脚本临时目录，不通配删用户文件
cleanup_residuals() {
  [[ -n "${TMPDIR_WORK:-}" && "$TMPDIR_WORK" == /tmp/* && -d "$TMPDIR_WORK" ]] && rm -rf "$TMPDIR_WORK"
  log "已清理残余临时文件"
}

# 交互界面配色（非终端输出时自动关闭，不污染日志）
if [[ -t 1 ]]; then
  C_RESET=$'\033[0m' C_BOLD=$'\033[1m' C_DIM=$'\033[2m'
  C_CYAN=$'\033[1;36m' C_GREEN=$'\033[1;32m' C_YELLOW=$'\033[1;33m' C_RED=$'\033[1;31m'
else
  C_RESET="" C_BOLD="" C_DIM="" C_CYAN="" C_GREEN="" C_YELLOW="" C_RED=""
fi
ui_line()  { printf '%s━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━%s\n' "$C_CYAN" "$C_RESET"; }
ui_title() { printf '\n'; ui_line; printf '  %s%s%s%s\n' "$C_BOLD" "$C_CYAN" "$1" "$C_RESET"; ui_line; }
ui_ask() { printf '  %s›%s %s%s%s%s' "$C_GREEN" "$C_RESET" "$C_BOLD" "$C_CYAN" "$1" "$C_RESET"; }
ui_opt() { # $1=编号 $2=标题 $3=说明 $4=徽标(可空) $5=编号颜色(默认黄)
  printf '  %s[%s]%s %s%s%s%s' "${5:-$C_CYAN}" "$1" "$C_RESET" "$C_BOLD" "${5:-}" "$2" "$C_RESET"
  [[ -n "${4:-}" ]] && printf ' %s（%s）%s' "$C_GREEN" "$4" "$C_RESET"
  printf '\n'
  if [[ -n "${3:-}" ]]; then printf '      %s%s%s\n' "$C_DIM" "$3" "$C_RESET"; fi
  return 0
}

rand_alnum() { # $1=长度；凭据/路径随机数必须来自 /dev/urandom（$RANDOM 可预测），拒绝采样去模偏差
  local chars="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789" out="" _b _try=0 _bytes
  while (( ${#out} < $1 )); do
    _try=$((_try+1)); (( _try <= 100 )) || die "随机数生成失败（/dev/urandom 读取异常），已停止不生成弱凭据"
    _bytes="$(od -An -tu1 -N64 /dev/urandom 2>/dev/null)" || die "随机数生成失败（od 读 /dev/urandom 失败），已停止"
    [[ -n "${_bytes//[[:space:]]/}" ]] || die "随机数生成失败（/dev/urandom 无输出），已停止"
    for _b in $_bytes; do
      (( _b < 248 )) || continue # 248=62*4，拒绝以上字节避免取模偏差
      out+="${chars:_b%62:1}"
      (( ${#out} >= $1 )) && break
    done
  done
  printf '%s' "$out"
}
rand_port() { # 20000-59999 随机端口（/dev/urandom）
  local _n; _n="$(od -An -tu2 -N2 /dev/urandom 2>/dev/null | tr -d ' ')"
  [[ "$_n" =~ ^[0-9]+$ ]] || die "随机端口生成失败（/dev/urandom 读取异常），已停止"
  printf '%s' $(( 20000 + _n % 40000 ))
}
rand_hex() { # $1=字节数；失败 die 不返回空/短值当凭据用
  local _h; _h="$(od -An -N"$1" -tx1 /dev/urandom 2>/dev/null | tr -d ' \n')"
  [[ "$_h" =~ ^[0-9a-f]+$ && ${#_h} -eq $(( $1 * 2 )) ]] || die "随机 hex 生成失败（/dev/urandom 读取异常），已停止"
  printf '%s' "$_h"
}
verify_pinned_sha256() { # $1=名称 $2=文件 $3=用户预期 sha256（可空）；设了就强制校验，不匹配/格式错 die
  [[ -n "${3:-}" ]] || return 0
  [[ "$3" =~ ^[A-Fa-f0-9]{64}$ ]] || die "$1 强制校验值不是 64 位 hex sha256，已停止安装"
  local _pin_actual _pin_expected
  _pin_actual="$(sha256sum "$2" | awk '{print $1}')"
  _pin_expected="$(printf '%s' "$3" | tr 'A-F' 'a-f')"
  [[ "$_pin_actual" == "$_pin_expected" ]] \
    || die "$1 sha256 与用户预期不匹配（实际 $_pin_actual），已停止安装"
  log "$1 sha256 已按用户预期强制校验通过"
}

if [[ "${XND_TEST_HOOKS:-0}" == 1 ]]; then
  BBR_CONF="${BBR_CONF:-/etc/sysctl.d/99-xray-node-bbr.conf}"
  BBR_PREV="${BBR_PREV:-/etc/xray-node/bbr-prev.txt}"
  BBR_ORIG="${BBR_ORIG:-/etc/xray-node/bbr-conf-orig.txt}"
  UNIT_DIR="${UNIT_DIR:-/etc/systemd/system}"
  XNODE_BIN="${XNODE_BIN:-/usr/local/bin/xnode}"
  INSTALL_DIR="${INSTALL_DIR:-/usr/local/xray-node}"
  CONFIG_DIR="${CONFIG_DIR:-/etc/xray-node}"
  SUMMARY="${SUMMARY:-/usr/x-nd-summary.txt}"
  CLASH_FILE="${CLASH_FILE:-/usr/x-nd-clash.yaml}"
  JSON_FILE="${JSON_FILE:-/usr/x-nd-sing-box.json}"
  SYSTEMCTL_CMD="${SYSTEMCTL_CMD:-systemctl}"
  UFW_CONFIG_DIR="${UFW_CONFIG_DIR:-/etc/ufw}"
else
  BBR_CONF="/etc/sysctl.d/99-xray-node-bbr.conf"
  BBR_PREV="/etc/xray-node/bbr-prev.txt"
  BBR_ORIG="/etc/xray-node/bbr-conf-orig.txt"
  UNIT_DIR="/etc/systemd/system"
  XNODE_BIN="/usr/local/bin/xnode"
  INSTALL_DIR="/usr/local/xray-node"
  CONFIG_DIR="/etc/xray-node"
  SUMMARY="/usr/x-nd-summary.txt"
  CLASH_FILE="/usr/x-nd-clash.yaml"
  JSON_FILE="/usr/x-nd-sing-box.json"
  SYSTEMCTL_CMD="systemctl"
  UFW_CONFIG_DIR="/etc/ufw"
  unset XND_LOCK_FILE XND_ROLLBACK_FAILED_DIR
fi
CERT_DIR="$CONFIG_DIR/cert"
sub_file_list() { printf '%s\n' "$CONFIG_DIR/sub.txt" "$CONFIG_DIR/clash.yaml" "$CONFIG_DIR/sing-box.json" "$CONFIG_DIR/sub.env" "$CERT_DIR/key.pem"; } # 订阅凭据/私钥清单（按当前 CONFIG_DIR/CERT_DIR 动态生成）
ACME_VERSION="${ACME_VERSION:-3.1.8}"  # acme.sh 固定版本（官方 archive，无官方 sha256 文件，下载后记录实际哈希）
[[ "$ACME_VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "ACME_VERSION 格式应为 X.Y.Z: $ACME_VERSION"
SUB_USER="xnd-sub"
validate_sub_user() { # $1=阶段说明；同名用户必须是系统用户+同名组，普通登录用户跑订阅/授私钥组读是权限放大
  local _uid _shell
  _uid="$(id -u "$SUB_USER" 2>/dev/null || echo 99999)"
  _shell="$(getent passwd "$SUB_USER" 2>/dev/null | cut -d: -f7)"
  if (( _uid >= 1000 )) || [[ "$_shell" != */nologin && "$_shell" != */false ]]; then
    die "$1：同名用户 $SUB_USER 不是系统用户（uid=$_uid shell=${_shell:-未知}），拒绝用它运行订阅服务/授私钥组读；请改名或删除该用户后重跑"
  fi
  getent group "$SUB_USER" >/dev/null 2>&1 \
    || die "$1：用户 $SUB_USER 存在但同名组不存在，订阅文件组权限无法设置，已停止"
}
ensure_sub_user() { # 订阅服务专用低权限系统用户（用户资产：卸载/回滚均保留不删，避免 uid 复用）
  if id "$SUB_USER" >/dev/null 2>&1; then validate_sub_user "已有同名用户校验"; return 0; fi
  log "创建订阅系统用户 $SUB_USER（保留不回滚删除，避免 uid 复用）"
  useradd --system --no-create-home --shell /usr/sbin/nologin "$SUB_USER" 2>/dev/null \
    || useradd --system --no-create-home --shell /bin/false "$SUB_USER" \
    || die "创建订阅服务用户 $SUB_USER 失败"
  id "$SUB_USER" >/dev/null 2>&1 || die "订阅服务用户 $SUB_USER 创建后校验失败，已停止"
  validate_sub_user "订阅服务用户创建后复检"
}
assert_not_symlink() { # $1=路径 $2=说明；符号链接 fail-closed，防写穿/权限跟随目标
  [[ -L "$1" ]] && die "${2:-$1} 是符号链接（指向 $(readlink "$1" 2>/dev/null || echo 未知)），拒绝继续以免误伤目标文件/目录；请改为真实文件/目录后重跑"
  return 0
}
assert_no_symlinks() { # $@=路径；配置/证书目录与订阅文件为符号链接时权限/回滚/删除会跟随目标，fail-closed
  local _p; for _p in "$@"; do assert_not_symlink "$_p"; done
}
assert_no_sub_symlinks() { # 配置/证书目录 + 订阅凭据/证书文件一并 fail-closed
  local _f; assert_no_symlinks "$CONFIG_DIR" "$CERT_DIR" "$CERT_DIR/fullchain.pem"
  while IFS= read -r _f; do assert_not_symlink "$_f"; done < <(sub_file_list)
}
# systemctl 状态捕获见 svc_state：disabled rc=1、inactive rc=3 时 stdout 仍有状态词，
# "$(... || echo 默认)" 会拼成两行污染状态记录，故只在 stdout 为空时填默认值
svc_state() { # $1=is-enabled|is-active $2=unit；非零退出时 stdout 仍有状态词，只在为空时填默认值
  local _o; _o="$(systemctl "$1" "$2" 2>/dev/null)" || true
  if [[ "$1" == is-enabled ]]; then printf '%s' "${_o:-not-found}"; else printf '%s' "${_o:-inactive}"; fi
}
write_file_atomic() { # $1=目标 $2=权限；stdin 写入同目录临时普通文件后 mv 原子替换链接本身，绝不写穿符号链接目标
  local _dest="$1" _mode="${2:-644}" _tmp
  [[ -d "$_dest" && ! -L "$_dest" ]] && die "$_dest 是目录，无法写入文件，已停止"
  _tmp="$(mktemp "$(dirname "$_dest")/.xnd-tmp.XXXXXX")" || die "临时文件创建失败（$_dest），已停止（原文件未动）"
  if cat >"$_tmp" && chmod "$_mode" "$_tmp" && mv -f "$_tmp" "$_dest"; then
    return 0
  fi
  rm -f "$_tmp"; die "写入 $_dest 失败（原文件/链接目标未被写穿）"
}
copy_file_atomic() { # $1=源 $2=目标 $3=权限
  assert_not_symlink "$1" "源文件 $1"
  write_file_atomic "$2" "$3" <"$1"
}
XND_LOCK_HELD=0
acquire_install_lock() { # 安装/卸载/BBR/系统更新互斥锁：防两个脚本并发改同一套文件/服务/防火墙
  [[ "$XND_LOCK_HELD" == 1 ]] && return 0
  local _lock="${XND_LOCK_FILE:-/run/x-nd-install.lock}"
  assert_not_symlink "$_lock" "安装锁文件 $_lock"
  if ! command -v flock >/dev/null; then
    warn "未找到 flock，无法加安装互斥锁，请勿并发运行本脚本"
    XND_LOCK_HELD=1; return 0
  fi
  exec 9>>"$_lock" || die "安装锁文件 $_lock 打开失败，已停止"
  flock -n 9 || die "另一个 x-nd 脚本进程正在运行（锁 $_lock），等它完成后再跑"
  XND_LOCK_HELD=1
}
# acme cron 条目清理：只认 /root/.acme.sh 的 --cron 行（其他 home 的外部 acme 任务不碰）
_acme_cron_awk='/acme\.sh.*--cron/ && /\/root\/\.acme\.sh/'
read_root_crontab() { # stdout=crontab 内容；无表返回0空输出，读失败返回1（不把读失败当空表）
  local _out _err
  _err="$(mktemp)" || return 1
  if _out="$(crontab -l 2>"$_err")"; then rm -f "$_err"; printf '%s' "$_out"; return 0; fi
  if grep -qi 'no crontab' "$_err"; then rm -f "$_err"; return 0; fi
  rm -f "$_err"; return 1
}
filter_acme_cron() { # $1=dedup|remove；只动 /root/.acme.sh 的 --cron 行，证书文件与其他 home 任务保留
  command -v crontab >/dev/null || return 0
  local _cur _new _prog
  _cur="$(read_root_crontab)" || { warn "读取 crontab 失败，acme cron 条目未处理（不把读失败当空表）"; return 1; }
  [[ -n "$_cur" ]] || return 0
  if [[ "$1" == dedup ]]; then _prog="$_acme_cron_awk { if (seen++) next } { print }"
  else _prog="$_acme_cron_awk { next } { print }"; fi
  _new="$(printf '%s\n' "$_cur" | awk "$_prog")" || { warn "acme cron 过滤计算失败，保留原 crontab"; return 1; }
  [[ "$_new" == "$_cur" ]] && return 0
  if [[ -n "${_new//[[:space:]]/}" ]]; then
    printf '%s\n' "$_new" | crontab - || { warn "acme cron 写入失败，条目保留"; return 1; }
  else
    crontab -r 2>/dev/null || return 1
  fi
  if [[ "$1" == dedup ]]; then log "已清理重复的旧 acme cron 条目（只保留一条）"
  else log "已清除 acme cron 条目（/root/.acme.sh 证书文件保留；如该 acme home 还有其他证书需续期，请手动恢复 cron）"; fi
}
cleanup_acme_cron_duplicates() { filter_acme_cron dedup; }
remove_acme_cron() { filter_acme_cron remove; }
apply_sub_perms() { # 订阅文件/证书组权限：xnd-sub 组可读，summary/config 仍 600 root
  assert_no_sub_symlinks
  local -a _sub_files=(); mapfile -t _sub_files < <(sub_file_list)
  if [[ "${SUB_MODE:-on}" == off ]]; then
    # 关短链完整回收：不建用户；订阅凭据文件与私钥收回 root:root 600，
    # 配置/证书目录收回 root:root 700，xnd-sub 不再能读旧订阅凭据
    local _f
    for _f in "${_sub_files[@]}"; do
      if [[ -f "$_f" ]]; then
        [[ $EUID -ne 0 ]] || chown root:root "$_f" || die "订阅凭据属主回收失败: $_f（不假报已回收）"
        chmod 600 "$_f" || die "订阅凭据权限回收失败: $_f"
      fi
    done
    [[ -f "$CERT_DIR/fullchain.pem" ]] && chmod 644 "$CERT_DIR/fullchain.pem"
    for _f in "$CONFIG_DIR" "$CERT_DIR"; do
      if [[ -d "$_f" ]]; then
        [[ $EUID -ne 0 ]] || chown root:root "$_f" || die "订阅目录属主回收失败: $_f（不假报已回收）"
        chmod 700 "$_f" || die "订阅目录权限回收失败: $_f"
      fi
    done
    return 0
  fi
  ensure_sub_user
  chgrp "$SUB_USER" "$CONFIG_DIR" "$CERT_DIR" || die "订阅目录组权限设置失败（$SUB_USER 组），已停止不假报成功"
  chmod 750 "$CONFIG_DIR" "$CERT_DIR" || die "订阅目录权限设置失败，已停止"
  local _f
  for _f in "${_sub_files[@]}"; do
    if [[ -f "$_f" ]]; then
      chgrp "$SUB_USER" "$_f" || die "订阅文件组权限设置失败: $_f（不假报成功）"
      chmod 640 "$_f" || die "订阅文件权限设置失败: $_f"
    fi
  done
  if [[ -f "$CERT_DIR/fullchain.pem" ]]; then
    chmod 644 "$CERT_DIR/fullchain.pem" || die "证书文件权限设置失败: $CERT_DIR/fullchain.pem"
  fi
  return 0
}

# 证书续期回调：兼容 SUB_MODE=off——私钥组读授权以订阅服务实际启用状态为准
# （is-enabled），不只看 unit 文件存在：SUB_MODE=off 只停用不删 unit，文件仍在；
# 未启用（含 disabled/masked/不存在）时 key 维持 root:root 600，绝不重新开放 640。
# 只重启实际存在且运行中的脚本订阅服务，用户同名服务（无 x-nd 标记）不碰。
# xray-node 同理：首次安装 --install-cert 时 unit 尚未写入，未运行就跳过重启
# （否则 restart 报 unit not found，acme 误判证书安装失败整单回滚）；在跑则重启失败才退出。
build_reload_cmd() {
  # 路径单引号转义后嵌入（防空格/特殊字符拆词）；先收回 600 再按 enabled 授权；
  # 两服务重启互不短路：一个失败仍重启另一个，最后统一退出码
  local _key _unit _user
  _key="'${CERT_DIR//\'/\'\\\'\'}/key.pem'"
  _unit="'${UNIT_DIR//\'/\'\\\'\'}/xray-node-sub.service'"
  _user="'${SUB_USER//\'/\'\\\'\'}'"
  printf '%s' "rc=0; chown root:root $_key && chmod 600 $_key || { echo '[x] 证书续期后权限恢复失败，请手动检查 key.pem' >&2; rc=1; }; if [ -f $_unit ] && grep -q '^# x-nd managed' $_unit && systemctl is-enabled --quiet xray-node-sub && id $_user >/dev/null 2>&1; then chgrp $_user $_key && chmod 640 $_key || { echo '[x] 证书续期后权限恢复失败，请手动检查 key.pem' >&2; rc=1; }; fi; if systemctl is-active --quiet xray-node; then systemctl restart xray-node || { echo '[x] 证书续期后服务重启失败，请手动检查 xray-node' >&2; rc=1; }; fi; if [ -f $_unit ] && grep -q '^# x-nd managed' $_unit && systemctl is-active --quiet xray-node-sub; then systemctl restart xray-node-sub || { echo '[x] 证书续期后服务重启失败，请手动检查 xray-node-sub' >&2; rc=1; }; fi; exit \$rc"
}
xnode_is_ours() { # $1=路径；脚本生成的 xnode 带标记（旧版以运维快捷命令注释识别，升级不误备份自有文件）
  [[ -f "$1" ]] && grep -qE '^# x-nd managed|^# x-nd 运维快捷命令' "$1"
}
backup_xnode_orig() { # 覆盖前持久备份非脚本所有的原 xnode 命令，卸载时恢复（不删用户命令）
  [[ -e "$XNODE_BIN" || -L "$XNODE_BIN" ]] || return 0 # 含悬空符号链接
  xnode_is_ours "$XNODE_BIN" && return 0
  mkdir -p "$CONFIG_DIR" || die "原 xnode 备份目录创建失败，已停止（不覆盖用户命令 $XNODE_BIN）"
  if [[ -e "$CONFIG_DIR/xnode-orig" || -L "$CONFIG_DIR/xnode-orig" ]]; then
    # 已有首次备份且当前 xnode 又变成非脚本所有的用户命令（与首次备份不同）：
    # 继续覆盖会丢失这个新命令且卸载只恢复首次备份，拒绝覆盖要求人工处理
    if [[ -L "$XNODE_BIN" && -L "$CONFIG_DIR/xnode-orig" \
          && "$(readlink "$XNODE_BIN")" == "$(readlink "$CONFIG_DIR/xnode-orig")" ]]; then
      warn "原 xnode 已有持久备份且当前命令与首次备份相同，保留首次备份"
      return 0
    fi
    if [[ -f "$XNODE_BIN" && ! -L "$XNODE_BIN" && -f "$CONFIG_DIR/xnode-orig" && ! -L "$CONFIG_DIR/xnode-orig" ]] \
       && cmp -s "$XNODE_BIN" "$CONFIG_DIR/xnode-orig"; then
      warn "原 xnode 已有持久备份且当前命令与首次备份相同，保留首次备份"
      return 0
    fi
    die "已有首次备份 $CONFIG_DIR/xnode-orig，但当前 $XNODE_BIN 已变为非 x-nd 所有的用户命令，拒绝覆盖以免丢失；请先移走当前命令，或确认后删除首次备份再重跑"
  fi
  cp -a "$XNODE_BIN" "$CONFIG_DIR/xnode-orig" \
    || die "原 xnode $XNODE_BIN 备份失败，已停止（不覆盖用户命令）"
  log "原有命令 $XNODE_BIN 非 x-nd 所有，已持久备份到 $CONFIG_DIR/xnode-orig（卸载时恢复）"
}
restore_xnode_orig() { # 卸载恢复原 xnode；成功0失败1（备份保留由调用方处理）
  [[ -e "$CONFIG_DIR/xnode-orig" || -L "$CONFIG_DIR/xnode-orig" ]] || return 1
  [[ -d "$XNODE_BIN" && ! -L "$XNODE_BIN" ]] && return 1 # 目标是目录不 mv 进去
  rm -f "$XNODE_BIN.tmp-xnd"
  if [[ -L "$CONFIG_DIR/xnode-orig" ]]; then
    # 原命令是符号链接（含悬空）：按链接本身恢复，cmp 跟随目标对悬空链接无效，改比 readlink
    cp -a "$CONFIG_DIR/xnode-orig" "$XNODE_BIN.tmp-xnd" \
      && [[ -L "$XNODE_BIN.tmp-xnd" && "$(readlink "$XNODE_BIN.tmp-xnd")" == "$(readlink "$CONFIG_DIR/xnode-orig")" ]] \
      && mv -f "$XNODE_BIN.tmp-xnd" "$XNODE_BIN" || { rm -f "$XNODE_BIN.tmp-xnd"; return 1; }
  else
    cp -a "$CONFIG_DIR/xnode-orig" "$XNODE_BIN.tmp-xnd" && cmp -s "$CONFIG_DIR/xnode-orig" "$XNODE_BIN.tmp-xnd" \
      && mv -f "$XNODE_BIN.tmp-xnd" "$XNODE_BIN" || { rm -f "$XNODE_BIN.tmp-xnd"; return 1; }
  fi
}
install_xnode() { # 写 xnode：同目录临时普通文件原子替换，绝不跟随原符号链接写穿目标文件
  backup_xnode_orig
  [[ -d "$XNODE_BIN" && ! -L "$XNODE_BIN" ]] && die "$XNODE_BIN 是目录，无法写入 xnode 命令，已停止"
  local _tmp
  _tmp="$(mktemp "$(dirname "$XNODE_BIN")/.xnode.xnd-tmp.XXXXXX")" \
    || die "xnode 临时文件创建失败，已停止（未覆盖原命令）"
  cat >"$_tmp" <<'XNODE_EOF'
#!/usr/bin/env bash
# x-nd managed
# x-nd 运维快捷命令
set -uo pipefail
SUMMARY="/usr/x-nd-summary.txt"
case "${1:-info}" in
  info)
    [[ -f "$SUMMARY" ]] || { echo "未找到节点汇总文件"; exit 1; }
    cat "$SUMMARY"
    if command -v qrencode >/dev/null; then
      grep -E '^(Sub 短链|Clash 短链|JSON 短链):' "$SUMMARY" | while read -r line; do
        echo "----------------------------------------"
        echo "二维码: $line"
        qrencode -t ANSIUTF8 "${line#*: }"
      done
    fi
    ;;
  restart)
    systemctl restart xray-node
    systemctl is-active --quiet xray-node-sub && systemctl restart xray-node-sub || true
    echo "节点服务已重启"
    ;;
  status) systemctl status xray-node xray-node-sub xray-node-hop --no-pager || true ;;
  log)
    if [[ "${2:-}" == "-f" ]]; then
      journalctl -u xray-node -f -n 50
    else
      journalctl -u xray-node -n "${2:-50}" --no-pager
    fi
    ;;
  *)
    echo "用法: xnode [info|restart|status|log [行数|-f]]"
    echo "  info     查看节点配置、订阅链接及二维码（默认）"
    echo "  restart  重启节点与订阅服务"
    echo "  status   查看运行状态"
    echo "  log      查看内核日志（-f 实时跟踪）"
    ;;
esac
XNODE_EOF
  chmod 755 "$_tmp" && mv -f "$_tmp" "$XNODE_BIN" \
    || { rm -f "$_tmp"; die "xnode 写入失败（原命令未被写穿，备份在 $CONFIG_DIR/xnode-orig）"; }
}
# crontab 合并恢复：$1=安装前快照 $2=当前 crontab $3=脚本实际新增行记录；输出合并结果。
# 只摘脚本实际新增行（按数量+内容），保留安装期间外部新增行；
# 原表有而当前缺失的行补回（脚本/外部删改不整表覆盖）。计数感知，重复行不误删。
merge_crontab() { # $1=安装前快照 $2=当前 crontab $3=脚本实际新增行记录；任一缺失返回1不输出空表
  [[ -f "$1" && -f "$2" && -f "$3" ]] || return 1
  # 按脚本实际新增行（数量+内容）差异删除：外部新增的 acme 任务（含空原表场景）保留；
  # 原表有而当前缺失的行补回。计数感知，重复行不误删。
  awk '
    FILENAME==ARGV[1] { orig[$0]++; origlines[++n]=$0; next }
    FILENAME==ARGV[2] { added[$0]++; next }
    { curlines[++m]=$0 }
    END {
      for (i=1;i<=m;i++) {
        line=curlines[i]
        if (added[line] > 0) { added[line]--; continue }
        print line; kept[line]++
      }
      for (i=1;i<=n;i++) {
        line=origlines[i]
        if (kept[line] > 0) kept[line]--; else print line
      }
    }' "$1" "$3" "$2"
}
# 记录脚本在某步实际新增的 crontab 行：$1=该步前捕获文件；差异追加到回滚记录并刷新捕获
record_crontab_added() {
  [[ -n "${ROLLBACK_DIR:-}" && -d "${ROLLBACK_DIR:-}" ]] || return 0
  command -v crontab >/dev/null || return 0
  local _cur="$ROLLBACK_DIR/root-crontab.after-step" _content
  # 读失败≠无表：瞬时读失败当空表会把存量行记成脚本新增、回滚误删；失败保留原基准不更新
  _content="$(read_root_crontab)" || { warn "记录 crontab 新增行时读取失败，保留原基准（回滚可能留 acme cron 行）"; return 1; }
  if [[ -n "$_content" ]]; then printf '%s\n' "$_content" >"$_cur" || return 1; else : >"$_cur" || return 1; fi
  [[ -f "$1" ]] || : >"$1" || return 1
  awk 'FILENAME==ARGV[1] { before[$0]++; next }
       { if (before[$0] > 0) before[$0]--; else print }' "$1" "$_cur" \
    >>"$ROLLBACK_DIR/root-crontab.script-added" || { warn "crontab 新增行差异计算失败，保留原基准"; return 1; }
  cp -f "$_cur" "$1" || { warn "crontab 基准刷新失败"; return 1; }
}

# ---------- 配置生成（self-test 与正式运行共用，依赖全局变量） ----------
build_routing_rules() { # $1=出口标签 warp-masque|direct
  jq -n --arg exit "$1" '
  [
    {type: "field", comment: "拦截53,853端口",
     ip: ["geoip:cn"], port: "53,853", network: "tcp,udp",
     outboundTag: "blocked"},
    {type: "field", comment: "拦截国内DNS",
     domain: ["geosite:category-httpdns-cn"], outboundTag: "blocked"},
    {type: "field", comment: "拦截私有 IP",
     ip: ["geoip:private"], outboundTag: "blocked"},
    {type: "field", comment: "拦截广告",
     domain: ["geosite:category-ads-all"], outboundTag: "blocked"},
    {type: "field", comment: "拦截 BT 下载",
     protocol: ["bittorrent"], outboundTag: "blocked"},
    {type: "field", comment: "国内域名直连",
     domain: ["geosite:cn", "regexp:.*\\.cn$"], outboundTag: "direct"},
    {type: "field", comment: "国内IP直连",
     ip: ["geoip:cn"], outboundTag: "direct"},
    {type: "field",
     comment: (if $exit == "warp-masque" then "语音/STUN 走 WARP" else "语音/STUN 直连" end),
     network: "udp", port: "3478,5349,19302-19309", outboundTag: $exit},
    {type: "field",
     comment: (if $exit == "warp-masque" then "兜底走 WARP" else "兜底直连" end),
     network: "tcp,udp", outboundTag: $exit}
  ]'
}

build_geodata_config() {
  jq -n '{
    cron: "0 4 * * *",
    assets: [
      {url: "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat",
       file: "geoip.dat"},
      {url: "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat",
       file: "geosite.dat"}
    ]
  }'
}

# 由 WARP 注册结果 JSON 生成 warp-masque 出站（$1=注册结果文件）
build_warp_outbound() {
  jq '
    ((env.WARP_ENDPOINT | select(. != null and . != "")) // (.endpoint | select(. != null and . != "")) // "162.159.198.2") as $ep
    | {
        tag: "warp-masque", protocol: "masque",
        settings: {address: $ep, port: 443,
                   remoteDNS: ["1.1.1.1", "2606:4700:4700::1111"]},
        streamSettings: {
          network: "masque", method: "masque", security: "tls",
          masqueSettings: {warp: {
            privateKey: .privateKey,
            publicKey: .publicKey,
            address: [.address[]
              | if contains("/") then .
                elif contains(":") then . + "/128" else . + "/32" end]
          }},
          tlsSettings: {serverName: "consumer-masque.cloudflareclient.com",
                        alpn: ["h3"], fingerprint: "chrome"}
        }
      }' "$1"
}

# 完整 Xray 配置。$1=warp 出站文件（可空）；出口标签由 EXIT_TAG 决定，
# 没有 warp 出站时 EXIT_TAG 必须是 direct，路由里不许出现 warp-masque。
build_xray_config() {
  local warp_file="${1:-}"
  local warp_json='[]'
  if [[ "${EXIT_TAG:-direct}" == warp-masque ]]; then
    [[ -n "$warp_file" && -f "$warp_file" ]] || die "EXIT_TAG=warp-masque 但 WARP 出站文件缺失，拒绝生成悬空路由配置"
    jq -e '.tag == "warp-masque"' "$warp_file" >/dev/null 2>&1 || die "WARP 出站文件无效，拒绝生成配置"
  fi
  [[ -n "$warp_file" && -f "$warp_file" ]] && warp_json="[$(cat "$warp_file")]"
  local _listen="0.0.0.0"; [[ -f /proc/net/if_inet6 ]] && _listen="::"
  CLIENT_UUID="$CLIENT_UUID" REALITY_PRIVATE_KEY="$REALITY_PRIVATE_KEY" \
  HY2_AUTH="$HY2_AUTH" HY2_OBFS_PASSWORD="$HY2_OBFS_PASSWORD" \
  jq -n \
    --arg listen "$_listen" --arg target "$REALITY_DEST" --arg sni "$REALITY_SNI" \
    --arg sid "$REALITY_SHORT_ID" \
    --arg path "/$XHTTP_PATH" --arg host "$NODE_HOST" \
    --arg decryption "${VLESS_DECRYPTION:-none}" \
    --arg cert "$CERT_DIR/fullchain.pem" --arg key "$CERT_DIR/key.pem" \
    --argjson xhttpPort "${XHTTP_PORT:-443}" --argjson hy2Port "${HY2_PORT:-443}" \
    --argjson needXhttp "${NEED_XHTTP:-1}" --argjson needHy2 "${NEED_HY2:-1}" \
    --argjson warpOutbounds "$warp_json" \
    --argjson rules "$(build_routing_rules "$EXIT_TAG")" \
    --argjson geodata "$(build_geodata_config)" \
    --arg routingMode "$ROUTING_MODE" '
  {
    log: {loglevel: "warning"},
    inbounds: (
      (if $needXhttp == 1 then [{
        tag: "xhttp-in", listen: $listen, port: $xhttpPort, protocol: "vless",
        settings: {clients: [{id: env.CLIENT_UUID, flow: "", email: "user1"}],
                   decryption: $decryption},
        streamSettings: {
          network: "xhttp", security: "reality",
          realitySettings: {show: false, xver: 0, target: $target,
                            serverNames: [$sni], privateKey: env.REALITY_PRIVATE_KEY,
                            shortIds: [$sid]},
          xhttpSettings: {path: $path, host: "", mode: "auto"}
        },
        sniffing: {enabled: true,
                   destOverride: ["http", "tls", "quic", "fakedns"],
                   metadataOnly: false, routeOnly: false}
      }] else [] end)
      + (if $needHy2 == 1 then [{
        tag: "hy2-in", listen: $listen, port: $hy2Port, protocol: "hysteria",
        settings: {version: 2, clients: [{auth: env.HY2_AUTH, email: "user1"}]},
        streamSettings: {
          network: "hysteria", security: "tls",
          hysteriaSettings: {version: 2, auth: "", udpIdleTimeout: 60},
          tlsSettings: {
            serverName: $host, alpn: ["h3"], minVersion: "1.2",
            maxVersion: "1.3",
            certificates: [{certificateFile: $cert, keyFile: $key}]
          },
          finalmask: {udp: [{type: "salamander", settings: {password: env.HY2_OBFS_PASSWORD}}]}
        },
        sniffing: {enabled: true,
                   destOverride: ["http", "tls", "quic", "fakedns"],
                   metadataOnly: false, routeOnly: false}
      }] else [] end)
    ),
    outbounds: (
      [{tag: "direct", protocol: "freedom"},
       {tag: "blocked", protocol: "blackhole"}]
      + $warpOutbounds
    ),
    routing: {
      domainStrategy: "IPIfNonMatch",
      rules: (if $routingMode == "full" then $rules
              else [$rules[-1]] end)
    }
  }
  + (if $routingMode == "full" then {geodata: $geodata} else {} end)'
}

build_vless_link() {
  local extra=""
  if [[ "${XHTTP_SPLIT:-off}" == on && -n "${XHTTP_DOWNLOAD_HOST:-}" ]]; then
    extra="&extra=$(jq -cn --arg a "$XHTTP_DOWNLOAD_HOST" --argjson port "${XHTTP_PORT:-443}" \
      --arg sni "$REALITY_SNI" --arg pbk "$REALITY_PUBLIC_KEY" --arg sid "$REALITY_SHORT_ID" \
      --arg spx "/${SPIDER_X:-}" --arg path "/$XHTTP_PATH" \
      '{downloadSettings:{address:$a,port:$port,network:"xhttp",security:"reality",
        realitySettings:{serverName:$sni,fingerprint:"chrome",publicKey:$pbk,shortId:$sid,spiderX:$spx},
        xhttpSettings:{path:$path,host:"",mode:"auto"}}}' | jq -Rr @uri)"
  fi
  printf 'vless://%s@%s:%s?encryption=%s&security=reality&sni=%s&fp=chrome&pbk=%s&sid=%s&spx=%%2F%s&type=xhttp&path=%%2F%s&mode=auto%s#xhttp-reality' \
    "$CLIENT_UUID" "${NODE_HOST_URL:-$NODE_HOST}" "${XHTTP_PORT:-443}" "${VLESS_ENCRYPTION:-none}" "$REALITY_SNI" \
    "$REALITY_PUBLIC_KEY" "$REALITY_SHORT_ID" "${SPIDER_X:-}" "${XHTTP_PATH//\//%2F}" "$extra"
}
build_hy2_link() {
  local mport=""
  [[ "${HY2_HOPPING:-off}" == on && -n "${HY2_HOP_RANGE:-}" ]] && mport="&mport=$HY2_HOP_RANGE"
  printf 'hy2://%s@%s:%s?obfs=salamander&obfs-password=%s&sni=%s&alpn=h3&insecure=%s%s#hy2' \
    "$HY2_AUTH" "${NODE_HOST_URL:-$NODE_HOST}" "${HY2_PORT:-443}" "$HY2_OBFS_PASSWORD" \
    "$NODE_HOST" "${HY2_INSECURE:-0}" "$mport"
}

# Clash/Mihomo 完整配置：节点 + 现用分流规则（策略组 include-all 纳入节点）
build_clash_yaml() {
  echo "proxies:"
  if [[ "${NEED_XHTTP:-1}" == 1 ]]; then
  cat <<EOF
  - name: "xhttp-reality"
    type: vless
    server: "$NODE_HOST"
    port: ${XHTTP_PORT:-443}
    uuid: "$CLIENT_UUID"
    encryption: "${VLESS_ENCRYPTION:-none}"
    network: xhttp
    tls: true
    udp: true
    servername: "$REALITY_SNI"
    client-fingerprint: chrome
    reality-opts:
      public-key: "$REALITY_PUBLIC_KEY"
      short-id: "$REALITY_SHORT_ID"
      spider-x: "/$SPIDER_X"
      support-x25519mlkem768: true
    xhttp-opts:
      path: /$XHTTP_PATH
      mode: auto
EOF
    if [[ "${XHTTP_SPLIT:-off}" == on && -n "${XHTTP_DOWNLOAD_HOST:-}" ]]; then
    cat <<EOF
      download-settings:
        server: "$XHTTP_DOWNLOAD_HOST"
        port: ${XHTTP_PORT:-443}
        tls: true
        servername: "$REALITY_SNI"
        client-fingerprint: chrome
        reality-opts:
          public-key: "$REALITY_PUBLIC_KEY"
          short-id: "$REALITY_SHORT_ID"
          spider-x: "/$SPIDER_X"
          support-x25519mlkem768: true
        xhttp-opts:
          path: /$XHTTP_PATH
          mode: auto
EOF
    fi
  fi
  if [[ "${NEED_HY2:-1}" == 1 ]]; then
  cat <<EOF
  - name: "hy2"
    type: hysteria2
    server: "$NODE_HOST"
    port: ${HY2_PORT:-443}
    password: "$HY2_AUTH"
    obfs: salamander
    obfs-password: "$HY2_OBFS_PASSWORD"
    sni: "$NODE_HOST"
    alpn:
      - h3
    skip-cert-verify: $([[ "${HY2_INSECURE:-0}" == 1 ]] && echo true || echo false)
EOF
    if [[ "${HY2_HOPPING:-off}" == on && -n "${HY2_HOP_RANGE:-}" ]]; then
      echo "    ports: \"$HY2_HOP_RANGE\""
      echo "    hop-interval: ${HY2_HOP_INTERVAL:-30}"
    fi
  fi
  echo
  cat <<'YAML'
# ============================================================
# Mihomo 规则配置（xray-node 脚本生成，节点在文件开头 proxies）
# 建议：使用 Mihomo / Clash.Meta 内核；旧版 Clash 不保证兼容
# ============================================================

# -------------------- 基础设置 --------------------
mixed-port: 7890
allow-lan: false
bind-address: 127.0.0.1
mode: rule
log-level: warning
ipv6: false
tcp-concurrent: true
unified-delay: true
keep-alive-idle: 600
keep-alive-interval: 30

# Geo 数据库
geodata-mode: true
geox-url:
  geoip: "https://cdn.jsdelivr.net/gh/Loyalsoldier/v2ray-rules-dat@release/geoip.dat"
  geosite: "https://cdn.jsdelivr.net/gh/Loyalsoldier/v2ray-rules-dat@release/geosite.dat"
geo-auto-update: true
geo-update-interval: 24

# -------------------- TUN（默认关闭，由客户端管理） --------------------
tun:
  enable: false
  stack: mixed
  dns-hijack:
    - "any:53"
    - "tcp://any:53"
  auto-route: true
  auto-detect-interface: true
  strict-route: true

# -------------------- 流量嗅探 --------------------
sniffer:
  enable: true
  force-dns-mapping: true
  parse-pure-ip: true
  override-destination: true
  sniff:
    HTTP:
      ports:
        - 80
        - 8080-8880
      override-destination: true
    TLS:
      ports:
        - 443
        - 8443
    QUIC:
      ports:
        - 443
        - 8443
  skip-domain:
    - "Mijia Cloud"
    - "+.push.apple.com"

# -------------------- 配置持久化 --------------------
profile:
  store-selected: true
  store-fake-ip: true

# -------------------- DNS 分流 --------------------
dns:
  enable: true
  listen: 127.0.0.1:1053
  ipv6: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  fake-ip-filter-mode: blacklist

  # 仅排除确实需要真实地址/本地解析的域名，避免大范围排除影响 Fake-IP
  fake-ip-filter:
    - "+.lan"
    - "+.local"
    - localhost
    - "+.localhost"
    - "geosite:private"
    - "time.*.com"
    - "ntp.*.com"
    - "*.pool.ntp.org"
    - captive.apple.com
    - www.msftconnecttest.com
    - dns.msftncsi.com

  # DNS 引导解析：必须使用 IP，避免 DoH 域名自身出现解析循环
  default-nameserver:
    - 223.5.5.5
    - 119.29.29.29

  # 默认及国内域名 DNS
  nameserver:
    - "https://dns.alidns.com/dns-query"
    - "https://doh.pub/dns-query"

  # 代理节点服务器域名解析，使用国内 DNS，避免节点域名解析依赖代理本身
  proxy-server-nameserver:
    - "https://dns.alidns.com/dns-query"
    - "https://doh.pub/dns-query"

  # 域名级 DNS 策略：优先级高于 nameserver / fallback
  nameserver-policy:
    "geosite:private":
      - system
    "geosite:cn":
      - "https://dns.alidns.com/dns-query"
      - "https://doh.pub/dns-query"
    "geosite:geolocation-!cn":
      - "https://1.1.1.1/dns-query#🚀 节点选择"
      - "https://8.8.8.8/dns-query#🚀 节点选择"

  # 国内 DNS 结果异常时的备用解析；海外域名已由上面的 policy 指定代理 DNS
  fallback:
    - "https://1.1.1.1/dns-query#🚀 节点选择"
    - "https://8.8.8.8/dns-query#🚀 节点选择"
  fallback-filter:
    geoip: true
    geoip-code: CN
    ipcidr:
      - 0.0.0.0/32
      - 127.0.0.1/32
      - 100.64.0.0/10
      - 240.0.0.0/4

# -------------------- 代理策略组 --------------------
proxy-groups:
  # 主选择组：自动、故障转移、手动三种方式
  - name: "🚀 节点选择"
    type: select
    proxies:
      - "♻️ 自动选择"
      - "⚡ 故障转移"
      - "🎯 手动选择"

  # 自动测速：只纳入实际节点，排除策略组及订阅信息节点
  - name: "♻️ 自动选择"
    type: url-test
    include-all: true
    exclude-filter: '(?i)^(?:🚀|♻️|⚡|🎯|🐟)|.*(?:direct|套餐|剩余|流量|过期|官网|重置).*'
    url: "https://www.gstatic.com/generate_204"
    interval: 600
    tolerance: 80
    lazy: true

  # 故障转移：按节点顺序选择可用节点
  - name: "⚡ 故障转移"
    type: fallback
    include-all: true
    exclude-filter: '(?i)^(?:🚀|♻️|⚡|🎯|🐟)|.*(?:direct|套餐|剩余|流量|过期|官网|重置).*'
    url: "https://www.gstatic.com/generate_204"
    interval: 600
    lazy: true

  # 手动选择：便于排查单个节点问题
  - name: "🎯 手动选择"
    type: select
    include-all: true
    exclude-filter: '(?i)^(?:🚀|♻️|⚡|🎯|🐟)|.*(?:direct|套餐|剩余|流量|过期|官网|重置).*'

  # 最终兜底：默认代理，也允许用户手动直连
  - name: "🐟 漏网之鱼"
    type: select
    proxies:
      - "🚀 节点选择"
      - DIRECT

# -------------------- 分流规则（自上而下匹配） --------------------
rules:
  # 私有网络优先直连
  - GEOSITE,private,DIRECT
  - GEOIP,private,DIRECT,no-resolve
  - IP-CIDR6,::1/128,DIRECT,no-resolve
  - IP-CIDR6,fc00::/7,DIRECT,no-resolve
  - IP-CIDR6,fe80::/10,DIRECT,no-resolve
  
  # WebRTC 常见 STUN/TURN 端口拦截；不能单独保证所有 WebRTC 变体均被阻断
  - AND,((NETWORK,UDP),(DST-PORT,3478)),REJECT
  - AND,((NETWORK,UDP),(DST-PORT,5349)),REJECT
  - AND,((NETWORK,UDP),(DST-PORT,19302-19309)),REJECT
  - AND,((NETWORK,TCP),(DST-PORT,3478)),REJECT
  - AND,((NETWORK,TCP),(DST-PORT,5349)),REJECT

  # 指定域名直连
  - DOMAIN-SUFFIX,apple.com,DIRECT
  - DOMAIN-SUFFIX,microsoft.com,DIRECT
  
  # 避免被国内规则集误判直连
  - DOMAIN-SUFFIX,browserleaks.com,🚀 节点选择
  

  # 国内域名 / 国内 IP 直连
  - GEOSITE,cn,DIRECT
  - GEOSITE,geolocation-cn,DIRECT
  - GEOSITE,category-ai-cn,DIRECT
  - GEOSITE,category-bank-cn,DIRECT
  - GEOIP,cn,DIRECT,no-resolve
  
  #阻断 UDP|端口443 
  - AND,((NETWORK,UDP),(DST-PORT,443)),REJECT

  # 国外 AI、常见受限站点及非中国区域走代理
  - GEOSITE,category-ai-!cn,🚀 节点选择
  - GEOSITE,gfw,🚀 节点选择
  - GEOSITE,geolocation-!cn,🚀 节点选择
  
  # 未命中规则的流量进入兜底组
  - MATCH,🐟 漏网之鱼
YAML
}

# sing-box 完整客户端配置（JSON）：节点 + 简化分流（远程 rule_set，sing-box 1.11+ 格式）。
# 取舍：广告/国内分流只用 geosite-category-ads-all + geosite-cn/geoip-cn 三个远程
# rule_set（经代理下载更新），不复刻 Clash 的细粒度规则；DNS 远程 DoH 走代理、
# 国内域名走国内 DoH 直连，节点域名强制国内 DNS 防解析循环。
# 注意：上游 sing-box 无 XHTTP transport，且 VLESS outbound 无 encryption 字段——
# 本脚本 VLESS 加密固定开启（vlessenc 生成，失败才降级 none），JSON 不写该字段，
# XHTTP 节点需支持 XHTTP 的 sing-box 客户端且加密开启时可能不可用；Hy2 通用。
# 生成走 jq --arg 转义，域名/密码/路径含特殊字符不破 JSON。
build_singbox_json() {
  local _xhttp_server="${NODE_HOST:-}"
  # 上下行分离时 sing-box 无 download-settings 等价字段：server 直接用下行入口
  # （与上行同机同入站，单连接双向可用；Clash 则主 server 上行 + download-settings 下行）
  if [[ "${XHTTP_SPLIT:-off}" == on && -n "${XHTTP_DOWNLOAD_HOST:-}" ]]; then
    _xhttp_server="$XHTTP_DOWNLOAD_HOST"
  fi
  jq -n \
    --arg server "${NODE_HOST:-}" --arg xhttpServer "$_xhttp_server" \
    --arg uuid "${CLIENT_UUID:-}" --arg sni "${REALITY_SNI:-}" \
    --arg pbk "${REALITY_PUBLIC_KEY:-}" --arg sid "${REALITY_SHORT_ID:-}" \
    --arg path "/${XHTTP_PATH:-}" \
    --arg hy2Password "${HY2_AUTH:-}" --arg obfsPassword "${HY2_OBFS_PASSWORD:-}" \
    --arg hopRange "${HY2_HOP_RANGE:-}" \
    --argjson xhttpPort "${XHTTP_PORT:-443}" --argjson hy2Port "${HY2_PORT:-443}" \
    --argjson needXhttp "${NEED_XHTTP:-1}" --argjson needHy2 "${NEED_HY2:-1}" \
    --argjson hy2Insecure "$([[ "${HY2_INSECURE:-0}" == 1 ]] && echo true || echo false)" \
    --argjson hopping "$([[ "${HY2_HOPPING:-off}" == on && -n "${HY2_HOP_RANGE:-}" ]] && echo true || echo false)" \
    --argjson hopInterval "${HY2_HOP_INTERVAL:-30}" '
  def node_tags: (if $needXhttp == 1 then ["xhttp-reality"] else [] end)
               + (if $needHy2 == 1 then ["hy2"] else [] end);
  def xhttp_out: {
    type: "vless", tag: "xhttp-reality",
    server: $xhttpServer, server_port: $xhttpPort, uuid: $uuid,
    tls: {enabled: true, server_name: $sni,
          utls: {enabled: true, fingerprint: "chrome"},
          reality: {enabled: true, public_key: $pbk, short_id: $sid}},
    transport: {type: "xhttp", path: $path, host: $server}
  };
  def hy2_out: ({
    type: "hysteria2", tag: "hy2",
    server: $server, server_port: $hy2Port, password: $hy2Password,
    } + (if $obfsPassword != "" then {obfs: {type: "salamander", password: $obfsPassword}} else {} end) + {
    tls: {enabled: true, server_name: $server, insecure: $hy2Insecure, alpn: ["h3"]}
  } + (if $hopping then {server_ports: [$hopRange | sub("-"; ":")],
                          hop_interval: "\($hopInterval)s"} else {} end));
  {
    log: {level: "warn", timestamp: true},
    dns: {
      servers: [
        {type: "https", tag: "remote", server: "1.1.1.1",
         tls: {enabled: true, server_name: "cloudflare-dns.com"},
         detour: "🚀 节点选择"},
        {type: "https", tag: "local", server: "223.5.5.5",
         tls: {enabled: true, server_name: "dns.alidns.com"}}
      ],
      rules: (
        ([$server, $xhttpServer] | unique
         | map(select(test("[A-Za-z]") and (contains(":") | not))) as $node_hosts
         | if ($node_hosts | length) > 0
           then [{domain: $node_hosts, server: "local"}] else [] end)
        + [{rule_set: "geosite-cn", server: "local"}]
      ),
      final: "remote",
      strategy: "prefer_ipv4"
    },
    inbounds: [
      {type: "mixed", tag: "mixed-in", listen: "127.0.0.1", listen_port: 2080}
    ],
    outbounds: (
      [{type: "selector", tag: "🚀 节点选择",
        outbounds: (if (node_tags | length) > 1
                    then ["♻️ 自动选择"] + node_tags else node_tags end),
        default: (if (node_tags | length) > 1 then "♻️ 自动选择" else node_tags[0] end)}]
      + (if (node_tags | length) > 1 then
           [{type: "urltest", tag: "♻️ 自动选择", outbounds: node_tags,
             url: "https://www.gstatic.com/generate_204",
             interval: "10m", tolerance: 80}]
         else [] end)
      + (if $needXhttp == 1 then [xhttp_out] else [] end)
      + (if $needHy2 == 1 then [hy2_out] else [] end)
      + [{type: "direct", tag: "direct"}, {type: "block", tag: "block"}]
    ),
    route: {
      rules: [
        {action: "sniff"},
        {protocol: "dns", action: "hijack-dns"},
        {rule_set: "geosite-category-ads-all", outbound: "block"},
        {ip_is_private: true, outbound: "direct"},
        {rule_set: ["geosite-cn", "geoip-cn"], outbound: "direct"}
      ],
      rule_set: [
        {type: "remote", tag: "geosite-cn", format: "binary",
         url: "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-cn.srs",
         download_detour: "🚀 节点选择", update_interval: "24h"},
        {type: "remote", tag: "geoip-cn", format: "binary",
         url: "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-cn.srs",
         download_detour: "🚀 节点选择", update_interval: "24h"},
        {type: "remote", tag: "geosite-category-ads-all", format: "binary",
         url: "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ads-all.srs",
         download_detour: "🚀 节点选择", update_interval: "24h"}
      ],
      final: "🚀 节点选择",
      auto_detect_interface: true
    },
    experimental: {cache_file: {enabled: true}}
  }'
}

# 订阅短链服务（python3 标准库，只认三条精确路径，其余返回空 404，不记访问日志）
# ---------- 订阅短链服务（内嵌 Python） ----------
build_sub_server_py() {
  cat <<'PYEOF'
import os, socket, ssl, threading, time
from collections import OrderedDict, deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = int(os.environ["SUB_PORT"])
ROUTES = {
    "/" + os.environ["SUB_PATH"]: (os.environ["SUB_FILE"], "text/plain; charset=utf-8"),
    "/" + os.environ["CLASH_SUB_PATH"]: (os.environ["CLASH_SERVE_FILE"], "text/yaml; charset=utf-8"),
    "/" + os.environ["JSON_SUB_PATH"]: (os.environ["JSON_SERVE_FILE"], "application/json"),
}

MAX_BODY = 5 * 1024 * 1024
RATE_LIMIT = 60
MAX_RATE_CLIENTS = 4096
_sem = threading.Semaphore(32)
SSL_CTX = None  # 证书加载后赋值；握手在工作线程内完成（见 process_request_thread）
_hits = OrderedDict()  # 按最近访问排序，增量清理只扫最旧端
_hits_lock = threading.Lock()

def _prune_hits(now, budget):
    # 增量清理过期 IP 记录：只从最旧端扫 budget 条，不全字典遍历、不久占锁
    scanned = 0
    while _hits and scanned < budget:
        k = next(iter(_hits)); q = _hits[k]; scanned += 1
        if q and q[-1] > now - 60:
            break  # 最旧的都未过期，后面的更不会过期
        del _hits[k]
def _rate_ok(ip):
    now = time.monotonic()
    with _hits_lock:
        _prune_hits(now, 64)
        if ip not in _hits and len(_hits) >= MAX_RATE_CLIENTS:
            _prune_hits(now, 512)
            if len(_hits) >= MAX_RATE_CLIENTS:
                return False  # 记录已满，拒绝新 IP（429），防内存无上限增长
        q = _hits.get(ip)
        if q is None:
            q = _hits[ip] = deque()
        else:
            _hits.move_to_end(ip)
        while q and q[0] <= now - 60:
            q.popleft()
        if len(q) >= RATE_LIMIT:
            return False
        q.append(now)
        return True

class Handler(BaseHTTPRequestHandler):
    timeout = 10  # socket 读取超时，慢连接不长期占名额
    server_version = "nginx"
    sys_version = ""
    def version_string(self):
        return "nginx"
    def _serve(self, head_only=False):
        if not _rate_ok(self.client_address[0]):
            self.send_response(429)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        route = ROUTES.get(self.path.split("?", 1)[0])
        if route is None:
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        try:
            if os.path.getsize(route[0]) > MAX_BODY:
                self.send_response(500)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            with open(route[0], "rb") as f:
                body = f.read(MAX_BODY + 1)
            if len(body) > MAX_BODY:
                self.send_response(500)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
        except OSError:
            self.send_response(500)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", route[1])
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        if not head_only:
            self.wfile.write(body)
    def do_GET(self):
        self._serve()
    def do_HEAD(self):
        self._serve(head_only=True)
    def log_message(self, *args):
        pass

class BoundedServer(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 64
    def process_request(self, request, client_address):
        if not _sem.acquire(blocking=False):
            try:
                request.sendall(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            except OSError:
                pass
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            # 线程创建阶段失败时 process_request_thread 不会运行，须在此释放名额并关 socket，防信号量泄漏
            _sem.release()
            try:
                self.shutdown_request(request)
            except Exception:
                pass
    def process_request_thread(self, request, client_address):
        try:
            if SSL_CTX is not None:
                # TLS 握手在工作线程内做并设超时：wrap 监听 socket 会让 accept()
                # 在主循环里阻塞握手，慢客户端可拖死整个订阅服务且不占信号量
                request.settimeout(10)
                try:
                    request = SSL_CTX.wrap_socket(request, server_side=True)
                except (OSError, ssl.SSLError):
                    try:
                        request.close()
                    except OSError:
                        pass
                    return
            super().process_request_thread(request, client_address)
        finally:
            _sem.release()
class DualStackServer(BoundedServer):
    address_family = socket.AF_INET6
    def server_bind(self):
        self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        super().server_bind()
try:
    server = DualStackServer(("::", PORT), Handler)
except OSError:
    server = BoundedServer(("0.0.0.0", PORT), Handler)
cert = os.environ.get("SUB_CERT", "")
key = os.environ.get("SUB_KEY", "")
if cert and key:
    if not (os.access(cert, os.R_OK) and os.access(key, os.R_OK)):
        raise SystemExit(f"订阅证书不可读（权限不足）: cert={cert} key={key}")
    SSL_CTX = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    SSL_CTX.minimum_version = ssl.TLSVersion.TLSv1_2
    SSL_CTX.load_cert_chain(cert, key)
server.serve_forever()
PYEOF
}

register_warp_masque() { # 成功时写 $TMPDIR_WORK/warp-reg.json 并返回 0
  local base="https://api.cloudflareclient.com/v0a4471"
  local ver="a-6.35-4471" host_name wg_pub reg_id="" reg_token=""
  host_name="$(hostname)"
  # POST 成功但 enroll 未完成的中间状态持久化（600，含 token）：下次直接续 enroll，不重复注册设备。
  # 仅正式安装持久化（WARP_PERSIST_PENDING=1），--self-test-warp 不落盘。
  local _pending="$CONFIG_DIR/warp-reg-pending.json"
  if [[ "${WARP_PERSIST_PENDING:-0}" == 1 && -f "$_pending" ]]; then
    reg_id="$(jq -r '.id // empty' "$_pending" 2>/dev/null || true)"
    reg_token="$(jq -r '.token // empty' "$_pending" 2>/dev/null || true)"
    if [[ -z "$reg_id" || -z "$reg_token" ]]; then
      warn "WARP 注册中间状态文件损坏（缺 id/token）：$_pending，已隔离为 .corrupt 不静默重注册成孤儿；确认后重跑将重新注册"
      mv -f "$_pending" "$_pending.corrupt" 2>/dev/null || true
      return 1
    fi
    log "发现未完成的 WARP 注册，续 enroll（不重复注册）"
  fi
  if [[ -z "$reg_id" || -z "$reg_token" ]]; then
  # 注册先要一个 WireGuard 公钥占位（enroll MASQUE 密钥时会替换它）
  openssl genpkey -algorithm X25519 -out "$TMPDIR_WORK/wg.pem" >/dev/null 2>&1 || return 1
  wg_pub="$(openssl pkey -in "$TMPDIR_WORK/wg.pem" -pubout -outform DER 2>/dev/null \
    | tail -c 32 | base64 -w0)"
  [[ -n "$wg_pub" ]] || return 1
  jq -n --arg key "$wg_pub" --arg name "$host_name" \
    --arg tos "$(date -u +%Y-%m-%dT%H:%M:%S.000Z)" \
    '{key:$key, tos:$tos, type:"PC", model:"xray-node", name:$name}' \
    >"$TMPDIR_WORK/warp-reg-body.json"
  # 注册 POST 不自动重试：超时时服务端可能已建设备记录，盲重试会重复注册；失败后重跑脚本复用已存 warp-reg.json
  curl -fsS --connect-timeout 15 --max-time 60 -X POST "$base/reg" \
    -H "CF-Client-Version: $ver" -H "User-Agent: WARP for Android" \
    -H "Content-Type: application/json" \
    --data @"$TMPDIR_WORK/warp-reg-body.json" \
    -o "$TMPDIR_WORK/warp-reg-resp.json" 2>/dev/null || { warn "WARP 注册请求失败（超时/响应丢失时无法确认服务端是否已建设备，未自动重试防重复；若已建且响应丢失，下次只能重新注册）"; return 1; }
  reg_id="$(jq -r '.id // empty' "$TMPDIR_WORK/warp-reg-resp.json")"
  reg_token="$(jq -r '.token // empty' "$TMPDIR_WORK/warp-reg-resp.json")"
  [[ -n "$reg_id" && -n "$reg_token" ]] || return 1
  if [[ "${WARP_PERSIST_PENDING:-0}" == 1 ]]; then
    # 中间状态持久化失败就停 enroll：继续可能产生无法复用的远端孤儿设备
    mkdir -p "$CONFIG_DIR" || { warn "WARP 注册中间状态目录创建失败，已停止 enroll（远端设备已注册但本地无记录）"; return 1; }
    [[ -L "$_pending" ]] && { warn "WARP 注册中间状态文件是符号链接，拒绝写入 token 到链接目标，已停止 enroll"; return 1; }
    : >>"$_pending" && chmod 600 "$_pending" \
      && jq -n --arg id "$reg_id" --arg token "$reg_token" '{id:$id,token:$token}' >"$_pending" \
      || { warn "WARP 注册中间状态保存失败，已停止 enroll（不继续产生无法恢复的远端状态）"; return 1; }
  fi
  fi
  # enroll ECDSA P-256 密钥
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 \
    -out "$TMPDIR_WORK/masque-key.pem" >/dev/null 2>&1 || return 1
  local pub_der_b64
  pub_der_b64="$(openssl pkey -in "$TMPDIR_WORK/masque-key.pem" -pubout -outform DER 2>/dev/null | base64 -w0)"
  [[ -n "$pub_der_b64" ]] || return 1
  jq -n --arg key "$pub_der_b64" --arg name "$host_name" \
    '{key:$key, key_type:"secp256r1", tunnel_type:"masque", name:$name}' \
    >"$TMPDIR_WORK/warp-enroll-body.json"
  # enroll PATCH 同样不自动重试（不假设幂等），失败重跑复用注册；
  # token 走 600 curl 配置文件不进 argv（ps 可见），按 HTTP 状态区分吊销与瞬时失败
  local _warp_cfg="$TMPDIR_WORK/warp-curl.cfg" _http_code
  ( umask 077; printf 'header = "Authorization: Bearer %s"\n' "$reg_token" >"$_warp_cfg" ); chmod 600 "$_warp_cfg"
  _http_code="$(curl -sS --connect-timeout 15 --max-time 60 -X PATCH "$base/reg/$reg_id" \
    -H "CF-Client-Version: $ver" -H "User-Agent: WARP for Android" \
    -H "Content-Type: application/json" -K "$_warp_cfg" \
    --data @"$TMPDIR_WORK/warp-enroll-body.json" \
    -o "$TMPDIR_WORK/warp-enroll-resp.json" -w '%{http_code}' 2>/dev/null)" || _http_code="000"
  rm -f "$_warp_cfg"
  if [[ "$_http_code" == 401 || "$_http_code" == 403 ]]; then
    warn "WARP enroll 被拒绝（HTTP $_http_code，注册可能已被吊销），中间状态隔离为 .revoked 不再死循环续 enroll；重跑将重新注册"
    [[ "${WARP_PERSIST_PENDING:-0}" == 1 ]] && mv -f "$_pending" "$_pending.revoked" 2>/dev/null || true
    return 1
  fi
  [[ "$_http_code" =~ ^2 ]] || { warn "WARP enroll 请求失败（HTTP $_http_code，未自动重试；中间状态已保存，重跑续 enroll 不重复注册）"; return 1; }
  jq -n \
    --rawfile priv "$TMPDIR_WORK/masque-key.pem" \
    --slurpfile r "$TMPDIR_WORK/warp-enroll-resp.json" '
    ($r[0].config) as $c
    | {privateKey: $priv,
       publicKey: $c.peers[0].public_key,
       address: ([$c.interface.addresses.v4, $c.interface.addresses.v6]
                 | map(select(. != null and . != ""))),
       endpoint: (((env.WARP_ENDPOINT | select(. != null and . != ""))
                    // $c.peers[0].endpoint.v4 // "162.159.198.2")
                  | if test("^[0-9.]+:[0-9]+$") or test("^[A-Za-z0-9.-]+:[0-9]+$") then sub(":[0-9]+$"; "") else . end)}' \
    >"$TMPDIR_WORK/warp-reg.json" || return 1
  jq -e '.publicKey and (.publicKey | length >= 40) and (.address | length > 0)
         and (.privateKey | contains("PRIVATE KEY")) and (.endpoint | length > 0) and (.endpoint | test("^[A-Za-z0-9.:-]+$"))' \
    "$TMPDIR_WORK/warp-reg.json" >/dev/null || { warn "WARP 注册响应字段校验失败（publicKey/address/privateKey/endpoint 不完整）"; return 1; }
  # pending 保留到安装整体成功才删：中途失败回滚会删 warp-reg.json，靠 pending 下次续 enroll 不重复注册
  return 0
}
# hop 链所有权：专属链名 XND_HOP（旧 XRAY_NODE_HOP 兼容清理）；完整结构=精确标记+单条 UDP REDIRECT，无多余规则
hop_chain_owned() { # $1=iptables命令 $2=链名 [$3=预期REDIRECT端口，空=任意端口]
  # 完整结构=精确标记+单条UDP REDIRECT；创建中间状态也可识别清理（标记先建）：
  # 空链（仅专属名 XND_HOP）/只有标记/标记+REDIRECT。仅 REDIRECT 无标记无法证明归属，拒绝。
  local _chain _rules _marker=0 _redir=0
  _chain="$("$1" -w 5 -t nat -S "$2" 2>/dev/null)" || return 2 # 查询失败与非所有区分
  grep -qxF -- "-A $2 -m comment --comment \"x-nd managed\"" <<<"$_chain" && _marker=1
  if [[ -n "${3:-}" ]]; then
    grep -qE "^-A $2 -p udp --dport [0-9]+:[0-9]+ -j REDIRECT --to-ports $3\$" <<<"$_chain" && _redir=1
  else
    grep -qE "^-A $2 -p udp --dport [0-9]+:[0-9]+ -j REDIRECT --to-ports [0-9]+\$" <<<"$_chain" && _redir=1
  fi
  _rules="$(grep -c "^-A $2 " <<<"$_chain" || true)"
  case "$_rules" in
    0) [[ "$2" == XND_HOP ]] ;;            # 创建中间状态：链已建、标记未加（专属名才认）
    1) [[ "$_marker" == 1 ]] ;;            # 中间状态：只有标记，REDIRECT 未加/已清
    2) [[ "$_marker" == 1 && "$_redir" == 1 ]] ;;
    *) return 1 ;;
  esac
}
backup_unit_orig() { # $1=unit文件名；覆盖前持久备份非脚本所有的同名 unit 及原 enabled/active 状态，卸载时恢复
  local _unit="$UNIT_DIR/$1" _orig="$CONFIG_DIR/unit-orig/$1" _svc="${1%.service}"
  [[ -e "$_unit" || -L "$_unit" ]] || return 0
  # 所有权只认脚本标记，不用 Description/ExecStart 宽泛匹配（会把用户 unit 错认成脚本的）
  # masked unit 是指向 /dev/null 的符号链接：-f 为假、grep 读到空，不能漏备份，
  # 更不能 cat > 写穿到 /dev/null（写入前调用方先 rm -f 链接本身）
  [[ ! -L "$_unit" ]] && grep -q '^# x-nd managed' "$_unit" && return 0
  mkdir -p "$CONFIG_DIR/unit-orig" || die "同名 unit $1 备份目录创建失败，已停止（不覆盖用户 unit）"
  if [[ ( -e "$_orig" || -L "$_orig" ) && -f "$_orig.state" ]]; then
    # 已有备份须有效：普通文件非空、状态两字段合法；半成品/陈旧损坏不直接信任
    if [[ ! -L "$_orig" && ! -s "$_orig" ]]; then die "同名 unit $1 已有备份为空文件（半成品），拒绝覆盖用户 unit；请检查 $CONFIG_DIR/unit-orig 后重跑"; fi
    grep -qE '^(enabled|disabled|masked|masked-runtime|enabled-runtime|linked|linked-runtime|static|indirect|generated|transient|not-found) (active|inactive|failed|activating|deactivating)( .*)?$' "$_orig.state" \
      || die "同名 unit $1 已有备份状态记录损坏，拒绝覆盖用户 unit；请检查 $_orig.state 后重跑"
    return 0
  fi
  # 先写状态临时文件再备份 unit，避免 unit 已备份但状态缺失的半成品
  local _frag; _frag="$(systemctl show -p FragmentPath --value "$_svc" 2>/dev/null || true)"
  printf '%s %s%s\n' "$(svc_state is-enabled "$_svc")" "$(svc_state is-active "$_svc")" "${_frag:+ $_frag}" >"$_orig.state.tmp" \
    || die "同名 unit $1 原状态记录失败，已停止（不覆盖用户 unit）"
  if [[ ! -e "$_orig" && ! -L "$_orig" ]]; then
    cp -a "$_unit" "$_orig" || { rm -f "$_orig.state.tmp"; die "同名 unit $1 备份失败，已停止（不覆盖用户 unit）"; }
  else
    warn "同名 unit $1 已有备份但缺原状态记录，按当前状态补记（可能与接管前不完全一致）"
  fi
  mv "$_orig.state.tmp" "$_orig.state" || die "同名 unit $1 原状态记录落盘失败，已停止（不覆盖用户 unit）"
  log "同名 unit $1 非 x-nd 所有，原文件与原 enabled/active 状态已持久备份到 $_orig（卸载时恢复）"
}
restore_enabled_common() { # $1=unit $2=原 enabled 状态；常见状态恢复后返回0/1(命令失败)，特殊状态返回2由调用方处理
  local _rc=0
  case "$2" in
    enabled) systemctl unmask "$1" >/dev/null 2>&1 || _rc=1; systemctl enable "$1" >/dev/null 2>&1 || _rc=1 ;;
    disabled) systemctl unmask "$1" >/dev/null 2>&1 || _rc=1; systemctl disable "$1" >/dev/null 2>&1 || _rc=1 ;;
    masked) systemctl mask "$1" >/dev/null 2>&1 || _rc=1 ;;
    masked-runtime) systemctl mask --runtime "$1" >/dev/null 2>&1 || _rc=1 ;;
    enabled-runtime) systemctl unmask "$1" >/dev/null 2>&1 || _rc=1; systemctl enable --runtime "$1" >/dev/null 2>&1 || _rc=1 ;;
    *) return 2 ;;
  esac
  return "$_rc"
}
restore_unit_orig() { # $1=unit文件名；恢复原 unit 文件与原 enabled/active 状态，成功0失败1
  local _unit="$UNIT_DIR/$1" _orig="$CONFIG_DIR/unit-orig/$1" _svc="${1%.service}" _en="" _ac="" _rc=0 _en_rc=0
  [[ -e "$_orig" || -L "$_orig" ]] || return 1
  if [[ -L "$_orig" ]]; then
    # masked 等符号链接 unit：按链接本身恢复（原子替换），绝不 cp 写穿目标（如 /dev/null）
    local _target; _target="$(readlink "$_orig")" || return 1
    [[ -n "$_target" ]] || return 1
    rm -f "$_unit.tmp-xnd"
    ln -s "$_target" "$_unit.tmp-xnd" && mv -T "$_unit.tmp-xnd" "$_unit" \
      || { rm -f "$_unit.tmp-xnd"; return 1; }
  else
    cp -a "$_orig" "$_unit.tmp-xnd" && cmp -s "$_orig" "$_unit.tmp-xnd" && mv "$_unit.tmp-xnd" "$_unit" \
      || { rm -f "$_unit.tmp-xnd"; return 1; }
  fi
  systemctl daemon-reload >/dev/null 2>&1 || _rc=1
  [[ -f "$_orig.state" ]] || { warn "原 unit $1 缺状态记录，文件已恢复但 enable/active 未恢复"; return 1; }
  local _frag=""; read -r _en _ac _frag <"$_orig.state" || true
  restore_enabled_common "$_svc" "${_en:-}"; _en_rc=$?
  if [[ "$_en_rc" == 1 ]]; then _rc=1
  elif [[ "$_en_rc" == 2 ]]; then case "${_en:-}" in
      "") ;;
      linked|linked-runtime)
        local _link_dir="/etc/systemd/system"; [[ "$_en" == linked-runtime ]] && _link_dir="/run/systemd/system"
        systemctl unmask "$_svc" >/dev/null 2>&1 || _rc=1
        if [[ -n "${_frag:-}" && -f "$_frag" && "$_frag" != "$_link_dir/$_svc.service" ]]; then
          ln -sf "$_frag" "$_link_dir/$_svc.service" 2>/dev/null || _rc=1
          systemctl daemon-reload >/dev/null 2>&1 || _rc=1
        else
          warn "原 unit $1 为 $_en 但 FragmentPath 不可用（${_frag:-空}，旧备份无此字段），链接未恢复"; _rc=1
        fi ;;
      static|indirect|generated|transient) warn "原 unit $1 状态 ${_en} 由 systemd 管理，文件已恢复不恢复 enable 关系" ;;
      *) warn "原 unit $1 状态 ${_en} 无自动恢复策略，文件已恢复请手动确认 enable 关系"; _rc=1 ;;
    esac
  fi
  case "${_ac:-}" in
    active)
      if [[ "${_en:-}" == masked || "${_en:-}" == masked-runtime ]]; then
        # masked+active：先解除 mask 才能 restart，启动后再恢复 mask（运行中可 mask）
        systemctl unmask "$_svc" >/dev/null 2>&1 || _rc=1
        systemctl restart "$_svc" >/dev/null 2>&1 || _rc=1
        if [[ "${_en:-}" == masked ]]; then systemctl mask "$_svc" >/dev/null 2>&1 || _rc=1
        else systemctl mask --runtime "$_svc" >/dev/null 2>&1 || _rc=1; fi
      else
        systemctl restart "$_svc" >/dev/null 2>&1 || _rc=1
      fi ;;
    inactive|failed) systemctl stop "$_svc" >/dev/null 2>&1 || _rc=1 ;;
    *) warn "原 unit $1 active 状态 ${_ac:-未知} 无恢复策略"; _rc=1 ;;
  esac
  return "$_rc"
}
clean_hop_chain() { # $1=iptables命令 $2=链名；不存在/已清理0，清理失败1，外部引用保留整链2，非脚本所有3
  local _all _refs _ext _qerr _own_rc _own="-A PREROUTING -p udp -m comment --comment \"x-nd managed\" -j $2"
  # 全表查询失败 fail-closed：无法确认引用关系时绝不清链（不能把查不到当没有引用）
  _all="$("$1" -w 5 -t nat -S 2>/dev/null)" || { warn "$1 -t nat -S 全表查询失败，无法确认链 $2 引用关系，停止清理"; return 1; }
  if ! grep -qE "^-N $2\$|^-A $2 " <<<"$_all"; then
    if ! _qerr="$("$1" -w 5 -t nat -S "$2" 2>&1 >/dev/null)"; then
      grep -qiE 'no chain|doesn.t exist|no such' <<<"$_qerr" && return 0
      warn "$1 查询链 $2 失败（非不存在），停止清理：$_qerr"; return 1
    fi # 空链存在走下面所有权判定
  fi
  hop_chain_owned "$1" "$2"; _own_rc=$?
  [[ "$_own_rc" == 2 ]] && { warn "$1 查询链 $2 规则失败，停止清理"; return 1; }
  [[ "$_own_rc" == 0 ]] || return 3
  # 查整个 nat 表所有引用（-j 与 -g 都算）；只豁免精确的脚本自有 PREROUTING 跳转，
  # 带相同 comment 的其他链引用仍是外部引用（保留整链，不 -F 破坏他人转发）
  _refs="$(grep -E -- " -[jg] $2( |\$)" <<<"$_all" || true)"
  _ext="$(grep -vxF -- "$_own" <<<"$_refs" || true)"
  if [[ "$2" == XRAY_NODE_HOP ]]; then # 旧链兼容：只豁免一条精确格式的旧无标记跳转
    _ext="$(awk -v line="-A PREROUTING -p udp -j XRAY_NODE_HOP" \
      'done==0 && $0==line {done=1; next} {print}' <<<"$_ext")"
  fi
  if [[ -n "${_ext//[[:space:]]/}" ]]; then
    warn "$1 链 $2 仍被外部规则引用，保留整链不清理：$_ext"
    return 2
  fi
  # 只删精确的脚本自有 PREROUTING 跳转（旧链无标记跳转删一条兼容），失败不吞
  while "$1" -w 5 -t nat -C PREROUTING -p udp -m comment --comment "x-nd managed" -j "$2" >/dev/null 2>&1; do
    "$1" -w 5 -t nat -D PREROUTING -p udp -m comment --comment "x-nd managed" -j "$2" >/dev/null 2>&1 || return 1
  done
  if [[ "$2" == XRAY_NODE_HOP ]] && "$1" -w 5 -t nat -C PREROUTING -p udp -j "$2" >/dev/null 2>&1; then
    "$1" -w 5 -t nat -D PREROUTING -p udp -j "$2" >/dev/null 2>&1 || return 1
  fi
  "$1" -w 5 -t nat -F "$2" >/dev/null 2>&1 || return 1
  "$1" -w 5 -t nat -X "$2" >/dev/null 2>&1 || return 1
  return 0
}
hop_chain_evidence() { # 无 iptables 时判断旧跳跃链是否可能残留：快照记录/旧 hop.sh 为 on/hop 服务仍启用，任一成立即有证据
  local _f
  for _f in "${ROLLBACK_DIR:-/nonexistent}"/hop-before-*; do
    [[ -s "$_f" ]] && return 0
  done
  [[ -f "$INSTALL_DIR/hop.sh" ]] && grep -q '^HOP_MODE=on' "$INSTALL_DIR/hop.sh" && return 0
  systemctl is-enabled --quiet xray-node-hop 2>/dev/null && return 0
  return 1
}
build_hop_sh() { # $1=on/off $2=range $3=hy2_port
  cat <<HOP_HEAD_EOF
#!/usr/bin/env bash
# xray-node Hy2 端口跳跃规则（脚本生成，勿手改；专属链 XND_HOP，旧 XRAY_NODE_HOP 兼容清理）
set -u
HOP_MODE=$1
HOP_HEAD_EOF
  cat <<'HOP_EOF'
_chain_owned() { # $1=链名 [$2=预期端口] 完整结构或创建中间状态（空链仅专属名/只有标记/标记+REDIRECT）
  _c="$("$IPT" -w 5 -t nat -S "$1" 2>/dev/null)" || return 2
  _marker=0; _redir=0
  grep -qxF -- "-A $1 -m comment --comment \"x-nd managed\"" <<<"$_c" && _marker=1
  if [[ -n "${2:-}" ]]; then
    grep -qE "^-A $1 -p udp --dport [0-9]+:[0-9]+ -j REDIRECT --to-ports $2\$" <<<"$_c" && _redir=1
  else
    grep -qE "^-A $1 -p udp --dport [0-9]+:[0-9]+ -j REDIRECT --to-ports [0-9]+\$" <<<"$_c" && _redir=1
  fi
  _rules="$(grep -c "^-A $1 " <<<"$_c" || true)"
  case "$_rules" in
    0) [[ "$1" == XND_HOP ]] ;;
    1) [[ "$_marker" == 1 ]] ;;
    2) [[ "$_marker" == 1 && "$_redir" == 1 ]] ;;
    *) return 1 ;;
  esac
}
_clean_chain() { # $1=链名；不存在/已清理0，清理失败1，外部引用保留整链2，非脚本所有3
  _all="$("$IPT" -w 5 -t nat -S 2>/dev/null)" || { echo "[x] $IPT -t nat -S 全表查询失败，无法确认链 $1 引用关系，停止清理" >&2; return 1; }
  if ! grep -qE "^-N $1\$|^-A $1 " <<<"$_all"; then
    _qerr="$("$IPT" -w 5 -t nat -S "$1" 2>&1 >/dev/null)" || {
      grep -qiE 'no chain|doesn.t exist|no such' <<<"$_qerr" && return 0
      echo "[x] $IPT 查询链 $1 失败（非不存在），停止清理" >&2; return 1; }
  fi
  _chain_owned "$1"; _own_rc=$?
  [[ "$_own_rc" == 2 ]] && { echo "[x] $IPT 查询链 $1 规则失败，停止清理" >&2; return 1; }
  [[ "$_own_rc" == 0 ]] || return 3
  _refs="$(grep -E -- " -[jg] $1( |\$)" <<<"$_all" || true)"
  _ext="$(grep -vxF -- "-A PREROUTING -p udp -m comment --comment \"x-nd managed\" -j $1" <<<"$_refs" || true)"
  if [[ "$1" == XRAY_NODE_HOP ]]; then
    _ext="$(awk -v line="-A PREROUTING -p udp -j XRAY_NODE_HOP" \
      'done==0 && $0==line {done=1; next} {print}' <<<"$_ext")"
  fi
  if [[ -n "${_ext//[[:space:]]/}" ]]; then
    echo "[!] $IPT 链 $1 仍被外部规则引用，保留整链不清理" >&2
    return 2
  fi
  while "$IPT" -w 5 -t nat -C PREROUTING -p udp -m comment --comment "x-nd managed" -j "$1" >/dev/null 2>&1; do
    "$IPT" -w 5 -t nat -D PREROUTING -p udp -m comment --comment "x-nd managed" -j "$1" >/dev/null 2>&1 || return 1
  done
  if [[ "$1" == XRAY_NODE_HOP ]] && "$IPT" -w 5 -t nat -C PREROUTING -p udp -j "$1" >/dev/null 2>&1; then
    "$IPT" -w 5 -t nat -D PREROUTING -p udp -j "$1" >/dev/null 2>&1 || return 1
  fi
  "$IPT" -w 5 -t nat -F "$1" >/dev/null 2>&1 || return 1
  "$IPT" -w 5 -t nat -X "$1" >/dev/null 2>&1 || return 1
  return 0
}
if ! command -v iptables >/dev/null; then
  if [[ "$HOP_MODE" == off ]]; then
    echo "[!] 未找到 iptables，跳过端口跳跃清理（安装流程已按旧链证据把关：有旧链残留证据时不会走到这里）" >&2; exit 0
  fi
  echo "[x] 未找到 iptables，端口跳跃规则无法建立（不静默报成功）" >&2; exit 1
fi
command -v ip6tables >/dev/null || echo "[!] 未找到 ip6tables：IPv6 跳跃规则未生效（仅 IPv4），依赖 IPv6 入站时请安装 ip6tables" >&2
for IPT in iptables ip6tables; do
  command -v "$IPT" >/dev/null || continue
  if [[ "$IPT" == ip6tables ]] && ! "$IPT" -w 5 -t nat -L >/dev/null 2>&1; then
    echo "[!] ip6tables 不支持 nat，IPv6 跳跃规则未生效（仅 IPv4）" >&2; continue
  fi
  # 旧链兼容清理：非所有(3)保留警告不阻塞；外部引用/清理失败在 off 模式必须报错，on 模式警告继续建新链
  _clean_chain XRAY_NODE_HOP; _old_rc=$?
  if [[ "$_old_rc" == 3 ]]; then
    echo "[!] $IPT 旧链 XRAY_NODE_HOP 非 x-nd 所有，保留不删" >&2
  elif [[ "$_old_rc" != 0 ]]; then
    echo "[x] $IPT 旧链 XRAY_NODE_HOP 清理未完成（外部引用或清理失败），旧跳转可能优先于新链，已停止" >&2; exit 1
  fi
HOP_EOF
  if [[ "$1" == on ]]; then
    cat <<HOP_ON_EOF
  if ! _clean_chain XND_HOP; then
    echo "[x] \$IPT 同名链 XND_HOP 非 x-nd 所有或仍被外部规则引用，拒绝清理，请手动处理" >&2
    exit 1
  fi
  "\$IPT" -w 5 -t nat -N XND_HOP || exit 1
  # 标记先建：创建中断留下的空链/只有标记半成品可识别归属并清理；无目标标记规则不截断转发
  "\$IPT" -w 5 -t nat -A XND_HOP -m comment --comment "x-nd managed" || exit 1
  "\$IPT" -w 5 -t nat -A XND_HOP -p udp --dport ${2/-/:} -j REDIRECT --to-ports $3 || exit 1
  "\$IPT" -w 5 -t nat -A PREROUTING -p udp -m comment --comment "x-nd managed" -j XND_HOP || exit 1
  _chain_owned XND_HOP $3 || exit 1
  "\$IPT" -w 5 -t nat -S PREROUTING 2>/dev/null | grep -qF -- '-m comment --comment "x-nd managed" -j XND_HOP' || exit 1
  echo "[+] \$IPT 跳跃规则已生效"
HOP_ON_EOF
  else
    cat <<'HOP_OFF_EOF'
  _clean_chain XND_HOP; _off_rc=$?
  if [[ "$_off_rc" == 3 ]]; then
    echo "[!] $IPT 链 XND_HOP 非 x-nd 所有，保留不删" >&2
  elif [[ "$_off_rc" != 0 ]]; then
    echo "[x] $IPT 链 XND_HOP 清理失败（外部引用或删除失败），跳跃规则可能残留" >&2; exit 1
  fi
HOP_OFF_EOF
  fi
  printf 'done\nexit 0\n'
}
build_hop_unit() { # $1=install_dir
  cat <<EOF
# x-nd managed
[Unit]
Description=Xray Node Hy2 Port Hopping Rules
After=network-pre.target
Before=xray-node.service

[Service]
Type=oneshot
ExecStart=$1/hop.sh
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
EOF
}

backup_bbr_prev() { # 首次写 BBR 配置前保存原拥塞控制/qdisc，卸载时恢复
  [[ -L "$BBR_CONF" || -L "$BBR_PREV" || -L "$BBR_ORIG" ]] && { warn "BBR 配置/备份路径是符号链接，拒绝跟随写入目标文件"; return 1; }
  mkdir -p "$(dirname "$BBR_PREV")"
  # 原有同名 sysctl 文件若非脚本生成，先备份内容（卸载时还原）
  # 所有权只认首行标记，不按内容推断；无标记同名文件视为用户文件先备份
  if [[ -f "$BBR_CONF" && ! -f "$BBR_ORIG" ]] \
     && [[ "$(head -1 "$BBR_CONF")" != "# x-nd managed" ]]; then
    cp -a "$BBR_CONF" "$BBR_ORIG" || return 1
  fi
  if [[ -f "$BBR_ORIG" && ! -s "$BBR_ORIG" ]]; then
    warn "BBR 原配置备份为空文件（半成品），拒绝继续覆盖"; return 1
  fi
  if [[ -f "$BBR_PREV" ]]; then
    grep -qE '^tcp_congestion_control=[A-Za-z0-9_-]+$' "$BBR_PREV" \
      && grep -qE '^default_qdisc=[A-Za-z0-9_-]+$' "$BBR_PREV" && return 0
    return 1
  fi
  # 读取失败记录空值（不猜 cubic/fq_codel）并返回失败，调用方跳过 BBR 写入
  local _cc _qd
  _cc="$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || true)"
  _qd="$(sysctl -n net.core.default_qdisc 2>/dev/null || true)"
  printf 'tcp_congestion_control=%s\ndefault_qdisc=%s\n' "$_cc" "$_qd" | write_file_atomic "$BBR_PREV" 644 # 写失败 write_file_atomic 直接 die（fail-closed）
  [[ -n "$_cc" && -n "$_qd" ]]
}
restore_bbr_prev() { # 删除脚本 BBR 配置并按记录恢复；无标记无备份的用户文件不删；任一恢复失败保留全部备份并返回1
  local _fails=() _file_ok=1
  if [[ -L "$BBR_CONF" || -L "$BBR_PREV" || -L "$BBR_ORIG" ]]; then
    warn "BBR 配置/备份路径是符号链接，拒绝跟随恢复/删除目标文件，请手动处理"
    return 1
  fi
  if [[ -f "$BBR_ORIG" ]]; then
    # 原子恢复：先复制到目标目录临时文件、校验内容一致，再 mv 替换（不先删目标，复制失败原文件还在）
    local _tmp="$(dirname "$BBR_CONF")/.99-xray-node-bbr.conf.xnd-tmp.$$"
    if cp -a "$BBR_ORIG" "$_tmp" && cmp -s "$BBR_ORIG" "$_tmp" && mv -f "$_tmp" "$BBR_CONF"; then
      sysctl -p "$BBR_CONF" >/dev/null 2>&1 || { _fails+=("原 sysctl 配置生效 (sysctl -p)"); _file_ok=0; }
      [[ "$_file_ok" == 1 ]] && log "已还原原有 sysctl 配置文件 99-xray-node-bbr.conf"
    else
      rm -f "$_tmp"
      _fails+=("原 sysctl 配置文件还原（备份保留在 $BBR_ORIG）"); _file_ok=0
    fi
  elif [[ -f "$BBR_CONF" ]] && [[ "$(head -1 "$BBR_CONF")" == "# x-nd managed" ]]; then
    rm -f "$BBR_CONF" || { _fails+=("脚本 BBR 配置删除 $BBR_CONF"); _file_ok=0; }
  elif [[ -f "$BBR_CONF" ]]; then
    log "99-xray-node-bbr.conf 无 x-nd 标记且无备份，视为用户文件保留不删"
  fi
  if [[ -f "$BBR_PREV" ]]; then
    local _cc _qd
    _cc="$(sed -n 's/^tcp_congestion_control=//p' "$BBR_PREV" | head -1)"
    _qd="$(sed -n 's/^default_qdisc=//p' "$BBR_PREV" | head -1)"
    if [[ -n "$_cc" ]]; then sysctl -w "net.ipv4.tcp_congestion_control=$_cc" >/dev/null 2>&1 || _fails+=("拥塞控制恢复 $_cc"); else warn "BBR 原拥塞控制未取得（记录为空），跳过恢复不猜值"; fi
    if [[ -n "$_qd" ]]; then sysctl -w "net.core.default_qdisc=$_qd" >/dev/null 2>&1 || _fails+=("qdisc 恢复 $_qd"); else warn "BBR 原 qdisc 未取得（记录为空），跳过恢复不猜值"; fi
    if (( ${#_fails[@]} == 0 )); then
      # 文件与运行参数全部恢复成功后才删备份
      rm -f "$BBR_PREV" "$BBR_ORIG"
      log "已恢复安装前拥塞控制 ${_cc:-未知} / qdisc ${_qd:-未知}"
    fi
  else
    if (( ${#_fails[@]} == 0 )); then
      rm -f "$BBR_ORIG"
      log "无 BBR 备份记录，仅删除脚本 BBR 配置，未改动当前拥塞控制参数"
    else
      log "无 BBR 运行参数备份记录，文件恢复失败项见清单（备份保留）"
    fi
  fi
  if (( ${#_fails[@]} > 0 )); then
    warn "BBR 恢复有 ${#_fails[@]} 项失败，备份文件已保留可重试："
    printf '  - %s\n' "${_fails[@]}" >&2
    return 1
  fi
  return 0
}
# ---------- 回滚函数（顶层定义，正常安装与自检共用；勿包进任何条件分支） ----------
_rb_safe_path() { # 回滚删除白名单：非空且只允许脚本自有范围
  [[ -n "$1" ]] || return 1
  case "$1" in
    "$CONFIG_DIR"/*|"$CERT_DIR"/*|"$INSTALL_DIR"/*) return 0 ;;
    /etc/systemd/system/xray-node*.service|"$BBR_CONF") return 0 ;;
    /etc/apt/sources.list.d/cloudflared.list|/etc/apt/sources.list.d/cloudflared.list.bak-xnd) return 0 ;;
    /usr/x-nd-*|/usr/local/bin/xnode|/root/.acme.sh|/root/.acme.sh/*) return 0 ;;
    *) return 1 ;;
  esac
}
_rb_remove() { # $1=路径，白名单外跳过并 warn 返回1；rm -rf 仅目录
  if ! _rb_safe_path "$1"; then warn "回滚跳过白名单外路径: ${1:-<空>}"; return 1; fi
  if [[ -d "$1" && ! -L "$1" ]]; then rm -rf -- "$1"; else rm -f -- "$1"; fi
}
_rb_add() { # $1=路径（文件/目录/symlink）；manifest: 存在|权限|序号|类型l/d/f/o/D|路径
  _rb_idx=$((_rb_idx+1))
  if [[ -e "$1" || -L "$1" ]]; then
    cp -a "$1" "$ROLLBACK_DIR/$_rb_idx" || return 1
    local _type=o _mode=""
    if [[ -L "$1" ]]; then _type=l
    elif [[ -d "$1" ]]; then _type=d; _mode="$(stat -c %a "$1" 2>/dev/null || echo 755)"
    elif [[ -f "$1" ]]; then _type=f; _mode="$(stat -c %a "$1" 2>/dev/null || echo 644)"
    else _mode="$(stat -c %a "$1" 2>/dev/null || echo 644)"; fi
    echo "1|$_mode|$_rb_idx|$_type|$1" >>"$ROLLBACK_DIR/manifest" || return 1
  else
    echo "0||$_rb_idx|-|$1" >>"$ROLLBACK_DIR/manifest" || return 1
  fi
}
_rb_add_dir_meta() { # $1=目录；只记属主/属组/权限（类型D，权限字段 mode@uid@gid），不复制整棵目录
  [[ -L "$1" ]] && die "$1 是符号链接，目录元数据无法完整备份恢复，拒绝继续（fail-closed）；请改为真实目录后重跑"
  _rb_idx=$((_rb_idx+1))
  if [[ -d "$1" && ! -L "$1" ]]; then
    _dm="$(stat -c '%a@%u@%g' "$1" 2>/dev/null)" || die "目录元数据快照失败: $1，已停止安装"
    echo "1|$_dm|$_rb_idx|D|$1" >>"$ROLLBACK_DIR/manifest" || die "回滚 manifest 写入失败，已停止安装"
  else
    echo "0||$_rb_idx|D|$1" >>"$ROLLBACK_DIR/manifest" || die "回滚 manifest 写入失败，已停止安装"
  fi
}
on_install_error() { # $1=出错行 $2=退出码；逐项记录恢复失败，不吞错误
  set +e
  local ROLLBACK_FAILS=()
  _rb_fail() { ROLLBACK_FAILS+=("$1"); warn "回滚失败：$1"; }
  _rb_run() { # $1=说明 $2...=命令
    local _desc="$1"; shift
    "$@" >/dev/null 2>&1 || _rb_fail "$_desc"
  }
  _rb_enabled_common() { # $1=unit $2=原 enabled 状态；常见状态在此恢复返回0，特殊状态返回1由调用方处理
    restore_enabled_common "$1" "$2"; local _rc=$?
    [[ "$_rc" == 2 ]] && return 1
    [[ "$_rc" == 1 ]] && _rb_fail "$1 enabled 状态 $2 恢复"
    return 0
  }
  warn "脚本在第 $1 行出错（退出码 ${2:-1}），已停止"
  if [[ ! -f "${ROLLBACK_DIR:-}/manifest" ]]; then
    warn "无回滚快照 manifest，已完成步骤不会自动回滚，临时目录保留供人工检查，修复后直接重跑即可"
    return 1
  fi
  # 快照完整标记：快照中途失败（manifest 只写了一半、服务/防火墙状态未捕获）时
  # 只恢复 manifest 文件，绝不拿缺失的 services/hop/crontab 记录去改系统状态
  local _snap_complete=0
  [[ -f "$ROLLBACK_DIR/snapshot-complete" ]] && _snap_complete=1
  [[ "$_snap_complete" == 1 ]] || warn "回滚快照未完整捕获（无 snapshot-complete 标记），只恢复文件，不动服务/防火墙/crontab/系统参数"
  warn "回滚到安装前状态快照（文件/服务/系统参数/防火墙/外部修改）"
  # 先保存本次 ufw 新建清单（manifest 恢复会覆盖/删除 ufw-rules.txt，之后就读不到了）
  if [[ -f "$CONFIG_DIR/ufw-rules.txt" ]]; then
    cp -f "$CONFIG_DIR/ufw-rules.txt" "$ROLLBACK_DIR/ufw-new-rules" 2>/dev/null || : >"$ROLLBACK_DIR/ufw-new-rules"
  else
    : >"$ROLLBACK_DIR/ufw-new-rules"
  fi
  while IFS='|' read -r _ex _mode _idx _type _orig; do
    if [[ "$_type" == D ]]; then
      # 目录本身（CONFIG_DIR/CERT_DIR）：只恢复属主/属组/权限，不删不复制内容；
      # 原不存在则尝试 rmdir 空目录，非空保留并 warn（不整棵删除）
      if [[ "$_orig" != "$CONFIG_DIR" && "$_orig" != "$CERT_DIR" ]]; then
        _rb_fail "目录元数据条目路径异常未恢复: ${_orig:-<空>}"; continue
      fi
      if [[ "$_ex" == 1 ]]; then
        mkdir -p "$_orig" || { _rb_fail "建目录失败: $_orig"; continue; }
        _dir_own="${_mode#*@}"; chown "${_dir_own%@*}:${_dir_own#*@}" "$_orig" 2>/dev/null || _rb_fail "目录属主属组恢复失败: $_orig (${_mode#*@})"
        chmod "${_mode%%@*}" "$_orig" || _rb_fail "目录权限恢复失败: $_orig (${_mode%%@*})"
      else
        rmdir "$_orig" 2>/dev/null || warn "回滚：目录 $_orig 安装前不存在但现非空，保留不整棵删除"
      fi
      continue
    fi
    if [[ "$_ex" == 1 ]]; then
      if ! _rb_safe_path "$_orig"; then _rb_fail "白名单外路径未恢复: ${_orig:-<空>}"; continue; fi
      [[ -e "$ROLLBACK_DIR/$_idx" || -L "$ROLLBACK_DIR/$_idx" ]] || { _rb_fail "备份缺失: $_orig"; continue; }
      mkdir -p "$(dirname "$_orig")" || { _rb_fail "建目录失败: $(dirname "$_orig")"; continue; }
      _rb_remove "$_orig" || { _rb_fail "删除新文件失败: $_orig"; continue; }
      cp -a "$ROLLBACK_DIR/$_idx" "$_orig" || { _rb_fail "复制恢复失败: $_orig"; continue; }
      # symlink（masked unit -> /dev/null）绝不 chmod：chmod 跟随链接会改目标（如 /dev/null）权限
      if [[ "$_type" == l || -L "$_orig" ]]; then
        [[ -L "$_orig" ]] || _rb_fail "符号链接恢复异常（恢复后非链接）: $_orig"
      else
        chmod "$_mode" "$_orig" || _rb_fail "权限恢复失败: $_orig ($_mode)"
      fi
    else
      _rb_remove "$_orig" || _rb_fail "删除新增文件失败: $_orig"
    fi
  done <"$ROLLBACK_DIR/manifest"
  if [[ "$_snap_complete" != 1 ]]; then
    if (( ${#ROLLBACK_FAILS[@]} > 0 )); then
      warn "文件回滚完成但有 ${#ROLLBACK_FAILS[@]} 项失败，需手动处理："
      printf '  - %s\n' "${ROLLBACK_FAILS[@]}" >&2
      return 1
    fi
    warn "已按不完整快照恢复文件（服务/防火墙未动）；修复问题后重跑脚本"
    return 0
  fi
  # 系统参数：恢复 BBR 运行值（不只配置文件）
  if [[ -f "$ROLLBACK_DIR/sysparams" ]]; then
    _cc="$(sed -n 's/^tcp_congestion_control=//p' "$ROLLBACK_DIR/sysparams" | head -1)"
    _qd="$(sed -n 's/^default_qdisc=//p' "$ROLLBACK_DIR/sysparams" | head -1)"
    if [[ -n "$_cc" ]]; then _rb_run "拥塞控制恢复 $_cc" sysctl -w "net.ipv4.tcp_congestion_control=$_cc"; else warn "回滚：原拥塞控制未取得，跳过恢复不猜值"; fi
    if [[ -n "$_qd" ]]; then _rb_run "qdisc 恢复 $_qd" sysctl -w "net.core.default_qdisc=$_qd"; else warn "回滚：原 qdisc 未取得，跳过恢复不猜值"; fi
  fi
  # 外部修改：root crontab 合并恢复——只摘脚本新增 acme cron 行、补回原表缺失行，
  # 不整表覆盖安装期间外部新增/修改的行
  if [[ -f "$ROLLBACK_DIR/root-crontab.state" ]] && ! command -v crontab >/dev/null; then
    _rb_fail "crontab 工具缺失，root crontab 未做合并恢复"
  fi
  if [[ -f "$ROLLBACK_DIR/root-crontab.state" ]] && command -v crontab >/dev/null; then
    _cron_cur="$(read_root_crontab)" || _cron_cur="__READ_FAILED__"
    if [[ "$_cron_cur" == __READ_FAILED__ ]]; then
      _rb_fail "root crontab 当前表读取失败，未做合并恢复（保留现表不清空）"
    elif [[ -n "$_cron_cur" ]]; then printf '%s\n' "$_cron_cur" >"$ROLLBACK_DIR/root-crontab.current"
    else : >"$ROLLBACK_DIR/root-crontab.current"; fi
    if [[ "$_cron_cur" != __READ_FAILED__ ]] && merge_crontab "$ROLLBACK_DIR/root-crontab" "$ROLLBACK_DIR/root-crontab.current" "$ROLLBACK_DIR/root-crontab.script-added" \
         >"$ROLLBACK_DIR/root-crontab.merged" 2>/dev/null; then
      if [[ -s "$ROLLBACK_DIR/root-crontab.merged" ]]; then
        crontab "$ROLLBACK_DIR/root-crontab.merged" 2>/dev/null || _rb_fail "root crontab 合并恢复"
      else
        crontab -r 2>/dev/null || true
      fi
    elif [[ "$_cron_cur" != __READ_FAILED__ ]]; then
      _rb_fail "root crontab 合并计算（保留现表不清空）"
    fi
  fi
  # 外部修改：CF DNS A 记录恢复原内容；本次新建则删除
  if [[ -f "$ROLLBACK_DIR/cf-dns-before.json" && -f "$TMPDIR_WORK/cf-curl.cfg" ]]; then
    _cf_zone="$(jq -r '.zone_id // empty' "$ROLLBACK_DIR/cf-dns-before.json" 2>/dev/null)"
    _cf_id="$(jq -r '.record.id // empty' "$ROLLBACK_DIR/cf-dns-before.json" 2>/dev/null)"
    _cf_created="$(jq -r '.created_id // empty' "$ROLLBACK_DIR/cf-dns-before.json" 2>/dev/null)"
    [[ -n "$_cf_created" ]] || _cf_created="$(cat "$ROLLBACK_DIR/cf-dns-created-id.txt" 2>/dev/null || true)"
    if [[ -n "$_cf_zone" && -n "$_cf_id" ]]; then
      jq '.record | {type,name,content,ttl,proxied}' "$ROLLBACK_DIR/cf-dns-before.json" >"$ROLLBACK_DIR/cf-dns-restore.json" 2>/dev/null
      curl -sS --connect-timeout 15 --max-time 60 -K "$TMPDIR_WORK/cf-curl.cfg" -X PUT \
        --data @"$ROLLBACK_DIR/cf-dns-restore.json" \
        "https://api.cloudflare.com/client/v4/zones/$_cf_zone/dns_records/$_cf_id" 2>/dev/null \
        | jq -e '.success' >/dev/null 2>&1 || _rb_fail "CF DNS A 记录原内容恢复"
    elif [[ -n "$_cf_zone" && -n "$_cf_created" ]]; then
      curl -sS --connect-timeout 15 --max-time 60 -K "$TMPDIR_WORK/cf-curl.cfg" -X DELETE \
        "https://api.cloudflare.com/client/v4/zones/$_cf_zone/dns_records/$_cf_created" 2>/dev/null \
        | jq -e '.success' >/dev/null 2>&1 || _rb_fail "CF DNS 本次新建 A 记录删除"
    fi
  fi
  # 防火墙：删本次新建 ufw 规则（当前记录中不在安装前清单里的）
  if ! command -v ufw >/dev/null && [[ -s "$ROLLBACK_DIR/ufw-new-rules" ]]; then
    # 与卸载同口径：ufw 未装且 iptables 无 ufw-* 残留链时规则未生效，视为已清理不判回滚失败
    local _rb_ufw_chains="" _rb_ufw_rc=0
    _rb_ufw_chains="$(ufw_residual_chains)" || _rb_ufw_rc=$?
    case "$_rb_ufw_rc" in
      0) warn "回滚：ufw 工具未安装且 iptables 无 ufw 残留链，本次新建 ufw 规则未生效，视为已清理" ;;
      1) _rb_fail "ufw 工具缺失但 iptables 仍有 ufw 残留链（$_rb_ufw_chains），本次新建规则仍生效；手动清理：apt-get install -y ufw 后逐条 ufw --force delete allow <规则>，或 iptables/ip6tables -F/-X 对应 ufw-* 链" ;;
      *) _rb_fail "ufw 工具缺失且 iptables 查询失败，无法确认 ufw 残留链是否存在，本次新建规则可能残留" ;;
    esac
  fi
  if command -v ufw >/dev/null && [[ -f "$ROLLBACK_DIR/ufw-new-rules" ]]; then
    while read -r _rule; do
      [[ -n "$_rule" ]] || continue
      grep -qx "$_rule" "$ROLLBACK_DIR/ufw-before" 2>/dev/null \
        || _rb_run "ufw 删除新建规则 $_rule" ufw --force delete allow "$_rule"
    done <"$ROLLBACK_DIR/ufw-new-rules"
    # 本次对账回收掉的旧规则（在安装前清单、不在本次记录）回滚时恢复放行
    if [[ -f "$ROLLBACK_DIR/ufw-before" ]]; then
      while read -r _rule; do
        [[ -n "$_rule" ]] || continue
        grep -qx "$_rule" "$ROLLBACK_DIR/ufw-new-rules" 2>/dev/null \
          || _rb_run "ufw 恢复旧规则 $_rule" ufw allow "$_rule"
      done <"$ROLLBACK_DIR/ufw-before"
    fi
  fi
  # 防火墙：hop 链恢复旧状态（无旧链删链，有旧链按保存规则重建；外部引用保留整链）
  for _ipt in iptables ip6tables; do
    if ! command -v "$_ipt" >/dev/null; then
      for _hop_chain in XND_HOP XRAY_NODE_HOP; do
        [[ -s "$ROLLBACK_DIR/hop-before-$_ipt-$_hop_chain" ]] \
          && _rb_fail "$_ipt 不存在但快照有旧 hop 链 $_hop_chain，无法恢复/清理 IPv6 跳跃规则"
      done
      continue
    fi
    for _hop_chain in XND_HOP XRAY_NODE_HOP; do
      clean_hop_chain "$_ipt" "$_hop_chain"
      _clean_rc=$?
      if [[ "$_clean_rc" == 2 ]]; then
        _rb_fail "$_ipt 链 $_hop_chain 仍被外部规则引用，保留整链未清理"
      elif [[ "$_clean_rc" == 1 ]]; then
        _rb_fail "$_ipt hop 链 $_hop_chain 清理（查询失败或删除失败，规则可能残留）"
      fi
      # 旧链快照仅在链当前不存在时重建（外国链未被动过则不重复恢复）
      if [[ -s "$ROLLBACK_DIR/hop-before-$_ipt-$_hop_chain" ]] && ! "$_ipt" -w 5 -t nat -S "$_hop_chain" >/dev/null 2>&1; then
        "$_ipt" -w 5 -t nat -N "$_hop_chain" 2>/dev/null || _rb_fail "$_ipt hop 链 $_hop_chain 重建"
        # iptables-restore 解析保存格式，带引号 --comment 不拆错；PREROUTING 跳转已存在则跳过防重复
        { echo "*nat"
          grep -E "^-A $_hop_chain " "$ROLLBACK_DIR/hop-before-$_ipt-$_hop_chain" || true
          while read -r _pre_line; do
            "$_ipt" -w 5 -t nat -S PREROUTING 2>/dev/null | grep -qxF -- "$_pre_line" || echo "$_pre_line"
          done < <(grep -E "^-A PREROUTING .* -j $_hop_chain( |$)" "$ROLLBACK_DIR/hop-before-$_ipt-$_hop_chain" || true)
          echo "COMMIT"; } | "${_ipt}-restore" --noflush 2>/dev/null \
          || _rb_fail "$_ipt hop 链 $_hop_chain 规则恢复"
      fi
    done
  done
  _rb_run "systemctl daemon-reload" systemctl daemon-reload
  # cron 服务原状态（只恢复 enable/active，不碰 unit 文件）
  if [[ -f "$ROLLBACK_DIR/cron-service.state" ]]; then
    read -r _cron_en _cron_ac <"$ROLLBACK_DIR/cron-service.state" || true
    _rb_enabled_common cron "${_cron_en:-}" || case "${_cron_en:-}" in
      static|indirect|generated|transient|not-found|"") ;;
      *) _rb_fail "cron 原状态 ${_cron_en} 无恢复策略" ;;
    esac
    case "${_cron_ac:-}" in
      active) _rb_run "cron start 恢复" systemctl start cron ;;
      inactive|failed) _rb_run "cron stop 恢复" systemctl stop cron ;;
    esac
  fi
  while IFS=$'\t' read -r _svc _enabled _active _fragment; do
    # 只处理脚本自有 unit 名，not-found 清理不碰其他 unit
    case "$_svc" in xray-node|xray-node-sub|xray-node-hop) ;; *) continue ;; esac
    _rb_enabled_common "$_svc" "$_enabled" || case "$_enabled" in
      linked|linked-runtime)
        # linked 在 /etc、linked-runtime 在 /run，分别按原位置重建链接
        _link_dir="/etc/systemd/system"; [[ "$_enabled" == linked-runtime ]] && _link_dir="/run/systemd/system"
        _rb_run "$_svc unmask" systemctl unmask "$_svc"
        if [[ -n "${_fragment:-}" && -f "$_fragment" && "$_fragment" != "$_link_dir/$_svc.service" ]]; then
          ln -sf "$_fragment" "$_link_dir/$_svc.service" 2>/dev/null \
            || _rb_fail "$_svc $_enabled 链接重建 ($_link_dir)"
          _rb_run "systemctl daemon-reload (linked)" systemctl daemon-reload
        else
          _rb_fail "$_svc 原为 $_enabled 但 FragmentPath 不可用（${_fragment:-空}），链接未恢复"
        fi ;;
      not-found)
        if [[ -e "/etc/systemd/system/$_svc.service" || -L "/etc/systemd/system/$_svc.service" \
              || -e "/etc/systemd/system/multi-user.target.wants/$_svc.service" ]]; then
          _rb_run "$_svc disable (not-found 清理)" systemctl disable "$_svc"
        fi
        rm -f "/etc/systemd/system/multi-user.target.wants/$_svc.service" \
              "/run/systemd/system/multi-user.target.wants/$_svc.service" \
              "/etc/systemd/system/$_svc.service" "/run/systemd/system/$_svc.service" \
          || _rb_fail "$_svc not-found 残留链接清理" ;;
      static|indirect|generated|transient)
        # 策略：这些状态由 systemd/其他 unit 管理，脚本不强行恢复 enable 关系
        warn "回滚：服务 $_svc 原状态 $_enabled 由 systemd 管理，不恢复 enable 关系" ;;
      *) _rb_fail "服务 $_svc 原状态 ${_enabled:-未知} 无恢复策略，enable 关系未恢复" ;;
    esac
    case "$_active" in
      active)
        if [[ "$_enabled" == masked || "$_enabled" == masked-runtime ]]; then
          _rb_run "$_svc unmask (masked+active)" systemctl unmask "$_svc"
          _rb_run "$_svc restart 恢复" systemctl restart "$_svc"
          if [[ "$_enabled" == masked ]]; then _rb_run "$_svc mask 恢复" systemctl mask "$_svc"
          else _rb_run "$_svc mask --runtime 恢复" systemctl mask --runtime "$_svc"; fi
        else
          _rb_run "$_svc restart 恢复" systemctl restart "$_svc"
        fi ;;
      inactive) _rb_run "$_svc stop 恢复" systemctl stop "$_svc" ;;
      failed) # failed 本身无法还原（失败原因/计数不可重建），按 stop 处理并清失败标记
        _rb_run "$_svc stop (failed)" systemctl stop "$_svc"
        _rb_run "$_svc reset-failed" systemctl reset-failed "$_svc" ;;
      activating|deactivating) # 过渡状态无法精确还原，按目标态近似并明示
        warn "回滚：服务 $_svc 原为过渡状态 $_active，近似恢复"
        [[ "$_active" == activating ]] && _rb_run "$_svc restart (activating 近似)" systemctl restart "$_svc" \
          || _rb_run "$_svc stop (deactivating 近似)" systemctl stop "$_svc" ;;
    esac
  done <"$ROLLBACK_DIR/services"
  if (( ${#ROLLBACK_FAILS[@]} > 0 )); then
    warn "回滚完成但有 ${#ROLLBACK_FAILS[@]} 项失败，需手动处理："
    printf '  - %s\n' "${ROLLBACK_FAILS[@]}" >&2
    return 1
  fi
  if [[ "${EXISTING:-0}" == 1 ]]; then
    if systemctl is-active --quiet xray-node; then
      warn "已回滚，旧服务恢复运行；修复问题后重跑脚本完成安装"
    else
      warn "已回滚文件但旧服务未能恢复，查 journalctl -u xray-node；修复后重跑脚本"
    fi
  else
    warn "已回滚到安装前状态；修复问题后重跑脚本"
  fi
  return 0
}
ufw_rule_exists() { # $1=端口/协议，ufw 已有该 ALLOW 规则返回 0
  command -v ufw >/dev/null || return 1
  # 只认 ALLOW IN Anywhere（v6 变体同理），ALLOW OUT/限源/LIMIT 不算已放行
  ufw status 2>/dev/null | grep -qE "^${1//\//\\/}([[:space:]]+\(v6\))?[[:space:]]+ALLOW IN[[:space:]]+Anywhere([[:space:]]+\(v6\))?[[:space:]]*$"
}
valid_ip() { # $1=IP，python3 ipaddress 验证，无 python3 时严格正则
  if command -v python3 >/dev/null; then
    python3 -c 'import ipaddress,sys; ipaddress.ip_address(sys.argv[1])' "$1" 2>/dev/null
  elif [[ "$1" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]]; then
    local o; for o in "${BASH_REMATCH[@]:1:4}"; do (( o <= 255 )) || return 1; done
  else
    return 1
  fi
}
valid_public_ip() { # $1=IP，必须是公网可路由地址（is_global）；ALLOW_NON_GLOBAL_IP=1 放行特殊部署
  valid_ip "$1" || return 1
  [[ "${ALLOW_NON_GLOBAL_IP:-0}" == 1 ]] && return 0
  if command -v python3 >/dev/null; then
    python3 -c 'import ipaddress,sys; sys.exit(0 if ipaddress.ip_address(sys.argv[1]).is_global else 1)' "$1" 2>/dev/null
  else
    # 无 python3 时保守拒绝明确的私有/回环/链路本地段
    case "$1" in 10.*|127.*|192.168.*|169.254.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*|0.*|::1|fe80:*|fc*:*|fd*:*|100.6[4-9].*|100.[7-9][0-9].*|100.1[0-1][0-9].*|100.12[0-7].*|192.0.0.*|192.0.2.*|198.51.100.*|203.0.113.*|198.1[89].*|22[4-9].*|23[0-9].*|24[0-9].*|25[0-5].*) return 1 ;; *) return 0 ;; esac
  fi
}
valid_domain() { # $1=域名，逐 label 校验（1-63 字符、不以连字符开头/结尾、总长<=253、TLD 非纯数字）
  local _d="$1" _label
  [[ ${#_d} -le 253 && "$_d" == *.* && "$_d" != .* && "$_d" != *. ]] || return 1
  local -a _labels=()
  IFS=. read -ra _labels <<<"$_d" # read 分词不做 glob 展开，*.example.com 不会匹配本地文件通过
  for _label in "${_labels[@]}"; do
    [[ "$_label" =~ ^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?$ && ${#_label} -le 63 ]] || return 1
  done
  [[ "${_d##*.}" =~ ^[A-Za-z]{2,}$ ]]
}
cert_still_valid() { # $1=证书文件，已生效（notBefore<=now）且剩余有效期 >1 天返回 0
  [[ -f "$1" ]] || return 1
  openssl x509 -in "$1" -noout -checkend 86400 >/dev/null 2>&1 || return 1
  local _start _start_ts
  _start="$(openssl x509 -in "$1" -noout -startdate 2>/dev/null | cut -d= -f2-)" || return 1
  _start_ts="$(date -d "$_start" +%s 2>/dev/null)" || return 1
  [[ "$_start_ts" =~ ^[0-9]+$ ]] && (( _start_ts <= $(date +%s) ))
}
cert_covers_host() { # $1=证书文件 $2=域名或IP；SAN 覆盖（精确或单级通配）返回 0，解析失败/不覆盖返回 1
  local _san _name
  _san="$(openssl x509 -in "$1" -noout -ext subjectAltName 2>/dev/null)" || return 1
  [[ -n "$_san" ]] || return 1
  while IFS= read -r _name; do
    _name="${_name//[[:space:]]/}"; _name="${_name#DNS:}"; _name="${_name#IPAddress:}"
    _name="$(printf '%s' "$_name" | tr 'A-Z' 'a-z')"
    local _host_lc; _host_lc="$(printf '%s' "$2" | tr 'A-Z' 'a-z')"
    [[ "$_name" == "$_host_lc" ]] && return 0
    if [[ "$_name" == \*.* && "$_host_lc" == *."${_name#\*.}" && "${_host_lc%."${_name#\*.}"}" != *.* ]]; then
      return 0
    fi
  done < <(printf '%s' "$_san" | tr ',' '\n' | grep -E 'DNS:|IP Address:' || true)
  return 1
}
cert_key_match() { # $1=证书 $2=私钥；公钥一致返回0（复用/安装后校验，防证书私钥错配上线）
  local _cp _kp
  _cp="$(openssl x509 -in "$1" -noout -pubkey 2>/dev/null)" || return 1
  _kp="$(openssl pkey -in "$2" -pubout 2>/dev/null)" || return 1
  [[ -n "$_cp" && "$_cp" == "$_kp" ]]
}
acme_cert_usable() { # $1=acme home 证书文件 $2=主机名/IP；未到期且 SAN 覆盖才可复用
  cert_still_valid "$1" && cert_covers_host "$1" "$2"
}
verify_installed_cert() { # $1=主机名/IP；安装到 CERT_DIR 后校验有效期/SAN/私钥匹配，不过 die
  cert_still_valid "$CERT_DIR/fullchain.pem" \
    || die "证书安装后校验失败：$CERT_DIR/fullchain.pem 不存在或已过期/临期"
  cert_covers_host "$CERT_DIR/fullchain.pem" "$1" \
    || die "证书安装后校验失败：SAN 不覆盖 $1（旧证书复用错域名？），已停止不带病上线"
  cert_key_match "$CERT_DIR/fullchain.pem" "$CERT_DIR/key.pem" \
    || die "证书安装后校验失败：证书与私钥不匹配，已停止不带病上线"
}
precheck_env() { # 基础预检前移：菜单/询问前就拦不支持环境，不让用户填完才发现
  require_root
  local _os_id
  _os_id="$(sed -n 's/^ID=//p' /etc/os-release 2>/dev/null | tr -d '"' | head -1)"
  case "$_os_id" in
    debian|ubuntu) ;;
    *) die "不支持的系统: ${_os_id:-未知}（仅支持 Debian/Ubuntu）" ;;
  esac
  command -v systemctl >/dev/null || die "未检测到 systemd（systemctl），不支持此环境"
  command -v apt-get >/dev/null || die "本脚本只支持 Debian/Ubuntu（apt）"
  case "$(uname -m)" in
    x86_64) XRAY_ARCH="64" ;;
    aarch64) XRAY_ARCH="arm64-v8a" ;;
    *) die "不支持的架构: $(uname -m)" ;;
  esac
  assert_not_symlink "$INSTALL_DIR" "安装目录 $INSTALL_DIR"
  assert_no_sub_symlinks
}
port_busy() { # $1=tcp|udp $2=端口；占用0 空闲1 探测失败2（失败不报空闲）
  if command -v ss >/dev/null; then
    local _ss_out
    _ss_out="$(ss -"${1:0:1}ln" 2>/dev/null)" || return 2
    awk '{print $4}' <<<"$_ss_out" | grep -qE "[:.]$2\$"
    return $?
  elif command -v python3 >/dev/null; then
    python3 - "$1" "$2" <<'PYEOF' 2>/dev/null
import socket, sys, errno
proto, port = sys.argv[1], int(sys.argv[2])
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM if proto == "tcp" else socket.SOCK_DGRAM)
try:
    s.bind(("0.0.0.0", port))
except OSError as e:
    sys.exit(0 if e.errno == errno.EADDRINUSE else 2)
s.close(); sys.exit(1)
PYEOF
    return $?
  else
    return 2
  fi
}
port_listener_names() { # $1=tcp|udp $2=端口；输出监听进程名（逗号分隔去重），拿不到输出空
  command -v ss >/dev/null || return 0
  local _flag="-tlnp"; [[ "$1" == udp ]] && _flag="-ulnp"
  ss "$_flag" 2>/dev/null | awk -v p=":$2" '$4 ~ (p"$")' \
    | grep -oE '"[^"]+"' | tr -d '"' | sort -u | paste -sd, - || true
}
verify_uninstall_ports() { # 卸载后旧端口仍被监听的提示：同端口只报一次，带进程名区分残留/其他程序
  local _proto _vp _seen=" " _names _upper
  for _proto in tcp udp; do
    local _list="$OLD_TCP_PORTS"; [[ "$_proto" == udp ]] && _list="$OLD_UDP_PORTS"
    _upper="$(printf '%s' "$_proto" | tr 'a-z' 'A-Z')"
    for _vp in $_list; do
      [[ "$_seen" == *" $_proto:$_vp "* ]] && continue
      _seen="$_seen$_proto:$_vp "
      port_busy "$_proto" "$_vp" || continue
      _names="$(port_listener_names "$_proto" "$_vp")"
      case ",$_names," in
        *,xray,*|*,xray-node,*|*,sub-server.py,*)
          warn "卸载验证：$_upper $_vp 仍有程序监听（进程 ${_names}，疑似 x-nd 残留服务，请查 systemctl status xray-node xray-node-sub）" ;;
        ,,)
          warn "卸载验证：$_upper $_vp 仍有程序监听（进程名未取得，可能是其他程序占用，请确认不是残留服务）" ;;
        *)
          log "卸载验证：$_upper $_vp 仍由其他程序监听（进程 ${_names}，非 x-nd 残留，无需处理）" ;;
      esac
    done
  done
  return 0
}
ufw_residual_chains() { # 输出 iptables/ip6tables 中仍存在的 ufw-* 链（空格分隔）；无链输出空；
  # 返回 0=已确认无链 1=有残留链 2=有 iptables 工具但查询失败无法确认
  local _ipt _out _chains="" _unknown=0 _c
  for _ipt in iptables ip6tables; do
    command -v "$_ipt" >/dev/null || continue
    if ! _out="$("$_ipt" -w 5 -S 2>/dev/null)"; then _unknown=1; continue; fi
    for _c in $(grep -oE '^-N ufw-[A-Za-z0-9_-]+' <<<"$_out" | awk '{print $2}' || true); do
      _chains="$_chains $_ipt:$_c"
    done
  done
  printf '%s' "${_chains# }"
  [[ -n "$_chains" ]] && return 1
  [[ "$_unknown" == 1 ]] && return 2
  return 0
}
ufw_config_present() { # /etc/ufw 配置文件是否仍在（ufw 未装时配置不生效，仅作提示）
  [[ -e "$UFW_CONFIG_DIR/user.rules" || -e "$UFW_CONFIG_DIR/user6.rules" ]]
}
dedup_words() { local _seen=" " _out="" _w; for _w in $1; do [[ "$_seen" == *" $_w "* ]] || { _seen="$_seen$_w "; _out="$_out $_w"; }; done; printf '%s' "$_out"; }
# 旧安装自己的端口多源收集（重装占用不算冲突）：config.json inbounds、订阅 env/unit、
# ufw 记录、汇总/Clash/JSON 文件、ss 中 xray 进程监听。任一源缺失/损坏不影响其他源。
collect_old_ports() {
  OLD_TCP_PORTS=""; OLD_UDP_PORTS=""
  [[ "${EXISTING:-0}" == 1 ]] || return 0
  local _proto _port _old_sub
  if command -v python3 >/dev/null && [[ -f "$CONFIG_DIR/config.json" ]]; then
    while read -r _proto _port; do
      [[ "$_port" =~ ^[0-9]+$ ]] || continue
      [[ "$_proto" == udp ]] && OLD_UDP_PORTS="$OLD_UDP_PORTS $_port" || OLD_TCP_PORTS="$OLD_TCP_PORTS $_port"
    done < <(python3 - "$CONFIG_DIR/config.json" <<'PYEOF' 2>/dev/null || true
import json, sys
try:
    cfg = json.load(open(sys.argv[1]))
    for ib in cfg.get("inbounds", []):
        print("udp" if ib.get("protocol") == "hysteria" else "tcp", ib["port"])
except Exception:
    pass
PYEOF
)
  elif [[ -f "$CONFIG_DIR/config.json" ]]; then
    for _port in $(grep -oE '"port":[[:space:]]*[0-9]+' "$CONFIG_DIR/config.json" | grep -oE '[0-9]+' || true); do
      OLD_TCP_PORTS="$OLD_TCP_PORTS $_port"; OLD_UDP_PORTS="$OLD_UDP_PORTS $_port"
    done
  fi
  _old_sub="$(sed -n 's/^SUB_PORT=//p' "$CONFIG_DIR/sub.env" 2>/dev/null | head -1)"
  [[ -z "$_old_sub" ]] && _old_sub="$(grep -oE 'SUB_PORT=[0-9]+' /etc/systemd/system/xray-node-sub.service 2>/dev/null | head -1 | cut -d= -f2)"
  [[ "$_old_sub" =~ ^[0-9]+$ ]] && OLD_TCP_PORTS="$OLD_TCP_PORTS $_old_sub"
  if [[ -f "$CONFIG_DIR/ufw-rules.txt" ]]; then
    while IFS=/ read -r _port _proto; do
      [[ "$_port" =~ ^[0-9]+$ ]] || continue
      [[ "$_proto" == udp ]] && OLD_UDP_PORTS="$OLD_UDP_PORTS $_port" || OLD_TCP_PORTS="$OLD_TCP_PORTS $_port"
    done <"$CONFIG_DIR/ufw-rules.txt"
  fi
  if [[ -f "$SUMMARY" ]]; then
    for _port in $(grep -oE 'TCP [0-9]+' "$SUMMARY" 2>/dev/null | grep -oE '[0-9]+' || true); do
      OLD_TCP_PORTS="$OLD_TCP_PORTS $_port"
    done
    for _port in $(grep -oE 'UDP [0-9]+' "$SUMMARY" 2>/dev/null | grep -oE '[0-9]+' || true); do
      OLD_UDP_PORTS="$OLD_UDP_PORTS $_port"
    done
    for _port in $(grep -oE '短链: https?://[^:/]+:[0-9]+' "$SUMMARY" 2>/dev/null | grep -oE '[0-9]+$' || true); do
      OLD_TCP_PORTS="$OLD_TCP_PORTS $_port"
    done
  fi
  if [[ -f "$CLASH_FILE" ]]; then
    for _port in $(sed -n '1,/^rules:/p' "$CLASH_FILE" 2>/dev/null | grep -oE '^[[:space:]]*port: [0-9]+' | grep -oE '[0-9]+' || true); do
      OLD_TCP_PORTS="$OLD_TCP_PORTS $_port"; OLD_UDP_PORTS="$OLD_UDP_PORTS $_port"
    done
  fi
  if [[ -f "$JSON_FILE" ]]; then
    for _port in $(grep -oE '"server_port":[[:space:]]*[0-9]+' "$JSON_FILE" 2>/dev/null | grep -oE '[0-9]+$' || true); do
      OLD_TCP_PORTS="$OLD_TCP_PORTS $_port"; OLD_UDP_PORTS="$OLD_UDP_PORTS $_port"
    done
  fi
  if command -v ss >/dev/null; then
    for _port in $(ss -tlnp 2>/dev/null | grep -E '"xray"' | awk '{print $4}' | grep -oE '[0-9]+$' || true); do
      OLD_TCP_PORTS="$OLD_TCP_PORTS $_port"
    done
    for _port in $(ss -ulnp 2>/dev/null | grep -E '"xray"' | awk '{print $4}' | grep -oE '[0-9]+$' || true); do
      OLD_UDP_PORTS="$OLD_UDP_PORTS $_port"
    done
  fi
  # 多源收集必然重复（同一端口出现在 config/ufw/汇总/Clash 多处），去重保序，
  # 否则卸载验证同一端口重复警告、端口冲突判断也重复处理
  OLD_TCP_PORTS="$(dedup_words "$OLD_TCP_PORTS")"
  OLD_UDP_PORTS="$(dedup_words "$OLD_UDP_PORTS")"
  return 0
}
check_port_free() { # $1=tcp|udp $2=端口 $3=名称
  local _pb_rc=0; port_busy "$1" "$2" || _pb_rc=$?
  [[ "$_pb_rc" == 1 ]] && return 0
  [[ "$_pb_rc" == 2 ]] && die "$3 $1/$2 端口占用探测失败（无 ss/python3 或查询出错），无法确认空闲，已停止"
  local _old=" $OLD_TCP_PORTS "; [[ "$1" == udp ]] && _old=" $OLD_UDP_PORTS "
  if [[ "$EXISTING" == 1 && "$_old" == *" $2 "* ]]; then
    log "$3 $1/$2 为旧安装端口，重装复用"
    return 0
  fi
  die "$3 ${1^^} $2 已被其他程序占用，换个端口或先停掉占用程序"
}
ensure_ufw_80() {
  if ufw_rule_exists "80/tcp"; then
    # 已有规则：若已在脚本记录里是脚本的（续期 pre-hook/上次安装），保持记录；
    # 不在记录里是用户原有的，不记录、卸载不删。两种情况续期 80 都可达。
    if grep -qx '80/tcp' "$CONFIG_DIR/ufw-rules.txt" 2>/dev/null; then
      ACME_STANDALONE=1
      log "ufw 已有脚本记录的 80/tcp 放行规则（证书续期保留）"
    else
      log "ufw 已有 80/tcp 放行规则（用户原有，不记录、卸载不删）"
    fi
    return 0
  fi
  ACME_STANDALONE=1
  if command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q "Status: active"; then
    if ufw allow 80/tcp >/dev/null 2>&1; then
      # 立即登记到脚本规则记录：证书阶段失败回滚/卸载都能删掉这条新建规则，
      # 不等到安装后段 ufw 汇总（那之前失败会残留未记录的 80 放行）
      mkdir -p "$CONFIG_DIR"
      { [[ -f "$CONFIG_DIR/ufw-rules.txt" ]] && cat "$CONFIG_DIR/ufw-rules.txt"; echo "80/tcp"; } \
        | sort -u | write_file_atomic "$CONFIG_DIR/ufw-rules.txt" 644 \
        || die "ufw 80/tcp 规则记录写入失败，已停止"
      log "ufw 已放行并登记 TCP 80（证书验证与续期，保留）"
    else
      warn "ufw 放行 TCP 80 失败，证书 80 验证可能不通（不假报已放行）"
    fi
  fi
}
# ufw 规则对账：期望集=candidates 中的脚本规则（用户原有同名规则不记录）；
# 旧记录里不在期望集的（改端口/改模式/关订阅残留）立即回收删除，不等卸载；
# 删除失败保留记录供卸载重试并 warn。ufw 未启用时只写 pending 参考清单+保留记录。
reconcile_ufw_rules() { # $1...=候选规则 port/proto
  mkdir -p "$CONFIG_DIR"
  local _old_rules="" _desired="" _rule _ufw_active=0
  [[ -f "$CONFIG_DIR/ufw-rules.txt" ]] && _old_rules="$(cat "$CONFIG_DIR/ufw-rules.txt")"
  command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q "Status: active" && _ufw_active=1
  local _stored_rules="" _retained_failed=""
  [[ "$_ufw_active" == 0 ]] && command -v ufw >/dev/null && _stored_rules="$(ufw show added 2>/dev/null | sed -n 's/^ufw allow //p' || true)"
  for _rule in "$@"; do
    if [[ "$_ufw_active" == 1 ]] && ufw_rule_exists "$_rule" && ! grep -qx "$_rule" <<<"$_old_rules"; then
      log "ufw 已有 $_rule 放行规则（用户原有，不记录、卸载不删）"
      continue
    fi
    if [[ "$_ufw_active" == 0 ]] && grep -qx "$_rule" <<<"$_stored_rules" && ! grep -qx "$_rule" <<<"$_old_rules"; then
      log "ufw 存储规则已有 $_rule（用户原有，inactive 未生效；不记录、卸载不删）"
      continue
    fi
    _desired="${_desired:+$_desired
}$_rule"
  done
  _desired="$(printf '%s\n' "$_desired" | sort -u | grep -v '^$' || true)"
  # 回收旧端口规则
  if command -v ufw >/dev/null && [[ -n "$_old_rules" ]]; then
    while read -r _rule; do
      [[ -n "$_rule" ]] || continue
      grep -qx "$_rule" <<<"$_desired" && continue
      if ! ufw_rule_exists "$_rule" && ! ufw show added 2>/dev/null | grep -qx "ufw allow $_rule"; then
        log "ufw 旧规则 $_rule 已不存在，记录回收"
      elif ufw --force delete allow "$_rule" >/dev/null 2>&1; then
        log "ufw 已回收旧规则 $_rule（端口/模式已变更）"
      else
        warn "ufw 旧规则 $_rule 回收删除失败，保留记录供卸载时重试"
        _desired="${_desired:+$_desired
}$_rule"
        _retained_failed="${_retained_failed:+$_retained_failed
}$_rule"
      fi
    done <<<"$_old_rules"
    _desired="$(printf '%s\n' "$_desired" | sort -u | grep -v '^$' || true)"
  fi
  if [[ "$_ufw_active" == 1 ]]; then
    printf '%s\n' "$_desired" | grep -v '^$' | write_file_atomic "$CONFIG_DIR/ufw-rules.txt" 644 \
      || die "ufw 规则记录写入失败，已停止（无记录卸载会误删/漏删）"
    local _allow_fails=()
    while read -r _rule; do
      [[ -n "$_rule" ]] || continue
      grep -qx "$_rule" <<<"$_retained_failed" && continue # 删除失败保留记录，不重新 allow 复活
      ufw allow "$_rule" >/dev/null 2>&1 || _allow_fails+=("$_rule")
    done <<<"$_desired"
    rm -f "$CONFIG_DIR/ufw-ports-pending.txt"
    if (( ${#_allow_fails[@]} > 0 )); then
      die "ufw 放行失败：${_allow_fails[*]}（节点端口可能不通，已停止不假报成功）"
    fi
    log "ufw 已放行节点端口"
  else
    printf '%s\n' "$_desired" | grep -v '^$' | write_file_atomic "$CONFIG_DIR/ufw-ports-pending.txt" 644 \
      || die "ufw pending 清单写入失败，已停止"
    printf '%s\n' "$_desired" | grep -v '^$' | write_file_atomic "$CONFIG_DIR/ufw-rules.txt" 644 \
      || die "ufw 规则记录写入失败，已停止（无记录卸载会误删/漏删）"
    log "ufw 未启用，待放行端口已记录到 $CONFIG_DIR/ufw-ports-pending.txt（参考清单，启用 ufw 后手动放行；卸载按记录删规则）"
  fi
}
if [[ "$SELF_TEST_WARP" == 1 ]]; then
  command -v jq >/dev/null || die "--self-test-warp 需要 jq"
TMPDIR_WORK="$(mktemp -d)"
  trap 'rm -rf "$TMPDIR_WORK"' EXIT
  if register_warp_masque; then
    build_warp_outbound "$TMPDIR_WORK/warp-reg.json" | jq -e '.tag == "warp-masque" and .settings.address' >/dev/null \
      || die "WARP 注册成功但出站生成失败"
    log "WARP MASQUE 真实注册测试通过（端点 $(jq -r '.endpoint // "默认"' "$TMPDIR_WORK/warp-reg.json")，测试设备未保存）"
    exit 0
  fi
  die "WARP MASQUE 真实注册测试失败"
fi
if [[ "$SELF_TEST_LIFECYCLE" == 1 ]]; then
  echo "== 真机生命周期测试清单（需在 VPS 上手动执行，本命令只做只读检查）=="
  echo "1. 首次安装后重启 VPS：systemctl status xray-node xray-node-sub xray-node-hop，三服务 enabled/active 符合模式，客户端连通"
  echo "2. 保留旧配置重复安装：重跑脚本，确认新凭据生效、旧订阅失效、出口不变"
  echo "3. 安装中人为制造失败（如断网/填错 token）：确认文件、BBR 运行参数、UFW/hop 防火墙、服务 enabled/active 恢复到安装前"
  echo "4. 证书续期失败（临时挡 80 或改 DNS）：确认旧证书文件未被破坏、服务仍用旧证书运行"
  echo "5. 卸载后检查：iptables/ip6tables 无 x-nd 跳跃链、ufw 只删脚本新建规则、sysctl 恢复安装前 congestion/qdisc、用户原有同名链/规则保留"
  echo "6. 卸载后重新安装：端口、xnd-sub 用户、证书与订阅文件权限（640 组读）正确，短链可拉"
  echo "== 本机只读检查 =="
  for _u in xray-node xray-node-sub xray-node-hop; do
    if [[ -f "/etc/systemd/system/$_u.service" ]]; then
      echo "$_u unit 存在，enabled=$(svc_state is-enabled "$_u") active=$(svc_state is-active "$_u")"
    else
      echo "$_u unit 不存在（未安装，跳过）"
    fi
  done
  [[ -f /usr/x-nd-summary.txt ]] && echo "汇总文件存在" || echo "汇总文件不存在（未安装，跳过）"
  command -v iptables >/dev/null && { hop_chain_owned iptables XND_HOP || hop_chain_owned iptables XRAY_NODE_HOP; } \
    && echo "hop 链存在且结构属 x-nd（XND_HOP/旧链）" || echo "hop 链不存在或结构不符（未开跳跃/未安装，跳过）"
  log "生命周期清单输出完成（真机项需手动执行）"
  exit 0
fi
if [[ "$SELF_TEST_SCENARIOS" == 1 ]]; then
  command -v python3 >/dev/null || die "--self-test-scenarios 需要 python3"
  _sc_fail=0 _sc_pid="" _sc_tmp="" _sc_pass_n=0 _sc_fail_n=0 _sc_timeout_n=0 _sc_notrun_n=0 _sc_start=$SECONDS
  # 总预算按最坏耗时重算：8 个 dry-run ×（单场景上限 12s + timeout -k 2 宽限）
  # + 订阅实测 60s（启动/就绪等待 + 200/404 + 限速循环 30s）；SCEN_TOTAL_TIMEOUT 可覆盖
  _sc_per=12 _sc_kill_grace=2 _sc_dry_n=8 _sc_sub_budget=60
  _sc_budget="${SCEN_TOTAL_TIMEOUT:-$((_sc_dry_n * (_sc_per + _sc_kill_grace) + _sc_sub_budget))}"
  _sc_total_deadline=$((SECONDS + _sc_budget))
  _sc_cleanup() { # 统一清理：无论正常/失败/中断都杀后台订阅进程并删临时目录
    [[ -n "${_sc_pid:-}" ]] && { kill "$_sc_pid" 2>/dev/null || true; wait "$_sc_pid" 2>/dev/null || true; _sc_pid=""; }
    [[ -n "${_sc_tmp:-}" && -d "$_sc_tmp" ]] && rm -rf "$_sc_tmp"
    _sc_tmp=""
  }
  trap _sc_cleanup EXIT
  trap '_sc_cleanup; exit 130' INT
  trap '_sc_cleanup; exit 143' TERM
  _sc_run() { # $1=说明 $2=期望子串 $3...=env；独立运行，记录耗时/退出码，失败打印输出
    local _desc="$1" _expect="$2"; shift 2
    local _out _sc_rc=0 _remain=$(( _sc_total_deadline - SECONDS )) _t0=$SECONDS _dur _why=""
    if (( _remain <= 0 )); then
      warn "场景未执行：$_desc（总预算 ${_sc_budget}s 已耗尽）耗时 0s 退出码 -"
      _sc_fail=1; _sc_notrun_n=$((_sc_notrun_n+1)); return
    fi
    local _capped=0
    if (( _remain > _sc_per )); then _remain=$_sc_per; else _capped=1; fi
    # timeout -k：TERM 后 2s 仍不退则 KILL，确保超时子进程确实退出不残留阻塞后续场景
    _out="$(timeout -k "$_sc_kill_grace" "${_remain}s" env "$@" ASSUME_YES=1 bash "$0" --dry-run </dev/null 2>&1)" || _sc_rc=$?
    _dur=$((SECONDS - _t0))
    _out="$(sed 's/\x1b\[[0-9;]*m//g' <<<"$_out")"
    if [[ "$_sc_rc" == 124 || "$_sc_rc" == 137 ]]; then
      _sc_timeout_n=$((_sc_timeout_n+1))
      if [[ "$_capped" == 1 ]]; then _why="dry-run 总预算超时（剩余 ${_remain}s，子进程已终止）"
      else _why="dry-run 单场景超时 ${_remain}s（子进程已终止）"; fi
    elif [[ "$_sc_rc" != 0 ]]; then _why="dry-run 退出码 $_sc_rc"
    elif grep -qF '[x]' <<<"$_out"; then _why="dry-run 有错误输出"
    elif ! grep -qF "$_expect" <<<"$_out"; then _why="计划缺「$_expect」"; fi
    if [[ -z "$_why" ]]; then
      log "场景通过：$_desc（耗时 ${_dur}s 退出码 0）"; _sc_pass_n=$((_sc_pass_n+1))
    else
      warn "场景失败：$_desc（$_why）耗时 ${_dur}s 退出码 $_sc_rc"
      printf '%s\n' "$_out" | head -20 | sed 's/^/    | /' >&2
      _sc_fail=1; _sc_fail_n=$((_sc_fail_n+1))
    fi
  }
  _sc_run "双节点+域名+短链+warp" "warp-masque" DOMAIN=node.example.com NODE_MODE=both SUB_MODE=on WARP_MODE=warp-masque
  _sc_run "双节点+IP+短链+direct" "VPS 直连" ALLOW_NON_GLOBAL_IP=1 PUBLIC_IP=203.0.113.10 NODE_MODE=both SUB_MODE=on WARP_MODE=direct
  _sc_run "单XHTTP+域名+关短链" "不开启短链" DOMAIN=node.example.com NODE_MODE=xhttp SUB_MODE=off WARP_MODE=direct
  _sc_run "单Hy2+域名+短链" "Hysteria2" DOMAIN=node.example.com NODE_MODE=hy2 SUB_MODE=on WARP_MODE=warp-masque
  _sc_run "单XHTTP+IP+短链" "LE IP 证书" ALLOW_NON_GLOBAL_IP=1 PUBLIC_IP=203.0.113.10 NODE_MODE=xhttp SUB_MODE=on WARP_MODE=direct
  _sc_run "端口变更计划" "TCP 8443" DOMAIN=node.example.com NODE_MODE=xhttp XHTTP_PORT=8443 SUB_MODE=off WARP_MODE=direct
  _sc_run "订阅端口变更计划" "短链服务 TCP 18080" DOMAIN=node.example.com NODE_MODE=both SUB_MODE=on SUB_PORT=18080 WARP_MODE=direct
  _sc_run "双节点+域名+关短链+warp" "不开启短链" DOMAIN=node.example.com NODE_MODE=both SUB_MODE=off WARP_MODE=warp-masque
  # 订阅服务本地实测：随机端口起服务，200/404/429（纳入统一总 deadline）
  _sc_sub_ran=0 _sc_port=""
  if (( SECONDS >= _sc_total_deadline )); then
    warn "场景未执行：订阅 200/404/429（总预算 ${_sc_budget}s 已耗尽）"
    _sc_fail=1; _sc_notrun_n=$((_sc_notrun_n+1))
  else
  _sc_sub_ran=1
  _sc_tmp="$(mktemp -d)"
  echo "hello-sub" >"$_sc_tmp/sub.txt"; echo "clash: {}" >"$_sc_tmp/clash.yaml"; echo '{"outbounds":[]}' >"$_sc_tmp/sing-box.json"
  build_sub_server_py >"$_sc_tmp/sub-server.py"
  _sc_port="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
  SUB_PORT="$_sc_port" SUB_PATH=sctestpath CLASH_SUB_PATH=sctestpath-clash JSON_SUB_PATH=sctestpath-json \
    SUB_FILE="$_sc_tmp/sub.txt" CLASH_SERVE_FILE="$_sc_tmp/clash.yaml" JSON_SERVE_FILE="$_sc_tmp/sing-box.json" SUB_CERT="" SUB_KEY="" \
    python3 "$_sc_tmp/sub-server.py" & _sc_pid=$!
  sleep 1
  kill -0 "$_sc_pid" 2>/dev/null || { warn "场景失败：订阅测试进程启动后已退出"; _sc_fail=1; }
  _code() { local _c; _c="$(curl -s --connect-timeout 2 --max-time 5 -o /dev/null -w '%{http_code}' "http://127.0.0.1:$_sc_port$1" 2>/dev/null || true)"; echo "${_c:-000}"; }
  # 等订阅服务真正监听（慢环境 sleep 1 不够会误报 200/404 失败）
  for _i in $(seq 1 50); do
    (( SECONDS >= _sc_total_deadline )) && { warn "场景超时：订阅就绪等待超过总预算 ${_sc_budget}s"; _sc_fail=1; _sc_timeout_n=$((_sc_timeout_n+1)); break; }
    [[ "$(_code /sctestpath)" != 000 ]] && break; sleep 0.2
  done
  [[ "$(_code /sctestpath)" == 200 ]] && log "场景通过：订阅 Sub 200" || { warn "场景失败：订阅 Sub 200"; _sc_fail=1; }
  [[ "$(_code /sctestpath-clash)" == 200 ]] && log "场景通过：订阅 Clash 200" || { warn "场景失败：订阅 Clash 200"; _sc_fail=1; }
  [[ "$(_code /sctestpath-json)" == 200 ]] && log "场景通过：订阅 JSON 200" || { warn "场景失败：订阅 JSON 200"; _sc_fail=1; }
  _sc_ctype="$(curl -s --connect-timeout 2 --max-time 5 -o /dev/null -w '%{content_type}' "http://127.0.0.1:$_sc_port/sctestpath-json" 2>/dev/null || true)"
  [[ "$_sc_ctype" == application/json* ]] && log "场景通过：订阅 JSON Content-Type application/json" \
    || { warn "场景失败：订阅 JSON Content-Type 为 ${_sc_ctype:-空}（应 application/json）"; _sc_fail=1; }
  [[ "$(_code /nope)" == 404 ]] && log "场景通过：订阅 404" || { warn "场景失败：订阅 404"; _sc_fail=1; }
  _last=""; _sc_deadline=$((SECONDS+30))
  (( _sc_deadline > _sc_total_deadline )) && _sc_deadline=$_sc_total_deadline
  for _i in $(seq 1 65); do
    if (( SECONDS > _sc_deadline )); then warn "场景超时：订阅限速循环超过 deadline（30s 与总预算取小）"; _sc_fail=1; _sc_timeout_n=$((_sc_timeout_n+1)); break; fi
    _last="$(_code /sctestpath)"
  done
  [[ "$_last" == 429 ]] && log "场景通过：订阅限速 429" || { warn "场景失败：订阅限速（末次 $_last）"; _sc_fail=1; }
  fi
  _sc_saved_pid="$_sc_pid" _sc_saved_tmp="$_sc_tmp"
  _sc_cleanup
  # 清理检查：进程、端口、临时目录全部清理才算干净（防残留占端口/假阳性）
  if [[ -n "${_sc_saved_pid:-}" ]] && kill -0 "$_sc_saved_pid" 2>/dev/null; then
    warn "场景失败：订阅测试进程 $_sc_saved_pid 清理后仍存活（残留）"; _sc_fail=1
    kill -9 "$_sc_saved_pid" 2>/dev/null || true
  fi
  if [[ "$_sc_sub_ran" == 1 && -n "$_sc_port" ]] && python3 -c 'import socket,sys; s=socket.socket(); s.settimeout(1); sys.exit(0 if s.connect_ex(("127.0.0.1",int(sys.argv[1])))==0 else 1)' "$_sc_port" 2>/dev/null; then
    warn "场景失败：订阅测试端口 $_sc_port 清理后仍可连接（残留监听）"; _sc_fail=1
  fi
  if [[ -n "${_sc_saved_tmp:-}" && -e "$_sc_saved_tmp" ]]; then
    warn "场景失败：订阅测试临时目录 $_sc_saved_tmp 清理后仍存在"; _sc_fail=1; rm -rf "$_sc_saved_tmp"
  fi
  (( SECONDS <= _sc_total_deadline )) || { warn "场景超时：总耗时超过总预算 ${_sc_budget}s"; _sc_fail=1; _sc_timeout_n=$((_sc_timeout_n+1)); }
  echo "需真机验证：首次/重复安装、卸载后重装、证书续期失败回退、降权用户读证书（dry-run 与本地实测不改系统）"
  log "场景汇总：dry-run 通过 $_sc_pass_n 失败 $_sc_fail_n 超时 $_sc_timeout_n 未执行 $_sc_notrun_n，总耗时 $((SECONDS - _sc_start))s（总预算 ${_sc_budget}s）"
  [[ "$_sc_fail" == 0 ]] || die "场景测试未全部通过（通过 $_sc_pass_n 失败 $_sc_fail_n 超时 $_sc_timeout_n 未执行 $_sc_notrun_n）"
  log "场景测试全部通过"
  exit 0
fi
if [[ "$SELF_TEST" == 1 ]]; then
  command -v jq >/dev/null || die "self-test 需要 jq"
  CLIENT_UUID="00000000-0000-4000-8000-000000000000"
  NODE_HOST="node.example.com" XHTTP_PORT=443 HY2_PORT=8443 NEED_XHTTP=1 NEED_HY2=1
  REALITY_DEST="aws.amazon.com:443" REALITY_SNI="aws.amazon.com"
  REALITY_PRIVATE_KEY="priv" REALITY_PUBLIC_KEY="pub" REALITY_SHORT_ID="abcd1234"
  SPIDER_X="spidertest" VLESS_DECRYPTION="none" VLESS_ENCRYPTION="none"
  XHTTP_SPLIT="on" XHTTP_DOWNLOAD_HOST="2001:db8::1"
  XHTTP_PATH="testpath" HY2_AUTH="testauth" HY2_OBFS_PASSWORD="testobfs"
  ROUTING_MODE="full" EXIT_TAG="direct"
  build_xray_config "" | jq -e '
    (.inbounds | length) == 2
    and .inbounds[0].streamSettings.network == "xhttp"
    and .inbounds[0].streamSettings.realitySettings.target == "aws.amazon.com:443"
    and .inbounds[1].protocol == "hysteria"
    and .inbounds[1].settings.version == 2
    and .inbounds[1].streamSettings.finalmask.udp[0].type == "salamander"
    and (.routing.rules | length) == 9
    and .routing.rules[-1].outboundTag == "direct"
    and .geodata.cron == "0 4 * * *"
    and ([.outbounds[].tag] | index("warp-masque") | not)' >/dev/null
  _warp_tmp="$(mktemp)"
  echo '{"privateKey":"priv","publicKey":"pub","address":["172.16.0.2","2606:4700:110::2"],"endpoint":"162.159.198.2"}' >"$_warp_tmp"
  EXIT_TAG="warp-masque"
  build_warp_outbound "$_warp_tmp" >"$_warp_tmp.out"
  build_xray_config "$_warp_tmp.out" | jq -e '
    ([.outbounds[].tag] | index("warp-masque") != null)
    and .routing.rules[-1].outboundTag == "warp-masque"' >/dev/null
  rm -f "$_warp_tmp" "$_warp_tmp.out"
  ROUTING_MODE="none" EXIT_TAG="direct"
  build_xray_config "" | jq -e '(.routing.rules | length) == 1
    and (has("geodata") | not)' >/dev/null
  build_vless_link | grep 'type=xhttp&path=%2Ftestpath' >/dev/null
  build_hy2_link | grep 'obfs=salamander' >/dev/null
  build_clash_yaml | grep 'name: "xhttp-reality"' >/dev/null
  build_clash_yaml | grep 'type: hysteria2' >/dev/null
  build_clash_yaml | grep 'MATCH,🐟 漏网之鱼' >/dev/null
  build_clash_yaml | grep 'port: 8443' >/dev/null
  NEED_HY2=0
  build_xray_config "" | jq -e '(.inbounds | length) == 1
    and .inbounds[0].tag == "xhttp-in"' >/dev/null
  build_clash_yaml | grep 'name: "xhttp-reality"' >/dev/null
  if build_clash_yaml | grep 'type: hysteria2' >/dev/null; then
    die "self-test 失败：单 XHTTP 时 Clash 不应有 hy2"
  fi
  NEED_XHTTP=0 NEED_HY2=1
  build_xray_config "" | jq -e '(.inbounds | length) == 1
    and .inbounds[0].tag == "hy2-in" and .inbounds[0].port == 8443' >/dev/null
  # sing-box JSON：单 Hy2 时 selector 只含 hy2、无 urltest、无 xhttp outbound
  build_singbox_json | jq -e '
    ([.outbounds[].tag] | index("xhttp-reality") | not)
    and ([.outbounds[].tag] | index("♻️ 自动选择") | not)
    and (.outbounds[] | select(.tag == "🚀 节点选择") | .outbounds == ["hy2"] and .default == "hy2")
    and (.outbounds[] | select(.tag == "hy2") | .type == "hysteria2"
         and .server == "node.example.com" and .server_port == 8443
         and .obfs.type == "salamander" and .tls.server_name == "node.example.com"
         and (has("server_ports") | not))' >/dev/null \
    || die "self-test 失败：sing-box JSON 单 Hy2 结构"
  NEED_XHTTP=1 NEED_HY2=0
  build_singbox_json | jq -e '
    ([.outbounds[].tag] | index("hy2") | not)
    and ([.outbounds[].tag] | index("♻️ 自动选择") | not)
    and (.outbounds[] | select(.tag == "🚀 节点选择") | .outbounds == ["xhttp-reality"])
    and (.outbounds[] | select(.tag == "xhttp-reality") | .type == "vless"
         and .server == "2001:db8::1" and .transport.type == "xhttp"
         and .transport.path == "/testpath" and .transport.host == "node.example.com"
         and .tls.reality.public_key == "pub" and .tls.reality.short_id == "abcd1234"
         and .tls.utls.fingerprint == "chrome" and (has("encryption") | not))' >/dev/null \
    || die "self-test 失败：sing-box JSON 单 XHTTP 结构（上下行分离 server 应为下行入口）"
  NEED_HY2=1
  HY2_HOPPING="on" HY2_HOP_RANGE="28000-29000" HY2_HOP_INTERVAL=30 HY2_INSECURE=1
  build_singbox_json | jq -e '
    .inbounds[0].type == "mixed" and .inbounds[0].listen == "127.0.0.1"
    and .inbounds[0].listen_port == 2080
    and (.outbounds[] | select(.tag == "🚀 节点选择")
         | .outbounds == ["♻️ 自动选择", "xhttp-reality", "hy2"] and .default == "♻️ 自动选择")
    and (.outbounds[] | select(.tag == "♻️ 自动选择")
         | .type == "urltest" and .outbounds == ["xhttp-reality", "hy2"])
    and (.outbounds[] | select(.tag == "hy2")
         | .server_ports == ["28000:29000"] and .hop_interval == "30s" and .tls.insecure == true)
    and (.route.final == "🚀 节点选择")
    and ([.route.rule_set[].tag] | sort == ["geoip-cn", "geosite-category-ads-all", "geosite-cn"])
    and (.dns.final == "remote")
    and (.experimental.cache_file.enabled == true)' >/dev/null \
    || die "self-test 失败：sing-box JSON 双节点/跳跃结构"
  HY2_HOPPING="off" HY2_INSECURE=0
  # 转义安全：密码含引号/反斜杠时仍是合法 JSON 且值原样往返
  _sb_esc="$(HY2_AUTH='a"b\c' HY2_OBFS_PASSWORD='d"e\f' build_singbox_json)"
  printf '%s' "$_sb_esc" | jq -e '
    (.outbounds[] | select(.tag == "hy2")
     | .password == "a\"b\\c" and .obfs.password == "d\"e\\f")' >/dev/null \
    || die "self-test 失败：sing-box JSON 特殊字符转义"
  log "self-test sing-box JSON 通过（双/单节点、跳跃开关、转义）"
  if command -v python3 >/dev/null; then
    _sub_tmp="$(mktemp)"
    build_sub_server_py >"$_sub_tmp"
    python3 -m py_compile "$_sub_tmp" || die "self-test 失败：订阅服务 python 语法"
    rm -f "$_sub_tmp"
  fi
  # Mihomo YAML 解析（有 PyYAML 才测）+ 内核校验（有 mihomo/clash 才测）
  NEED_XHTTP=1 NEED_HY2=1
  _yaml_tmp="$(mktemp)"
  build_clash_yaml >"$_yaml_tmp"
  if python3 -c 'import yaml' 2>/dev/null; then
    python3 -c 'import yaml,sys; d=yaml.safe_load(open(sys.argv[1])); assert d["proxies"] and d["rules"]' "$_yaml_tmp" \
      || { rm -f "$_yaml_tmp"; die "self-test 失败：Clash YAML 解析"; }
    log "self-test Clash YAML 解析通过"
  else
    warn "self-test 无 PyYAML，跳过 YAML 解析"
  fi
  _mihomo_bin="$(command -v mihomo || command -v clash-meta || command -v clash || true)"
  if [[ -n "$_mihomo_bin" ]]; then
    "$_mihomo_bin" -t -f "$_yaml_tmp" >/dev/null 2>&1 \
      || { rm -f "$_yaml_tmp"; die "self-test 失败：Mihomo 配置校验"; }
    log "self-test Mihomo 配置校验通过"
  fi
  rm -f "$_yaml_tmp"
  # Hy2 端口跳跃脚本与重启恢复 unit
  _hop_tmp="$(mktemp)"
  build_hop_sh on 20000-30000 8443 >"$_hop_tmp"
  bash -n "$_hop_tmp" || die "self-test 失败：hop.sh 语法"
  grep -q 'REDIRECT --to-ports 8443' "$_hop_tmp" || die "self-test 失败：hop.sh 转发规则"
  grep -q -- '--dport 20000:30000' "$_hop_tmp" || die "self-test 失败：hop.sh 端口范围"
  build_hop_sh off "" 8443 | grep -q 'REDIRECT --to-ports' && die "self-test 失败：hop off 不应有转发"
  build_hop_unit /usr/local/xray-node | grep -q 'WantedBy=multi-user.target' \
    || die "self-test 失败：hop unit 开机恢复"
  rm -f "$_hop_tmp"
  log "self-test 端口跳跃脚本与开机恢复 unit 通过"
  # iptables mock：验证 hop.sh 创建/重复执行幂等/清理只删带标记跳转/外国同名链不删
  _mock_dir="$(mktemp -d)"; mkdir -p "$_mock_dir/bin" "$_mock_dir/state"
  cat >"$_mock_dir/bin/iptables" <<'MOCK_EOF'
#!/usr/bin/env bash
# 假 iptables：状态存 $MOCK_STATE/<prog>-<chain>.rules（-S 格式行），PREROUTING 同理
prog="$(basename "$0")"; state="${MOCK_STATE:?}"
[[ "$1" == -w ]] && shift 2
[[ "$1" == -t && "$2" == nat ]] && shift 2
op="$1"; chain="${2:-}"; shift 2 || true
file="$state/$prog-$chain.rules"
fmt() { # 把参数重构成 -S 行（comment 值加引号）
  local out="-A $chain" a
  for a in "$@"; do
    if [[ "$a" == "x-nd managed" ]]; then out+=" \"$a\""; else out+=" $a"; fi
  done
  echo "$out"
}
case "$op" in
  -L) exit 0 ;;
  -S)
    if [[ -z "$chain" ]]; then # 全表：输出所有链规则
      [[ -n "${MOCK_FAIL_S_ALL:-}" ]] && exit 1
      for f in "$state/$prog"-*.rules; do [[ -f "$f" ]] && cat "$f"; done; exit 0
    fi
    [[ -f "$file" ]] || { echo "iptables: No chain/target/match by that name." >&2; exit 1; }
    if [[ "$chain" == PREROUTING ]]; then echo "-P PREROUTING ACCEPT"; else echo "-N $chain"; fi
    cat "$file" ;;
  -N) [[ -f "$file" ]] && exit 1; : >"$file" ;;
  -A) [[ -f "$file" ]] || exit 1; fmt "$@" >>"$file" ;;
  -C) grep -qxF -- "$(fmt "$@")" "$file" 2>/dev/null ;;
  -D)
    line="$(fmt "$@")"; grep -qxF -- "$line" "$file" 2>/dev/null || exit 1
    grep -vxF -- "$line" "$file" >"$file.tmp" || true; mv "$file.tmp" "$file" ;;
  -F) [[ -f "$file" ]] && : >"$file" ;;
  -X) [[ -n "${MOCK_FAIL_X:-}" ]] && exit 1
      grep -qE -- " -[jg] $chain( |$)" "$state/$prog"-*.rules 2>/dev/null && exit 1; rm -f "$file" ;;
  *) exit 1 ;;
esac
MOCK_EOF
  cp "$_mock_dir/bin/iptables" "$_mock_dir/bin/ip6tables"
  chmod +x "$_mock_dir/bin/iptables" "$_mock_dir/bin/ip6tables"
  # PREROUTING 预置外国无标记跳转 + 无关规则，清理时必须保留
  for _p in iptables ip6tables; do
    printf '%s\n' '-A PREROUTING -p udp -j FOREIGN_HOP' '-A PREROUTING -p tcp --dport 22 -j ACCEPT' >"$_mock_dir/state/$_p-PREROUTING.rules"
  done
  build_hop_sh on 20000-30000 8443 >"$_mock_dir/hop.sh"
  MOCK_STATE="$_mock_dir/state" PATH="$_mock_dir/bin:$PATH" bash "$_mock_dir/hop.sh" >/dev/null \
    || die "self-test 失败：hop mock 首次创建"
  grep -q 'REDIRECT --to-ports 8443' "$_mock_dir/state/iptables-XND_HOP.rules" \
    || die "self-test 失败：hop mock 未建 REDIRECT"
  grep -qF -- '-m comment --comment "x-nd managed" -j XND_HOP' "$_mock_dir/state/iptables-PREROUTING.rules" \
    || die "self-test 失败：hop mock PREROUTING 跳转缺标记"
  # 重复执行幂等：标记跳转仍只有一条，外国跳转保留
  MOCK_STATE="$_mock_dir/state" PATH="$_mock_dir/bin:$PATH" bash "$_mock_dir/hop.sh" >/dev/null \
    || die "self-test 失败：hop mock 重复执行"
  [[ "$(grep -c 'x-nd managed.*-j XND_HOP' "$_mock_dir/state/iptables-PREROUTING.rules")" == 1 ]] \
    || die "self-test 失败：hop mock 标记跳转重复"
  # 关闭清理：链删除，外国无标记跳转与无关规则保留
  build_hop_sh off "" 8443 >"$_mock_dir/hop-off.sh"
  MOCK_STATE="$_mock_dir/state" PATH="$_mock_dir/bin:$PATH" bash "$_mock_dir/hop-off.sh" >/dev/null \
    || die "self-test 失败：hop mock 清理"
  [[ ! -f "$_mock_dir/state/iptables-XND_HOP.rules" ]] || die "self-test 失败：hop mock 链未清理"
  grep -qxF -- '-A PREROUTING -p udp -j FOREIGN_HOP' "$_mock_dir/state/iptables-PREROUTING.rules" \
    || die "self-test 失败：hop 清理误删外国无标记跳转"
  grep -q 'dport 22' "$_mock_dir/state/iptables-PREROUTING.rules" \
    || die "self-test 失败：hop 清理误删无关规则"
  # 外部未标记跳转引用脚本链：off 清理必须保留整链与规则（不 -F 他人转发）
  MOCK_STATE="$_mock_dir/state" PATH="$_mock_dir/bin:$PATH" bash "$_mock_dir/hop.sh" >/dev/null \
    || die "self-test 失败：hop mock 外部引用场景重建"
  printf '%s\n' '-A PREROUTING -p udp -j XND_HOP' >>"$_mock_dir/state/iptables-PREROUTING.rules"
  MOCK_STATE="$_mock_dir/state" PATH="$_mock_dir/bin:$PATH" bash "$_mock_dir/hop-off.sh" >/dev/null 2>&1 || true
  grep -q 'REDIRECT --to-ports 8443' "$_mock_dir/state/iptables-XND_HOP.rules" \
    || die "self-test 失败：hop 外部引用时未保留整链"
  # 自定义链/OUTPUT 引用脚本链：off 清理必须保留整链（全表引用检查，不只 PREROUTING）
  grep -vxF -- '-A PREROUTING -p udp -j XND_HOP' "$_mock_dir/state/iptables-PREROUTING.rules" >"$_mock_dir/state/pre.tmp" || true
  mv "$_mock_dir/state/pre.tmp" "$_mock_dir/state/iptables-PREROUTING.rules"
  printf '%s\n' '-A CUSTOM -p udp -j XND_HOP' >"$_mock_dir/state/iptables-CUSTOM.rules"
  printf '%s\n' '-A OUTPUT -p udp -j XND_HOP' >"$_mock_dir/state/iptables-OUTPUT.rules"
  MOCK_STATE="$_mock_dir/state" PATH="$_mock_dir/bin:$PATH" bash "$_mock_dir/hop-off.sh" >/dev/null 2>&1 || true
  grep -q 'REDIRECT --to-ports 8443' "$_mock_dir/state/iptables-XND_HOP.rules" \
    || die "self-test 失败：hop 自定义链/OUTPUT 引用时未保留整链"
  rm -f "$_mock_dir/state/iptables-CUSTOM.rules" "$_mock_dir/state/iptables-OUTPUT.rules"
  # 删除失败注入：-X 被拒时 on 必须报错退出，不报成功
  if MOCK_FAIL_X=1 MOCK_STATE="$_mock_dir/state" PATH="$_mock_dir/bin:$PATH" bash "$_mock_dir/hop.sh" >/dev/null 2>&1; then
    die "self-test 失败：hop 链删除失败未报错"
  fi
  # 带标记的外部链引用：comment 相同也不能豁免，off 必须保留整链且返回非零
  printf '%s\n' '-A XND_HOP -p udp --dport 20000:30000 -j REDIRECT --to-ports 8443' \
    '-A XND_HOP -m comment --comment "x-nd managed"' >"$_mock_dir/state/iptables-XND_HOP.rules"
  printf '%s\n' '-A PREROUTING -p udp -m comment --comment "x-nd managed" -j XND_HOP' >"$_mock_dir/state/iptables-PREROUTING.rules"
  printf '%s\n' '-A CUSTOM -p udp -m comment --comment "x-nd managed" -j XND_HOP' >"$_mock_dir/state/iptables-CUSTOM.rules"
  if MOCK_STATE="$_mock_dir/state" PATH="$_mock_dir/bin:$PATH" bash "$_mock_dir/hop-off.sh" >/dev/null 2>&1; then
    die "self-test 失败：hop 带标记外部引用时 off 未返回非零"
  fi
  grep -q 'REDIRECT --to-ports 8443' "$_mock_dir/state/iptables-XND_HOP.rules" \
    || die "self-test 失败：hop 带标记外部引用时未保留整链"
  # goto (-g) 引用同样算外部引用
  printf '%s\n' '-A CUSTOM -p udp -g XND_HOP' >"$_mock_dir/state/iptables-CUSTOM.rules"
  if MOCK_STATE="$_mock_dir/state" PATH="$_mock_dir/bin:$PATH" bash "$_mock_dir/hop-off.sh" >/dev/null 2>&1; then
    die "self-test 失败：hop goto 外部引用时 off 未返回非零"
  fi
  grep -q 'REDIRECT --to-ports 8443' "$_mock_dir/state/iptables-XND_HOP.rules" \
    || die "self-test 失败：hop goto 外部引用时未保留整链"
  rm -f "$_mock_dir/state/iptables-CUSTOM.rules"
  # 全表查询失败 fail-closed：off 报错且不删链
  if MOCK_FAIL_S_ALL=1 MOCK_STATE="$_mock_dir/state" PATH="$_mock_dir/bin:$PATH" bash "$_mock_dir/hop-off.sh" >/dev/null 2>&1; then
    die "self-test 失败：hop 全表查询失败未 fail-closed"
  fi
  grep -q 'REDIRECT --to-ports 8443' "$_mock_dir/state/iptables-XND_HOP.rules" \
    || die "self-test 失败：hop 全表查询失败时误删链"
  # 外国同名链（有 REDIRECT 无标记）：on 必须拒绝且不删
  printf '%s\n' '-A XND_HOP -p udp --dport 20000:30000 -j REDIRECT --to-ports 9999' >"$_mock_dir/state/iptables-XND_HOP.rules"
  if MOCK_STATE="$_mock_dir/state" PATH="$_mock_dir/bin:$PATH" bash "$_mock_dir/hop.sh" >/dev/null 2>&1; then
    die "self-test 失败：hop 外国同名链未拒绝"
  fi
  grep -q 'to-ports 9999' "$_mock_dir/state/iptables-XND_HOP.rules" \
    || die "self-test 失败：hop 误删外国同名链"
  # 创建中间状态故障注入：只有标记（REDIRECT 未加）+标记跳转，off 必须能清理
  for _p in iptables ip6tables; do
    printf '%s\n' '-A XND_HOP -m comment --comment "x-nd managed"' >"$_mock_dir/state/$_p-XND_HOP.rules"
    printf '%s\n' '-A PREROUTING -p udp -m comment --comment "x-nd managed" -j XND_HOP' >"$_mock_dir/state/$_p-PREROUTING.rules"
    rm -f "$_mock_dir/state/$_p-XRAY_NODE_HOP.rules" "$_mock_dir/state/$_p-CUSTOM.rules"
  done
  MOCK_STATE="$_mock_dir/state" PATH="$_mock_dir/bin:$PATH" bash "$_mock_dir/hop-off.sh" >/dev/null \
    || die "self-test 失败：hop 只有标记半成品链未清理"
  [[ ! -f "$_mock_dir/state/iptables-XND_HOP.rules" ]] \
    || die "self-test 失败：hop 只有标记半成品链残留"
  # 中间状态：空链（-N 后中断），off 必须能清理；on 必须能重建完整
  for _p in iptables ip6tables; do : >"$_mock_dir/state/$_p-XND_HOP.rules"; : >"$_mock_dir/state/$_p-PREROUTING.rules"; done
  MOCK_STATE="$_mock_dir/state" PATH="$_mock_dir/bin:$PATH" bash "$_mock_dir/hop.sh" >/dev/null \
    || die "self-test 失败：hop 空链半成品上重建失败"
  grep -q 'REDIRECT --to-ports 8443' "$_mock_dir/state/iptables-XND_HOP.rules" \
    || die "self-test 失败：hop 空链重建缺 REDIRECT"
  for _p in iptables ip6tables; do : >"$_mock_dir/state/$_p-XND_HOP.rules"; : >"$_mock_dir/state/$_p-PREROUTING.rules"; done
  MOCK_STATE="$_mock_dir/state" PATH="$_mock_dir/bin:$PATH" bash "$_mock_dir/hop-off.sh" >/dev/null \
    || die "self-test 失败：hop 空链半成品未清理"
  [[ ! -f "$_mock_dir/state/iptables-XND_HOP.rules" ]] \
    || die "self-test 失败：hop 空链半成品残留"
  # 跳跃 off 且无 iptables：hop.sh 跳过警告不失败；on 仍必须失败
  mkdir -p "$_mock_dir/empty-bin"
  PATH="$_mock_dir/empty-bin" "$(command -v bash)" "$_mock_dir/hop-off.sh" >/dev/null 2>&1 \
    || die "self-test 失败：hop off 无 iptables 应跳过不失败"
  if PATH="$_mock_dir/empty-bin" "$(command -v bash)" "$_mock_dir/hop.sh" >/dev/null 2>&1; then
    die "self-test 失败：hop on 无 iptables 应失败"
  fi
  # 旧链证据判断：旧 hop.sh 为 on 或快照有链记录才算有证据（有证据+无 iptables 安装流程 die）
  mkdir -p "$_mock_dir/evidence/install" "$_mock_dir/evidence/rollback" "$_mock_dir/evidence/bin"
  printf '#!/bin/sh\nexit 1\n' >"$_mock_dir/evidence/bin/systemctl"; chmod +x "$_mock_dir/evidence/bin/systemctl"
  printf 'HOP_MODE=off\n' >"$_mock_dir/evidence/install/hop.sh"
  : >"$_mock_dir/evidence/rollback/hop-before-iptables-XND_HOP"
  if ( PATH="$_mock_dir/evidence/bin:$PATH" INSTALL_DIR="$_mock_dir/evidence/install" ROLLBACK_DIR="$_mock_dir/evidence/rollback" hop_chain_evidence ); then
    die "self-test 失败：无旧链时 hop_chain_evidence 应为假"
  fi
  printf 'HOP_MODE=on\n' >"$_mock_dir/evidence/install/hop.sh"
  ( PATH="$_mock_dir/evidence/bin:$PATH" INSTALL_DIR="$_mock_dir/evidence/install" ROLLBACK_DIR="$_mock_dir/evidence/rollback" hop_chain_evidence ) \
    || die "self-test 失败：旧 hop.sh 为 on 时应判定有旧链证据"
  printf 'HOP_MODE=off\n' >"$_mock_dir/evidence/install/hop.sh"
  echo '-N XND_HOP' >"$_mock_dir/evidence/rollback/hop-before-iptables-XND_HOP"
  ( PATH="$_mock_dir/evidence/bin:$PATH" INSTALL_DIR="$_mock_dir/evidence/install" ROLLBACK_DIR="$_mock_dir/evidence/rollback" hop_chain_evidence ) \
    || die "self-test 失败：快照有链记录时应判定有旧链证据"
  rm -rf "$_mock_dir"
  log "self-test hop iptables mock 通过（创建/幂等/只删标记/外国链保留/off无iptables跳过）"
  _xray_bin=""
  [[ -x /usr/local/xray-node/xray ]] && _xray_bin=/usr/local/xray-node/xray
  [[ -z "$_xray_bin" ]] && _xray_bin="$(command -v xray || true)"
  if [[ -n "$_xray_bin" ]]; then
    _keys="$("$_xray_bin" x25519)"
    REALITY_PRIVATE_KEY="$(printf '%s' "$_keys" | sed -n 's/.*PrivateKey: *//p; s/.*Private key: *//p' | head -1)"
    REALITY_PUBLIC_KEY="$(printf '%s' "$_keys" | sed -n 's/.*Password: *//p; s/.*PublicKey: *//p; s/.*Public key: *//p' | head -1)"
    [[ -n "$REALITY_PRIVATE_KEY" && -n "$REALITY_PUBLIC_KEY" ]] \
      || die "self-test 失败：xray x25519 输出解析为空（格式变化），不是内核拒绝配置"
    unset _keys
    NEED_XHTTP=1 NEED_HY2=0 ROUTING_MODE="full" EXIT_TAG="direct" XHTTP_SPLIT="off"
    _cfg_tmp="$(mktemp)"
    build_xray_config "" >"$_cfg_tmp"
    "$_xray_bin" run -test -config "$_cfg_tmp" >/dev/null 2>&1 || { rm -f "$_cfg_tmp"; die "self-test 失败：Xray 内核拒绝配置"; }
    rm -f "$_cfg_tmp"
    log "self-test 内核校验通过（$_xray_bin）"
  else
    warn "self-test 未找到 Xray 二进制，跳过内核校验（正式安装时会校验）"
  fi
  # 行为测试：普通模式回滚函数必须已定义（不在 SELF_TEST_WARP 等条件分支内），
  # 且模拟 die 时 EXIT trap 真的执行回滚恢复文件（故障注入，不只 grep 字符串）
  declare -F on_install_error >/dev/null || die "self-test 失败：普通模式 on_install_error 未定义（回滚未接入）"
  declare -F _rb_safe_path >/dev/null && declare -F _rb_remove >/dev/null \
    || die "self-test 失败：普通模式回滚白名单函数未定义"
  _rb_rc=0; _rbtest="$(mktemp -d)"; mkdir -p "$_rbtest/etc" "$_rbtest/work/rollback"
  echo new >"$_rbtest/etc/config.json"; echo old >"$_rbtest/work/rollback/1"
  printf '1|600|1|f|%s\n' "$_rbtest/etc/config.json" >"$_rbtest/work/rollback/manifest"
  : >"$_rbtest/work/rollback/services"
  ( CONFIG_DIR="$_rbtest/etc" TMPDIR_WORK="$_rbtest/work" ROLLBACK_DIR="$_rbtest/work/rollback" \
      INSTALL_STARTED=1 INSTALL_OK=0 ROLLBACK_DONE=0 EXISTING=0
    trap 'install_exit $?' EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
    die "故障注入：模拟安装失败" ) >/dev/null 2>&1 || _rb_rc=$?
  [[ "$_rb_rc" == 1 ]] || die "self-test 失败：die 故障注入退出码 $_rb_rc != 1"
  [[ "$(cat "$_rbtest/etc/config.json")" == old ]] \
    || die "self-test 失败：die 后 EXIT trap 未执行回滚恢复文件"
  rm -rf "$_rbtest"
  # 故障注入：备份缺失导致回滚失败时，快照必须保留到指定目录不被删
  _rbtest="$(mktemp -d)"; mkdir -p "$_rbtest/etc" "$_rbtest/work/rollback"
  echo new >"$_rbtest/etc/config.json"
  printf '1|600|9|f|%s\n' "$_rbtest/etc/config.json" >"$_rbtest/work/rollback/manifest"
  : >"$_rbtest/work/rollback/services"
  _rb_rc=0
  ( CONFIG_DIR="$_rbtest/etc" TMPDIR_WORK="$_rbtest/work" ROLLBACK_DIR="$_rbtest/work/rollback" \
      XND_ROLLBACK_FAILED_DIR="$_rbtest/kept" \
      INSTALL_STARTED=1 INSTALL_OK=0 ROLLBACK_DONE=0 EXISTING=0
    trap 'install_exit $?' EXIT; die "故障注入：备份缺失" ) >/dev/null 2>&1 || _rb_rc=$?
  [[ "$_rb_rc" == 1 ]] || die "self-test 失败：备份缺失故障注入退出码 $_rb_rc != 1"
  [[ -f "$_rbtest/kept/rollback/manifest" ]] \
    || die "self-test 失败：回滚失败后快照未保留"
  rm -rf "$_rbtest"
  # 故障注入完整路径：原 unit 为 masked（->/dev/null），中途失败 EXIT 回滚恢复链接且不改 /dev/null 权限
  _rbtest="$(mktemp -d)"; mkdir -p "$_rbtest/etc" "$_rbtest/work/rollback" "$_rbtest/bin"
  printf '#!/bin/sh\nexit 0\n' >"$_rbtest/bin/systemctl"; chmod +x "$_rbtest/bin/systemctl"
  ln -s /dev/null "$_rbtest/work/rollback/1"
  echo script-unit >"$_rbtest/etc/xray-node.service"
  printf '1||1|l|%s\n' "$_rbtest/etc/xray-node.service" >"$_rbtest/work/rollback/manifest"
  printf 'xray-node\tmasked\tinactive\t\n' >"$_rbtest/work/rollback/services"
  _devnull_before="$(stat -c %a /dev/null)"
  _rb_rc=0
  ( PATH="$_rbtest/bin:$PATH" CONFIG_DIR="$_rbtest/etc" TMPDIR_WORK="$_rbtest/work" ROLLBACK_DIR="$_rbtest/work/rollback" \
      INSTALL_STARTED=1 INSTALL_OK=0 ROLLBACK_DONE=0 EXISTING=1
    trap 'install_exit $?' EXIT; die "故障注入：masked 原 unit 中途失败" ) >/dev/null 2>&1 || _rb_rc=$?
  [[ "$_rb_rc" == 1 ]] || die "self-test 失败：masked 回滚故障注入退出码 $_rb_rc != 1"
  [[ -L "$_rbtest/etc/xray-node.service" && "$(readlink "$_rbtest/etc/xray-node.service")" == /dev/null ]] \
    || die "self-test 失败：masked 原 unit 未经 EXIT 回滚恢复为链接"
  [[ "$(stat -c %a /dev/null)" == "$_devnull_before" ]] \
    || die "self-test 失败：回滚 chmod 跟随链接改了 /dev/null 权限"
  rm -rf "$_rbtest"
  # 故障注入：BBR 运行参数恢复失败时备份保留、返回非零（sysctl 打桩失败）
  _bbrtest="$(mktemp -d)"; mkdir -p "$_bbrtest/bin" "$_bbrtest/sysctl.d" "$_bbrtest/etc"
  printf '#!/usr/bin/env bash\nexit 1\n' >"$_bbrtest/bin/sysctl"; chmod +x "$_bbrtest/bin/sysctl"
  echo "user-orig" >"$_bbrtest/etc/bbr-conf-orig.txt"
  printf 'tcp_congestion_control=cubic\ndefault_qdisc=fq_codel\n' >"$_bbrtest/etc/bbr-prev.txt"
  echo "# x-nd managed" >"$_bbrtest/sysctl.d/99-xray-node-bbr.conf"
  if ( PATH="$_bbrtest/bin:$PATH" BBR_CONF="$_bbrtest/sysctl.d/99-xray-node-bbr.conf" \
         BBR_PREV="$_bbrtest/etc/bbr-prev.txt" BBR_ORIG="$_bbrtest/etc/bbr-conf-orig.txt" \
         restore_bbr_prev ) >/dev/null 2>&1; then
    die "self-test 失败：BBR 恢复失败未返回非零"
  fi
  [[ -f "$_bbrtest/etc/bbr-prev.txt" && -f "$_bbrtest/etc/bbr-conf-orig.txt" ]] \
    || die "self-test 失败：BBR 恢复失败后备份被删"
  [[ "$(cat "$_bbrtest/sysctl.d/99-xray-node-bbr.conf")" == user-orig ]] \
    || die "self-test 失败：BBR 原 sysctl 文件未原子恢复"
  rm -rf "$_bbrtest"
  # 故障注入：原 unit 文件+enabled/active 状态恢复（systemctl 打桩记录调用）
  _utest="$(mktemp -d)"; mkdir -p "$_utest/bin" "$_utest/etc/unit-orig" "$_utest/units"
  printf '#!/usr/bin/env bash\necho "$@" >>"%s/calls"\nexit 0\n' "$_utest" >"$_utest/bin/systemctl"
  chmod +x "$_utest/bin/systemctl"
  echo "orig-unit" >"$_utest/etc/unit-orig/xray-node.service"
  echo "enabled active" >"$_utest/etc/unit-orig/xray-node.service.state"
  ( PATH="$_utest/bin:$PATH" CONFIG_DIR="$_utest/etc" UNIT_DIR="$_utest/units" restore_unit_orig xray-node.service ) \
    || die "self-test 失败：原 unit 恢复失败"
  [[ "$(cat "$_utest/units/xray-node.service")" == orig-unit ]] \
    || die "self-test 失败：原 unit 文件未恢复"
  grep -q 'enable xray-node' "$_utest/calls" && grep -q 'restart xray-node' "$_utest/calls" \
    || die "self-test 失败：原 unit enabled/active 状态未恢复"
  rm -rf "$_utest"
  # 故障注入：原 xnode 持久备份与卸载恢复（用户命令不被覆盖丢失/误删）
  _xtest="$(mktemp -d)"; mkdir -p "$_xtest/etc" "$_xtest/bin"
  printf '#!/usr/bin/env bash\necho user-xnode\n' >"$_xtest/bin/xnode"; chmod 755 "$_xtest/bin/xnode"
  ( CONFIG_DIR="$_xtest/etc" XNODE_BIN="$_xtest/bin/xnode" backup_xnode_orig ) \
    || die "self-test 失败：原 xnode 备份失败"
  [[ -f "$_xtest/etc/xnode-orig" ]] || die "self-test 失败：原 xnode 未持久备份"
  printf '#!/usr/bin/env bash\n# x-nd managed\necho script\n' >"$_xtest/bin/xnode"
  ( CONFIG_DIR="$_xtest/etc" XNODE_BIN="$_xtest/bin/xnode" backup_xnode_orig ) \
    || die "self-test 失败：脚本 xnode 重跑备份判断失败"
  grep -q 'user-xnode' "$_xtest/etc/xnode-orig" \
    || die "self-test 失败：原 xnode 备份被脚本版本覆盖"
  ( CONFIG_DIR="$_xtest/etc" XNODE_BIN="$_xtest/bin/xnode" restore_xnode_orig ) \
    || die "self-test 失败：原 xnode 恢复失败"
  grep -q 'user-xnode' "$_xtest/bin/xnode" || die "self-test 失败：卸载未恢复原 xnode"
  rm -rf "$_xtest"
  # 故障注入：原 xnode 是指向用户文件的符号链接，安装不得写穿目标，卸载恢复链接
  _xtest="$(mktemp -d)"; mkdir -p "$_xtest/etc" "$_xtest/bin"
  echo "user-target-content" >"$_xtest/bin/user-cmd"
  ln -s "$_xtest/bin/user-cmd" "$_xtest/bin/xnode"
  ( CONFIG_DIR="$_xtest/etc" XNODE_BIN="$_xtest/bin/xnode" install_xnode ) >/dev/null 2>&1 \
    || die "self-test 失败：xnode 符号链接场景安装失败"
  [[ "$(cat "$_xtest/bin/user-cmd")" == user-target-content ]] \
    || die "self-test 失败：xnode 写入写穿符号链接覆盖了用户目标文件"
  [[ -f "$_xtest/bin/xnode" && ! -L "$_xtest/bin/xnode" ]] && grep -q '# x-nd managed' "$_xtest/bin/xnode" \
    || die "self-test 失败：xnode 未原子替换符号链接本身"
  [[ -L "$_xtest/etc/xnode-orig" ]] || die "self-test 失败：原 xnode 符号链接未按链接备份"
  ( CONFIG_DIR="$_xtest/etc" XNODE_BIN="$_xtest/bin/xnode" restore_xnode_orig ) \
    || die "self-test 失败：原 xnode 符号链接恢复失败"
  [[ -L "$_xtest/bin/xnode" && "$(readlink "$_xtest/bin/xnode")" == "$_xtest/bin/user-cmd" \
     && "$(cat "$_xtest/bin/user-cmd")" == user-target-content ]] \
    || die "self-test 失败：卸载未恢复原 xnode 符号链接或目标被改"
  rm -rf "$_xtest"
  # 故障注入：原 xnode 是悬空符号链接，备份/安装/恢复都不漏、不创建目标
  _xtest="$(mktemp -d)"; mkdir -p "$_xtest/etc" "$_xtest/bin"
  ln -s "$_xtest/bin/no-such-target" "$_xtest/bin/xnode"
  ( CONFIG_DIR="$_xtest/etc" XNODE_BIN="$_xtest/bin/xnode" install_xnode ) >/dev/null 2>&1 \
    || die "self-test 失败：xnode 悬空链接场景安装失败"
  [[ ! -e "$_xtest/bin/no-such-target" ]] \
    || die "self-test 失败：xnode 写入跟随悬空链接创建了目标文件"
  [[ -f "$_xtest/bin/xnode" && ! -L "$_xtest/bin/xnode" && -L "$_xtest/etc/xnode-orig" ]] \
    || die "self-test 失败：悬空链接未备份或未原子替换"
  ( CONFIG_DIR="$_xtest/etc" XNODE_BIN="$_xtest/bin/xnode" restore_xnode_orig ) \
    || die "self-test 失败：悬空 xnode 链接恢复失败"
  [[ -L "$_xtest/bin/xnode" && "$(readlink "$_xtest/bin/xnode")" == "$_xtest/bin/no-such-target" ]] \
    || die "self-test 失败：卸载未恢复悬空 xnode 链接"
  rm -rf "$_xtest"
  # 故障注入：首次备份后用户再次替换 xnode 为自己命令，重装拒绝覆盖、卸载恢复首次备份
  _xtest="$(mktemp -d)"; mkdir -p "$_xtest/etc" "$_xtest/bin"
  printf '#!/usr/bin/env bash\necho user-v1\n' >"$_xtest/bin/xnode"; chmod 755 "$_xtest/bin/xnode"
  ( CONFIG_DIR="$_xtest/etc" XNODE_BIN="$_xtest/bin/xnode" install_xnode ) >/dev/null 2>&1 \
    || die "self-test 失败：xnode 首次安装失败"
  grep -q 'user-v1' "$_xtest/etc/xnode-orig" || die "self-test 失败：xnode 首次备份内容错误"
  printf '#!/usr/bin/env bash\necho user-v2\n' >"$_xtest/bin/xnode"; chmod 755 "$_xtest/bin/xnode"
  if ( CONFIG_DIR="$_xtest/etc" XNODE_BIN="$_xtest/bin/xnode" install_xnode ) >/dev/null 2>&1; then
    die "self-test 失败：已有备份时覆盖了用户后来替换的 xnode 命令"
  fi
  grep -q 'user-v2' "$_xtest/bin/xnode" || die "self-test 失败：拒绝覆盖后用户新 xnode 内容被改"
  grep -q 'user-v1' "$_xtest/etc/xnode-orig" || die "self-test 失败：首次 xnode 备份被新命令覆盖"
  ( CONFIG_DIR="$_xtest/etc" XNODE_BIN="$_xtest/bin/xnode" restore_xnode_orig ) \
    || die "self-test 失败：首次备份后用户替换场景卸载恢复失败"
  grep -q 'user-v1' "$_xtest/bin/xnode" || die "self-test 失败：卸载未恢复首次备份的原 xnode"
  # 当前命令与首次备份相同（用户手动恢复原命令）时允许继续，不误报
  ( CONFIG_DIR="$_xtest/etc" XNODE_BIN="$_xtest/bin/xnode" backup_xnode_orig ) >/dev/null 2>&1 \
    || die "self-test 失败：当前 xnode 与首次备份相同时误拒绝"
  rm -rf "$_xtest"
  # 故障注入：crontab 合并恢复保留外部新增行、只摘脚本 acme cron 行、补回原行
  _ctest="$(mktemp -d)"
  printf '%s\n' '0 3 * * * /usr/bin/backup' '0 0 * * * "/root/.acme.sh"/acme.sh --cron --home "/root/.acme.sh" > /dev/null' >"$_ctest/orig"
  printf '%s\n' '0 0 * * * "/root/.acme.sh"/acme.sh --cron --home "/root/.acme.sh" > /dev/null' \
    '0 0 * * * "/root/.acme.sh"/acme.sh --cron --home "/root/.acme.sh" > /dev/null' \
    '30 4 * * * /opt/external-job' >"$_ctest/cur"
  printf '%s\n' '0 0 * * * "/root/.acme.sh"/acme.sh --cron --home "/root/.acme.sh" > /dev/null' >"$_ctest/added1"
  merge_crontab "$_ctest/orig" "$_ctest/cur" "$_ctest/added1" >"$_ctest/merged"
  [[ "$(grep -c -- '--cron' "$_ctest/merged")" == 1 ]] \
    || die "self-test 失败：crontab 合并未只摘脚本新增 acme 行"
  grep -q 'external-job' "$_ctest/merged" \
    || die "self-test 失败：crontab 合并覆盖了安装期间外部新增行"
  grep -q '/usr/bin/backup' "$_ctest/merged" \
    || die "self-test 失败：crontab 合并未补回原表行"
  # 空 crontab 边界：原表空时只摘 acme 行保留外部行；当前空时补回原行；双空输出空
  : >"$_ctest/empty"
  printf '%s\n' '30 4 * * * /opt/external-job' '0 0 * * * "/root/.acme.sh"/acme.sh --cron --home "/root/.acme.sh"' >"$_ctest/cur2"
  printf '%s\n' '0 0 * * * "/root/.acme.sh"/acme.sh --cron --home "/root/.acme.sh"' >"$_ctest/added2"
  merge_crontab "$_ctest/empty" "$_ctest/cur2" "$_ctest/added2" >"$_ctest/merged2"
  grep -q 'external-job' "$_ctest/merged2" && ! grep -q -- '--cron' "$_ctest/merged2" \
    || die "self-test 失败：空原表 crontab 合并错误"
  merge_crontab "$_ctest/orig" "$_ctest/empty" "$_ctest/added2" >"$_ctest/merged3"
  grep -q '/usr/bin/backup' "$_ctest/merged3" || die "self-test 失败：空当前表 crontab 合并未补回原行"
  merge_crontab "$_ctest/empty" "$_ctest/empty" "$_ctest/added2" >"$_ctest/merged-empty" \
    || die "self-test 失败：双空 crontab 合并应成功返回空"
  [[ ! -s "$_ctest/merged-empty" ]] || die "self-test 失败：双空 crontab 合并应为空"
  if merge_crontab "$_ctest/no-such-snapshot" "$_ctest/cur2" "$_ctest/added2" >"$_ctest/merged-bad" 2>/dev/null; then
    die "self-test 失败：merge_crontab 快照缺失应返回失败不输出空表"
  fi
  valid_domain '*.example.com' && die "self-test 失败：valid_domain 放行通配符域名（glob）"
  valid_domain 'node.example.com' || die "self-test 失败：valid_domain 误拒正常域名"
  # 空原表 + 安装期间外部新增 acme 任务：按脚本实际新增记录只删脚本那条，外部 acme 保留
  printf '%s\n' '0 0 * * * "/root/.acme.sh"/acme.sh --cron --home "/root/.acme.sh" > /dev/null' >"$_ctest/added"
  printf '%s\n' '0 0 * * * "/root/.acme.sh"/acme.sh --cron --home "/root/.acme.sh" > /dev/null' \
    '15 2 * * * "/opt/other/.acme.sh"/acme.sh --cron --home "/opt/other/.acme.sh"' \
    '30 4 * * * /opt/external-job' >"$_ctest/cur3"
  merge_crontab "$_ctest/empty" "$_ctest/cur3" "$_ctest/added" >"$_ctest/merged4"
  ! grep -q '/root/.acme.sh' "$_ctest/merged4" \
    || die "self-test 失败：空原表未摘脚本实际新增 acme 行"
  grep -q '/opt/other/.acme.sh' "$_ctest/merged4" && grep -q 'external-job' "$_ctest/merged4" \
    || die "self-test 失败：空原表误删安装期间外部新增 acme 任务"
  # 脚本未新增（added 为空）时外部 acme 全部保留；同内容两条只删脚本一条
  : >"$_ctest/added-empty"
  merge_crontab "$_ctest/empty" "$_ctest/cur3" "$_ctest/added-empty" >"$_ctest/merged5"
  [[ "$(grep -c -- '--cron' "$_ctest/merged5")" == 2 ]] \
    || die "self-test 失败：脚本未新增时不应删外部 acme 任务"
  printf '%s\n' '0 0 * * * "/root/.acme.sh"/acme.sh --cron --home "/root/.acme.sh" > /dev/null' \
    '0 0 * * * "/root/.acme.sh"/acme.sh --cron --home "/root/.acme.sh" > /dev/null' >"$_ctest/cur4"
  merge_crontab "$_ctest/empty" "$_ctest/cur4" "$_ctest/added" >"$_ctest/merged6"
  [[ "$(grep -c -- '--cron' "$_ctest/merged6")" == 1 ]] \
    || die "self-test 失败：同内容 acme 两条应只删脚本新增一条"
  rm -rf "$_ctest"
  # masked unit 备份/恢复：符号链接不写穿 /dev/null，恢复为链接本身
  _mtest="$(mktemp -d)"; mkdir -p "$_mtest/bin" "$_mtest/etc" "$_mtest/units"
  printf '#!/bin/sh\ncase "$1" in is-enabled) echo masked;; is-active) echo inactive;; *) exit 0;; esac\n' >"$_mtest/bin/systemctl"
  chmod +x "$_mtest/bin/systemctl"
  ln -s /dev/null "$_mtest/units/xray-node.service"
  ( PATH="$_mtest/bin:$PATH" CONFIG_DIR="$_mtest/etc" UNIT_DIR="$_mtest/units" backup_unit_orig xray-node.service ) \
    || die "self-test 失败：masked unit 备份失败"
  [[ -L "$_mtest/etc/unit-orig/xray-node.service" ]] \
    || die "self-test 失败：masked unit 未按符号链接备份"
  rm -f "$_mtest/units/xray-node.service"; echo script-unit >"$_mtest/units/xray-node.service"
  ( PATH="$_mtest/bin:$PATH" CONFIG_DIR="$_mtest/etc" UNIT_DIR="$_mtest/units" restore_unit_orig xray-node.service ) \
    || die "self-test 失败：masked unit 恢复失败"
  [[ -L "$_mtest/units/xray-node.service" && "$(readlink "$_mtest/units/xray-node.service")" == /dev/null ]] \
    || die "self-test 失败：masked unit 未恢复为 /dev/null 链接"
  rm -rf "$_mtest"
  # on→off 权限回收回归：先模拟 SUB_MODE=on 的 640/750+xnd-sub 组状态，再切 off 全回收
  _ptest="$(mktemp -d)"; mkdir -p "$_ptest/etc" "$_ptest/cert"
  for _pf in sub.txt clash.yaml sing-box.json sub.env; do echo cred >"$_ptest/etc/$_pf"; chmod 640 "$_ptest/etc/$_pf"; done
  echo key >"$_ptest/cert/key.pem"; chmod 640 "$_ptest/cert/key.pem"
  echo cert >"$_ptest/cert/fullchain.pem"
  chmod 750 "$_ptest/etc" "$_ptest/cert"
  if [[ "$(id -u)" == 0 ]]; then chgrp 1 "$_ptest/etc" "$_ptest/cert" "$_ptest/etc/sub.txt" "$_ptest/etc/clash.yaml" "$_ptest/etc/sing-box.json" "$_ptest/etc/sub.env" "$_ptest/cert/key.pem"; fi
  ( SUB_MODE=off CONFIG_DIR="$_ptest/etc" CERT_DIR="$_ptest/cert" apply_sub_perms )
  for _pf in "$_ptest/etc/sub.txt" "$_ptest/etc/clash.yaml" "$_ptest/etc/sing-box.json" "$_ptest/etc/sub.env" "$_ptest/cert/key.pem"; do
    [[ "$(stat -c %a "$_pf")" == 600 ]] \
      || die "self-test 失败：SUB_MODE=off 未回收订阅凭据权限 $_pf（应 600）"
    if [[ "$(id -u)" == 0 && "$(stat -c %g "$_pf")" != 0 ]]; then
      die "self-test 失败：SUB_MODE=off 订阅凭据组未收回 root $_pf"
    fi
    # 以 xnd-sub 身份实际尝试读取必须失败；无该用户时以 600 权限位断言（组/其他无读位）
    if id "$SUB_USER" >/dev/null 2>&1 && command -v runuser >/dev/null; then
      runuser -u "$SUB_USER" -- cat "$_pf" >/dev/null 2>&1 \
        && die "self-test 失败：SUB_MODE=off 后 xnd-sub 仍可读 $_pf"
    fi
  done
  for _pf in "$_ptest/etc" "$_ptest/cert"; do
    [[ "$(stat -c %a "$_pf")" == 700 ]] \
      || die "self-test 失败：SUB_MODE=off 目录权限未回收 700 $_pf"
    if [[ "$(id -u)" == 0 && "$(stat -c %g "$_pf")" != 0 ]]; then
      die "self-test 失败：SUB_MODE=off 目录组未收回 root $_pf"
    fi
  done
  if id "$SUB_USER" >/dev/null 2>&1 && command -v runuser >/dev/null; then
    chmod 755 "$_ptest" "$_ptest/etc" "$_ptest/cert" # 放开目录遍历，只验文件本身 600
    if runuser -u "$SUB_USER" -- cat "$_ptest/etc/sub.txt" >/dev/null 2>&1; then
      die "self-test 失败：SUB_MODE=off 后 xnd-sub 仍可读订阅文件（目录放开后实测）"
    fi
  fi
  rm -rf "$_ptest"
  # 升级场景：旧订阅 on 安装后改单 XHTTP（NEED_CERT=0）+ 关订阅，旧凭据权限仍须回收
  _ptest="$(mktemp -d)"; mkdir -p "$_ptest/etc" "$_ptest/cert"
  for _pf in sub.txt clash.yaml sing-box.json sub.env; do echo old-cred >"$_ptest/etc/$_pf"; chmod 640 "$_ptest/etc/$_pf"; done
  echo old-key >"$_ptest/cert/key.pem"; chmod 640 "$_ptest/cert/key.pem"
  chmod 750 "$_ptest/etc" "$_ptest/cert"
  ( NEED_CERT=0 NODE_MODE=xhttp SUB_MODE=off CONFIG_DIR="$_ptest/etc" CERT_DIR="$_ptest/cert" apply_sub_perms )
  for _pf in "$_ptest/etc/sub.txt" "$_ptest/etc/clash.yaml" "$_ptest/etc/sing-box.json" "$_ptest/etc/sub.env" "$_ptest/cert/key.pem"; do
    [[ "$(stat -c %a "$_pf")" == 600 ]] \
      || die "self-test 失败：单 XHTTP 关订阅（无证书）未回收旧订阅凭据权限 $_pf"
  done
  [[ "$(stat -c %a "$_ptest/etc")" == 700 && "$(stat -c %a "$_ptest/cert")" == 700 ]] \
    || die "self-test 失败：单 XHTTP 关订阅未回收旧订阅目录权限"
  rm -rf "$_ptest"
  # 目录符号链接 fail-closed：CONFIG_DIR/CERT_DIR 为链接时拒绝且目标权限不变
  _ltest="$(mktemp -d)"; mkdir -p "$_ltest/real-etc" "$_ltest/real-cert" "$_ltest/etc" "$_ltest/work/rollback"
  chmod 751 "$_ltest/real-etc" "$_ltest/real-cert"
  ln -s "$_ltest/real-etc" "$_ltest/etc-link"
  if ( SUB_MODE=off CONFIG_DIR="$_ltest/etc-link" CERT_DIR="$_ltest/real-cert" apply_sub_perms ) >/dev/null 2>&1; then
    die "self-test 失败：CONFIG_DIR 符号链接未 fail-closed"
  fi
  ln -s "$_ltest/real-cert" "$_ltest/cert-link"
  if ( SUB_MODE=off CONFIG_DIR="$_ltest/etc" CERT_DIR="$_ltest/cert-link" apply_sub_perms ) >/dev/null 2>&1; then
    die "self-test 失败：CERT_DIR 符号链接未 fail-closed"
  fi
  if ( ROLLBACK_DIR="$_ltest/work/rollback" _rb_idx=0; : >"$_ltest/work/rollback/manifest"; _rb_add_dir_meta "$_ltest/etc-link" ) >/dev/null 2>&1; then
    die "self-test 失败：目录符号链接入回滚 manifest 未 fail-closed"
  fi
  [[ "$(stat -c %a "$_ltest/real-etc")" == 751 && "$(stat -c %a "$_ltest/real-cert")" == 751 ]] \
    || die "self-test 失败：符号链接目录目标权限被跟随修改"
  rm -rf "$_ltest"
  # 订阅/证书文件级符号链接 fail-closed：sub.txt/sing-box.json/key.pem 为链接时拒绝且目标不变
  _ftest="$(mktemp -d)"; mkdir -p "$_ftest/etc" "$_ftest/cert"
  echo user-secret >"$_ftest/target.txt"; chmod 644 "$_ftest/target.txt"
  ln -s "$_ftest/target.txt" "$_ftest/etc/sub.txt"
  if ( SUB_MODE=off CONFIG_DIR="$_ftest/etc" CERT_DIR="$_ftest/cert" apply_sub_perms ) >/dev/null 2>&1; then
    die "self-test 失败：sub.txt 符号链接未 fail-closed"
  fi
  [[ "$(cat "$_ftest/target.txt")" == user-secret && "$(stat -c %a "$_ftest/target.txt")" == 644 ]] \
    || die "self-test 失败：sub.txt 链接目标被跟随修改"
  rm -f "$_ftest/etc/sub.txt"
  ln -s "$_ftest/target.txt" "$_ftest/etc/sing-box.json"
  if ( SUB_MODE=off CONFIG_DIR="$_ftest/etc" CERT_DIR="$_ftest/cert" apply_sub_perms ) >/dev/null 2>&1; then
    die "self-test 失败：sing-box.json 符号链接未 fail-closed"
  fi
  [[ "$(cat "$_ftest/target.txt")" == user-secret && "$(stat -c %a "$_ftest/target.txt")" == 644 ]] \
    || die "self-test 失败：sing-box.json 链接目标被跟随修改"
  rm -f "$_ftest/etc/sing-box.json"
  echo user-key >"$_ftest/target-key.pem"; chmod 644 "$_ftest/target-key.pem"
  ln -s "$_ftest/target-key.pem" "$_ftest/cert/key.pem"
  if ( SUB_MODE=off CONFIG_DIR="$_ftest/etc" CERT_DIR="$_ftest/cert" apply_sub_perms ) >/dev/null 2>&1; then
    die "self-test 失败：key.pem 符号链接未 fail-closed"
  fi
  [[ "$(cat "$_ftest/target-key.pem")" == user-key && "$(stat -c %a "$_ftest/target-key.pem")" == 644 ]] \
    || die "self-test 失败：key.pem 链接目标被跟随修改"
  rm -rf "$_ftest"
  # 目录元数据回滚：CONFIG_DIR/CERT_DIR 属主属组权限经 EXIT 回滚恢复到安装前
  _dtest="$(mktemp -d)"; mkdir -p "$_dtest/etc" "$_dtest/etc/cert" "$_dtest/work/rollback" "$_dtest/bin"
  printf '#!/bin/sh\nexit 0\n' >"$_dtest/bin/systemctl"; chmod +x "$_dtest/bin/systemctl"
  _orig_gid="$(id -g)"; [[ "$(id -u)" == 0 ]] && _orig_gid=1
  chmod 751 "$_dtest/etc"; chmod 711 "$_dtest/etc/cert"
  if [[ "$(id -u)" == 0 ]]; then chgrp 1 "$_dtest/etc" "$_dtest/etc/cert"; fi
  ( ROLLBACK_DIR="$_dtest/work/rollback" _rb_idx=0; : >"$_dtest/work/rollback/manifest"
    _rb_add_dir_meta "$_dtest/etc/cert"; _rb_add_dir_meta "$_dtest/etc" )
  grep -qE '^1\|711@[0-9]+@[0-9]+\|[0-9]+\|D\|' "$_dtest/work/rollback/manifest" \
    || die "self-test 失败：目录元数据未入回滚 manifest（类型D）"
  : >"$_dtest/work/rollback/services"
  chmod 750 "$_dtest/etc" "$_dtest/etc/cert"
  if [[ "$(id -u)" == 0 ]]; then chgrp 0 "$_dtest/etc" "$_dtest/etc/cert"; fi
  _rb_rc=0
  ( PATH="$_dtest/bin:$PATH" CONFIG_DIR="$_dtest/etc" CERT_DIR="$_dtest/etc/cert" \
      TMPDIR_WORK="$_dtest/work" ROLLBACK_DIR="$_dtest/work/rollback" \
      INSTALL_STARTED=1 INSTALL_OK=0 ROLLBACK_DONE=0 EXISTING=1
    trap 'install_exit $?' EXIT; die "故障注入：目录权限改后中途失败" ) >/dev/null 2>&1 || _rb_rc=$?
  [[ "$_rb_rc" == 1 ]] || die "self-test 失败：目录回滚故障注入退出码 $_rb_rc != 1"
  [[ "$(stat -c %a "$_dtest/etc")" == 751 && "$(stat -c %a "$_dtest/etc/cert")" == 711 ]] \
    || die "self-test 失败：回滚未恢复 CONFIG_DIR/CERT_DIR 目录权限"
  [[ "$(stat -c %g "$_dtest/etc")" == "$_orig_gid" && "$(stat -c %g "$_dtest/etc/cert")" == "$_orig_gid" ]] \
    || die "self-test 失败：回滚未恢复 CONFIG_DIR/CERT_DIR 属组"
  rm -rf "$_dtest"
  # 续期回调模拟：关订阅（unit 文件仍在但未启用）触发续期，私钥不得重新开放 640
  _rtest="$(mktemp -d)"; mkdir -p "$_rtest/bin" "$_rtest/units" "$_rtest/cert"
  printf '# x-nd managed\n[Service]\n' >"$_rtest/units/xray-node-sub.service"
  echo key >"$_rtest/cert/key.pem"; chmod 600 "$_rtest/cert/key.pem"
  # systemctl 打桩：is-enabled 按 $_rtest/enabled 文件决定，restart 记录调用
  printf '#!/bin/sh\ncase "$1" in is-enabled) [ -f "%s/enabled" ];; is-active) [ -f "%s/enabled" ];; restart) echo "$2" >>"%s/restarts"; if [ -f "%s/restart-fail" ]; then echo "Failed to restart $2.service: Unit $2.service not found." >&2; exit 1; fi;; esac\n' \
    "$_rtest" "$_rtest" "$_rtest" "$_rtest" >"$_rtest/bin/systemctl"
  printf '#!/bin/sh\nexit 0\n' >"$_rtest/bin/id"
  printf '#!/bin/sh\necho "$@" >>"%s/chgrp-calls"\n' "$_rtest" >"$_rtest/bin/chgrp"
  printf '#!/bin/sh\necho "$@" >>"%s/chown-calls"\n' "$_rtest" >"$_rtest/bin/chown"
  chmod +x "$_rtest/bin/"*
  _rcmd="$(UNIT_DIR="$_rtest/units" CERT_DIR="$_rtest/cert" build_reload_cmd)"
  grep -q 'is-enabled --quiet xray-node-sub' <<<"$_rcmd" \
    || die "self-test 失败：续期回调未以订阅服务启用状态授权私钥组读"
  [[ "$_rcmd" == "rc=0; chown root:root '$_rtest/cert/key.pem' && chmod 600 '$_rtest/cert/key.pem' ||"* ]] \
    || die "self-test 失败：续期回调未先收回私钥 600 再按 enabled 授权"
  # 首次安装场景：xray-node unit 还不存在（未运行）且 restart 会报 unit not found，
  # 回调必须跳过重启不失败，否则 acme 误判证书安装失败整单回滚
  : >"$_rtest/restart-fail"
  PATH="$_rtest/bin:$PATH" bash -c "$_rcmd" >/dev/null 2>&1 \
    || die "self-test 失败：xray-node 未运行时续期回调不应失败（unit not found 被误判）"
  [[ ! -s "$_rtest/restarts" ]] \
    || die "self-test 失败：xray-node 未运行时续期回调仍执行 restart"
  rm -f "$_rtest/restart-fail"
  [[ "$(stat -c %a "$_rtest/cert/key.pem")" == 600 ]] \
    || die "self-test 失败：关订阅后续期回调重新开放私钥 640"
  [[ ! -s "$_rtest/chgrp-calls" ]] \
    || die "self-test 失败：关订阅后续期回调仍 chgrp 私钥给 xnd-sub"
  grep -q 'root:root' "$_rtest/chown-calls" \
    || die "self-test 失败：关订阅续期回调未维持私钥 root:root"
  ! grep -q 'xray-node-sub' "$_rtest/restarts" 2>/dev/null \
    || die "self-test 失败：关订阅续期回调仍重启订阅服务"
  # 启用状态下续期：应授予 640 并重启订阅服务
  : >"$_rtest/enabled"; rm -f "$_rtest/restarts" "$_rtest/chgrp-calls"
  PATH="$_rtest/bin:$PATH" bash -c "$_rcmd" >/dev/null 2>&1 \
    || die "self-test 失败：启用订阅续期回调执行失败"
  [[ "$(stat -c %a "$_rtest/cert/key.pem")" == 640 ]] \
    || die "self-test 失败：启用订阅续期回调未恢复私钥 640"
  grep -q 'xray-node-sub' "$_rtest/restarts" \
    || die "self-test 失败：启用订阅续期回调未重启订阅服务"
  grep -qx 'xray-node' "$_rtest/restarts" \
    || die "self-test 失败：xray-node 在跑时续期回调未重启节点服务"
  # 在跑但重启失败：回调必须退出非零明示，不能静默
  : >"$_rtest/restart-fail"
  if PATH="$_rtest/bin:$PATH" bash -c "$_rcmd" >/dev/null 2>&1; then
    die "self-test 失败：xray-node 在跑重启失败时续期回调应退出非零"
  fi
  rm -rf "$_rtest"
  # 可选强制 sha256：不设放行、正确（含大写）放行、不匹配/格式错 die
  _ptest="$(mktemp -d)"; printf 'pinned' >"$_ptest/pkg"
  _phash="$(sha256sum "$_ptest/pkg" | awk '{print $1}')"
  ( verify_pinned_sha256 "测试包" "$_ptest/pkg" "" ) >/dev/null 2>&1 \
    || die "self-test 失败：未设预期 sha256 时强制校验不应拦截"
  ( verify_pinned_sha256 "测试包" "$_ptest/pkg" "$(printf '%s' "$_phash" | tr 'a-f' 'A-F')" ) >/dev/null 2>&1 \
    || die "self-test 失败：预期 sha256 正确（大写）时强制校验误拦"
  if ( verify_pinned_sha256 "测试包" "$_ptest/pkg" "$(printf '0%.0s' {1..64})" ) >/dev/null 2>&1; then
    die "self-test 失败：预期 sha256 不匹配时强制校验未停装"
  fi
  if ( verify_pinned_sha256 "测试包" "$_ptest/pkg" "not-hex" ) >/dev/null 2>&1; then
    die "self-test 失败：预期 sha256 格式错时强制校验未停装"
  fi
  rm -rf "$_ptest"

  # 故障注入：systemctl 状态捕获不被非零退出码污染（disabled rc=1 / inactive rc=3 真实行为）
  _stest="$(mktemp -d)"; mkdir -p "$_stest/bin" "$_stest/etc" "$_stest/units"
  cat >"$_stest/bin/systemctl" <<'STUB_EOF'
#!/bin/sh
case "$1" in
  is-enabled) echo disabled; exit 1 ;;
  is-active) echo inactive; exit 3 ;;
  *) exit 0 ;;
esac
STUB_EOF
  chmod +x "$_stest/bin/systemctl"
  [[ "$(PATH="$_stest/bin:$PATH" svc_state is-enabled xray-node)" == disabled ]] \
    || die "self-test 失败：is-enabled 状态捕获被退出码污染（应只有 disabled 一行）"
  [[ "$(PATH="$_stest/bin:$PATH" svc_state is-active xray-node)" == inactive ]] \
    || die "self-test 失败：is-active 状态捕获被退出码污染（应只有 inactive 一行）"
  echo user-unit >"$_stest/units/xray-node.service"
  ( PATH="$_stest/bin:$PATH" CONFIG_DIR="$_stest/etc" UNIT_DIR="$_stest/units" backup_unit_orig xray-node.service ) \
    || die "self-test 失败：状态捕获场景 unit 备份失败"
  [[ "$(cat "$_stest/etc/unit-orig/xray-node.service.state")" == "disabled inactive"* ]] \
    || die "self-test 失败：unit 原状态记录被污染（应为单行 disabled inactive[ fragment]）"
  rm -rf "$_stest"
  # 故障注入：快照不完整（无 snapshot-complete）只恢复文件，不动服务/防火墙
  _rbtest="$(mktemp -d)"; mkdir -p "$_rbtest/etc" "$_rbtest/work/rollback" "$_rbtest/bin"
  printf '#!/bin/sh\necho "$@" >>"%s/systemctl-calls"\nexit 0\n' "$_rbtest" >"$_rbtest/bin/systemctl"
  printf '#!/bin/sh\necho "$@" >>"%s/iptables-calls"\nexit 0\n' "$_rbtest" >"$_rbtest/bin/iptables"
  cp "$_rbtest/bin/iptables" "$_rbtest/bin/ip6tables"
  chmod +x "$_rbtest/bin/"*
  echo new >"$_rbtest/etc/config.json"; echo old >"$_rbtest/work/rollback/1"
  printf '1|600|1|f|%s\n' "$_rbtest/etc/config.json" >"$_rbtest/work/rollback/manifest"
  printf 'xray-node\tenabled\tactive\t\n' >"$_rbtest/work/rollback/services"
  _rb_rc=0
  ( PATH="$_rbtest/bin:$PATH" CONFIG_DIR="$_rbtest/etc" TMPDIR_WORK="$_rbtest/work" ROLLBACK_DIR="$_rbtest/work/rollback" \
      INSTALL_STARTED=1 INSTALL_OK=0 ROLLBACK_DONE=0 EXISTING=1
    trap 'install_exit $?' EXIT; die "故障注入：快照未完成中途失败" ) >/dev/null 2>&1 || _rb_rc=$?
  [[ "$_rb_rc" == 1 ]] || die "self-test 失败：快照未完成故障注入退出码 $_rb_rc != 1"
  [[ "$(cat "$_rbtest/etc/config.json")" == old ]] \
    || die "self-test 失败：快照不完整时文件未恢复"
  [[ ! -s "$_rbtest/systemctl-calls" && ! -s "$_rbtest/iptables-calls" ]] \
    || die "self-test 失败：快照不完整时仍动了服务/防火墙（应只恢复文件）"
  rm -rf "$_rbtest"
  # 原子写不写穿符号链接：目标内容不变，目标路径变为普通文件
  _atest="$(mktemp -d)"
  echo user-content >"$_atest/target.txt"
  ln -s "$_atest/target.txt" "$_atest/dest.txt"
  printf 'script-content\n' | write_file_atomic "$_atest/dest.txt" 600
  [[ "$(cat "$_atest/target.txt")" == user-content ]] \
    || die "self-test 失败：原子写写穿符号链接覆盖目标文件"
  [[ -f "$_atest/dest.txt" && ! -L "$_atest/dest.txt" && "$(cat "$_atest/dest.txt")" == script-content \
     && "$(stat -c %a "$_atest/dest.txt")" == 600 ]] \
    || die "self-test 失败：原子写未替换链接本身或权限错误"
  rm -rf "$_atest"
  # 安装锁互斥：持锁期间第二个进程拿不到锁，释放后可拿
  _lktest="$(mktemp -d)"
  ( XND_LOCK_FILE="$_lktest/lock" acquire_install_lock; sleep 2 ) &
  _lk_pid=$!
  for _try in 1 2 3 4 5 6 7 8 9 10; do [[ -e "$_lktest/lock" ]] && break; sleep 0.2; done
  sleep 0.3
  if ( XND_LOCK_FILE="$_lktest/lock" acquire_install_lock ) >/dev/null 2>&1; then
    kill "$_lk_pid" 2>/dev/null; die "self-test 失败：安装锁未互斥（并发进程拿到同一把锁）"
  fi
  wait "$_lk_pid" 2>/dev/null || true
  ( XND_LOCK_FILE="$_lktest/lock" acquire_install_lock ) \
    || die "self-test 失败：安装锁释放后仍拿不到"
  rm -rf "$_lktest"
  # acme cron 去重/卸载清除（crontab 打桩，其他 home 的 acme 任务保留）
  _actest="$(mktemp -d)"; mkdir -p "$_actest/bin"
  cat >"$_actest/bin/crontab" <<'STUB_EOF'
#!/usr/bin/env bash
case "$1" in
  -l) cat "$CRON_STUB_FILE" ;;
  -) cat >"$CRON_STUB_FILE" ;;
  -r) : >"$CRON_STUB_FILE" ;;
esac
STUB_EOF
  chmod +x "$_actest/bin/crontab"
  printf '%s\n' '0 0 * * * "/root/.acme.sh"/acme.sh --cron --home "/root/.acme.sh" > /dev/null' \
    '0 0 * * * "/root/.acme.sh"/acme.sh --cron --home "/root/.acme.sh" > /dev/null' \
    '15 2 * * * "/opt/other/.acme.sh"/acme.sh --cron --home "/opt/other/.acme.sh"' \
    '0 3 * * * /usr/bin/backup' >"$_actest/cron"
  CRON_STUB_FILE="$_actest/cron" PATH="$_actest/bin:$PATH" cleanup_acme_cron_duplicates >/dev/null
  [[ "$(grep -c '/root/.acme.sh' "$_actest/cron")" == 1 ]] \
    || die "self-test 失败：旧 acme cron 条目未去重"
  grep -q '/opt/other/.acme.sh' "$_actest/cron" && grep -q '/usr/bin/backup' "$_actest/cron" \
    || die "self-test 失败：acme cron 去重误删外部任务"
  CRON_STUB_FILE="$_actest/cron" PATH="$_actest/bin:$PATH" remove_acme_cron >/dev/null
  ! grep -q '/root/.acme.sh' "$_actest/cron" \
    || die "self-test 失败：卸载未清除 acme cron 条目"
  grep -q '/opt/other/.acme.sh' "$_actest/cron" \
    || die "self-test 失败：卸载清 acme cron 误删其他 home 任务"
  rm -rf "$_actest"
  # 证书复用校验：SAN 覆盖 + 私钥匹配
  _cetest="$(mktemp -d)"
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 \
    -keyout "$_cetest/key.pem" -out "$_cetest/fullchain.pem" \
    -subj "/CN=node.example.com" -addext "subjectAltName=DNS:node.example.com" >/dev/null 2>&1
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$_cetest/other-key.pem" >/dev/null 2>&1
  acme_cert_usable "$_cetest/fullchain.pem" node.example.com \
    || die "self-test 失败：SAN 覆盖的未到期证书被判不可复用"
  acme_cert_usable "$_cetest/fullchain.pem" other.example.com \
    && die "self-test 失败：SAN 不覆盖的旧证书被判可复用"
  cert_key_match "$_cetest/fullchain.pem" "$_cetest/key.pem" \
    || die "self-test 失败：匹配的证书私钥被判不匹配"
  cert_key_match "$_cetest/fullchain.pem" "$_cetest/other-key.pem" \
    && die "self-test 失败：错配的证书私钥被判匹配"
  rm -rf "$_cetest"
  # ufw 对账：旧端口回收、用户原有规则不记录、新规则放行登记（ufw 打桩）
  _utest2="$(mktemp -d)"; mkdir -p "$_utest2/bin" "$_utest2/etc"
  cat >"$_utest2/bin/ufw" <<'STUB_EOF'
#!/usr/bin/env bash
echo "$@" >>"$UFW_STUB_CALLS"
[[ "$1" == --force ]] && shift
case "$1" in
  status) echo "Status: active"; [[ -f "$UFW_STUB_RULES" ]] && cat "$UFW_STUB_RULES" ;;
  show) [[ -f "$UFW_STUB_RULES" ]] && awk '{print "ufw allow " $1}' "$UFW_STUB_RULES" ;;
  allow) echo "$2 ALLOW IN Anywhere" >>"$UFW_STUB_RULES" ;;
  delete) grep -v "^$3 " "$UFW_STUB_RULES" >"$UFW_STUB_RULES.tmp" 2>/dev/null || true; mv "$UFW_STUB_RULES.tmp" "$UFW_STUB_RULES" ;;
esac
exit 0
STUB_EOF
  chmod +x "$_utest2/bin/ufw"
  printf '%s\n' '443/tcp ALLOW IN Anywhere' '8443/tcp ALLOW IN Anywhere' '22/tcp ALLOW IN Anywhere' >"$_utest2/rules"
  printf '%s\n' '443/tcp' '8443/tcp' >"$_utest2/etc/ufw-rules.txt"
  ( PATH="$_utest2/bin:$PATH" UFW_STUB_CALLS="$_utest2/calls" UFW_STUB_RULES="$_utest2/rules" \
      CONFIG_DIR="$_utest2/etc" reconcile_ufw_rules 443/tcp 18080/tcp 22/tcp ) >/dev/null \
    || die "self-test 失败：ufw 对账执行失败"
  grep -qx '443/tcp' "$_utest2/etc/ufw-rules.txt" && grep -qx '18080/tcp' "$_utest2/etc/ufw-rules.txt" \
    || die "self-test 失败：ufw 对账未登记期望规则"
  ! grep -qx '8443/tcp' "$_utest2/etc/ufw-rules.txt" \
    || die "self-test 失败：ufw 旧端口规则未回收（记录残留）"
  grep -q 'delete allow 8443/tcp' "$_utest2/calls" \
    || die "self-test 失败：ufw 旧端口规则未实际删除"
  ! grep -qx '22/tcp' "$_utest2/etc/ufw-rules.txt" \
    || die "self-test 失败：ufw 用户原有规则被误记录（卸载会误删）"
  # ensure_ufw_80 立即登记新建 80 规则（回滚/卸载可删）
  printf '%s\n' '443/tcp ALLOW Anywhere' >"$_utest2/rules"; : >"$_utest2/calls"
  printf '%s\n' '443/tcp' >"$_utest2/etc/ufw-rules.txt"
  ( PATH="$_utest2/bin:$PATH" UFW_STUB_CALLS="$_utest2/calls" UFW_STUB_RULES="$_utest2/rules" \
      CONFIG_DIR="$_utest2/etc" ACME_STANDALONE=0 ensure_ufw_80 ) >/dev/null \
    || die "self-test 失败：ensure_ufw_80 执行失败"
  grep -qx '80/tcp' "$_utest2/etc/ufw-rules.txt" \
    || die "self-test 失败：80/tcp 新建规则未立即登记"
  rm -rf "$_utest2"
  # 旧端口多源收集：config 损坏时仍从 ufw 记录/汇总/Clash/JSON 收集
  _otest="$(mktemp -d)"; mkdir -p "$_otest/etc"
  echo 'not-json' >"$_otest/etc/config.json"
  printf '%s\n' '8443/tcp' '9443/udp' >"$_otest/etc/ufw-rules.txt"
  printf '%s\n' '节点模式: both（XHTTP+REALITY TCP 10443 + Hysteria2 UDP 11443）' \
    'Sub 短链: https://node.example.com:18080/abc' \
    'JSON 短链: https://node.example.com:18080/abc-json' >"$_otest/summary.txt"
  printf '%s\n' 'proxies:' '  - name: "x"' '    port: 12443' 'rules:' '  - MATCH,DIRECT' >"$_otest/clash.yaml"
  printf '%s\n' '{"outbounds":[{"type":"vless","tag":"xhttp-reality","server_port":13443}]}' >"$_otest/sing-box.json"
  ( EXISTING=1 CONFIG_DIR="$_otest/etc" SUMMARY="$_otest/summary.txt" CLASH_FILE="$_otest/clash.yaml" \
      JSON_FILE="$_otest/sing-box.json" collect_old_ports || exit 9
    [[ " $OLD_TCP_PORTS " == *" 8443 "* && " $OLD_TCP_PORTS " == *" 10443 "* \
       && " $OLD_TCP_PORTS " == *" 18080 "* && " $OLD_TCP_PORTS " == *" 12443 "* \
       && " $OLD_TCP_PORTS " == *" 13443 "* \
       && " $OLD_UDP_PORTS " == *" 9443 "* && " $OLD_UDP_PORTS " == *" 11443 "* ]] ) \
    || die "self-test 失败：旧端口多源收集不完整（config 损坏时应靠 ufw/汇总/Clash/JSON）"
  rm -rf "$_otest"
  # 卸载验证端口去重+进程名区分：22221 重复收集只报一次且认出其他程序，xray 报疑似残留
  _vptest="$(mktemp -d)"; mkdir -p "$_vptest/bin"
  cat >"$_vptest/bin/ss" <<'STUB_EOF'
#!/usr/bin/env bash
case "$1" in
  -tln|-tlnp)
    echo 'State Recv-Q Send-Q Local Address:Port Peer Address:Port Process'
    echo 'LISTEN 0 4096 *:22221 *:* users:(("x-ui",pid=111,fd=10))'
    echo 'LISTEN 0 4096 *:443 *:* users:(("xray",pid=222,fd=10))' ;;
  -uln|-ulnp)
    echo 'State Recv-Q Send-Q Local Address:Port Peer Address:Port Process'
    echo 'UNCONN 0 0 *:443 *:* users:(("xray",pid=222,fd=11))' ;;
esac
STUB_EOF
  chmod +x "$_vptest/bin/ss"
  _vp_out="$(PATH="$_vptest/bin:$PATH" OLD_TCP_PORTS=' 22221 22221 22221 443' OLD_UDP_PORTS=' 443 443' \
    verify_uninstall_ports 2>&1)"
  [[ "$(grep -c 'TCP 22221' <<<"$_vp_out")" == 1 ]] \
    || die "self-test 失败：卸载验证 TCP 22221 重复警告（应只报一次）：$_vp_out"
  grep -q 'TCP 22221 仍由其他程序监听（进程 x-ui，非 x-nd 残留' <<<"$_vp_out" \
    || die "self-test 失败：卸载验证未带进程名区分其他程序：$_vp_out"
  [[ "$(grep -c 'UDP 443' <<<"$_vp_out")" == 1 ]] \
    || die "self-test 失败：卸载验证 UDP 443 重复警告（应只报一次）：$_vp_out"
  grep -q 'TCP 443 仍有程序监听（进程 xray，疑似 x-nd 残留' <<<"$_vp_out" \
    || die "self-test 失败：卸载验证未把 xray 监听报为疑似残留：$_vp_out"
  rm -rf "$_vptest"
  # ufw 缺失残留链核查：无链 rc0（视为已清理）、有链 rc1 带链名、查询失败 rc2
  _uftest="$(mktemp -d)"; mkdir -p "$_uftest/bin" "$_uftest/ufw"
  cat >"$_uftest/bin/iptables" <<'STUB_EOF'
#!/usr/bin/env bash
case "$UFW_STUB_MODE" in
  nochain) printf '%s\n' '-P INPUT ACCEPT' '-A INPUT -j ACCEPT' ;;
  chain) printf '%s\n' '-P INPUT DROP' '-N ufw-user-input' '-A ufw-user-input -p tcp --dport 443 -j ACCEPT' ;;
  fail) exit 1 ;;
esac
STUB_EOF
  cp "$_uftest/bin/iptables" "$_uftest/bin/ip6tables"; chmod +x "$_uftest/bin/"*
  _uf_rc=0; _uf_out="$(PATH="$_uftest/bin:$PATH" UFW_STUB_MODE=nochain ufw_residual_chains)" || _uf_rc=$?
  [[ "$_uf_rc" == 0 && -z "$_uf_out" ]] \
    || die "self-test 失败：ufw 无残留链应 rc0 空输出，实际 rc=$_uf_rc out=$_uf_out"
  _uf_rc=0; _uf_out="$(PATH="$_uftest/bin:$PATH" UFW_STUB_MODE=chain ufw_residual_chains)" || _uf_rc=$?
  [[ "$_uf_rc" == 1 && "$_uf_out" == *'iptables:ufw-user-input'* ]] \
    || die "self-test 失败：ufw 有残留链应 rc1 带链名，实际 rc=$_uf_rc out=$_uf_out"
  _uf_rc=0; PATH="$_uftest/bin:$PATH" UFW_STUB_MODE=fail ufw_residual_chains >/dev/null || _uf_rc=$?
  [[ "$_uf_rc" == 2 ]] \
    || die "self-test 失败：iptables 查询失败应 rc2，实际 rc=$_uf_rc"
  ( UFW_CONFIG_DIR="$_uftest/ufw" ufw_config_present ) \
    && die "self-test 失败：无 ufw 配置文件时 ufw_config_present 应为假"
  touch "$_uftest/ufw/user.rules"
  ( UFW_CONFIG_DIR="$_uftest/ufw" ufw_config_present ) \
    || die "self-test 失败：有 user.rules 时 ufw_config_present 应为真"
  rm -rf "$_uftest"
  # 随机凭据来自 urandom：长度/字符集正确
  _rand_test="$(rand_alnum 24)"
  [[ ${#_rand_test} == 24 && "$_rand_test" =~ ^[A-Za-z0-9]+$ ]] \
    || die "self-test 失败：rand_alnum 长度/字符集错误"
  # 已有普通用户同名 xnd-sub 必须拒绝（id/getent 打桩）
  _sutest="$(mktemp -d)"; mkdir -p "$_sutest/bin"
  cat >"$_sutest/bin/id" <<'STUB_EOF'
#!/bin/sh
case "$1" in -u) echo 1000 ;; *) echo "uid=1000(xnd-sub)" ;; esac
STUB_EOF
  printf '#!/bin/sh\necho "xnd-sub:x:1000:1000::/home/xnd-sub:/bin/bash"\n' >"$_sutest/bin/getent"
  chmod +x "$_sutest/bin/"*
  if ( PATH="$_sutest/bin:$PATH" ensure_sub_user ) >/dev/null 2>&1; then
    die "self-test 失败：普通用户同名 xnd-sub 未拒绝"
  fi
  rm -rf "$_sutest"

  # TLS 慢握手不阻塞：一个客户端只发半截 ClientHello 时，另一请求仍应正常 200
  if command -v python3 >/dev/null && command -v curl >/dev/null; then
    _tlstest="$(mktemp -d)"
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
      -keyout "$_tlstest/key.pem" -out "$_tlstest/cert.pem" -subj "/CN=127.0.0.1" \
      -addext "subjectAltName=IP:127.0.0.1" >/dev/null 2>&1 \
      || die "self-test 失败：TLS 测试证书生成失败（openssl）"
    echo hello-sub >"$_tlstest/sub.txt"; echo 'clash: {}' >"$_tlstest/clash.yaml"; echo '{"outbounds":[]}' >"$_tlstest/sing-box.json"
    build_sub_server_py >"$_tlstest/sub-server.py"
    _tls_port="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
    SUB_PORT="$_tls_port" SUB_PATH=tlspath CLASH_SUB_PATH=tlspath-clash JSON_SUB_PATH=tlspath-json \
      SUB_FILE="$_tlstest/sub.txt" CLASH_SERVE_FILE="$_tlstest/clash.yaml" JSON_SERVE_FILE="$_tlstest/sing-box.json" \
      SUB_CERT="$_tlstest/cert.pem" SUB_KEY="$_tlstest/key.pem" \
      python3 "$_tlstest/sub-server.py" & _tls_pid=$!
    _tls_ready=0
    for _try in 1 2 3 4 5 6 7 8 9 10; do
      curl -k -s --connect-timeout 1 --max-time 2 -o /dev/null "https://127.0.0.1:$_tls_port/tlspath" 2>/dev/null && { _tls_ready=1; break; }
      sleep 0.3
    done
    [[ "$_tls_ready" == 1 ]] || { kill "$_tls_pid" 2>/dev/null; die "self-test 失败：TLS 订阅服务未就绪"; }
    python3 -c 'import socket,sys,time; s=socket.create_connection(("127.0.0.1",int(sys.argv[1]))); s.sendall(b"\x16\x03\x01\x00"); time.sleep(6)' "$_tls_port" & _slow_pid=$!
    sleep 0.5
    _tls_code="$(curl -k -s --connect-timeout 2 --max-time 4 -o /dev/null -w '%{http_code}' "https://127.0.0.1:$_tls_port/tlspath" 2>/dev/null || echo 000)"
    kill "$_slow_pid" "$_tls_pid" 2>/dev/null || true
    wait "$_slow_pid" 2>/dev/null || true; wait "$_tls_pid" 2>/dev/null || true
    [[ "$_tls_code" == 200 ]] \
      || die "self-test 失败：TLS 慢握手阻塞了订阅服务（另一请求返回 $_tls_code，应 200）"
    rm -rf "$_tlstest"
  fi
  log "self-test 回滚行为测试通过（普通模式函数定义 + die 故障注入真恢复 + 失败保留快照/BBR备份/unit状态）"
  # 静态断言只留负向/结构检查：正向"某词存在"的 grep 注释里有词也过，属假覆盖，
  # 已由上方行为测试（配置生成/回滚故障注入/mock/订阅实测）替代；先剔除断言行防假阳性
  _self_src="$(mktemp)"
  { sed -n '1,/^if \[\[ "$SELF_TEST" == 1 \]\]; then/p' "$0"
    sed -n '/^# ---------- 收集输入/,$p' "$0"; } | grep -v 'self-test 失败' >"$_self_src"
  for _bad in 'find /root /tm[p]' 'xray-node-backup-[*]' 'install-xray-node.sh.\[0-9\][*]' \
      'get.acme[.]sh' 'comment "x-nd managed" -j RET''URN' 'echo cubi[c]' 'RANDOM%' \
      'Authorization: Bearer $CF_API_TOK[E]N' 'wrap_socket(server[.]socket' \
      'cat >"$XNODE_BIN"' 'NODE_SUB' 'is-enabled.*|| echo not-found' \
      '--retry 3 --retry-max-time 180 -X POS[T]' '--retry 3 --retry-max-time 180 -X PAT[CH]'; do
    if grep -q -- "$_bad" "$_self_src"; then die "self-test 失败：生产代码含已禁止写法: $_bad"; fi
  done
  [[ "$(head -1 "$_self_src")" == '#!/usr/bin/env bash' ]] || die "self-test 失败：shebang 不在第一行"
  [[ "$(grep -c '^on_install_error()' "$_self_src")" == 1 ]] || die "self-test 失败：on_install_error 重复定义"
  _fn_line="$(grep -n '^on_install_error()' "$_self_src" | cut -d: -f1)"
  _warp_line="$(grep -n '^if \[\[ "$SELF_TEST_WARP" == 1 \]\]; then' "$_self_src" | head -1 | cut -d: -f1)"
  [[ -n "$_fn_line" && -n "$_warp_line" && "$_fn_line" -lt "$_warp_line" ]] \
    || die "self-test 失败：on_install_error 定义在 SELF_TEST_WARP 分支之后/之内"
  grep -q "trap 'install_exit" "$_self_src" || die "self-test 失败：未挂 EXIT trap 回滚"
  grep -q -- '--pre-hook "ufw allow 80/tcp' "$_self_src" || die "self-test 失败：standalone 缺续期 pre-hook"
  grep -q 'add-json) do_add_json' "$_self_src" && grep -q 'update) do_system_update' "$_self_src" \
    && grep -q 'bbr) do_bbr' "$_self_src" && grep -q 'do_uninstall || _ops_rc' "$_self_src" \
    && grep -q '非交互卸载需 ASSUME_YES=1' "$_self_src" \
    || die "self-test 失败：非交互运维入口 --ops 未完整接入"
  grep -q 'clean_hop_chain "$ipt" "$_hop_chain" || _hc_rc' "$_self_src" \
    || die "self-test 失败：卸载 clean_hop_chain errexit 未接住返回码"
  # 生成物检查（比查源码词更真）：订阅服务限速/并发/上限/TLS 线程内握手
  _sub_py="$(build_sub_server_py)"
  for _need in _rate_ok 'Semaphore(32)' MAX_BODY 'MAX_RATE_CLIENTS = 4096' BoundedServer \
      minimum_version 'wrap_socket(request' '_sem.release()' 'timeout = 10'; do
    grep -qF "$_need" <<<"$_sub_py" || die "self-test 失败：订阅服务生成物缺 $_need"
  done
  rm -f "$_self_src"
  log "self-test 静态断言通过（禁止写法/结构/运维入口/订阅生成物）"
  bash -n "$0"
  log "self-test 通过：Xray 配置、路由、Geodata、warp-masque 出站、订阅链接、Clash 配置、sing-box JSON、订阅短链服务、语法均正常"
  exit 0
fi

# ---------- 收集输入 ----------
prompt() { # $1=变量名 $2=提示 $3=默认值
  local var="$1" text="$2" def="${3:-}" val=""
  if [[ -n "${!var:-}" ]]; then return; fi
  if [[ -t 0 ]]; then
    ui_ask "$text"
    [[ -n "$def" ]] && printf ' %s[%s]%s' "$C_GREEN" "$def" "$C_RESET"
    printf ': '
    read -r val || true
  fi
  printf -v "$var" '%s' "${val:-$def}"
}
prompt_secret() { # $1=变量名 $2=提示
  local var="$1" text="$2" val=""
  if [[ -n "${!var:-}" ]]; then return; fi
  if [[ -t 0 ]]; then
    ui_ask "$text"
    printf ' %s（直接回车跳过）%s: ' "$C_DIM" "$C_RESET"
    read -r -s val || true
    echo
  fi
  printf -v "$var" '%s' "$val"
}
prompt_yn() { # $1=变量名 $2=标题 $3=y说明 $4=n说明 $5=y时值 $6=n时值 $7=默认 y|n（默认 y）
  local var="$1" text="$2" ytext="$3" ntext="$4" yval="$5" nval="$6" def="${7:-y}" val=""
  if [[ -n "${!var:-}" ]]; then return; fi
  if [[ -t 0 ]]; then
    while true; do
      ui_ask "$text"
      if [[ "$def" == y ]]; then
        printf '  %s[y]%s %s %s（默认）%s  %s[n]%s %s: ' \
          "$C_GREEN" "$C_RESET" "$ytext" "$C_GREEN" "$C_RESET" \
          "$C_YELLOW" "$C_RESET" "$ntext"
      else
        printf '  %s[y]%s %s  %s[n]%s %s %s（默认）%s: ' \
          "$C_GREEN" "$C_RESET" "$ytext" \
          "$C_YELLOW" "$C_RESET" "$ntext" "$C_GREEN" "$C_RESET"
      fi
      read -r val || die "输入结束（EOF），已取消"
      case "${val:-$def}" in
        y|Y) printf -v "$var" '%s' "$yval"; return ;;
        n|N) printf -v "$var" '%s' "$nval"; return ;;
        *) printf '  %s请输入 y 或 n%s\n' "$C_RED" "$C_RESET" ;;
      esac
    done
  fi
  if [[ "$def" == y ]]; then printf -v "$var" '%s' "$yval"; else printf -v "$var" '%s' "$nval"; fi
}

# ---------- 旧节点补生成 JSON 订阅（--ops add-json） ----------
# 旧版脚本只有 Sub/Clash 两条短链。补生成不重装、不换任何凭据：
# 参数从现有 sub.txt 链接（UUID/公钥/shortId/SNI/XHTTP 路径/Hy2 密码/obfs/端口）
# + clash.yaml（跳跃间隔）还原，订阅端口/路径/证书从 sub.env 读；
# 生成 sing-box.json、更新 sub-server.py 路径表与 sub.env、重启订阅服务自测三条。
# 失败恢复 sub.env/sub-server.py/汇总原样并重启，现有两条订阅不受影响。幂等。
do_add_json() {
  [[ $EUID -eq 0 || "${XND_TEST_HOOKS:-0}" == 1 ]] || die "请用 root 运行：sudo bash $0 --ops add-json"
  command -v jq >/dev/null || die "缺少 jq，无法生成 sing-box JSON（先 apt-get install -y jq）"
  command -v python3 >/dev/null || die "缺少 python3，订阅服务依赖它，无法补生成"
  command -v curl >/dev/null || die "缺少 curl，无法自测订阅短链"
  assert_no_sub_symlinks
  assert_no_symlinks "$JSON_FILE" # JSON 为链接时回滚 cp 会写穿目标
  # 旧版形态兼容（0.8/0.9.14 等历史版本实际写出的文件）：
  # unit 无 "# x-nd managed" 标记、User=root 或 xnd-sub、汇总在 /root/xray-node-summary.txt、
  # 汇总标签 v2rayN 短链、sub.env 值带引号/空格、unit 内联 Environment= 而无 EnvironmentFile。
  local _unit="$UNIT_DIR/xray-node-sub.service"
  [[ -f "$_unit" ]] || _unit="/etc/systemd/system/xray-node-sub.service"
  [[ -f "$_unit" ]] || die "补生成第1步失败：未找到订阅服务 unit（$UNIT_DIR/xray-node-sub.service），订阅未开启或节点未安装，已停止（现有订阅未动）"
  # 认领判定：新版标记，或 ExecStart 指向 sub-server.py，或 EnvironmentFile 指向 sub.env（旧版无标记靠这两条）
  if ! grep -q '^# x-nd managed' "$_unit" \
     && ! grep -qE 'ExecStart=.*sub-server\.py' "$_unit" \
     && ! grep -qE 'EnvironmentFile=.*sub\.env' "$_unit"; then
    die "补生成第1步失败：$_unit 不是 x-nd 订阅服务（无标记且 ExecStart/EnvironmentFile 不指向 sub-server.py/sub.env），拒绝改动同名用户服务，已停止"
  fi
  local _enabled_state _active_state
  _enabled_state="$("$SYSTEMCTL_CMD" is-enabled xray-node-sub 2>/dev/null || true)"
  _active_state="$("$SYSTEMCTL_CMD" is-active xray-node-sub 2>/dev/null || true)"
  if [[ "$_enabled_state" != enabled* && "$_active_state" != active ]]; then
    die "补生成第1步失败：订阅服务 xray-node-sub 未启用且未运行（is-enabled=${_enabled_state:-未知} is-active=${_active_state:-未知}），先 systemctl enable --now xray-node-sub 后再补生成，已停止"
  fi
  # 汇总：新版 /usr/x-nd-summary.txt，旧版 /root/xray-node-summary.txt
  local _summary="$SUMMARY"
  if [[ ! -f "$_summary" && "$SUMMARY" == "/usr/x-nd-summary.txt" && -f "/root/xray-node-summary.txt" ]]; then
    _summary="/root/xray-node-summary.txt"
  fi
  assert_no_symlinks "$_unit" "$_summary" # unit/汇总为链接时回滚 cp 会写穿目标
  [[ -f "$_summary" ]] || die "补生成第2步失败：未找到节点汇总（$SUMMARY 与 /root/xray-node-summary.txt 均无），节点可能未安装，已停止（现有订阅未动）"
  acquire_install_lock

  # 解析订阅环境：sub.env 为主，unit 内联 Environment= 补缺（旧形态）；
  # 白名单逐行，不 source 不 eval；容忍 export 前缀、空格、单/双引号、CRLF
  local SUB_PORT="" SUB_PATH="" CLASH_SUB_PATH="" _existing_json_path="" \
        _sub_file="" _clash_serve="" _json_serve="" _sub_cert="" _sub_key=""
  local _had_env=0; [[ -f "$CONFIG_DIR/sub.env" ]] && _had_env=1
  _add_json_parse_env() { # $1=文件 $2=unit(1 时只认 Environment= 行)
    local _line _k _v
    while IFS= read -r _line || [[ -n "$_line" ]]; do
      _line=${_line%$'\r'}
      if [[ "$2" == 1 ]]; then
        [[ "$_line" =~ ^[[:space:]]*Environment=(.+)$ ]] || continue
        _line="${BASH_REMATCH[1]}"
      fi
      _line="${_line#"${_line%%[![:space:]]*}"}"
      [[ "$_line" == export\ * ]] && _line="${_line#export }"
      [[ "$_line" == *=* ]] || continue
      _k="${_line%%=*}"; _v="${_line#*=}"
      _k="${_k//[[:space:]]/}"
      _v="${_v#"${_v%%[![:space:]]*}"}"; _v="${_v%"${_v##*[![:space:]]}"}"
      if [[ ( "$_v" == \"*\" && ${#_v} -ge 2 ) || ( "$_v" == \'*\' && ${#_v} -ge 2 ) ]]; then
        _v="${_v:1:-1}"
      fi
      case "$_k" in
        SUB_PORT) [[ -n "$SUB_PORT" ]] || SUB_PORT="$_v" ;;
        SUB_PATH) [[ -n "$SUB_PATH" ]] || SUB_PATH="$_v" ;;
        CLASH_SUB_PATH) [[ -n "$CLASH_SUB_PATH" ]] || CLASH_SUB_PATH="$_v" ;;
        JSON_SUB_PATH) [[ -n "$_existing_json_path" ]] || _existing_json_path="$_v" ;;
        SUB_FILE) [[ -n "$_sub_file" ]] || _sub_file="$_v" ;;
        CLASH_SERVE_FILE) [[ -n "$_clash_serve" ]] || _clash_serve="$_v" ;;
        JSON_SERVE_FILE) [[ -n "$_json_serve" ]] || _json_serve="$_v" ;;
        SUB_CERT) [[ -n "$_sub_cert" ]] || _sub_cert="$_v" ;;
        SUB_KEY) [[ -n "$_sub_key" ]] || _sub_key="$_v" ;;
      esac
    done < "$1"
  }
  [[ "$_had_env" == 1 ]] && _add_json_parse_env "$CONFIG_DIR/sub.env" 0
  _add_json_parse_env "$_unit" 1
  # 汇总短链行（标签 Sub/v2rayN/Clash/JSON，半/全角冒号）：派生缺失的端口/路径与 URL 前缀
  local _sum_sub_url="" _sum_clash_url="" _sum_json_url=""
  _sum_sub_url="$(grep -E '^(Sub|v2rayN) 短链[:：]' "$_summary" | grep -oE 'https?://[^[:space:]]+' | head -1 || true)"
  _sum_clash_url="$(grep -E '^Clash 短链[:：]' "$_summary" | grep -oE 'https?://[^[:space:]]+' | head -1 || true)"
  _sum_json_url="$(grep -E '^JSON 短链[:：]' "$_summary" | grep -oE 'https?://[^[:space:]]+' | head -1 || true)"
  _url_path() { printf '%s' "${1##*/}"; }
  _url_port() { printf '%s' "$1" | sed -nE 's#^https?://(\[[^]]*\]|[^/:]+):([0-9]+)/.*#\2#p'; }
  [[ -n "$SUB_PATH" ]] || { [[ -n "$_sum_sub_url" ]] && SUB_PATH="$(_url_path "$_sum_sub_url")"; }
  [[ -n "$CLASH_SUB_PATH" ]] || { [[ -n "$_sum_clash_url" ]] && CLASH_SUB_PATH="$(_url_path "$_sum_clash_url")"; }
  [[ -n "$_existing_json_path" ]] || { [[ -n "$_sum_json_url" ]] && _existing_json_path="$(_url_path "$_sum_json_url")"; }
  [[ "$SUB_PORT" =~ ^[0-9]+$ ]] || { [[ -n "$_sum_sub_url" ]] && SUB_PORT="$(_url_port "$_sum_sub_url")"; }
  SUB_PATH="${SUB_PATH#/}"; SUB_PATH="${SUB_PATH%/}"
  CLASH_SUB_PATH="${CLASH_SUB_PATH#/}"; CLASH_SUB_PATH="${CLASH_SUB_PATH%/}"
  local _missing=""
  [[ "$SUB_PORT" =~ ^[0-9]+$ ]] || _missing="$_missing SUB_PORT"
  [[ -n "$SUB_PATH" ]] || _missing="$_missing SUB_PATH"
  [[ -n "$CLASH_SUB_PATH" ]] || _missing="$_missing CLASH_SUB_PATH"
  [[ -z "$_missing" ]] || die "补生成第2步失败：订阅参数缺失（$_missing），sub.env/unit/汇总短链均未找到，已停止（现有订阅未动）"
  [[ -n "$_sub_file" ]] || _sub_file="$CONFIG_DIR/sub.txt"
  [[ -n "$_clash_serve" ]] || _clash_serve="$CONFIG_DIR/clash.yaml"
  [[ -f "$_clash_serve" ]] || _clash_serve="$CLASH_FILE"
  # sub.txt 缺失时从汇总节点链接行还原（旧版汇总含 vless/hy2 原始链接时）；clash 缺失只影响跳跃间隔
  local _links_tmp=""
  if [[ ! -f "$_sub_file" ]]; then
    _links_tmp="$(mktemp)" || die "补生成第2步失败：临时文件创建失败"
    grep -oE '(vless|hy2|hysteria2)://[^[:space:]]+' "$_summary" >"$_links_tmp" || true
    if [[ -s "$_links_tmp" ]]; then
      _sub_file="$_links_tmp"
    else
      rm -f "$_links_tmp"
      die "补生成第2步失败：未找到现有订阅文件 $_sub_file 且汇总无节点链接，无法还原参数，已停止（现有订阅未动）"
    fi
  fi
  [[ -f "$_clash_serve" ]] || _clash_serve="/dev/null"

  # JSON 路径：已有则复用（幂等不换路径）；否则默认 <Sub路径>-json（JSON_SUB_PATH 环境可指定）
  local _json_path="$_existing_json_path"
  [[ -n "$_json_path" ]] || _json_path="${JSON_SUB_PATH:-$SUB_PATH-json}"
  _json_path="${_json_path#/}"; _json_path="${_json_path%/}"
  [[ "$_json_path" =~ ^[A-Za-z0-9._~-]+$ ]] || die "补生成第2步失败：JSON 短链路径含非法字符：$_json_path"
  if [[ "$_json_path" == "$SUB_PATH" || "$_json_path" == "$CLASH_SUB_PATH" ]]; then
    die "JSON 短链路径 /$_json_path 与现有 Sub/Clash 路径冲突，已停止不覆盖（现有订阅未动）；可用 JSON_SUB_PATH=其他路径 指定后重跑"
  fi

  # 从现有链接还原节点参数（凭据原样复用，绝不重新生成）
  local _params
  _params="$(python3 - "$_sub_file" "$_clash_serve" <<'PYEOF'
import base64, json, re, sys
from urllib.parse import urlparse, parse_qs, unquote
raw = open(sys.argv[1], 'rb').read().strip()
try:
    text = base64.b64decode(raw + b'=' * (-len(raw) % 4)).decode()
except Exception:
    text = raw.decode(errors='replace')
out = {'need_xhttp': 0, 'need_hy2': 0, 'hop_interval': 30}
try:
    clash = open(sys.argv[2]).read()
    m = re.search(r'hop-interval:\s*(\d+)', clash)
    if m: out['hop_interval'] = int(m.group(1))
except Exception:
    pass
for line in text.splitlines():
    line = line.strip()
    if line.startswith('vless://'):
        u = urlparse(line); q = {k: v[0] for k, v in parse_qs(u.query).items()}
        out.update(need_xhttp=1, host=u.hostname or '', uuid=unquote(u.username or ''),
                   xhttp_port=u.port or 443, sni=q.get('sni', ''), pbk=q.get('pbk', ''),
                   sid=q.get('sid', ''), xhttp_path=q.get('path', '').lstrip('/'),
                   split='off', download_host='')
        if q.get('extra'):
            try:
                dl = json.loads(q['extra']).get('downloadSettings', {})
                if dl.get('address'):
                    out['split'] = 'on'; out['download_host'] = dl['address']
            except Exception:
                pass
    elif line.startswith(('hy2://', 'hysteria2://')):
        u = urlparse(line); q = {k: v[0] for k, v in parse_qs(u.query).items()}
        out.update(need_hy2=1, hy2_host=u.hostname or '', hy2_auth=unquote(u.username or ''),
                   hy2_port=u.port or 443, hy2_obfs=q.get('obfs-password', ''),
                   hy2_insecure=1 if q.get('insecure') in ('1', 'true') else 0,
                   hopping='on' if q.get('mport') else 'off', hop_range=q.get('mport', ''))
print(json.dumps(out))
PYEOF
)" || die "解析现有订阅链接失败，已停止（现有订阅未动）"
  _add_json_jq() { printf '%s' "$_params" | jq -r "$1"; }
  NODE_HOST="$(_add_json_jq '.host // .hy2_host // ""')"
  NEED_XHTTP="$(_add_json_jq '.need_xhttp')"; NEED_HY2="$(_add_json_jq '.need_hy2')"
  CLIENT_UUID="$(_add_json_jq '.uuid // ""')"; XHTTP_PORT="$(_add_json_jq '.xhttp_port // 443')"
  REALITY_SNI="$(_add_json_jq '.sni // ""')"; REALITY_PUBLIC_KEY="$(_add_json_jq '.pbk // ""')"
  REALITY_SHORT_ID="$(_add_json_jq '.sid // ""')"; XHTTP_PATH="$(_add_json_jq '.xhttp_path // ""')"
  XHTTP_SPLIT="$(_add_json_jq '.split // "off"')"; XHTTP_DOWNLOAD_HOST="$(_add_json_jq '.download_host // ""')"
  HY2_AUTH="$(_add_json_jq '.hy2_auth // ""')"; HY2_OBFS_PASSWORD="$(_add_json_jq '.hy2_obfs // ""')"
  HY2_PORT="$(_add_json_jq '.hy2_port // 443')"; HY2_INSECURE="$(_add_json_jq '.hy2_insecure // 0')"
  HY2_HOPPING="$(_add_json_jq '.hopping // "off"')"; HY2_HOP_RANGE="$(_add_json_jq '.hop_range // ""')"
  HY2_HOP_INTERVAL="$(_add_json_jq '.hop_interval // 30')"
  [[ -n "$NODE_HOST" && ( "$NEED_XHTTP" == 1 || "$NEED_HY2" == 1 ) ]] \
    || die "现有订阅链接里没有可识别的节点（vless/hy2），已停止（现有订阅未动）"
  if [[ "$NEED_XHTTP" == 1 && ( -z "$CLIENT_UUID" || -z "$REALITY_PUBLIC_KEY" || -z "$XHTTP_PATH" ) ]]; then
    die "现有 XHTTP 链接参数不完整（缺 UUID/公钥/路径），已停止（现有订阅未动）"
  fi
  if [[ "$NEED_HY2" == 1 && -z "$HY2_AUTH" ]]; then # obfs 可缺（旧版无混淆时 sing-box 不写 obfs）
    die "补生成第3步失败：现有 Hy2 链接缺密码，已停止（现有订阅未动）"
  fi

  # 订阅 URL 前缀从汇总短链行取（scheme/host/端口原样，只换路径）；
  # scheme 以汇总为准（旧版 SUB_CERT 空但汇总 https / 反之均以实际短链为准）
  local _prefix="" _scheme=""
  local _any_url="${_sum_sub_url:-${_sum_clash_url:-$_sum_json_url}}"
  if [[ -n "$_any_url" ]]; then
    _prefix="${_any_url%/*}"; _scheme="${_any_url%%://*}"
  else
    _scheme="https"; [[ -n "$_sub_cert" ]] || _scheme="http"
    _prefix="$_scheme://$NODE_HOST:$SUB_PORT"
  fi
  local _json_url="$_prefix/$_json_path"
  # 本机自测 scheme 以订阅服务实际证书为准（汇总 scheme 可能与旧服务不一致）
  local _test_scheme="http"; [[ -n "$_sub_cert" && -f "$_sub_cert" ]] && _test_scheme="https"

  # 备份现有订阅相关文件，失败原样恢复
  local _bak; _bak="$(mktemp -d)" || die "临时目录创建失败"
  [[ "$_had_env" == 1 ]] && cp -a "$CONFIG_DIR/sub.env" "$_bak/sub.env"
  cp -a "$_summary" "$_bak/summary.txt"
  cp -a "$_unit" "$_bak/xray-node-sub.service"
  local _had_py=0 _had_json_serve=0 _had_json_file=0
  [[ -f "$INSTALL_DIR/sub-server.py" ]] && { cp -a "$INSTALL_DIR/sub-server.py" "$_bak/sub-server.py"; _had_py=1; }
  [[ -f "$CONFIG_DIR/sing-box.json" ]] && { cp -a "$CONFIG_DIR/sing-box.json" "$_bak/serve-sing-box.json"; _had_json_serve=1; }
  [[ -f "$JSON_FILE" ]] && { cp -a "$JSON_FILE" "$_bak/usr-sing-box.json"; _had_json_file=1; }
  _add_json_rollback() {
    warn "补生成 JSON 失败，正在恢复现有订阅配置（Sub/Clash 两条不受影响）"
    if [[ "$_had_env" == 1 ]]; then cp -a "$_bak/sub.env" "$CONFIG_DIR/sub.env" 2>/dev/null || true
    else rm -f "$CONFIG_DIR/sub.env"; fi
    cp -a "$_bak/summary.txt" "$_summary" 2>/dev/null || true
    cp -a "$_bak/xray-node-sub.service" "$_unit" 2>/dev/null || true
    "$SYSTEMCTL_CMD" daemon-reload >/dev/null 2>&1 9>&- || true
    if [[ "$_had_py" == 1 ]]; then cp -a "$_bak/sub-server.py" "$INSTALL_DIR/sub-server.py" 2>/dev/null || true
    else rm -f "$INSTALL_DIR/sub-server.py"; fi
    if [[ "$_had_json_serve" == 1 ]]; then cp -a "$_bak/serve-sing-box.json" "$CONFIG_DIR/sing-box.json" 2>/dev/null || true
    else rm -f "$CONFIG_DIR/sing-box.json"; fi
    if [[ "$_had_json_file" == 1 ]]; then cp -a "$_bak/usr-sing-box.json" "$JSON_FILE" 2>/dev/null || true
    else rm -f "$JSON_FILE"; fi
    if [[ "${XND_TEST_HOOKS:-0}" != 1 ]]; then SUB_MODE=on apply_sub_perms || true; fi
    "$SYSTEMCTL_CMD" restart xray-node-sub >/dev/null 2>&1 9>&- || true
    [[ -z "${_links_tmp:-}" ]] || rm -f "$_links_tmp"
    rm -rf "$_bak"
  }

  # 先在临时文件生成并校验，再替换正式文件
  if ! build_singbox_json >"$_bak/sing-box.json.new" \
     || ! jq -e '.outbounds and .route.final' "$_bak/sing-box.json.new" >/dev/null; then
    rm -rf "$_bak"; [[ -z "$_links_tmp" ]] || rm -f "$_links_tmp"; die "sing-box JSON 生成/校验失败，已停止（现有订阅未动）"
  fi
  build_sub_server_py >"$_bak/sub-server.py.new" \
    || { rm -rf "$_bak"; [[ -z "$_links_tmp" ]] || rm -f "$_links_tmp"; die "订阅服务程序生成失败，已停止（现有订阅未动）"; }
  # 新 sub.env：保留原有键，JSON 两键替换/追加；旧形态无 sub.env 时按解析值合成全量
  if [[ "$_had_env" == 1 ]]; then
    grep -vE '^[[:space:]]*(export[[:space:]]+)?(JSON_SUB_PATH|JSON_SERVE_FILE)[[:space:]]*=' "$CONFIG_DIR/sub.env" >"$_bak/sub.env.new" || true
  else
    printf 'SUB_PORT=%s\nSUB_PATH=%s\nCLASH_SUB_PATH=%s\nSUB_FILE=%s\nCLASH_SERVE_FILE=%s\nSUB_CERT=%s\nSUB_KEY=%s\n' \
      "$SUB_PORT" "$SUB_PATH" "$CLASH_SUB_PATH" "$CONFIG_DIR/sub.txt" "$CONFIG_DIR/clash.yaml" \
      "$_sub_cert" "$_sub_key" >"$_bak/sub.env.new"
  fi
  printf 'JSON_SUB_PATH=%s\nJSON_SERVE_FILE=%s\n' "$_json_path" "$CONFIG_DIR/sing-box.json" >>"$_bak/sub.env.new"
  # unit 无 EnvironmentFile 时补一行（旧内联 Environment 形态），否则新 sub-server.py 读不到 JSON 两键
  local _unit_changed=0
  if ! grep -qE '^[[:space:]]*EnvironmentFile=.*sub\.env' "$_unit"; then
    python3 - "$_unit" "$CONFIG_DIR/sub.env" >"$_bak/unit.new" <<'PYEOF' || { rm -rf "$_bak"; [[ -z "$_links_tmp" ]] || rm -f "$_links_tmp"; die "补生成第4步失败：unit 补 EnvironmentFile 失败，已停止（现有订阅未动）"; }
import sys
unit, env = sys.argv[1], sys.argv[2]
lines = open(unit).read().splitlines()
out, done = [], False
for ln in lines:
    out.append(ln)
    if not done and ln.strip() == '[Service]':
        out.append('EnvironmentFile=' + env); done = True
if not done:
    out += ['', '[Service]', 'EnvironmentFile=' + env]
print('\n'.join(out))
PYEOF
    _unit_changed=1
  fi

  # 落盘（原子替换）+ 权限
  if ! copy_file_atomic "$_bak/sing-box.json.new" "$JSON_FILE" 600 \
     || ! copy_file_atomic "$_bak/sing-box.json.new" "$CONFIG_DIR/sing-box.json" 600 \
     || ! copy_file_atomic "$_bak/sub-server.py.new" "$INSTALL_DIR/sub-server.py" 755 \
     || ! copy_file_atomic "$_bak/sub.env.new" "$CONFIG_DIR/sub.env" 600 \
     || ! { [[ "$_unit_changed" == 0 ]] || copy_file_atomic "$_bak/unit.new" "$_unit" 644; }; then
    _add_json_rollback; die "补生成第4步失败：文件落盘失败，已恢复现有订阅配置"
  fi
  [[ "$_unit_changed" == 0 ]] || "$SYSTEMCTL_CMD" daemon-reload >/dev/null 2>&1 9>&- || true
  if [[ "${XND_TEST_HOOKS:-0}" == 1 ]]; then
    chmod 640 "$CONFIG_DIR/sub.env" "$CONFIG_DIR/sing-box.json" 2>/dev/null || true
  else
    SUB_MODE=on apply_sub_perms || { _add_json_rollback; die "订阅文件权限设置失败，已恢复现有订阅配置"; }
  fi

  # 重启订阅服务并自测三条 200；失败回滚
  local _ok=1
  "$SYSTEMCTL_CMD" restart xray-node-sub >/dev/null 2>&1 9>&- || _ok=0
  if [[ "$_ok" == 1 ]]; then
    local _try
    for _try in 1 2 3 4 5; do
      "$SYSTEMCTL_CMD" is-active --quiet xray-node-sub && break
      sleep 1
    done
    "$SYSTEMCTL_CMD" is-active --quiet xray-node-sub || _ok=0
  fi
  local _fail_what=""
  if [[ "$_ok" == 1 ]]; then
    local _p _code _try2
    for _p in "$SUB_PATH" "$CLASH_SUB_PATH" "$_json_path"; do
      _code=""
      for _try2 in 1 2 3; do # 启动竞态/限速 429 时稍等重试
        _code="$(curl -k -s --max-time 5 -o /dev/null -w '%{http_code}' "$_test_scheme://127.0.0.1:$SUB_PORT/$_p" || true)"; [[ -n "$_code" ]] || _code=000
        [[ "$_code" == 200 ]] && break
        sleep 2
      done
      [[ "$_code" == 200 ]] || { _ok=0; _fail_what="路径 /$_p 本机自测 HTTP ${_code:-无响应}"; break; }
    done
    # JSON 路径内容必须是合法 sing-box 配置
    if [[ "$_ok" == 1 ]]; then
      curl -k -fsS --max-time 5 "$_test_scheme://127.0.0.1:$SUB_PORT/$_json_path" 2>/dev/null \
        | jq -e '.outbounds and .route.final' >/dev/null || { _ok=0; _fail_what="JSON 路径内容不是合法 sing-box 配置"; }
    fi
  fi
  if [[ "$_ok" != 1 ]]; then
    _add_json_rollback
    die "补生成第5步失败：订阅服务重启/三条短链自测失败（${_fail_what:-服务未 active，查 journalctl -u xray-node-sub}），已恢复现有 Sub/Clash 订阅（JSON 未补生成）"
  fi

  # 汇总补 JSON 行（已有同行不重复，路径不同则更新该行）
  python3 - "$_summary" "$_json_url" "$JSON_FILE" <<'PYEOF' || { _add_json_rollback; die "汇总文件更新失败，已恢复现有订阅配置"; }
import sys
path, json_url, json_file = sys.argv[1], sys.argv[2], sys.argv[3]
lines = open(path).read().splitlines()
out, done_link, done_file = [], False, False
for ln in lines:
    if ln.startswith('JSON 短链:') or ln.startswith('JSON 短链：'):
        if not done_link:
            out.append('JSON 短链: ' + json_url); done_link = True
        continue
    if ln.startswith('JSON 配置:') or ln.startswith('JSON 配置：'):
        if not done_file:
            out.append('JSON 配置:  ' + json_file); done_file = True
        continue
    out.append(ln)
    if not done_file and (ln.startswith('Clash 配置:') or ln.startswith('Clash 配置：')):
        out.append('JSON 配置:  ' + json_file); done_file = True
    if not done_link and (ln.startswith('Clash 短链:') or ln.startswith('Clash 短链：')):
        out.append('JSON 短链: ' + json_url); done_link = True
if not done_link:
    out.append('JSON 短链: ' + json_url)
open(path + '.xnd-tmp', 'w').write('\n'.join(out) + '\n')
PYEOF
  chmod 600 "$_summary.xnd-tmp" && mv -f "$_summary.xnd-tmp" "$_summary" \
    || { _add_json_rollback; die "汇总文件更新失败，已恢复现有订阅配置"; }
  if [[ "$_summary" != "$SUMMARY" ]]; then
    copy_file_atomic "$_summary" "$SUMMARY" 600 || warn "旧汇总已更新，但同步到 $SUMMARY 失败，App 节点页可能仍看不到 JSON 行"
  fi
  [[ -z "$_links_tmp" ]] || rm -f "$_links_tmp"
  rm -rf "$_bak"
  log "JSON 订阅已补生成（sing-box，三条短链 Sub/Clash/JSON 本机自测 200，现有节点凭据未改）"
  log "JSON 短链: $_json_url"
}

# ---------- 首菜单 ----------
do_system_update() {
  require_root
  acquire_install_lock
  log "系统更新（apt update && apt upgrade -y）"
  if ! { DEBIAN_FRONTEND=noninteractive apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get upgrade -y -qq; }; then
    warn "系统更新未完全成功"
    return 1
  fi
  log "系统更新完成"
}
do_bbr() {
  require_root
  acquire_install_lock
  assert_not_symlink "$INSTALL_DIR" "安装目录 $INSTALL_DIR"
  if ! backup_bbr_prev; then
    warn "无法取得 BBR 原始参数，跳过 BBR 写入（无可靠原值不修改系统参数）"
    return 1
  fi
  write_file_atomic "$BBR_CONF" 644 <<'SYSCTL_EOF'
# x-nd managed
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
SYSCTL_EOF
  local _sysctl_ok=1
  sysctl -p "$BBR_CONF" >/dev/null 2>&1 || { warn "BBR 配置已写但 sysctl -p 生效失败"; _sysctl_ok=0; }
  _bbr_now="$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || echo 未知)"
  if [[ "$_bbr_now" == bbr && "$_sysctl_ok" == 1 ]]; then
    log "BBR 已开启（当前 bbr）"
  else
    warn "BBR 配置已写但当前拥塞控制为 $_bbr_now，未生效（内核可能不支持 bbr）"
    return 1
  fi
}
do_uninstall() {
  assert_no_symlinks "$CONFIG_DIR" "$CERT_DIR" # 符号链接目录卸载会误删目标内容，fail-closed
  assert_not_symlink "$INSTALL_DIR" "安装目录 $INSTALL_DIR"
  require_root
  echo "将删除：服务 xray-node / xray-node-sub / xray-node-hop、$INSTALL_DIR、$CONFIG_DIR、汇总与 Clash/JSON 配置、BBR 配置、跳跃规则、acme cron 条目"
  echo "保留：acme.sh 证书文件、订阅系统用户 xnd-sub（避免 uid 复用，不删）"
  local ans=""
  if [[ "${ASSUME_YES:-}" == 1 ]]; then
    ans=yes # 非交互卸载（--ops uninstall）已由 ASSUME_YES=1 确认，不读 stdin
  else
    read -r -p "输入 yes 确认删除: " ans || true
  fi
  [[ "$ans" == yes ]] || { echo "已取消"; return; }
  acquire_install_lock
  EXISTING=1; collect_old_ports
  local svc ipt _un_fails=()
  # 停服务顺序：先 hop（撤 NAT 转发）→ 订阅 → 节点，避免转发指向已停/已删服务
  for svc in xray-node-hop xray-node-sub xray-node; do
    if [[ -e "$CONFIG_DIR/unit-orig/$svc.service" || -L "$CONFIG_DIR/unit-orig/$svc.service" ]]; then
      # 接管过用户 unit：停脚本服务后恢复原文件+原 enabled/active 状态
      systemctl disable --now "$svc" >/dev/null 2>&1 || true
      if systemctl is-active --quiet "$svc" 2>/dev/null; then
        _un_fails+=("卸载停服务 $svc 失败，仍在运行（原 unit 恢复可能受影响）")
      fi
      if restore_unit_orig "$svc.service"; then
        if systemctl is-active --quiet "$svc" 2>/dev/null; then
          log "已恢复安装前原有 unit $svc.service 及原 enabled/active 状态；该服务现运行的是安装前原有服务（非 x-nd 残留）"
        else
          log "已恢复安装前原有 unit $svc.service 及原 enabled/active 状态（当前未运行）"
        fi
      else
        _un_fails+=("原 unit $svc.service 或其原状态恢复失败，备份保留在 $CONFIG_DIR/unit-orig/$svc.service")
      fi
    elif [[ -f "$UNIT_DIR/$svc.service" ]] && grep -q '^# x-nd managed' "$UNIT_DIR/$svc.service"; then
      systemctl disable --now "$svc" >/dev/null 2>&1 || true
      rm -f "$UNIT_DIR/$svc.service"
    elif [[ -f "$UNIT_DIR/$svc.service" ]]; then
      # 无标记且无接管备份：无法证明是脚本的，不停、不禁用、不删
      warn "unit $svc.service 无 x-nd 标记且无接管备份，视为用户服务保留不动"
    fi
  done
  systemctl daemon-reload >/dev/null 2>&1 || _un_fails+=("systemctl daemon-reload 失败，unit 状态可能未刷新")
  for ipt in iptables ip6tables; do
    if ! command -v "$ipt" >/dev/null; then
      if hop_chain_evidence; then
        _un_fails+=("未找到 $ipt 且旧跳跃配置为 on，跳跃规则可能残留未清理")
      fi
      continue
    fi
    for _hop_chain in XND_HOP XRAY_NODE_HOP; do
      _hc_rc=0; clean_hop_chain "$ipt" "$_hop_chain" || _hc_rc=$? # errexit 下必须接住非零返回码
      case "$_hc_rc" in
        0) ;;
        3) warn "$ipt 同名链 $_hop_chain 非 x-nd 所有，保留不删" ;;
        2) _un_fails+=("$ipt 链 $_hop_chain 仍被外部规则引用，保留整链未清理") ;;
        *) _un_fails+=("$ipt 链 $_hop_chain 清理失败，跳跃规则可能残留") ;;
      esac
    done
  done
  restore_bbr_prev || _un_fails+=("BBR 恢复未完全成功，备份保留在 $CONFIG_DIR/bbr-prev.txt 与 bbr-conf-orig.txt")
  if ! command -v ufw >/dev/null && [[ -s $CONFIG_DIR/ufw-rules.txt ]]; then
    # ufw 未安装时先核查 iptables 是否真有 ufw-* 残留链：无链则记录规则不生效，
    # 视为已清理只提示，不判卸载失败、不为此保留恢复备份；确有残留链才判未完成
    local _ufw_chains="" _ufw_rc=0
    _ufw_chains="$(ufw_residual_chains)" || _ufw_rc=$?
    case "$_ufw_rc" in
      0)
        log "ufw 工具未安装且 iptables 无 ufw 残留链，脚本记录的 ufw 规则未生效，视为已清理"
        if ufw_config_present; then
          warn "$UFW_CONFIG_DIR 配置文件仍在（当前不生效）；日后重装 ufw 前请先清理其中脚本规则：$(paste -sd' ' $CONFIG_DIR/ufw-rules.txt)"
        fi ;;
      1)
        _un_fails+=("ufw 工具缺失但 iptables 仍有 ufw 残留链（$_ufw_chains），规则仍生效；手动清理：apt-get install -y ufw 后逐条 ufw --force delete allow <规则>（规则清单见 $CONFIG_DIR/ufw-rules.txt），或 iptables/ip6tables -F/-X 对应 ufw-* 链，清理后重跑卸载") ;;
      *)
        _un_fails+=("ufw 工具缺失且 iptables 查询失败，无法确认 ufw 残留链是否存在；请手动执行 iptables -S | grep '^-N ufw-' 确认，无输出可忽略本项并删除 $CONFIG_DIR") ;;
    esac
  fi
  if command -v ufw >/dev/null; then
    local rule
    if [[ -f $CONFIG_DIR/ufw-rules.txt ]]; then
      while read -r rule; do
        [[ -n "$rule" ]] || continue
        if ufw_rule_exists "$rule" || ufw show added 2>/dev/null | grep -qx "ufw allow $rule"; then
          ufw --force delete allow "$rule" >/dev/null 2>&1 \
            || _un_fails+=("ufw 规则 $rule 删除失败，规则可能残留（记录保留在 $CONFIG_DIR/ufw-rules.txt）")
        else
          log "ufw 规则 $rule 已不存在（手动删除过），跳过不算失败"
        fi
      done <$CONFIG_DIR/ufw-rules.txt
    else
      warn "无 ufw-rules.txt 记录，无法证明规则由脚本创建，保留现有 ufw 规则不按端口推断删除"
    fi
    rm -f $CONFIG_DIR/ufw-ports-pending.txt
    if (( ${#_un_fails[@]} == 0 )); then
      log "ufw 放行规则已清理（仅脚本新建；pending 参考清单不删规则）"
    else
      warn "ufw 规则未全部清理，见下方失败清单"
    fi
  fi
  rm -rf "$INSTALL_DIR" || _un_fails+=("删除 $INSTALL_DIR 失败，文件可能残留")
  rm -f "$SUMMARY" "$CLASH_FILE" "$JSON_FILE" \
    || _un_fails+=("删除汇总/Clash/JSON 失败，文件可能残留")
  # xnode：有接管备份恢复原命令；脚本生成的删；无标记无备份是用户命令保留不动
  if [[ -e $CONFIG_DIR/xnode-orig || -L $CONFIG_DIR/xnode-orig ]]; then
    if restore_xnode_orig; then
      log "已恢复安装前原有命令 $XNODE_BIN"
    else
      _un_fails+=("原 xnode 恢复失败，备份保留在 $CONFIG_DIR/xnode-orig")
    fi
  elif xnode_is_ours "$XNODE_BIN"; then
    rm -f "$XNODE_BIN" || _un_fails+=("删除脚本 xnode 失败，文件可能残留")
  elif [[ -e "$XNODE_BIN" || -L "$XNODE_BIN" ]]; then
    warn "命令 $XNODE_BIN 无 x-nd 标记且无接管备份，视为用户命令保留不动"
  fi
  remove_acme_cron || _un_fails+=("acme cron 条目清除失败，续期任务可能残留")
  # 卸载验证：脚本服务应已停、脚本 unit 应已删（接管恢复的用户 unit 除外）、
  # 安装目录/汇总/Clash/JSON 应已删；验证不过计入失败清单不假报卸载完成
  for svc in xray-node xray-node-sub xray-node-hop; do
    if [[ ! -e "$CONFIG_DIR/unit-orig/$svc.service" && ! -L "$CONFIG_DIR/unit-orig/$svc.service" ]]; then
      if systemctl is-active --quiet "$svc" 2>/dev/null; then
        _un_fails+=("卸载验证：服务 $svc 仍在运行")
      fi
      if [[ -f "$UNIT_DIR/$svc.service" ]] && grep -q '^# x-nd managed' "$UNIT_DIR/$svc.service"; then
        _un_fails+=("卸载验证：脚本 unit $svc.service 仍存在")
      fi
    fi
  done
  verify_uninstall_ports
  [[ -e "$INSTALL_DIR" ]] && _un_fails+=("卸载验证：$INSTALL_DIR 仍存在")
  [[ -e "$SUMMARY" || -e "$CLASH_FILE" || -e "$JSON_FILE" ]] && _un_fails+=("卸载验证：汇总/Clash/JSON 文件仍存在")
  if (( ${#_un_fails[@]} > 0 )); then
    # 任一恢复失败：保留 $CONFIG_DIR 中的恢复备份，不无条件删除
    warn "卸载有 ${#_un_fails[@]} 项恢复未完成，恢复备份保留在 $CONFIG_DIR（unit-orig/、xnode-orig、bbr-prev.txt、bbr-conf-orig.txt），手动恢复后自行删除该目录："
    printf '  - %s\n' "${_un_fails[@]}" >&2
    return 1
  fi
  rm -rf "$CONFIG_DIR" || { warn "卸载验证：$CONFIG_DIR 删除失败，请手动删除"; return 1; }
  log "卸载完成（acme.sh 证书文件保留，acme cron 已清除）"
}
do_reboot() {
  require_root
  local ans=""
  read -r -p "确认重启系统？输入 yes 重启: " ans || true
  [[ "$ans" == yes ]] || { echo "已取消"; return; }
  log "系统重启中…"
  reboot
}
# 非交互运维入口：在预检/菜单/安装流程之前分发，执行完直接退出，永不进安装；
# 此时安装 EXIT trap 未挂、INSTALL_STARTED=0，运维失败不会误触发安装回滚；
# 互斥锁由各 do_* 内部 acquire_install_lock 取得，与安装/卸载互斥。
if [[ -n "$OPS" ]]; then
  _ops_rc=0
  case "$OPS" in
    update) do_system_update || _ops_rc=$? ;;
    bbr) do_bbr || _ops_rc=$? ;;
    add-json) do_add_json || _ops_rc=$? ;;
    uninstall)
      if [[ "${ASSUME_YES:-}" != 1 && ! -t 0 ]]; then
        echo "[x] 非交互卸载需 ASSUME_YES=1 确认（ASSUME_YES=1 sudo -E bash $0 --ops uninstall），已拒绝，未删除任何内容" >&2
        exit 2
      fi
      do_uninstall || _ops_rc=$? ;;
  esac
  exit "$_ops_rc"
fi
[[ "$DRY_RUN" == 0 ]] && precheck_env
if [[ -t 0 && "$DRY_RUN" == 0 && -z "${ASSUME_YES:-}" ]]; then
  while true; do
    ui_title "XHTTP+REALITY / Hysteria2（无面板）"
    ui_opt 1 "系统更新" "" "" "$C_CYAN"
    ui_opt 2 "安装 BBR" "" "" "$C_CYAN"
    ui_opt 3 "安装节点" "" "默认" "$C_GREEN"
    ui_opt 4 "卸载节点" "" "" "$C_RED"
    ui_opt 5 "系统重启" "" "" "$C_YELLOW"
    ui_opt 0 "退出" "" "" "$C_YELLOW"
    ui_line
    ui_ask "输入 1/2/3/4/5/0"
    printf ' %s[3]%s: ' "$C_GREEN" "$C_RESET"
    read -r _menu_ans || { echo; exit 0; } # EOF 不默认进安装
    case "${_menu_ans:-3}" in
      1) do_system_update || warn "系统更新未完全成功" ;;
      2) do_bbr || warn "BBR 设置未完全成功" ;;
      3) break ;;
      4) do_uninstall || warn "卸载未完全成功，见上方失败清单" ;;
      5) do_reboot ;;
      0) exit 0 ;;
      *) printf '  %s只能选 1/2/3/4/5/0，重新输入%s\n' "$C_RED" "$C_RESET" ;;
    esac
  done
fi

ui_title "Xray 节点搭建（无面板，XHTTP + Hy2）"
prompt DOMAIN "节点域名（如 node.example.com，回车用公网 IP）" ""
DOMAIN="${DOMAIN#https://}"; DOMAIN="${DOMAIN#http://}"; DOMAIN="${DOMAIN%/}"
IP_MODE=0
if [[ -z "$DOMAIN" ]]; then
  IP_MODE=1
  if [[ -z "${PUBLIC_IP:-}" ]]; then
    PUBLIC_IP="$(detect_public_ip 1)"
  fi
  valid_public_ip "$PUBLIC_IP" || die "公网 IP 不合法或非公网地址: $PUBLIC_IP，请用 PUBLIC_IP= 指定公网 IP（特殊部署 ALLOW_NON_GLOBAL_IP=1 放行）"
  NODE_HOST="$PUBLIC_IP"
  log "IP 直连模式: $PUBLIC_IP（自动申请 IP 证书，失败回退自签）"
else
  valid_domain "$DOMAIN" || die "域名格式不对: $DOMAIN"
  NODE_HOST="$DOMAIN"
fi

if [[ -z "${NODE_MODE:-}" && -t 0 ]]; then
  ui_title "请选择节点模式"
  ui_opt 1 "单一 XHTTP+REALITY" "TCP"
  ui_opt 2 "单一 Hysteria2" "UDP"
  ui_opt 3 "全选（XHTTP + Hy2）" "" "默认" "$C_GREEN"
  ui_line
  while true; do
    ui_ask "输入 1/2/3"
    printf ' %s[3]%s: ' "$C_GREEN" "$C_RESET"
    read -r _node_ans || die "输入结束（EOF），已取消"
    case "${_node_ans:-3}" in
      1) NODE_MODE="xhttp"; break ;;
      2) NODE_MODE="hy2"; break ;;
      3) NODE_MODE="both"; break ;;
      *) printf '  %s只能选 1/2/3，重新输入%s\n' "$C_RED" "$C_RESET" ;;
    esac
  done
fi
NODE_HOST_URL="$NODE_HOST"
[[ "$NODE_HOST" == *:* ]] && NODE_HOST_URL="[$NODE_HOST]"
NODE_MODE="${NODE_MODE:-both}"
case "$NODE_MODE" in both|xhttp|hy2) ;; *) die "NODE_MODE 只能是 both/xhttp/hy2" ;; esac
NEED_XHTTP=0; [[ "$NODE_MODE" == both || "$NODE_MODE" == xhttp ]] && NEED_XHTTP=1
NEED_HY2=0; [[ "$NODE_MODE" == both || "$NODE_MODE" == hy2 ]] && NEED_HY2=1

# 端口占用检测（首次安装时用；重装时端口是自己的服务占着，不检测）
# ---------- 端口检查与询问 ----------
port_in_use() { # $1=tcp|udp $2=端口；占用0 空闲1 探测失败2
  [[ -x "$INSTALL_DIR/xray" ]] && return 1
  port_busy "$1" "$2"
}
prompt_port() { # $1=变量名 $2=提示 $3=默认值（默认 443） $4=协议 tcp|udp
  local var="$1" text="$2" def="${3:-443}" proto="${4:-tcp}"
  if [[ -n "${!var:-}" ]]; then return; fi
  while true; do
    prompt "$var" "$text" "$def"
    if [[ "${!var}" =~ ^[0-9]+$ ]] && (( ${!var} >= 1 && ${!var} <= 65535 )); then
      _piu_rc=0; port_in_use "$proto" "${!var}" || _piu_rc=$?
      if [[ "$_piu_rc" == 2 ]]; then
        die "$text ${proto^^} ${!var} 端口占用探测失败，无法确认空闲，已停止"
      elif [[ "$_piu_rc" == 0 ]]; then
        printf '  %s%s %s 已被占用，换一个端口%s\n' "$C_RED" "${proto^^}" "${!var}" "$C_RESET"
      else
        break
      fi
    else
      printf '  %s端口不合法，重新输入%s\n' "$C_RED" "$C_RESET"
    fi
    printf -v "$var" '%s' ""
    [[ -t 0 ]] || die "$var 不合法或已被占用"
  done
}
[[ "$NEED_XHTTP" == 1 ]] && prompt_port XHTTP_PORT "XHTTP 端口（TCP）" 443 tcp
if [[ "$NEED_XHTTP" == 1 ]]; then
  prompt_yn XHTTP_SPLIT "XHTTP 上下行分离（上行 IPv4 / 下行 IPv6，同机）" "开启" "关闭" "on" "off" "n"
  if [[ "$XHTTP_SPLIT" == on && -z "${XHTTP_DOWNLOAD_HOST:-}" ]]; then
    _v6="$(ip -6 addr show scope global 2>/dev/null | awk '/inet6/{print $2}' | cut -d/ -f1 | grep -v '^fe80' | head -1 || true)"
    [[ -n "$_v6" ]] || warn "未检测到本机全局 IPv6，下行入口需手动填写本机 IPv6 或 AAAA 域名"
    prompt XHTTP_DOWNLOAD_HOST "下行入口（本机 IPv6 地址或 AAAA 域名）" "${_v6:-}"
    XHTTP_DOWNLOAD_HOST="${XHTTP_DOWNLOAD_HOST#[}"; XHTTP_DOWNLOAD_HOST="${XHTTP_DOWNLOAD_HOST%]}"
  fi
else
  XHTTP_SPLIT="off"
fi
if [[ "$NEED_HY2" == 1 && "$NEED_XHTTP" == 1 ]]; then
  prompt_port HY2_PORT "Hy2 端口（UDP，回车与 XHTTP 同端口，填别的就是双端口）" "$XHTTP_PORT" udp
elif [[ "$NEED_HY2" == 1 ]]; then
  prompt_port HY2_PORT "Hy2 端口（UDP）" 443 udp
fi
if [[ "$NEED_HY2" == 1 ]]; then
  prompt_yn HY2_HOPPING "Hy2 端口跳跃" "开启" "关闭" "on" "off" "n"
  if [[ "$HY2_HOPPING" == on && -z "${HY2_HOP_RANGE:-}" ]]; then
    while true; do
      prompt HY2_HOP_RANGE "跳跃端口段（起始-结束）" "28000-29000"
      if [[ "$HY2_HOP_RANGE" =~ ^([0-9]+)-([0-9]+)$ ]] \
         && (( BASH_REMATCH[1] >= 1024 && BASH_REMATCH[2] <= 65535 && BASH_REMATCH[1] < BASH_REMATCH[2] )) \
         && (( HY2_PORT < BASH_REMATCH[1] || HY2_PORT > BASH_REMATCH[2] )); then
        break
      fi
      printf '  %s端口段不合法或包含 Hy2 端口 %s，重新输入%s\n' "$C_RED" "$HY2_PORT" "$C_RESET"
      HY2_HOP_RANGE=""
      [[ -t 0 ]] || die "HY2_HOP_RANGE 不合法"
    done
  fi
  if [[ "$HY2_HOPPING" == on && -z "${HY2_HOP_INTERVAL:-}" ]]; then
    while true; do
      prompt HY2_HOP_INTERVAL "跳跃间隔（秒）" "30"
      [[ "$HY2_HOP_INTERVAL" =~ ^[0-9]+$ ]] && (( HY2_HOP_INTERVAL >= 5 && HY2_HOP_INTERVAL <= 3600 )) && break
      printf '  %s间隔不合法（5-3600 秒），重新输入%s\n' "$C_RED" "$C_RESET"
      HY2_HOP_INTERVAL=""
      [[ -t 0 ]] || die "HY2_HOP_INTERVAL 不合法"
    done
  fi
else
  HY2_HOPPING="off"
fi
XHTTP_PORT="${XHTTP_PORT:-443}"
HY2_PORT="${HY2_PORT:-443}"
if [[ "$NEED_XHTTP" == 1 ]]; then
  # 只填 SNI，目标自动识别：域名 -> 域名:443；填 域名:端口 则目标用该端口
  if [[ -z "${REALITY_DEST:-}" ]]; then
    prompt REALITY_SNI "REALITY SNI（目标自动用 域名:443）" "aws.amazon.com"
    REALITY_SNI="${REALITY_SNI#https://}"; REALITY_SNI="${REALITY_SNI#http://}"
    REALITY_SNI="${REALITY_SNI%/}"
    if [[ "$REALITY_SNI" == *:* ]]; then
      REALITY_DEST="$REALITY_SNI"
      REALITY_SNI="${REALITY_SNI%:*}"
    else
      REALITY_DEST="$REALITY_SNI:443"
    fi
  else
    [[ "$REALITY_DEST" == *:* ]] || REALITY_DEST="$REALITY_DEST:443"
    REALITY_SNI="${REALITY_SNI:-${REALITY_DEST%:*}}"
  fi
else
  REALITY_DEST="${REALITY_DEST:-aws.amazon.com:443}"
  REALITY_SNI="${REALITY_SNI:-aws.amazon.com}"
fi
prompt_yn WARP_MODE "出口" "warp-masque" "直连" "warp-masque" "direct"
prompt_yn ROUTING_MODE "服务端路由" "完整写入" "不写" "full" "none"
BBR_MODE="${BBR_MODE:-on}"
prompt_yn SUB_MODE "订阅短链" "开启（自定义端口+路径）" "不开" "on" "off"
if [[ "$SUB_MODE" == on ]]; then
  if [[ -z "${SUB_PORT:-}" ]]; then
    while true; do
      ui_ask "订阅端口"
      printf ' %s（自定义填数字 / 回车随机分配）%s: ' "$C_DIM" "$C_RESET"
      _sub_port_ans=""
      [[ -t 0 ]] && { read -r _sub_port_ans || true; }
      if [[ -n "$_sub_port_ans" ]]; then
        SUB_PORT="$_sub_port_ans"
      else
        while true; do
          SUB_PORT="$(rand_port)"
          [[ "$NEED_XHTTP" == 1 && "$SUB_PORT" == "$XHTTP_PORT" ]] && continue
          _piu_rc=0; port_in_use tcp "$SUB_PORT" || _piu_rc=$?
          [[ "$_piu_rc" == 2 ]] && die "订阅端口占用探测失败，无法确认空闲，已停止"
          [[ "$_piu_rc" == 0 ]] && continue
          break
        done
        printf '      %s→ 随机端口: %s%s\n' "$C_GREEN" "$SUB_PORT" "$C_RESET"
      fi
      if [[ "$SUB_PORT" =~ ^[0-9]+$ ]] && (( SUB_PORT >= 1024 && SUB_PORT <= 65535 )); then
        if [[ "$NEED_XHTTP" == 1 && "$SUB_PORT" == "$XHTTP_PORT" ]]; then
          printf '  %s订阅端口不能和 XHTTP 端口重复（都是 TCP %s），重新输入%s\n' "$C_RED" "$XHTTP_PORT" "$C_RESET"
        elif _piu_rc=0; port_in_use tcp "$SUB_PORT" || _piu_rc=$?; [[ "$_piu_rc" == 2 ]]; then
          die "订阅端口占用探测失败，无法确认空闲，已停止"
        elif [[ "$_piu_rc" == 0 ]]; then
          printf '  %sTCP %s 已被占用，换一个端口%s\n' "$C_RED" "$SUB_PORT" "$C_RESET"
        else
          break
        fi
      else
        printf '  %s端口不合法（1024-65535），重新输入%s\n' "$C_RED" "$C_RESET"
      fi
      SUB_PORT=""
      [[ -t 0 ]] || die "SUB_PORT 不合法"
    done
  fi
  if [[ -z "${SUB_PATH:-}" && -t 0 ]]; then
    ui_ask "Sub 短链路径"
    printf ' %s（自定义输入 / 回车随机生成）%s: ' "$C_DIM" "$C_RESET"
    read -r SUB_PATH || true
  fi
  if [[ -z "${SUB_PATH:-}" ]]; then
    SUB_PATH="$(rand_alnum 16)"
    printf '      %s→ 随机路径: /%s%s\n' "$C_GREEN" "$SUB_PATH" "$C_RESET"
  fi
  SUB_PATH="${SUB_PATH#/}"; SUB_PATH="${SUB_PATH%/}"
  prompt CLASH_SUB_PATH "Clash 短链路径（自定义输入 / 回车默认）" "$SUB_PATH-clash"
  CLASH_SUB_PATH="${CLASH_SUB_PATH#/}"; CLASH_SUB_PATH="${CLASH_SUB_PATH%/}"
  prompt JSON_SUB_PATH "JSON 短链路径（sing-box，自定义输入 / 回车默认）" "$SUB_PATH-json"
  JSON_SUB_PATH="${JSON_SUB_PATH#/}"; JSON_SUB_PATH="${JSON_SUB_PATH%/}"
fi
XRAY_VERSION="${XRAY_VERSION:-latest}"
NEED_CERT=0
[[ "$NEED_HY2" == 1 || "$SUB_MODE" == on ]] && NEED_CERT=1
if [[ "$NEED_CERT" == 1 && "$IP_MODE" == 0 ]]; then
  prompt ACME_EMAIL "acme.sh 邮箱" "admin@$DOMAIN"
elif [[ "$NEED_CERT" == 1 ]]; then
  # IP 模式邮箱不能是 admin@IP（LE 会报 invalidContact），回车不填也可以
  prompt ACME_EMAIL "acme.sh 邮箱（回车不填）" ""
fi
[[ "$IP_MODE" == 1 ]] || prompt_secret CF_API_TOKEN "Cloudflare API token（Zone Read + DNS Edit）"
if [[ -z "${PUBLIC_IP:-}" && "$IP_MODE" == 0 ]]; then
  PUBLIC_IP="$(detect_public_ip)"
fi
if [[ -n "${PUBLIC_IP:-}" ]]; then
  valid_public_ip "$PUBLIC_IP" || die "公网 IP 不合法或非公网地址: $PUBLIC_IP（特殊部署 ALLOW_NON_GLOBAL_IP=1 放行）"
elif [[ -n "${CF_API_TOKEN:-}" ]]; then
  die "探测不到公网 IPv4，请用 PUBLIC_IP= 指定（提前校验，不等装到一半）"
fi

case "$WARP_MODE" in
  warp-masque|masque) WARP_MODE="warp-masque" ;;
  direct|none|直连) WARP_MODE="direct" ;;
  *) die "出口只能选 warp-masque 或 direct（直连）" ;;
esac
case "$ROUTING_MODE" in full|none) ;; *) die "ROUTING_MODE 只能是 full/none" ;; esac
case "$SUB_MODE" in on|off) ;; *) die "SUB_MODE 只能是 on/off" ;; esac
case "${BBR_MODE:-on}" in on|off) ;; *) die "BBR_MODE 只能是 on/off" ;; esac
case "${UPDATE_MODE:-off}" in on|off) ;; *) die "UPDATE_MODE 只能是 on/off" ;; esac
valid_domain "$REALITY_SNI" || die "REALITY_SNI 域名格式不合法: $REALITY_SNI"
[[ -n "${WARP_ENDPOINT:-}" ]] || unset WARP_ENDPOINT
if [[ -n "${WARP_ENDPOINT:-}" ]]; then
  valid_ip "$WARP_ENDPOINT" || valid_domain "$WARP_ENDPOINT" \
    || die "WARP_ENDPOINT 不合法（需 IP 或域名）: $WARP_ENDPOINT"
fi
_dest_host="${REALITY_DEST%:*}"; _dest_port="${REALITY_DEST##*:}"
valid_domain "$_dest_host" || die "REALITY 目标域名格式不合法: $REALITY_DEST"
[[ "$_dest_port" =~ ^[0-9]+$ ]] && (( _dest_port >= 1 && _dest_port <= 65535 )) \
  || die "REALITY 目标端口不合法: $_dest_port（1-65535）"
if [[ -n "${XHTTP_PATH:-}" ]]; then
  _xp="${XHTTP_PATH#/}"
  [[ "$_xp" =~ ^[A-Za-z0-9/_-]+$ && "$_xp" != *".."* ]] \
    || die "XHTTP_PATH 只能含字母、数字、/、-、_ 且不能含 ..: $XHTTP_PATH"
fi
case "$HY2_HOPPING" in on|off) ;; *) die "HY2_HOPPING 只能是 on/off" ;; esac
case "${XHTTP_SPLIT:-off}" in on|off) ;; *) die "XHTTP_SPLIT 只能是 on/off" ;; esac
if [[ "${XHTTP_SPLIT:-off}" == on ]]; then
  [[ -n "${XHTTP_DOWNLOAD_HOST:-}" ]] || die "上下行分离需要 XHTTP_DOWNLOAD_HOST（本机 IPv6 或 AAAA 域名）"
  valid_ip "$XHTTP_DOWNLOAD_HOST" || valid_domain "$XHTTP_DOWNLOAD_HOST" \
    || die "下行入口不合法（需有效 IPv6/IPv4 地址或域名）: $XHTTP_DOWNLOAD_HOST"
  if valid_domain "$XHTTP_DOWNLOAD_HOST"; then
    # 分离下行靠 AAAA 到达本机 IPv6：无 AAAA 客户端下行连不上，提前 warn
    if command -v python3 >/dev/null; then
      timeout 5 python3 -c 'import socket,sys; socket.getaddrinfo(sys.argv[1],None,socket.AF_INET6)' \
        "$XHTTP_DOWNLOAD_HOST" >/dev/null 2>&1 \
        || warn "下行域名 $XHTTP_DOWNLOAD_HOST 未查到 AAAA 记录（或 DNS 查询失败），上下行分离下行可能连不上，确认已添加 AAAA 指向本机 IPv6"
    elif command -v getent >/dev/null; then
      getent ahostsv6 "$XHTTP_DOWNLOAD_HOST" >/dev/null 2>&1 \
        || warn "下行域名 $XHTTP_DOWNLOAD_HOST 未查到 AAAA 记录，上下行分离下行可能连不上"
    fi
  elif [[ "$XHTTP_DOWNLOAD_HOST" != *:* ]]; then
    warn "下行入口 $XHTTP_DOWNLOAD_HOST 是 IPv4，上下行分离下行应为本机 IPv6 地址或 AAAA 域名"
  fi
fi
if [[ "$HY2_HOPPING" == on ]]; then
  HY2_HOP_RANGE="${HY2_HOP_RANGE:-28000-29000}"
  [[ "$HY2_HOP_RANGE" =~ ^([0-9]+)-([0-9]+)$ ]] || die "跳跃端口段格式应为 起始-结束，如 28000-29000"
  _hop_lo="${BASH_REMATCH[1]}"; _hop_hi="${BASH_REMATCH[2]}"
  (( _hop_lo >= 1024 && _hop_hi <= 65535 && _hop_lo < _hop_hi )) \
    || die "跳跃端口段不合法: $HY2_HOP_RANGE（1024-65535，起始小于结束）"
  (( _hop_hi - _hop_lo + 1 <= 20000 )) \
    || die "跳跃端口段过大: $HY2_HOP_RANGE（上限 20000 个端口，整段 UDP 都会转发到 Hy2）"
  (( HY2_PORT < _hop_lo || HY2_PORT > _hop_hi )) \
    || die "跳跃端口段不能包含 Hy2 端口 $HY2_PORT"
  HY2_HOP_INTERVAL="${HY2_HOP_INTERVAL:-30}"
  [[ "$HY2_HOP_INTERVAL" =~ ^[0-9]+$ ]] && (( HY2_HOP_INTERVAL >= 5 && HY2_HOP_INTERVAL <= 3600 )) \
    || die "跳跃间隔不合法: $HY2_HOP_INTERVAL（5-3600 秒）"
fi
if [[ "$SUB_MODE" == on ]]; then
  [[ "$SUB_PORT" =~ ^[0-9]+$ ]] && (( SUB_PORT >= 1024 && SUB_PORT <= 65535 )) \
    || die "订阅端口不合法: $SUB_PORT"
  [[ "$NEED_XHTTP" == 0 || "$SUB_PORT" != "$XHTTP_PORT" ]] \
    || die "订阅端口不能和 XHTTP 端口相同（都是 TCP）"
  [[ "$SUB_PATH" =~ ^[A-Za-z0-9_-]+$ ]] || die "Sub 短链路径只能是字母、数字、-、_"
  [[ "$CLASH_SUB_PATH" =~ ^[A-Za-z0-9_-]+$ ]] || die "Clash 短链路径只能是字母、数字、-、_"
  [[ "$JSON_SUB_PATH" =~ ^[A-Za-z0-9_-]+$ ]] || die "JSON 短链路径只能是字母、数字、-、_"
  [[ "$SUB_PATH" != "$CLASH_SUB_PATH" && "$SUB_PATH" != "$JSON_SUB_PATH" \
     && "$CLASH_SUB_PATH" != "$JSON_SUB_PATH" ]] || die "三条短链路径不能相同"
fi
[[ "$XRAY_VERSION" == latest || "$XRAY_VERSION" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] \
  || die "XRAY_VERSION 格式应为 latest 或 vX.Y.Z"
for _p in "$XHTTP_PORT" "$HY2_PORT"; do
  [[ "$_p" =~ ^[0-9]+$ ]] && (( _p >= 1 && _p <= 65535 )) \
    || die "节点端口不合法: $_p"
done
NODE_DESC=""
[[ "$NEED_XHTTP" == 1 ]] && NODE_DESC="XHTTP+REALITY TCP $XHTTP_PORT（目标 $REALITY_DEST，SNI $REALITY_SNI$([[ "${XHTTP_SPLIT:-off}" == on ]] && echo "，上下行分离下行 $XHTTP_DOWNLOAD_HOST" || true)）"
if [[ "$NEED_HY2" == 1 ]]; then
  [[ -n "$NODE_DESC" ]] && NODE_DESC="$NODE_DESC + "
  NODE_DESC="${NODE_DESC}Hysteria2 UDP $HY2_PORT（Salamander 混淆$([[ "$HY2_HOPPING" == on ]] && echo "，端口跳跃 $HY2_HOP_RANGE/${HY2_HOP_INTERVAL:-30}s" || true)）"
fi

# 预检前移：计划确认前就查已有安装、旧端口占用、符号链接（dry-run 只读跳过端口实测）
EXISTING=0
[[ -x "$INSTALL_DIR/xray" ]] && EXISTING=1
if [[ "$EXISTING" == 1 ]]; then
  log "检测到已有 xray-node 安装：默认全新重装（直接覆盖，全部凭据重新生成）"
fi
collect_old_ports
if [[ "$DRY_RUN" == 0 ]]; then
  [[ "$NEED_CERT" == 0 ]] || assert_not_symlink /root/.acme.sh "acme.sh 目录 /root/.acme.sh"
  [[ "$NEED_XHTTP" == 1 ]] && check_port_free tcp "$XHTTP_PORT" "XHTTP 端口"
  [[ "$NEED_HY2" == 1 ]] && check_port_free udp "$HY2_PORT" "Hy2 端口"
  [[ "$SUB_MODE" == on ]] && check_port_free tcp "$SUB_PORT" "订阅端口"
fi

ui_title "搭建计划"
cat <<EOF
  ${C_BOLD}节点${C_RESET}    $NODE_HOST（$([[ "$IP_MODE" == 1 ]] && echo "IP 直连" || echo "灰云直连")）
  ${C_BOLD}协议${C_RESET}    $NODE_DESC
  ${C_BOLD}出口${C_RESET}    $([[ "$WARP_MODE" == warp-masque ]] && echo "warp-masque（注册 WARP 设备，兜底/STUN 走 WARP）" || echo "VPS 直连")
  ${C_BOLD}路由${C_RESET}    $ROUTING_MODE（完整 9 条 + Geodata 每天 04:00 自动更新）
  ${C_BOLD}版本${C_RESET}    Xray-core $XRAY_VERSION（官方）
  ${C_BOLD}证书${C_RESET}    $([[ "$NEED_CERT" == 0 ]] && echo "不需要（单 XHTTP+REALITY 且不开短链）" || ([[ "$IP_MODE" == 1 ]] && echo "LE IP 证书（80 验证，失败回退自签）" || ([[ -n "${CF_API_TOKEN:-}" ]] && echo "acme.sh DNS 验证 + 自动建灰云 A 记录" || echo "acme.sh 80 端口验证（域名需先指向本机）")))
  ${C_BOLD}订阅${C_RESET}    $([[ "$SUB_MODE" == on ]] && echo "短链服务 TCP $SUB_PORT，路径 /$SUB_PATH、/$CLASH_SUB_PATH 与 /$JSON_SUB_PATH（HTTPS，自签需跳过验证）" || echo "不开启短链，只打印链接 + Clash/JSON 配置文件")
EOF
ui_line
if [[ "$DRY_RUN" == 1 ]]; then
  log "dry-run：未改动系统。正式运行去掉 --dry-run 即可。"
  exit 0
fi
if [[ "${ASSUME_YES:-0}" != 1 ]]; then
  [[ -t 0 ]] || die "非交互环境请加 ASSUME_YES=1"
  ui_ask "确认开始？"
  printf ' %s[y]%s 开始  %s[N]%s 取消（默认）: ' "$C_GREEN" "$C_RESET" "$C_YELLOW" "$C_RESET"
  read -r ans
  [[ "$ans" =~ ^[Yy]$ ]] || die "已取消"
fi

# 确认后加安装互斥锁并复检（预检到确认之间状态可能变化；锁防并发脚本互相覆盖）
acquire_install_lock
precheck_env
EXISTING=0; [[ -x "$INSTALL_DIR/xray" ]] && EXISTING=1 # 加锁后重算，防预检到确认间状态变化
collect_old_ports
[[ "$NEED_XHTTP" == 1 ]] && check_port_free tcp "$XHTTP_PORT" "XHTTP 端口"
[[ "$NEED_HY2" == 1 ]] && check_port_free udp "$HY2_PORT" "Hy2 端口"
[[ "$SUB_MODE" == on ]] && check_port_free tcp "$SUB_PORT" "订阅端口"
TMPDIR_WORK="$(TMPDIR=/tmp mktemp -d /tmp/x-nd.XXXXXX)" # 不受环境 TMPDIR 影响，清理白名单只认 /tmp
chmod 700 "$TMPDIR_WORK"
INSTALL_STARTED=1
trap 'install_exit $?' EXIT
trap 'ERR_LINE=$LINENO' ERR
trap 'exit 130' INT
trap 'exit 143' TERM
ROLLBACK_DIR="$TMPDIR_WORK/rollback"
# 回滚四类快照：文件 / 服务状态(enabled+active) / 系统参数(BBR运行值) / 防火墙(ufw+hop链)；
# 临时目录，成功后随 tmp 清理，不留备份目录。失败时原不存在的新文件删除。
mkdir -p "$ROLLBACK_DIR"
: >"$ROLLBACK_DIR/manifest"
_rb_idx=0
for _f in "$CONFIG_DIR/config.json" "$CONFIG_DIR/sub.env" "$CONFIG_DIR/sub.txt" \
          "$CONFIG_DIR/clash.yaml" "$CONFIG_DIR/sing-box.json" "$CONFIG_DIR/warp-reg.json" \
          "$CONFIG_DIR/ufw-rules.txt" "$CONFIG_DIR/ufw-ports-pending.txt" \
          "$CONFIG_DIR/bbr-prev.txt" "$CONFIG_DIR/bbr-conf-orig.txt" \
          "$CERT_DIR/key.pem" "$CERT_DIR/fullchain.pem" \
          "$INSTALL_DIR/xray" "$INSTALL_DIR/hop.sh" "$INSTALL_DIR/sub-server.py" \
          "$INSTALL_DIR/geoip.dat" "$INSTALL_DIR/geosite.dat" \
          "$BBR_CONF" \
          /etc/systemd/system/xray-node.service /etc/systemd/system/xray-node-sub.service \
          /etc/systemd/system/xray-node-hop.service /usr/x-nd-summary.txt /usr/x-nd-clash.yaml \
          /usr/x-nd-sing-box.json \
          /usr/local/bin/xnode "$CONFIG_DIR/unit-orig" "$CONFIG_DIR/xnode-orig" \
          /etc/apt/sources.list.d/cloudflared.list /etc/apt/sources.list.d/cloudflared.list.bak-xnd; do
  _rb_add "$_f" || die "回滚快照备份失败: $_f，已停止安装（快照不完整不继续）"
done
# 配置/证书目录本身的属主属组权限入快照（订阅权限设置会改 750+xnd-sub 组，失败须恢复）
_rb_add_dir_meta "$CERT_DIR"
_rb_add_dir_meta "$CONFIG_DIR"
# acme.sh 整目录快照（账户/全局状态/证书全含）；备份失败停安装，不只记清单
_rb_add "/root/.acme.sh" || die "acme.sh 状态快照备份失败，已停止安装（不继续以免失败无法回滚）"
: >"$ROLLBACK_DIR/services"
for _svc in xray-node xray-node-sub xray-node-hop; do
  printf '%s\t%s\t%s\t%s\n' "$_svc" \
    "$(svc_state is-enabled "$_svc")" "$(svc_state is-active "$_svc")" \
    "$(systemctl show -p FragmentPath --value "$_svc" 2>/dev/null || true)" >>"$ROLLBACK_DIR/services"
done
# 系统参数：BBR 安装前运行值
# 读取失败记录空值，回滚时跳过（不猜 cubic/fq_codel 覆盖真实状态）
{
  echo "tcp_congestion_control=$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || true)"
  echo "default_qdisc=$(sysctl -n net.core.default_qdisc 2>/dev/null || true)"
} >"$ROLLBACK_DIR/sysparams"
# 防火墙：ufw 规则清单 + hop 链状态（v4/v6 分开存）
: >"$ROLLBACK_DIR/ufw-before"
if command -v ufw >/dev/null; then
  if ufw status 2>/dev/null | grep -q "Status: active"; then
    ufw status 2>/dev/null | awk '$2=="ALLOW" && $3=="IN" && $4 ~ /^Anywhere/{print $1} $3=="ALLOW" && $4=="IN" && $5 ~ /^Anywhere/{print $1}' >"$ROLLBACK_DIR/ufw-before" || true
  else
    ufw show added 2>/dev/null | sed -n 's/^ufw allow //p' >"$ROLLBACK_DIR/ufw-before" || true
  fi
fi
for _ipt in iptables ip6tables; do
  for _hop_chain in XND_HOP XRAY_NODE_HOP; do
    : >"$ROLLBACK_DIR/hop-before-$_ipt-$_hop_chain"
    if command -v "$_ipt" >/dev/null && "$_ipt" -w 5 -t nat -S "$_hop_chain" >/dev/null 2>&1; then
      "$_ipt" -w 5 -t nat -S "$_hop_chain" >"$ROLLBACK_DIR/hop-before-$_ipt-$_hop_chain" 2>/dev/null || true
      "$_ipt" -w 5 -t nat -S PREROUTING 2>/dev/null | grep -w "$_hop_chain" >>"$ROLLBACK_DIR/hop-before-$_ipt-$_hop_chain" || true
    fi
  done
done
# 外部修改记录：root crontab（acme cron）与 cron 服务原状态；xnd-sub 用户为资产保留不回滚
if command -v crontab >/dev/null; then
  _cron_snap="$(read_root_crontab)" || die "快照读取 crontab 失败，已停止安装（不把读失败当空表）"
  if [[ -n "$_cron_snap" ]]; then
    printf '%s\n' "$_cron_snap" >"$ROLLBACK_DIR/root-crontab"; echo existed >"$ROLLBACK_DIR/root-crontab.state"
  else
    : >"$ROLLBACK_DIR/root-crontab"; echo absent >"$ROLLBACK_DIR/root-crontab.state"
  fi
else
  : >"$ROLLBACK_DIR/root-crontab"; echo absent >"$ROLLBACK_DIR/root-crontab.state"
fi
: >"$ROLLBACK_DIR/root-crontab.script-added" # 脚本实际新增 crontab 行记录（回滚按此差异删除）
printf '%s %s\n' "$(svc_state is-enabled cron)" "$(svc_state is-active cron)" >"$ROLLBACK_DIR/cron-service.state"
# 快照全部捕获完成才写标记；此前失败回滚只恢复文件（见 on_install_error）
: >"$ROLLBACK_DIR/snapshot-complete" || die "回滚快照完成标记写入失败，已停止安装"
[[ "$EXISTING" == 1 ]] && log "已备份旧状态快照到临时目录（失败自动回滚，成功自动清理）"

# ---------- 系统准备 ----------
log "安装依赖"
export DEBIAN_FRONTEND=noninteractive
if ! apt-get update -y; then
  if [[ -f /etc/apt/sources.list.d/cloudflared.list ]]; then
    warn "apt update 失败，临时禁用 cloudflared 源（备份）后重试"
    mv /etc/apt/sources.list.d/cloudflared.list /etc/apt/sources.list.d/cloudflared.list.bak-xnd
    if apt-get update -y; then
      # 不长期静默禁用：恢复原源再验证，成功说明非该源问题
      mv /etc/apt/sources.list.d/cloudflared.list.bak-xnd /etc/apt/sources.list.d/cloudflared.list
      if apt-get update -y; then
        log "恢复 cloudflared 源后 apt update 正常，首次失败非该源造成，已保留原源"
      else
        mv /etc/apt/sources.list.d/cloudflared.list /etc/apt/sources.list.d/cloudflared.list.bak-xnd
        apt-get update -y || true
        warn "cloudflared 源确有问题，已禁用，备份在 /etc/apt/sources.list.d/cloudflared.list.bak-xnd，修复后改回"
      fi
    else
      mv /etc/apt/sources.list.d/cloudflared.list.bak-xnd /etc/apt/sources.list.d/cloudflared.list
      die "apt update 仍失败，已恢复 cloudflared 源；检查其他软件源/网络后重跑"
    fi
  else
    die "apt update 失败，检查软件源/网络后重跑"
  fi
fi
if [[ "${UPDATE_MODE:-off}" == on ]]; then
  log "系统更新（UPDATE_MODE=on，apt-get upgrade）"
  apt-get upgrade -y -o Dpkg::Options::=--force-confold || warn "系统更新未完全成功"
fi
_deps="curl wget unzip jq python3 ca-certificates iproute2 openssl cron socat qrencode"
[[ "$HY2_HOPPING" == on ]] && _deps="$_deps iptables"
apt-get install -y -o Dpkg::Options::=--force-confold $_deps
if [[ "$HY2_HOPPING" == on ]] && ! command -v iptables >/dev/null; then
  die "端口跳跃需要 iptables 但安装后仍未找到，已停止（不静默跳过报成功）"
fi
systemctl enable --now cron >/dev/null 2>&1 || true
if [[ "$NEED_CERT" == 1 ]] && ! systemctl is-active --quiet cron; then
  die "cron 服务未运行，acme 证书无法自动续期，已停止（修复 cron 后重跑）"
fi

if [[ -z "${PUBLIC_IP:-}" ]]; then
  PUBLIC_IP="$(detect_public_ip)"
fi
if [[ -n "${CF_API_TOKEN:-}" && -z "${PUBLIC_IP:-}" ]]; then
  die "探测不到公网 IPv4，请用 PUBLIC_IP= 指定"
fi
[[ -z "${PUBLIC_IP:-}" ]] || valid_public_ip "$PUBLIC_IP" || die "公网 IP 不合法或非公网地址: $PUBLIC_IP（特殊部署 ALLOW_NON_GLOBAL_IP=1 放行）"
PUBLIC_IP="${PUBLIC_IP:-未知}"

# ---------- Cloudflare DNS：节点灰云 A 记录（IP 模式整块跳过，残留 token 不触发） ----------
if [[ "$IP_MODE" == 0 && -n "${CF_API_TOKEN:-}" ]]; then
  # token 从第一次请求就走 600 临时配置文件，不进 curl 命令行（进程列表可见）；EXIT trap 删临时目录
  _cfg="$TMPDIR_WORK/cf-curl.cfg"
  ( umask 077; printf 'header = "Authorization: Bearer %s"\nheader = "Content-Type: application/json"\n' \
      "$CF_API_TOKEN" >"$_cfg" ); chmod 600 "$_cfg"
  _zone_name="$DOMAIN" _zone_resp=""
  while [[ "$_zone_name" == *.* ]]; do
    _zone_resp="$(curl -sSL --connect-timeout 15 --max-time 60 --retry 3 --retry-max-time 180 -K "$_cfg" \
      "https://api.cloudflare.com/client/v4/zones?name=$_zone_name" || true)"
    # API 错误（权限/限流）不逐级剥域名猜 Zone，只在 success 且结果为空时剥一级
    jq -e '.success == true' >/dev/null 2>&1 <<<"$_zone_resp" \
      || die "Cloudflare Zone 查询失败（不剥域名猜测防写错 Zone）：$(jq -r '.errors[0].message // "响应非 JSON/网络错误"' <<<"$_zone_resp" 2>/dev/null || echo 响应非JSON)"
    grep -q '"id"' <<<"$_zone_resp" && break
    _zone_name="${_zone_name#*.}"
  done
  jq -e . >/dev/null 2>&1 <<<"$_zone_resp" || die "Cloudflare API 返回非 JSON（网络/代理问题），响应前200字: ${_zone_resp:0:200}"
  CF_ZONE_ID="$(jq -r '.result[0].id // empty' <<<"$_zone_resp" 2>/dev/null || true)"
  [[ -n "$CF_ZONE_ID" ]] || die "查不到 Zone ID，检查 token 的 Zone Read 权限与域名"
  log "Zone ID 自动查询: $CF_ZONE_ID"
  # A 记录内容必须是 IPv4：PUBLIC_IP 探测已强制 curl -4，用户指定 IPv6 时在此拒绝
  if [[ "$PUBLIC_IP" == *:* ]] || ! valid_ip "$PUBLIC_IP"; then
    die "域名模式 A 记录需要公网 IPv4，当前 PUBLIC_IP=$PUBLIC_IP 不合法，请用 PUBLIC_IP= 指定 IPv4"
  fi
  # AAAA 冲突检查：同名 AAAA 指向别处时客户端可能走 IPv6 连到错误机器；
  # 查询失败 fail-closed，有 AAAA 且不等于本机 IPv6 时停止要求人工处理
  _aaaa_resp="$(curl -sS --connect-timeout 15 --max-time 60 -K "$_cfg" \
    "https://api.cloudflare.com/client/v4/zones/$CF_ZONE_ID/dns_records?type=AAAA&name=$NODE_HOST" || true)"
  if ! jq -e '.success == true' >/dev/null 2>&1 <<<"$_aaaa_resp"; then
    die "查 AAAA 记录失败，已停止 DNS 修改（无法确认 IPv6 冲突）：$(jq -r '.errors[0].message // "响应非 JSON/网络错误"' <<<"$_aaaa_resp" 2>/dev/null || echo 响应非JSON)"
  fi
  _aaaa_list="$(jq -r '.result[].content' <<<"$_aaaa_resp" 2>/dev/null || true)"
  if [[ -n "$_aaaa_list" ]]; then
    _local_v6="$(ip -6 addr show scope global 2>/dev/null | awk '/inet6/{print $2}' | cut -d/ -f1 | grep -v '^fe80' || true)"
    _aaaa_conflict=""
    while read -r _aaaa; do
      [[ -n "$_aaaa" ]] || continue
      grep -qx "$_aaaa" <<<"$_local_v6" || _aaaa_conflict="$_aaaa_conflict $_aaaa"
    done <<<"$_aaaa_list"
    [[ -z "${_aaaa_conflict// }" ]] \
      || die "Cloudflare 上 $NODE_HOST 有 AAAA 记录指向非本机 IPv6（$_aaaa_conflict），客户端可能走 IPv6 连错机器，已停止 DNS 修改；请删除/修正 AAAA 后重跑（本机 IPv6: ${_local_v6:-无}）"
    log "AAAA 记录指向本机 IPv6，保留"
  fi
  log "创建/更新 A 记录 $NODE_HOST -> $PUBLIC_IP（灰云）"
  _existing_resp="$(curl -sS --connect-timeout 15 --max-time 60 -K "$_cfg" \
    "https://api.cloudflare.com/client/v4/zones/$CF_ZONE_ID/dns_records?type=A&name=$NODE_HOST" || true)"
  # 查询失败≠查不到：失败时停止 DNS 修改，绝不盲 POST 重复创建
  if ! jq -e '.success == true' >/dev/null 2>&1 <<<"$_existing_resp"; then
    die "查 A 记录失败，已停止 DNS 修改（不盲目创建防重复）：$(jq -r '.errors[0].message // "响应非 JSON/网络错误"' <<<"$_existing_resp" 2>/dev/null || echo 响应非JSON)（检查 token 的 DNS 编辑权限后重跑）"
  fi
  _existing_count="$(jq -r '.result | length' <<<"$_existing_resp" 2>/dev/null || echo 0)"
  if [[ "$_existing_count" =~ ^[0-9]+$ ]] && (( _existing_count > 1 )); then
    die "Cloudflare 上 $NODE_HOST 有 $_existing_count 条 A 记录，不盲改其中一条，已停止 DNS 修改，请先在面板只保留一条后重跑：$(jq -r '.result[] | "\(.id) \(.content) proxied=\(.proxied)"' <<<"$_existing_resp" | tr '\n' ';')"
  fi
  _existing_id="$(jq -r '.result[0].id // empty' <<<"$_existing_resp" 2>/dev/null || true)"
  # 改前保存 A 记录原内容到回滚快照，失败时恢复原记录/删除新建；保存失败停（无快照不改 DNS）
  jq -n --arg zone "$CF_ZONE_ID" --argjson resp "$_existing_resp" \
    '{zone_id:$zone, record:($resp.result[0] // null), created_id:null}' \
    >"$ROLLBACK_DIR/cf-dns-before.json" || die "DNS 原记录快照保存失败，已停止 DNS 修改"
  jq -n --arg name "$NODE_HOST" --arg ip "$PUBLIC_IP" \
    '{type:"A",name:$name,content:$ip,ttl:1,proxied:false}' >"$TMPDIR_WORK/dns.json"
  _dns_query() { # 查询当前 A 记录，stdout=响应；查询失败返回1（与查不到区分）
    local _r
    _r="$(curl -sS --connect-timeout 15 --max-time 60 -K "$_cfg" \
      "https://api.cloudflare.com/client/v4/zones/$CF_ZONE_ID/dns_records?type=A&name=$NODE_HOST" || true)"
    jq -e '.success == true' >/dev/null 2>&1 <<<"$_r" || return 1
    printf '%s' "$_r"
  }
  _dns_register_created() { # $1=新建记录ID，双写登记回滚，都失败 die 不吞
    local _cid_ok=0
    printf '%s' "$1" >"$ROLLBACK_DIR/cf-dns-created-id.txt" && _cid_ok=1
    jq --arg id "$1" '.created_id=$id' "$ROLLBACK_DIR/cf-dns-before.json" \
        >"$ROLLBACK_DIR/cf-dns-before.json.tmp" 2>/dev/null \
      && mv "$ROLLBACK_DIR/cf-dns-before.json.tmp" "$ROLLBACK_DIR/cf-dns-before.json" && _cid_ok=1
    [[ "$_cid_ok" == 1 ]] || die "A 记录已创建（ID $1）但回滚登记写入失败，安装失败时需手动删除该记录"
  }
  if [[ -n "$_existing_id" ]]; then
    # PUT 失败停安装：DNS 没更新却报完成比失败更糟
    curl -sS --connect-timeout 15 --max-time 60 -K "$_cfg" -X PUT --data @"$TMPDIR_WORK/dns.json" \
      "https://api.cloudflare.com/client/v4/zones/$CF_ZONE_ID/dns_records/$_existing_id" \
      | jq -e '.success == true' >/dev/null \
      || die "A 记录更新失败，已停止安装（可能与现有 CNAME 冲突或 token 权限不足），修复后重跑"
  else
    _create_resp="$(curl -sS --connect-timeout 15 --max-time 60 -K "$_cfg" -X POST --data @"$TMPDIR_WORK/dns.json" \
      "https://api.cloudflare.com/client/v4/zones/$CF_ZONE_ID/dns_records" || true)"
    if jq -e '.success == true' >/dev/null 2>&1 <<<"$_create_resp"; then
      _created_id="$(jq -r '.result.id // empty' <<<"$_create_resp")"
      [[ -n "$_created_id" ]] || die "A 记录创建成功但响应无记录 ID，无法登记回滚，请到 Cloudflare 面板确认 $NODE_HOST 记录"
      _dns_register_created "$_created_id"
    else
      # POST 失败/超时：服务端可能已创建，重查确认，不假定不存在
      warn "A 记录创建请求未确认成功，重查远端状态确认是否已创建"
      if _recheck_resp="$(_dns_query)"; then
        _recheck_id="$(jq -r '.result[0].id // empty' <<<"$_recheck_resp")"
        _recheck_ip="$(jq -r '.result[0].content // empty' <<<"$_recheck_resp")"
        if [[ -n "$_recheck_id" && "$_recheck_ip" == "$PUBLIC_IP" ]]; then
          log "重查确认 A 记录已创建（POST 响应丢失），登记回滚 ID"
          _dns_register_created "$_recheck_id"
        elif [[ -n "$_recheck_id" ]]; then
          die "A 记录创建状态不确定：重查发现同名记录指向 $_recheck_ip（非预期 $PUBLIC_IP），已停止安装，请到 Cloudflare 面板确认 $NODE_HOST"
        else
          die "A 记录创建失败且重查确认远端无记录，已停止安装（可能与现有 CNAME 冲突），修复后重跑"
        fi
      else
        die "A 记录创建状态不确定：POST 未确认且重查失败，远端可能已创建记录，已停止安装，请到 Cloudflare 面板确认 $NODE_HOST 后重跑"
      fi
    fi
  fi
  # 完成前复查：记录确实指向预期 IP 且灰云
  if _verify_resp="$(_dns_query)"; then
    _verify_ip="$(jq -r '.result[0].content // empty' <<<"$_verify_resp")"
    _verify_proxied="$(jq -r 'if .result[0].proxied == null then empty else (.result[0].proxied | tostring) end' <<<"$_verify_resp")"
    [[ "$_verify_ip" == "$PUBLIC_IP" && "$_verify_proxied" == false ]] \
      || die "DNS 复查不符：$NODE_HOST 当前指向 ${_verify_ip:-无} proxied=${_verify_proxied:-未知}，预期 $PUBLIC_IP 灰云，已停止安装"
    log "DNS 复查通过：$NODE_HOST -> $PUBLIC_IP（灰云）"
  else
    die "DNS 完成前复查查询失败，无法确认记录状态，已停止安装"
  fi
fi

# ---------- 节点证书（Hy2 用；XHTTP+REALITY 不需要） ----------
mkdir -p "$CERT_DIR"
assert_no_sub_symlinks # key/fullchain 为链接时 acme/openssl 会写穿目标，签发前 fail-closed
HY2_INSECURE=0
install_acme() {
  assert_not_symlink /root/.acme.sh "acme.sh 目录 /root/.acme.sh"
  local _cron_before="$TMPDIR_WORK/crontab-before-acme"
  if command -v crontab >/dev/null; then
    _cron_content="$(read_root_crontab)" || die "读取 crontab 失败，已停止（不把读失败当空表以免回滚误删任务）"
    if [[ -n "$_cron_content" ]]; then printf '%s\n' "$_cron_content" >"$_cron_before"; else : >"$_cron_before"; fi
  else : >"$_cron_before"; fi
  if [[ ! -x /root/.acme.sh/acme.sh ]]; then
    # 固定版本 + 官方来源，不再 curl|sh 拉最新；注意：固定版本≠来源认证，下载后哈希只是记录、无独立可信预期值比对
    local _acme_url="https://github.com/acmesh-official/acme.sh/archive/refs/tags/$ACME_VERSION.tar.gz"
    local _acme_tmp="$TMPDIR_WORK/acme-tmp"; mkdir -p "$_acme_tmp" # 统一临时目录，INT/TERM 时 EXIT trap 一并清理
    log "安装 acme.sh $ACME_VERSION（来源 $_acme_url）"
    curl -fsSL --connect-timeout 15 --max-time 300 --retry 3 --retry-max-time 600 -o "$_acme_tmp/acme.tar.gz" "$_acme_url" \
      || { rm -rf "$_acme_tmp"; die "acme.sh $ACME_VERSION 下载失败：$_acme_url"; }
    [[ -s "$_acme_tmp/acme.tar.gz" ]] || { rm -rf "$_acme_tmp"; die "acme.sh 下载包为空"; }
    log "acme.sh 下载包 sha256（仅记录，非独立来源认证）: $(sha256sum "$_acme_tmp/acme.tar.gz" | awk '{print $1}')"
    verify_pinned_sha256 "acme.sh 下载包" "$_acme_tmp/acme.tar.gz" "${ACME_SHA256:-}"
    tar -tzf "$_acme_tmp/acme.tar.gz" | grep -q "acme.sh-$ACME_VERSION/acme.sh" \
      || { rm -rf "$_acme_tmp"; die "acme.sh 下载包结构异常（缺 acme.sh-$ACME_VERSION/acme.sh）"; }
    tar -xzf "$_acme_tmp/acme.tar.gz" -C "$_acme_tmp" \
      || { rm -rf "$_acme_tmp"; die "acme.sh 解压失败"; }
    grep -q "VER=$ACME_VERSION" "$_acme_tmp/acme.sh-$ACME_VERSION/acme.sh" \
      || { rm -rf "$_acme_tmp"; die "acme.sh 版本校验失败（期望 $ACME_VERSION）"; }
    if [[ -n "${ACME_EMAIL:-}" ]]; then
      (cd "$_acme_tmp/acme.sh-$ACME_VERSION" && ./acme.sh --install -m "$ACME_EMAIL") \
        || { rm -rf "$_acme_tmp"; die "acme.sh 安装失败"; }
    else
      (cd "$_acme_tmp/acme.sh-$ACME_VERSION" && ./acme.sh --install) \
        || { rm -rf "$_acme_tmp"; die "acme.sh 安装失败"; }
    fi
    rm -rf "$_acme_tmp"
    record_crontab_added "$_cron_before" # acme --install 可能已加 cron 行，立即记录实际新增
  fi
  /root/.acme.sh/acme.sh --install-cronjob >/dev/null 2>&1 || true
  if command -v crontab >/dev/null; then
    _cron_now="$(read_root_crontab)" || die "acme cron 安装后读取 crontab 失败，无法确认自动续期已设置"
    grep -qE 'acme\.sh.*--cron' <<<"$_cron_now" || die "acme cron 条目未安装成功，证书不会自动续期，已停止"
  fi
  cleanup_acme_cron_duplicates || true # 旧版本/多次安装残留的重复 acme cron 条目只留一条
  record_crontab_added "$_cron_before"
  # 清掉旧版本存下的 admin@IP 无效邮箱（LE invalidContact），否则不填邮箱也会带上
  if [[ -d /root/.acme.sh ]]; then
    grep -rlE "ACCOUNT_EMAIL=.*@[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+" \
      /root/.acme.sh --include="account.conf" 2>/dev/null \
      | while read -r _ac; do sed -i "/^ACCOUNT_EMAIL=/d" "$_ac"; done || true
  fi
  # 已装 acme.sh 时用本次邮箱注册/更新账号
  if [[ -n "${ACME_EMAIL:-}" && -x /root/.acme.sh/acme.sh ]]; then
    /root/.acme.sh/acme.sh --register-account -m "$ACME_EMAIL" >/dev/null 2>&1 \
      || /root/.acme.sh/acme.sh --update-account --accountemail "$ACME_EMAIL" >/dev/null 2>&1 \
      || true
  fi
  /root/.acme.sh/acme.sh --set-default-ca --server letsencrypt >/dev/null 2>&1 \
    || die "acme.sh 设置默认 CA 为 Let's Encrypt 失败，已停止（不静默用其他 CA 签发）"
}
acme_install_cert() { # $1=主机名/IP [$2=ecc]；安装到 CERT_DIR 并挂续期回调
  local _ecc=(); [[ "${2:-}" == ecc ]] && _ecc=(--ecc)
  /root/.acme.sh/acme.sh --install-cert -d "$1" "${_ecc[@]}" \
    --key-file "$CERT_DIR/key.pem" --fullchain-file "$CERT_DIR/fullchain.pem" \
    --reloadcmd "$(build_reload_cmd)"
}
acme_usable_either() { # $1=域名；RSA 或 ECC 任一证书可用（未到期+SAN 覆盖）
  acme_cert_usable "/root/.acme.sh/$1/fullchain.cer" "$1" \
    || acme_cert_usable "/root/.acme.sh/${1}_ecc/fullchain.cer" "$1"
}
acme_issue_standalone() { # $1=域名；80 验证签发，续期 pre-hook 放行 80
  /root/.acme.sh/acme.sh --issue --server letsencrypt --standalone -d "$1" \
    --pre-hook "ufw allow 80/tcp >/dev/null 2>&1 || true"
}
ACME_STANDALONE=0
# 80 端口策略：HTTP-01 续期需长期可达，放行后保留不回收（无 post-hook 删除）；
# 仅当规则由脚本新建时才记入 ufw-rules，卸载时删除，用户原有规则不动。
if [[ "$NEED_CERT" == 0 ]]; then
  log "当前模式无需签发 TLS 证书，跳过"
elif [[ "$IP_MODE" == 1 ]]; then
  _ip_cert_ok=0
  log "申请 Lets Encrypt IP 证书（$PUBLIC_IP，shortlived 约 6 天，80 端口验证）"
  # IP 模式 acme 安装失败回退自签：子 shell 里跑，install_acme 内部 die 只退出子 shell
  if ! ( install_acme ); then
    warn "acme.sh 安装失败，IP 证书改走自签回退"
  fi
  ensure_ufw_80
  if [[ -x /root/.acme.sh/acme.sh ]]; then
    # 已有未到期且 SAN 覆盖本 IP 的证书时 --issue 会返回非零（未到续期），此时安装已有证书；
    # --issue 真失败且无可用旧证书才回退自签（按返回码+可用性判断，不盲目自签覆盖）
    _ip_issue_rc=0
    /root/.acme.sh/acme.sh --issue --server letsencrypt \
      --certificate-profile shortlived --days 3 \
      -d "$PUBLIC_IP" --standalone --keylength ec-384 \
      --pre-hook "ufw allow 80/tcp >/dev/null 2>&1 || true" || _ip_issue_rc=$?
    if acme_cert_usable "/root/.acme.sh/${PUBLIC_IP}_ecc/fullchain.cer" "$PUBLIC_IP"; then
      if acme_install_cert "$PUBLIC_IP" ecc; then
        verify_installed_cert "$PUBLIC_IP"
        _ip_cert_ok=1
      else
        die "LE IP 证书已签发但安装失败，已停止（不自签覆盖已签发的真证书，修复后重跑）"
      fi
    else
      warn "LE IP 证书签发未成功（acme 返回码 $_ip_issue_rc 且无可用旧证书），回退自签"
    fi
  fi
  if [[ "$_ip_cert_ok" == 1 ]]; then
    log "IP 证书申请成功，acme.sh 自动续期（续期需 80 端口可达）"
  else
    warn "IP 证书申请失败（看上方 acme 报错，常见是云安全组没放行 TCP 80），回退自签证书，Hy2 链接带 insecure=1，订阅走自签 HTTPS 需跳过验证"
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3650 \
      -keyout "$CERT_DIR/key.pem" -out "$CERT_DIR/fullchain.pem" \
      -subj "/CN=$PUBLIC_IP" -addext "subjectAltName=IP:$PUBLIC_IP" >/dev/null 2>&1 \
      || die "自签证书生成失败（需要 openssl）"
    HY2_INSECURE=1
    cert_key_match "$CERT_DIR/fullchain.pem" "$CERT_DIR/key.pem" \
      || die "自签证书与私钥不匹配，已停止"
  fi
else
  install_acme
  if [[ -n "${CF_API_TOKEN:-}" ]]; then
    log "签发证书 $NODE_HOST（DNS 验证）"
        export CF_Token="$CF_API_TOKEN" CF_Zone_ID="$CF_ZONE_ID"
    if ! /root/.acme.sh/acme.sh --issue --server letsencrypt --dns dns_cf -d "$NODE_HOST" \
       && ! acme_usable_either "$NODE_HOST"; then
      warn "DNS 验证签发失败（token 权限？），改用 80 端口验证（域名需已灰云指向本机、安全组放行 TCP 80）"
      ensure_ufw_80
      acme_issue_standalone "$NODE_HOST" || acme_usable_either "$NODE_HOST" \
        || die "证书签发失败：检查 CF token 权限（Zone Read + DNS Edit），或手动灰云解析到本机并放行 TCP 80 后重跑"
    fi
  else
    log "签发证书 $NODE_HOST（80 端口验证，域名需已灰云指向本机）"
    ensure_ufw_80
    acme_issue_standalone "$NODE_HOST" || acme_usable_either "$NODE_HOST" \
      || die "证书签发失败，检查域名指向本机且 80 端口放行"
  fi
  # 按可用性选 RSA/ECC：旧 RSA 过期挡可用 ECC（或反之）时先装可用那套
  _cert_ecc_first=0
  if acme_cert_usable "/root/.acme.sh/${NODE_HOST}_ecc/fullchain.cer" "$NODE_HOST" \
     && ! acme_cert_usable "/root/.acme.sh/$NODE_HOST/fullchain.cer" "$NODE_HOST"; then
    _cert_ecc_first=1
  fi
  if [[ "$_cert_ecc_first" == 1 ]]; then
    acme_install_cert "$NODE_HOST" ecc || acme_install_cert "$NODE_HOST" || die "证书安装失败"
  else
    acme_install_cert "$NODE_HOST" || acme_install_cert "$NODE_HOST" ecc || die "证书安装失败"
  fi
  verify_installed_cert "$NODE_HOST"
fi
if [[ "$SUB_MODE" == off ]]; then
  # 关订阅无条件回收旧订阅凭据/目录权限：不依赖 NEED_CERT（单 XHTTP 无证书时
  # 旧订阅 on 安装留下的 640/750 也必须收回，xnd-sub 不得继续读旧凭据）
  apply_sub_perms
elif [[ "$NEED_CERT" == 1 && -f "$CERT_DIR/key.pem" ]]; then
  # key 组读（xnd-sub 订阅服务降权后仍可读 HTTPS 证书；xray 主服务 root 不受影响）
  apply_sub_perms
fi

unset CF_API_TOKEN CF_Token # 证书/DNS 阶段后不再需要，不留环境
# ---------- BBR ----------
if [[ "${BBR_MODE:-on}" == off && ( -f "$BBR_CONF" || -f "$BBR_PREV" || -f "$BBR_ORIG" ) ]]; then
  # 按备份记录判断不只看 conf：conf 被外部删除但 bbr-prev 仍在时，运行参数仍须恢复
  if restore_bbr_prev; then
    log "BBR_MODE=off：已按备份记录恢复 BBR 原参数（脚本配置已移除或本不存在）"
  else
    warn "BBR_MODE=off 恢复未完全成功，见上方清单（备份已保留，BBR 配置可能仍在生效）"
  fi
fi
if [[ "${BBR_MODE:-on}" == on ]]; then
  if backup_bbr_prev; then
    write_file_atomic "$BBR_CONF" 644 <<'SYSCTL_EOF'
# x-nd managed
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
SYSCTL_EOF
    sysctl -p "$BBR_CONF" >/dev/null 2>&1 || warn "BBR 配置已写但 sysctl -p 生效失败"
    _bbr_now="$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || echo 未知)"
    [[ "$_bbr_now" == bbr ]] && log "BBR 已开启（当前 bbr）" || warn "BBR 配置已写但当前拥塞控制为 $_bbr_now，未生效（内核可能不支持 bbr）"
  else
    warn "无法取得 BBR 原始参数，跳过 BBR 写入继续安装（无可靠原值不修改系统参数）"
  fi
fi

# ---------- 安装 Xray-core（官方 release） ----------
if [[ "$XRAY_VERSION" == latest ]]; then
  XRAY_VERSION="$(curl -fsSL --connect-timeout 15 --max-time 60 --retry 3 --retry-max-time 180 https://api.github.com/repos/XTLS/Xray-core/releases/latest \
    | grep -o '"tag_name"[[:space:]]*:[[:space:]]*"[^"]*"' | head -1 | cut -d'"' -f4 || true)"
  if [[ -z "$XRAY_VERSION" ]]; then
    # API 限流时走 releases/latest 跳转取 tag
    XRAY_VERSION="$(curl -fsSI --connect-timeout 15 --max-time 60 --retry 3 --retry-max-time 180 https://github.com/XTLS/Xray-core/releases/latest \
      | grep -i '^location:' | grep -oE 'v[0-9]+\.[0-9]+\.[0-9]+' | head -1 || true)"
  fi
  [[ "$XRAY_VERSION" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "获取 Xray-core 最新版本失败（tag 格式异常: ${XRAY_VERSION:-空}）"
fi
log "安装 Xray-core $XRAY_VERSION ($XRAY_ARCH)"
_xray_pkg="Xray-linux-$XRAY_ARCH.zip"
# 供应链边界：Xray 官方 release 只提供同源 .dgst（SHA2-256），无独立签名材料可验；
# 同源校验只能防下载损坏/截断，不能独立证明发布来源。acme.sh 同理：固定版本+结构检查+哈希记录。
curl -fL --connect-timeout 15 --max-time 300 --retry 3 --retry-max-time 600 -o "$TMPDIR_WORK/xray.zip" \
  "https://github.com/XTLS/Xray-core/releases/download/$XRAY_VERSION/$_xray_pkg"
curl -fsSL --connect-timeout 15 --max-time 60 --retry 3 --retry-max-time 180 -o "$TMPDIR_WORK/xray.zip.dgst" \
  "https://github.com/XTLS/Xray-core/releases/download/$XRAY_VERSION/$_xray_pkg.dgst" \
  || die "Xray 校验和文件下载失败，已停止安装（不跳过校验）"
_expected="$(grep -oiE 'SHA2-256=[[:space:]]*[a-f0-9]{64}' "$TMPDIR_WORK/xray.zip.dgst" | grep -oiE '[a-f0-9]{64}' | head -1 || true)"
[[ -n "$_expected" ]] || die "Xray 校验和文件格式无法识别，已停止安装（不跳过校验）"
_actual="$(sha256sum "$TMPDIR_WORK/xray.zip" | awk '{print $1}')"
[[ "$_expected" == "$_actual" ]] || die "Xray 安装包校验和不匹配，已停止"
log "安装包校验和验证通过（同源 .dgst 校验防下载损坏，非独立签名认证）"
verify_pinned_sha256 "Xray 安装包" "$TMPDIR_WORK/xray.zip" "${XRAY_SHA256:-}"
mkdir -p "$TMPDIR_WORK/xray-pkg"
unzip -o -q "$TMPDIR_WORK/xray.zip" -d "$TMPDIR_WORK/xray-pkg"
[[ -x "$TMPDIR_WORK/xray-pkg/xray" ]] || die "Xray 安装包结构异常"

log "下载 Geodata（Loyalsoldier geoip/geosite，停旧服务前完成慢操作）"
for _dat in geoip.dat geosite.dat; do
  curl -fL --connect-timeout 15 --max-time 300 --retry 3 --retry-max-time 600 -o "$TMPDIR_WORK/$_dat" \
    "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/$_dat" \
    || die "下载 $_dat 失败"
  [[ -s "$TMPDIR_WORK/$_dat" ]] || die "下载 $_dat 为空文件，已停止（不覆盖现有 Geodata）"
done
if [[ "$EXISTING" == 1 ]]; then
  # 停服务顺序 hop→订阅→节点，且只停脚本所有的 unit（同名用户服务不碰，SUB off 保留逻辑不被破坏）
  for _svc in xray-node-hop xray-node-sub xray-node; do
    if [[ -f "/etc/systemd/system/$_svc.service" ]] && grep -q '^# x-nd managed' "/etc/systemd/system/$_svc.service"; then
      systemctl stop "$_svc" >/dev/null 2>&1 || warn "停旧服务 $_svc 失败，继续安装（重启阶段会再处理）"
    fi
  done
fi
mkdir -p "$INSTALL_DIR" "$CONFIG_DIR"
assert_not_symlink "$INSTALL_DIR/xray" "Xray 二进制 $INSTALL_DIR/xray"
install -m 755 "$TMPDIR_WORK/xray-pkg/xray" "$INSTALL_DIR/xray"
for _dat in geoip.dat geosite.dat; do
  mv -f "$TMPDIR_WORK/$_dat" "$INSTALL_DIR/$_dat" || die "Geodata $_dat 安装失败"
done

# ---------- 生成凭据 ----------
CLIENT_UUID="$("$INSTALL_DIR/xray" uuid)"
_keys="$("$INSTALL_DIR/xray" x25519)"
REALITY_PRIVATE_KEY="$(awk -F': ' '/PrivateKey|Private key/{print $2}' <<<"$_keys" | tr -d ' \r')"
REALITY_PUBLIC_KEY="$(awk -F': ' '/PublicKey|Public key|Password/{print $2}' <<<"$_keys" | tr -d ' \r')"
if [[ -z "$REALITY_PRIVATE_KEY" || -z "$REALITY_PUBLIC_KEY" ]]; then # 容错：按行取冒号后字段
  REALITY_PRIVATE_KEY="${REALITY_PRIVATE_KEY:-$(grep -iE 'private' <<<"$_keys" | head -1 | sed 's/^[^:]*:[[:space:]]*//' | tr -d ' \r')}"
  REALITY_PUBLIC_KEY="${REALITY_PUBLIC_KEY:-$(grep -iE 'public|password' <<<"$_keys" | head -1 | sed 's/^[^:]*:[[:space:]]*//' | tr -d ' \r')}"
fi
[[ -n "$REALITY_PRIVATE_KEY" && -n "$REALITY_PUBLIC_KEY" ]] \
  || die "REALITY 密钥解析失败（Xray $("$INSTALL_DIR/xray" version 2>/dev/null | head -1) 输出格式可能已变；不打印密钥输出防私钥进日志）"
unset _keys
REALITY_SHORT_ID="$(rand_hex 4)"
XHTTP_PATH="${XHTTP_PATH:-$(rand_alnum 8)}"
XHTTP_PATH="${XHTTP_PATH#/}"
SPIDER_X="$(rand_alnum 8)"
# VLESS 加密（X25519 认证对，短于 ML-KEM）；生成失败回退 none
_enc="$("$INSTALL_DIR/xray" vlessenc 2>/dev/null | head -5 || true)"
VLESS_DECRYPTION="$(sed -n 's/.*"decryption": "\([^"]*\)".*/\1/p' <<<"$_enc" | head -1)"
VLESS_ENCRYPTION="$(sed -n 's/.*"encryption": "\([^"]*\)".*/\1/p' <<<"$_enc" | head -1)"
if [[ -z "$VLESS_DECRYPTION" || -z "$VLESS_ENCRYPTION" ]]; then
  warn "VLESS 加密生成失败，已降级为 none（明示：客户端链接 encryption=none）"
  VLESS_DECRYPTION="none"; VLESS_ENCRYPTION="none"
fi
HY2_AUTH="$(rand_alnum 24)"
HY2_OBFS_PASSWORD="$(rand_alnum 24)"

# ---------- WARP MASQUE 注册（无面板，直连 Cloudflare） ----------
EXIT_TAG="direct"
WARP_OUTBOUND_FILE=""
WARP_FAIL=""
if [[ "$WARP_MODE" == warp-masque ]]; then
  if [[ -f "$CONFIG_DIR/warp-reg.json" ]] && jq -e '.publicKey and (.publicKey | length >= 40)
       and (.address | length > 0) and (.privateKey | contains("PRIVATE KEY"))
       and (.endpoint | type == "string" and length > 0 and test("^[A-Za-z0-9.:-]+$"))' \
       "$CONFIG_DIR/warp-reg.json" >/dev/null 2>&1; then
    cp -a "$CONFIG_DIR/warp-reg.json" "$TMPDIR_WORK/warp-reg.json"
    rm -f "$CONFIG_DIR/warp-reg-pending.json"
    log "复用已有 WARP 设备注册（出口保持不变）"
    build_warp_outbound "$TMPDIR_WORK/warp-reg.json" >"$TMPDIR_WORK/warp-outbound.json"
    WARP_OUTBOUND_FILE="$TMPDIR_WORK/warp-outbound.json"
    EXIT_TAG="warp-masque"
  elif WARP_PERSIST_PENDING=1 register_warp_masque; then
    copy_file_atomic "$TMPDIR_WORK/warp-reg.json" "$CONFIG_DIR/warp-reg.json" 600
    build_warp_outbound "$TMPDIR_WORK/warp-reg.json" >"$TMPDIR_WORK/warp-outbound.json"
    WARP_OUTBOUND_FILE="$TMPDIR_WORK/warp-outbound.json"
    EXIT_TAG="warp-masque"
    log "warp-masque 出站已生成（endpoint $(jq -r '.settings.address' "$WARP_OUTBOUND_FILE")）"
  else
    WARP_FAIL="WARP 注册失败，出口回退直连"
    warn "$WARP_FAIL"
  fi
fi

if [[ -n "$WARP_OUTBOUND_FILE" ]]; then
  jq -e '.settings.address and (.settings.address | length > 0)
         and .streamSettings.masqueSettings.warp.publicKey
         and (.streamSettings.masqueSettings.warp.address | length > 0)' \
    "$WARP_OUTBOUND_FILE" >/dev/null \
    || die "warp-masque 出站生成校验失败（endpoint/publicKey/address 不完整），已停止不带病上线"
fi
# ---------- 写配置并校验 ----------
build_xray_config "$WARP_OUTBOUND_FILE" >"$TMPDIR_WORK/config.json"
if ! "$INSTALL_DIR/xray" run -test -config "$TMPDIR_WORK/config.json" \
     >"$TMPDIR_WORK/xray-test.log" 2>&1; then
  cat "$TMPDIR_WORK/xray-test.log" >&2
  die "配置被 Xray 拒绝（$("$INSTALL_DIR/xray" version 2>/dev/null | head -1)；finalmask.udp 等字段需较新内核，确认版本后重跑）"
fi
log "Xray 配置校验通过"
copy_file_atomic "$TMPDIR_WORK/config.json" "$CONFIG_DIR/config.json" 600

backup_unit_orig xray-node.service
write_file_atomic /etc/systemd/system/xray-node.service 644 <<EOF # 原子替换链接本身，masked 链接不写穿 /dev/null
# x-nd managed
[Unit]
Description=Xray Node (XHTTP+REALITY / Hysteria2)
After=network.target nss-lookup.target

[Service]
Type=simple
User=root
WorkingDirectory=$INSTALL_DIR
ExecStart=$INSTALL_DIR/xray run -config $CONFIG_DIR/config.json
Restart=on-failure
RestartSec=5
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable xray-node >/dev/null || die "xray-node 开机自启设置失败，已停止不假报成功"
systemctl restart xray-node || true # 失败走下面 is-active 诊断，不被 set -e 截断
sleep 2
if ! systemctl is-active --quiet xray-node; then
  journalctl -u xray-node -n 30 --no-pager >&2 || true
  die "xray-node 启动失败，查上方日志"
fi
log "xray-node 已启动（$NODE_DESC）"

# 本机防火墙：只记录脚本新建的规则（用户原有规则不记录、卸载不删）；
# 改端口/模式的旧规则在 reconcile 里立即回收。云安全组仍需手动放行
_candidates=()
[[ "$NEED_XHTTP" == 1 ]] && _candidates+=("$XHTTP_PORT/tcp")
[[ "$NEED_HY2" == 1 ]] && _candidates+=("$HY2_PORT/udp")
[[ "$HY2_HOPPING" == on ]] && _candidates+=("${HY2_HOP_RANGE/-/:}/udp")
[[ "$SUB_MODE" == on ]] && _candidates+=("$SUB_PORT/tcp")
[[ "${ACME_STANDALONE:-0}" == 1 ]] && _candidates+=("80/tcp")
reconcile_ufw_rules "${_candidates[@]}"

# ---------- 汇总与订阅打印 ----------
# ---------- Hy2 端口跳跃（iptables NAT 转发，systemd 持久化） ----------
if [[ "$HY2_HOPPING" == on ]]; then
  # 整段 UDP 都会 REDIRECT 到 Hy2：范围内已有其他 UDP 监听会被劫持，先查冲突
  _hop_conflicts="$(ss -uln 2>/dev/null | awk '{print $4}' | grep -oE '[0-9]+$' | sort -un \
    | awk -v lo="${HY2_HOP_RANGE%-*}" -v hi="${HY2_HOP_RANGE#*-}" '$1>=lo && $1<=hi' | tr '\n' ' ')"
  [[ -z "${_hop_conflicts// }" ]] || die "跳跃范围 $HY2_HOP_RANGE 内已有 UDP 服务监听（端口: $_hop_conflicts），整段转发会劫持其流量，换范围或停掉占用程序后重跑"
fi
_hop_prev_evidence=0; hop_chain_evidence && _hop_prev_evidence=1 # 覆盖 hop.sh 前先记旧跳跃状态
build_hop_sh "$HY2_HOPPING" "${HY2_HOP_RANGE:-}" "$HY2_PORT" | write_file_atomic "$INSTALL_DIR/hop.sh" 755
backup_unit_orig xray-node-hop.service
build_hop_unit "$INSTALL_DIR" | write_file_atomic /etc/systemd/system/xray-node-hop.service 644
systemctl daemon-reload
HOP_SUMMARY=""
if [[ "$HY2_HOPPING" == on ]]; then
  systemctl enable xray-node-hop >/dev/null || die "xray-node-hop 开机自启设置失败，已停止"
  "$INSTALL_DIR/hop.sh" || die "端口跳跃 iptables 规则写入失败"
  if command -v ip6tables >/dev/null && ip6tables -w 5 -t nat -L >/dev/null 2>&1; then
    HOP_SUMMARY="端口跳跃:   UDP $HY2_HOP_RANGE → $HY2_PORT（IPv4+IPv6）"
  else
    HOP_SUMMARY="端口跳跃:   UDP $HY2_HOP_RANGE → $HY2_PORT（仅 IPv4 跳跃，IPv6 未生效）"
    warn "仅 IPv4 跳跃，IPv6 未生效（ip6tables 缺失或不支持 nat）"
  fi
  log "Hy2 端口跳跃已开启：UDP $HY2_HOP_RANGE → $HY2_PORT（重启自动恢复）"
else
  if [[ "$_hop_prev_evidence" == 1 ]] && { ! command -v ip6tables >/dev/null || ! ip6tables -w 5 -t nat -L >/dev/null 2>&1; }; then
    die "关闭端口跳跃但 ip6tables 缺失/不支持 nat，且有旧跳跃证据，IPv6 跳跃规则可能残留无法清理，已停止"
  fi
  if command -v iptables >/dev/null; then
    "$INSTALL_DIR/hop.sh" || die "关闭端口跳跃清理失败，旧 NAT 规则可能残留，已停止（不禁用 hop 服务掩盖残留）"
  elif [[ "$_hop_prev_evidence" == 1 ]]; then
    die "关闭端口跳跃但未找到 iptables，且检测到旧跳跃链/旧跳跃配置可能残留，无法清理，已停止；请安装 iptables 后重跑"
  else
    warn "未找到 iptables 且无 XND_HOP/XRAY_NODE_HOP 旧链记录，跳过端口跳跃清理"
  fi
  systemctl disable xray-node-hop >/dev/null 2>&1 || true
fi

VLESS_LINK=""; HY2_LINK=""; LINKS_BLOCK=""
if [[ "$NEED_XHTTP" == 1 ]]; then
  VLESS_LINK="$(build_vless_link)"
  LINKS_BLOCK="$VLESS_LINK"
fi
if [[ "$NEED_HY2" == 1 ]]; then
  HY2_LINK="$(build_hy2_link)"
  [[ -n "$LINKS_BLOCK" ]] && LINKS_BLOCK="$LINKS_BLOCK
"
  LINKS_BLOCK="${LINKS_BLOCK}$HY2_LINK"
fi
XHTTP_SUMMARY=""; HY2_SUMMARY=""
if [[ "$NEED_XHTTP" == 1 ]]; then
  XHTTP_SUMMARY="客户端 UUID: $CLIENT_UUID
REALITY dest/SNI: $REALITY_DEST / $REALITY_SNI
REALITY 公钥: $REALITY_PUBLIC_KEY
REALITY shortId: $REALITY_SHORT_ID
XHTTP 路径: /$XHTTP_PATH
"
fi
if [[ "$NEED_HY2" == 1 ]]; then
  HY2_SUMMARY="Hy2 密码:   $HY2_AUTH
Hy2 混淆密码: $HY2_OBFS_PASSWORD
"
fi
build_clash_yaml >"$TMPDIR_WORK/clash.yaml" || die "Clash 配置生成失败"
copy_file_atomic "$TMPDIR_WORK/clash.yaml" "$CLASH_FILE" 600
build_singbox_json >"$TMPDIR_WORK/sing-box.json" || die "sing-box JSON 配置生成失败"
jq -e '.outbounds and .route.final' "$TMPDIR_WORK/sing-box.json" >/dev/null \
  || die "sing-box JSON 配置生成后校验失败（非法 JSON），已停止"
copy_file_atomic "$TMPDIR_WORK/sing-box.json" "$JSON_FILE" 600
# JSON 说明行（汇总与完成打印共用）：XHTTP 兼容性 + encryption 取舍 + Hy2 通用
JSON_NOTE="JSON 配置为 sing-box 配置：Hy2 通用"
if [[ "$NEED_XHTTP" == 1 ]]; then
  JSON_NOTE="JSON 配置为 sing-box 配置：XHTTP 需支持 XHTTP transport 的 sing-box 客户端（上游 sing-box 无 XHTTP transport，且 VLESS encryption 无对应字段未写入，加密开启时 XHTTP 在 sing-box 下可能不可用）；Hy2 通用"
fi

# ---------- 订阅短链服务 ----------
SUB_URL=""; SUB_CLASH_URL=""; SUB_JSON_URL=""; SUB_SUMMARY=""
if [[ "$SUB_MODE" == on ]]; then
  assert_no_sub_symlinks
  printf '%s' "$LINKS_BLOCK" | base64 -w0 | write_file_atomic "$CONFIG_DIR/sub.txt" 600
  copy_file_atomic "$CLASH_FILE" "$CONFIG_DIR/clash.yaml" 600
  copy_file_atomic "$JSON_FILE" "$CONFIG_DIR/sing-box.json" 600
  apply_sub_perms
  build_sub_server_py | write_file_atomic "$INSTALL_DIR/sub-server.py" 755
  # 订阅含节点凭据，绝不 HTTP 明文传输：真证书走 HTTPS；IP 证书失败回退自签也走
  # 自签 HTTPS（客户端需跳过证书验证/insecure，明示），SAN 不覆盖同样 HTTPS+insecure 提示
  SUB_SCHEME="https"; _sub_cert=""; _sub_key=""; SUB_INSECURE=0
  [[ -f "$CERT_DIR/fullchain.pem" && -f "$CERT_DIR/key.pem" ]] \
    || die "订阅证书缺失，拒绝以 HTTP 明文传输订阅凭据（修复证书后重跑，或 SUB_MODE=off 关短链）"
  _sub_cert="$CERT_DIR/fullchain.pem"; _sub_key="$CERT_DIR/key.pem"
  if [[ "${HY2_INSECURE:-0}" == 1 ]]; then
    SUB_INSECURE=1
    warn "订阅短链使用自签证书 HTTPS：客户端拉订阅需跳过证书验证（insecure/允许不安全连接），凭据不走 HTTP 明文"
  elif ! cert_covers_host "$CERT_DIR/fullchain.pem" "$NODE_HOST"; then
    SUB_INSECURE=1
    warn "证书 SAN 不覆盖订阅域名 $NODE_HOST，订阅短链仍走 HTTPS（客户端需跳过证书验证），请确认证书域名一致后重跑"
  fi
  assert_no_sub_symlinks
  write_file_atomic "$CONFIG_DIR/sub.env" 600 <<EOF
SUB_PORT=$SUB_PORT
SUB_PATH=$SUB_PATH
CLASH_SUB_PATH=$CLASH_SUB_PATH
JSON_SUB_PATH=$JSON_SUB_PATH
SUB_FILE=$CONFIG_DIR/sub.txt
CLASH_SERVE_FILE=$CONFIG_DIR/clash.yaml
JSON_SERVE_FILE=$CONFIG_DIR/sing-box.json
SUB_CERT=$_sub_cert
SUB_KEY=$_sub_key
EOF
  apply_sub_perms
  backup_unit_orig xray-node-sub.service
  write_file_atomic /etc/systemd/system/xray-node-sub.service 644 <<EOF
# x-nd managed
[Unit]
Description=Xray Node Subscription Short Links
After=network.target

[Service]
Type=simple
User=xnd-sub
Group=xnd-sub
EnvironmentFile=$CONFIG_DIR/sub.env
ExecStart=/usr/bin/python3 $INSTALL_DIR/sub-server.py
NoNewPrivileges=yes
ProtectSystem=strict
PrivateTmp=yes
ProtectHome=yes
ReadOnlyPaths=$CONFIG_DIR $INSTALL_DIR
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable xray-node-sub >/dev/null || die "订阅服务开机自启设置失败，已停止"
  systemctl restart xray-node-sub || true
  sleep 1
  if ! systemctl is-active --quiet xray-node-sub; then
    journalctl -u xray-node-sub -n 30 --no-pager >&2 || true
    die "订阅短链服务启动失败，查上方日志"
  fi
  # 本机自测三条短链
  _curl_opt=(-fsS --max-time 5)
  [[ "$SUB_SCHEME" == https ]] && _curl_opt+=(-k)
  curl "${_curl_opt[@]}" "$SUB_SCHEME://127.0.0.1:$SUB_PORT/$SUB_PATH" >/dev/null \
    || die "订阅短链本机自测失败（Sub 路径）"
  curl "${_curl_opt[@]}" "$SUB_SCHEME://127.0.0.1:$SUB_PORT/$CLASH_SUB_PATH" >/dev/null \
    || die "订阅短链本机自测失败（Clash 路径）"
  curl "${_curl_opt[@]}" "$SUB_SCHEME://127.0.0.1:$SUB_PORT/$JSON_SUB_PATH" >/dev/null \
    || die "订阅短链本机自测失败（JSON 路径）"
  SUB_URL="$SUB_SCHEME://$NODE_HOST_URL:$SUB_PORT/$SUB_PATH"
  SUB_CLASH_URL="$SUB_SCHEME://$NODE_HOST_URL:$SUB_PORT/$CLASH_SUB_PATH"
  SUB_JSON_URL="$SUB_SCHEME://$NODE_HOST_URL:$SUB_PORT/$JSON_SUB_PATH"
  SUB_SUMMARY="Sub 短链: $SUB_URL
Clash 短链: $SUB_CLASH_URL
JSON 短链: $SUB_JSON_URL
$([[ "${SUB_INSECURE:-0}" == 1 ]] && echo "订阅证书:   自签/不覆盖域名，客户端需跳过证书验证（insecure），非 HTTP 明文" || true)
"
  log "订阅短链已开启并自测通过（$SUB_SCHEME，TCP $SUB_PORT）"
else
  apply_sub_perms # 关订阅收尾再回收一次（幂等），确保旧订阅文件/目录权限不残留
  # 关订阅也要保护同名 unit：非脚本所有的用户服务不停止/禁用/删除，先接管备份再保留不动
  if [[ -e /etc/systemd/system/xray-node-sub.service || -L /etc/systemd/system/xray-node-sub.service ]] \
     && { [[ -L /etc/systemd/system/xray-node-sub.service ]] || ! grep -q '^# x-nd managed' /etc/systemd/system/xray-node-sub.service; } \
     && [[ ! -e "$CONFIG_DIR/unit-orig/xray-node-sub.service" && ! -L "$CONFIG_DIR/unit-orig/xray-node-sub.service" ]]; then
    backup_unit_orig xray-node-sub.service
    warn "SUB_MODE=off 且同名 unit xray-node-sub.service 非 x-nd 所有，已备份并保留不动（不停止/禁用用户服务）"
  elif [[ -f /etc/systemd/system/xray-node-sub.service ]] && grep -q '^# x-nd managed' /etc/systemd/system/xray-node-sub.service; then
    systemctl stop xray-node-sub >/dev/null 2>&1 || true
    systemctl disable xray-node-sub >/dev/null 2>&1 || true
    systemctl is-active --quiet xray-node-sub \
      && die "SUB_MODE=off 但订阅服务停止失败，仍在运行，已停止不假报已关闭"
  elif [[ -e /etc/systemd/system/xray-node-sub.service || -L /etc/systemd/system/xray-node-sub.service ]]; then
    warn "SUB_MODE=off 且同名 unit 非 x-nd 所有（已有接管备份），保留不动不误停用户服务"
  fi
fi
# 装完验证：端口监听 + 订阅短链本机 200，逐项 warn 明示
SELF_CHECK=""
_verify_fails=0
_verify() { # $1=说明 $2...=命令；验证失败计入并在汇总后 die 回滚，不假报安装成功
  local _desc="$1"; shift
  if "$@" >/dev/null 2>&1; then
    SELF_CHECK="${SELF_CHECK:+$SELF_CHECK；}$_desc 正常"
  else
    SELF_CHECK="${SELF_CHECK:+$SELF_CHECK；}$_desc 异常"
    _verify_fails=$((_verify_fails+1))
    warn "装完验证失败：$_desc"
  fi
}
[[ "$NEED_XHTTP" == 1 ]] && _verify "XHTTP TCP $XHTTP_PORT 监听" bash -c "ss -tln 2>/dev/null | grep -q ':$XHTTP_PORT '"
[[ "$NEED_HY2" == 1 ]] && _verify "Hy2 UDP $HY2_PORT 监听" bash -c "ss -uln 2>/dev/null | grep -q ':$HY2_PORT '"
if [[ "$SUB_MODE" == on ]]; then
  _verify "订阅 TCP $SUB_PORT 监听" bash -c "ss -tln 2>/dev/null | grep -q ':$SUB_PORT '"
  _verify "Sub 短链本机访问" curl -k -fsS --max-time 5 -o /dev/null "$SUB_SCHEME://127.0.0.1:$SUB_PORT/$SUB_PATH"
  _verify "Clash 短链本机访问" curl -k -fsS --max-time 5 -o /dev/null "$SUB_SCHEME://127.0.0.1:$SUB_PORT/$CLASH_SUB_PATH"
  _verify "JSON 短链本机访问" curl -k -fsS --max-time 5 -o /dev/null "$SUB_SCHEME://127.0.0.1:$SUB_PORT/$JSON_SUB_PATH"
fi
log "自检：$SELF_CHECK"
[[ "$_verify_fails" == 0 ]] || die "装完验证有 $_verify_fails 项失败（$SELF_CHECK），已停止并回滚，不假报安装成功"
_reinstall_note=""
[[ "$EXISTING" == 1 ]] && _reinstall_note="重装提示:   本次为重装跳过端口占用检测（端口默认为旧服务占用）；如端口被其他程序占用请自行确认，装完验证失败会自动回滚
"
write_file_atomic "$SUMMARY" 600 <<EOF
Xray 节点汇总（$(date '+%F %T')，脚本 v$SCRIPT_VERSION，无面板）
Xray 版本:  $XRAY_VERSION
节点域名:   $NODE_HOST（$([[ "$IP_MODE" == 1 ]] && echo "IP 直连" || echo "灰云 A -> $PUBLIC_IP")）
节点模式:   $NODE_MODE（$NODE_DESC）
出口:       $EXIT_TAG（WARP_MODE=$WARP_MODE）${WARP_FAIL:+ 失败原因: $WARP_FAIL}
路由:       $ROUTING_MODE$([[ "$ROUTING_MODE" == full ]] && echo "（完整 9 条，Geodata 每天 04:00 从 Loyalsoldier 自动更新）" || echo "（不写分流规则，兜底出口）")
${XHTTP_SUMMARY}${HY2_SUMMARY}${HOP_SUMMARY:+$HOP_SUMMARY
}配置文件:   $CONFIG_DIR/config.json
Clash 配置: $CLASH_FILE
JSON 配置:  $JSON_FILE
说明:       $JSON_NOTE
${SUB_SUMMARY}自检:       $SELF_CHECK
${_reinstall_note}供应链:     Xray 同源 .dgst sha256 校验、acme.sh 固定版本 $ACME_VERSION；均为防损坏/防漂移，无独立签名认证
服务:       systemctl status xray-node

v2rayN 订阅:
$LINKS_BLOCK
EOF
install_xnode

ui_title "完成：订阅"
cat <<EOF
$([[ "$SUB_MODE" == on ]] && printf '  %sSub 短链%s: %s\n  %sClash 短链%s: %s\n  %sJSON 短链%s: %s\n' "$C_BOLD" "$C_RESET" "$SUB_URL" "$C_BOLD" "$C_RESET" "$SUB_CLASH_URL" "$C_BOLD" "$C_RESET" "$SUB_JSON_URL" || printf '  %sv2rayN%s（复制导入）:\n%s\n' "$C_BOLD" "$C_RESET" "$(printf '%s\n' "$LINKS_BLOCK" | sed 's/^/  /')")
  ${C_BOLD}Clash/Mihomo${C_RESET}: 完整配置已写 $CLASH_FILE（含节点与分流规则）
  ${C_BOLD}sing-box JSON${C_RESET}: 完整配置已写 $JSON_FILE
  ${C_DIM}$JSON_NOTE${C_RESET}
  ${C_BOLD}汇总${C_RESET}: $SUMMARY
  ${C_BOLD}出口${C_RESET}: $EXIT_TAG${WARP_FAIL:+（$WARP_FAIL）}
EOF
if [[ -t 1 ]] && command -v qrencode >/dev/null; then
  if [[ "$SUB_MODE" == on ]]; then
    printf '  %sSub 短链二维码%s\n' "$C_BOLD" "$C_RESET"
    qrencode -t ANSIUTF8 "$SUB_URL" || warn "二维码生成失败（链接见上方）"
    printf '  %sClash 短链二维码%s\n' "$C_BOLD" "$C_RESET"
    qrencode -t ANSIUTF8 "$SUB_CLASH_URL" || warn "二维码生成失败（链接见上方）"
    printf '  %sJSON 短链二维码%s\n' "$C_BOLD" "$C_RESET"
    qrencode -t ANSIUTF8 "$SUB_JSON_URL" || warn "二维码生成失败（链接见上方）"
  else
    [[ "$NEED_XHTTP" == 1 ]] && { printf '  %sXHTTP 节点二维码%s\n' "$C_BOLD" "$C_RESET"; qrencode -t ANSIUTF8 "$VLESS_LINK" || warn "二维码生成失败"; }
    [[ "$NEED_HY2" == 1 ]] && { printf '  %sHy2 节点二维码%s\n' "$C_BOLD" "$C_RESET"; qrencode -t ANSIUTF8 "$HY2_LINK" || warn "二维码生成失败"; }
  fi
fi
ui_line
_fw_hint=""
[[ "$NEED_XHTTP" == 1 ]] && _fw_hint="TCP $XHTTP_PORT"
if [[ "$NEED_HY2" == 1 ]]; then
  [[ -n "$_fw_hint" ]] && _fw_hint="$_fw_hint 和 "
  _fw_hint="${_fw_hint}UDP $HY2_PORT"
fi
[[ "$HY2_HOPPING" == on ]] && _fw_hint="$_fw_hint 和跳跃 UDP $HY2_HOP_RANGE"
[[ "$SUB_MODE" == on ]] && _fw_hint="$_fw_hint 和订阅 TCP $SUB_PORT"
warn "云安全组记得放行 $_fw_hint；节点域名保持灰云（DNS only）"

rm -f "$CONFIG_DIR/warp-reg-pending.json"
INSTALL_OK=1
cleanup_residuals
