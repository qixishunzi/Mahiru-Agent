#!/usr/bin/env bash
# Mahiru Agent 管理脚本（面板在 /install-agent.sh 提供，已填好面板地址）。
#
# 安装（root，命令在面板“服务器 → 添加服务器”里生成）：
#   curl -fsSL <面板>/install-agent.sh -o /tmp/mahiru-node.sh && sh /tmp/mahiru-node.sh --token <一次性令牌> [--panel <面板地址>] [--pin sha256//…] [--poll]
# 安装后输入 `mahiru-node` 打开菜单，或直接运行子命令：
#   mahiru-node status | update | restart | start | stop | log | register --token T | uninstall [--purge] [-y]
# 支持 systemd 和 OpenRC（Alpine），也可以装在 LXC / OpenVZ 等容器里。

# Run with sh (Alpine has no bash by default): install bash, then run again
# with it. This part must stay POSIX sh.
if [ -z "${BASH_VERSION:-}" ]; then
  if ! command -v bash >/dev/null 2>&1; then
    if command -v apk >/dev/null 2>&1; then apk add -q --no-cache bash >/dev/null || exit 1
    else echo "需要 bash" >&2; exit 1; fi
  fi
  exec bash "$0" "$@"
fi
set -euo pipefail

DEFAULT_PANEL="__MAHIRU_PANEL_URL__"
PANEL=""
TOKEN=""
PIN=""
MODE="ws"
PREFIX="/usr/local/bin"
BIN="$PREFIX/mahiru-agent"
SELF="$PREFIX/mahiru-node"
CONF_DIR="/etc/mahiru"
CONF="$CONF_DIR/agent.json"
DATA_DIR="/var/lib/mahiru-agent"
UNIT="/etc/systemd/system/mahiru-agent.service"
RCSCRIPT="/etc/init.d/mahiru-agent" # OpenRC
RCLOG="/var/log/mahiru-agent.log"   # OpenRC: the agent's output
SVC="mahiru-agent"
ASSUME_YES=0

if [ -t 1 ]; then R=$'\e[31m' G=$'\e[32m' Y=$'\e[33m' B=$'\e[36m' D=$'\e[2m' N=$'\e[0m'; else R= G= Y= B= D= N=; fi
info() { echo "${B}==>${N} $*"; }
ok() { echo "${G}✓${N} $*"; }
warn() { echo "${Y}!${N} $*" >&2; }
die() { echo "${R}✗ $*${N}" >&2; exit 1; }
interactive() { [ "$ASSUME_YES" -eq 0 ] && [ -e /dev/tty ] && [ -t 1 ]; }
confirm() {
  local a
  [ "$ASSUME_YES" -eq 1 ] && return 0
  interactive || return 1
  read -r -p "$1 [y/N]: " a </dev/tty || true
  [[ "$a" =~ ^[Yy] ]]
}
# one work directory per run (in $WORK), removed on exit. Call it directly,
# not in $(…): a subshell would run the trap at once.
WORK=""
workdir() {
  [ -n "$WORK" ] || { WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"' EXIT; }
}
need_root() { [ "$(id -u)" -eq 0 ] || die "请用 root 运行"; }
arch() {
  case "$(uname -m)" in
    x86_64 | amd64) echo amd64 ;;
    aarch64 | arm64) echo arm64 ;;
    *) die "不支持的架构 $(uname -m)" ;;
  esac
}
installed() { [ -x "$BIN" ] && [ -f "$CONF" ]; }

# the init system: systemd, or OpenRC (Alpine and other systemd-free systems)
init_system() {
  if [ -d /run/systemd/system ] && command -v systemctl >/dev/null; then echo systemd
  elif command -v openrc-run >/dev/null || [ -x /sbin/openrc-run ]; then echo openrc
  else echo none; fi
}
INIT="$(init_system)"
need_init() { [ "$INIT" != none ] || die "需要 systemd 或 OpenRC"; }
# the container kind (lxc, openvz, docker…), empty on a VM or bare metal
container() {
  local c=""
  if command -v systemd-detect-virt >/dev/null; then c="$(systemd-detect-virt -c 2>/dev/null || true)"; fi
  [ "$c" = none ] && c=""
  [ -n "$c" ] || c="$(tr '\0' '\n' </proc/1/environ 2>/dev/null | sed -n 's/^container=//p' | head -1)"
  [ -n "$c" ] || { [ -e /proc/vz ] && [ ! -e /proc/bc ] && c=openvz; }
  [ -n "$c" ] || { [ -e /.dockerenv ] && c=docker; }
  echo "$c"
}
# open files: 1048576, or what a container allows
nofile() {
  local h; h="$(ulimit -Hn 2>/dev/null || echo 1048576)"
  if [ "$h" = unlimited ] || [ "$h" -gt 1048576 ] 2>/dev/null; then h=1048576; fi
  echo "$h"
}
# svc start|stop|restart|enable|disable|state
svc() {
  case "$INIT" in
    systemd)
      case "$1" in
        state) systemctl is-active "$SVC" 2>/dev/null || true ;;
        *) systemctl "$1" "$SVC" ;;
      esac ;;
    openrc)
      case "$1" in
        state) if rc-service "$SVC" status >/dev/null 2>&1; then echo active; else echo inactive; fi ;;
        enable) rc-update add "$SVC" default >/dev/null ;;
        disable) rc-update del "$SVC" default >/dev/null 2>&1 || true ;;
        *) rc-service "$SVC" "$1" ;;
      esac ;;
    *) die "需要 systemd 或 OpenRC" ;;
  esac
}
svc_state() { svc state; }
# recent agent output
agent_log() { # agent_log LINES [follow]
  if [ "$INIT" = systemd ]; then
    if [ -n "${2:-}" ]; then journalctl -u "$SVC" -n "$1" -f --no-pager; else journalctl -u "$SVC" -n "$1" --no-pager 2>/dev/null; fi
  elif [ -f "$RCLOG" ]; then
    if [ -n "${2:-}" ]; then tail -n "$1" -f "$RCLOG"; else tail -n "$1" "$RCLOG"; fi
  fi
}
cfg_value() { "$BIN" info --config "$CONF" 2>/dev/null | sed -n "s/^$1=//p"; }

# extract string field $2 from JSON file $1 without external jq dependency
json_field() {
  local f="$1" k="$2"
  [ -f "$f" ] || return 0
  sed -nE 's/.*"'"$k"'"[[:space:]]*:[[:space:]]*"([^"]*)".*/\1/p' "$f" | head -1
}

# active panel URL: CLI --panel > agent.json (/etc/mahiru or /etc/mahiru-agent) > baked-in __MAHIRU_PANEL_URL__
panel_url() {
  if [ -n "$PANEL" ]; then
    echo "${PANEL%/}"
    return
  fi
  local u="" f
  for f in "/etc/mahiru-agent/agent.json" "$CONF"; do
    if [ -f "$f" ]; then
      u="$(json_field "$f" panel_url)"
      [ -n "$u" ] && break
    fi
  done
  if [ -z "$u" ] && [ -x "$BIN" ] && [ -f "$CONF" ]; then
    u="$(cfg_value panel_url)"
  fi
  if [ -n "$u" ]; then
    echo "${u%/}"
  else
    echo "${DEFAULT_PANEL%/}"
  fi
}

# panel URL and pin of an installed agent (unless given on the command line)
load_panel() {
  PANEL="$(panel_url)"
  if installed; then
    [ -n "$PIN" ] || PIN="$(cfg_value panel_pin)"
  fi
  case "$PANEL" in http://* | https://*) ;; *) die "不知道面板地址，请加 --panel <面板地址>" ;; esac
  PANEL="${PANEL%/}"
}
# curl to the panel: a self-signed panel is trusted by its public-key pin only
pcurl() {
  if [ -n "$PIN" ]; then curl -fsSL -k --pinnedpubkey "$PIN" "$@"; else curl -fsSL "$@"; fi
}

# download the agent binary from the panel into $1, checksum verified
download_agent() {
  local out="$1" name
  name="mahiru-agent-linux-$(arch)"
  info "从面板下载 $name"
  # --compressed: the panel sends gzip (a third of the size) to clients that accept it
  pcurl --compressed --retry 3 "$PANEL/api/agent/v1/download/$name" -o "$out" || die "下载失败（检查面板地址和网络）"
  local want got
  want="$(pcurl "$PANEL/api/agent/v1/download/$name.sha256" | awk '{print $1}')"
  got="$(sha256sum "$out" | awk '{print $1}')"
  [ -n "$want" ] && [ "$want" = "$got" ] || die "校验失败：下载的文件不完整或被篡改"
  chmod 0755 "$out"
}

write_unit() {
  if [ "$INIT" = openrc ]; then write_openrc; return; fi
  # in a container (LXC, OpenVZ…) the sandboxing options need namespaces the
  # container may not allow, and the open-files limit is capped
  local sandbox="ProtectHome=true
PrivateTmp=true"
  [ -z "$(container)" ] || sandbox="# in a container: no ProtectHome / PrivateTmp (they need namespaces)"
  cat >"$UNIT" <<UNIT
[Unit]
Description=Mahiru Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/mahiru-agent run --config /etc/mahiru/agent.json
Restart=always
RestartSec=3
LimitNOFILE=$(nofile)
# The agent manages the built-in Xray, nftables, tc and WireGuard: it needs
# these capabilities but nothing else.
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW
NoNewPrivileges=false
$sandbox

[Install]
WantedBy=multi-user.target
UNIT
  systemctl daemon-reload
}

# OpenRC (Alpine): supervise-daemon restarts the agent like systemd does
# (an in-place upgrade exits and is started again on the new binary)
write_openrc() {
  cat >"$RCSCRIPT" <<RC
#!/sbin/openrc-run
name="Mahiru Agent"
description="Mahiru Agent"
supervisor=supervise-daemon
command=/usr/local/bin/mahiru-agent
command_args="run --config /etc/mahiru/agent.json"
respawn_delay=3
respawn_max=0
output_log="$RCLOG"
error_log="$RCLOG"
rc_ulimit="-n $(nofile)"

depend() {
  need net
  after firewall
}

start_pre() {
  # keep the log small: one 10 MB generation
  if [ -f "$RCLOG" ] && [ "\$(wc -c <"$RCLOG")" -gt 10485760 ]; then mv -f "$RCLOG" "$RCLOG.1"; fi
  return 0
}
RC
  chmod 0755 "$RCSCRIPT"
}

# Alpine: what the script and the agent use (ip / tc from iproute2)
alpine_deps() {
  command -v apk >/dev/null || return 0
  local want=()
  command -v curl >/dev/null || want+=(curl)
  [ -f /etc/ssl/certs/ca-certificates.crt ] || want+=(ca-certificates)
  ip -V 2>/dev/null | grep -q iproute2 || want+=(iproute2)
  [ ${#want[@]} -eq 0 ] || { info "安装依赖 ${want[*]}"; apk add -q --no-cache "${want[@]}" >/dev/null || die "安装依赖失败：${want[*]}"; }
}

install_self() {
  local tmp; tmp="$(mktemp)"
  if pcurl "$PANEL/install-agent.sh" -o "$tmp" 2>/dev/null; then
    install -m 0755 "$tmp" "$SELF"
  else
    warn "管理命令 mahiru-node 未能安装（不影响 Agent）"
  fi
  rm -f "$tmp"
}

register() { # register: needs $TOKEN
  [ -n "$TOKEN" ] || die "需要 --token（在面板“服务器”里生成）"
  info "向面板 $PANEL 注册"
  local args=(register --panel "$PANEL" --token "$TOKEN" --config "$CONF" --data-dir "$DATA_DIR" --mode "$MODE")
  [ -n "$PIN" ] && args+=(--panel-pin "$PIN")
  "$BIN" "${args[@]}"
}

cmd_install() {
  need_root
  need_init
  alpine_deps
  command -v curl >/dev/null || die "需要 curl"
  command -v sha256sum >/dev/null || die "需要 sha256sum"
  load_panel
  [ -n "$TOKEN" ] || die "需要 --token（在面板“服务器”里生成）"
  # already installed (another panel, or this server added again): the
  # panel's install command reinstalls and registers with the new token
  local again=0
  installed && { again=1; info "Agent 已安装（面板 $(panel_url)），重新安装并注册到 $PANEL"; }
  workdir; local tmp="$WORK"
  download_agent "$tmp/mahiru-agent"
  [ "$again" -eq 1 ] && svc stop 2>/dev/null || true
  install -m 0755 "$tmp/mahiru-agent" "$BIN"
  # /etc/mahiru may be shared with a panel on the same host: never tighten an
  # existing directory (the panel user must still read panel.yaml); agent.json
  # itself is written 0600.
  [ -d "$CONF_DIR" ] || install -d -m 0755 "$CONF_DIR"
  install -d -m 0700 "$DATA_DIR"
  register
  write_unit
  svc enable >/dev/null 2>&1 || true
  svc restart
  install_self
  ok "Agent 安装完成（版本 $("$BIN" version | awk '{print $2}')），稍后面板会显示该服务器在线"
  echo "  ${D}之后输入 mahiru-node 打开管理菜单。${N}"
}

cmd_update() {
  need_root; installed || die "Agent 未安装"
  load_panel
  workdir; local tmp="$WORK"
  download_agent "$tmp/mahiru-agent"
  if [ "$(sha256sum "$tmp/mahiru-agent" | awk '{print $1}')" = "$(sha256sum "$BIN" | awk '{print $1}')" ]; then
    ok "已经是面板提供的最新版本（$("$BIN" version | awk '{print $2}')）"
  else
    local old; old="$("$BIN" version | awk '{print $2}')"
    cp -f "$BIN" "$BIN.previous"
    install -m 0755 "$tmp/mahiru-agent" "$BIN"
    svc restart
    sleep 3
    if [ "$(svc_state)" != active ]; then
      warn "新版本没有启动，回滚到 $old"
      install -m 0755 "$BIN.previous" "$BIN"
      svc restart
      die "更新失败，已回滚"
    fi
    ok "Agent 已从 $old 更新到 $("$BIN" version | awk '{print $2}')"
  fi
  install_self
}

cmd_register() {
  need_root; installed || [ -x "$BIN" ] || die "Agent 未安装"
  load_panel
  if [ -z "$TOKEN" ] && interactive; then read -r -p "新的一次性令牌（面板“服务器 → Agent → 安装命令”里获取）: " TOKEN </dev/tty || true; fi
  confirm "重新注册后本机会作为该令牌对应的服务器连接面板，确定吗？" || { echo "已取消"; return; }
  svc stop 2>/dev/null || true
  register
  svc start
  ok "已重新注册"
}

cmd_uninstall() {
  local purge=0
  need_root
  [ -x "$BIN" ] || [ -f "$UNIT" ] || [ -f "$RCSCRIPT" ] || die "Agent 未安装"
  confirm "确定卸载 Agent 吗？本机上由 Mahiru 管理的节点和转发会停止" || { echo "已取消"; return; }
  if [ "${1:-}" = "--purge" ]; then purge=1
  elif [ "$ASSUME_YES" -eq 0 ] && interactive; then
    local a; read -r -p "同时删除 Agent 数据（未上报的流量、证书）吗？[y/N]: " a </dev/tty || true
    [[ "$a" =~ ^[Yy] ]] && purge=1
  fi
  svc stop >/dev/null 2>&1 || true
  svc disable >/dev/null 2>&1 || true
  rm -f "$UNIT" "$RCSCRIPT" "$BIN" "$BIN.previous" "$BIN.old" # .old: left by an in-place upgrade
  [ "$INIT" != systemd ] || systemctl daemon-reload || true
  # remove Mahiru-owned network objects only
  command -v nft >/dev/null && { nft delete table inet mahiru_hop 2>/dev/null || true; nft delete table ip mahiru_fwd 2>/dev/null || true; nft delete table ip6 mahiru_fwd 2>/dev/null || true; }
  for i in $(ip -o link show 2>/dev/null | awk -F': ' '{split($2,a,"@"); print a[1]}' | grep '^mh' || true); do ip link del dev "$i" 2>/dev/null || true; done
  rm -f /etc/nginx/conf.d/mahiru-*.conf /etc/nginx/mahiru-stream.d/mahiru-*.conf 2>/dev/null || true
  command -v nginx >/dev/null && nginx -t >/dev/null 2>&1 && nginx -s reload 2>/dev/null || true
  rm -f "$CONF"
  if [ "$purge" -eq 1 ]; then
    rm -rf "$DATA_DIR" "$RCLOG" "$RCLOG.1"
    ok "Agent 和数据已删除"
  else
    ok "Agent 已卸载，数据保留在 $DATA_DIR"
  fi
  rmdir "$CONF_DIR" 2>/dev/null || true
  echo "  ${D}在面板里删除这台服务器即可清理面板侧记录。${N}"
  rm -f "$SELF"
}

cmd_status() {
  if ! installed; then echo "Agent 未安装"; return; fi
  local st; st="$(svc_state)"
  echo "${B}Mahiru Agent${N}"
  echo "  版本      $("$BIN" version | awk '{print $2}')"
  echo "  状态      $( [ "$st" = active ] && echo "${G}运行中${N}" || echo "${R}${st:-未运行}${N}")"
  echo "  面板      $(panel_url)$( [ -n "$(cfg_value panel_pin)" ] && echo "（证书指纹校验）")"
  echo "  服务器 ID $(cfg_value server_id)"
  echo "  连接方式  $(cfg_value mode)"
  local last
  last="$(agent_log 50 | grep -oE 'msg="[^"]*"' | tail -1 || true)"
  [ -n "$last" ] && echo "  最近日志  ${D}${last}${N}"
}

cmd_log() {
  if [ -t 1 ]; then agent_log 100 follow; else agent_log 200; fi
}

menu() {
  need_root
  while true; do
    clear 2>/dev/null || true
    echo "${B}┌───────────────────────────────────────┐${N}"
    echo "${B}│${N}          Mahiru Agent 管理             ${B}│${N}"
    echo "${B}└───────────────────────────────────────┘${N}"
    if installed; then
      local st; st="$(svc_state)"
      echo "  版本 $("$BIN" version | awk '{print $2}')   状态 $( [ "$st" = active ] && echo "${G}运行中${N}" || echo "${R}${st:-未运行}${N}")"
      echo "  面板 $(panel_url)"
    else
      echo "  ${Y}Agent 未安装${N}（安装命令在面板“服务器 → 添加服务器”里生成）"
    fi
    echo
    echo "  ${G}1.${N} 查看状态          ${G}2.${N} 更新 Agent"
    echo "  ${G}3.${N} 重启              ${G}4.${N} 停止 / 启动"
    echo "  ${G}5.${N} 查看日志          ${G}6.${N} 重新注册（换令牌）"
    echo "  ${G}7.${N} 卸载 Agent        ${G}0.${N} 退出"
    echo
    local c; read -r -p "请选择: " c </dev/tty || exit 0
    echo
    case "$c" in
      1) cmd_status ;;
      2) (cmd_update) || true ;;
      3) svc restart && ok "已重启" || true ;;
      4) if [ "$(svc_state)" = active ]; then svc stop && ok "已停止"; else svc start && ok "已启动"; fi || true ;;
      5) (cmd_log) || true ;;
      6) (cmd_register) || true ;;
      7) (cmd_uninstall) || true; [ -x "$BIN" ] || exit 0 ;;
      0 | q | exit) exit 0 ;;
      *) warn "无效选项" ;;
    esac
    echo
    read -r -p "按回车返回菜单…" _ </dev/tty || exit 0
  done
}

# ---- arguments: [subcommand] [--panel URL] [--token T] [--pin P] [--poll] [-y] [--purge]
CMD=""
case "${1:-}" in
  install | update | upgrade | uninstall | remove | status | info | restart | start | stop | log | logs | register | menu) CMD="$1"; shift ;;
esac
PURGE=""
while [ $# -gt 0 ]; do
  case "$1" in
    --panel) PANEL="$2"; shift 2 ;;
    --token) TOKEN="$2"; shift 2 ;;
    --pin) PIN="$2"; shift 2 ;;
    --poll) MODE="poll"; shift ;;
    --purge) PURGE="--purge"; shift ;;
    -y | --yes) ASSUME_YES=1; shift ;;
    *) die "未知参数：$1" ;;
  esac
done
# the panel's one-line command passes only --token: that is an install
if [ -z "$CMD" ]; then
  if [ -n "$TOKEN" ]; then CMD=install; else CMD=menu; fi
fi
case "$CMD" in
  install) cmd_install ;;
  update | upgrade) cmd_update ;;
  uninstall | remove) cmd_uninstall $PURGE ;;
  status | info) cmd_status ;;
  restart | start | stop) need_root; svc "$CMD"; ok "已$(case "$CMD" in start) echo 启动 ;; stop) echo 停止 ;; *) echo 重启 ;; esac)" ;;
  log | logs) cmd_log ;;
  register) cmd_register ;;
  menu) menu ;;
esac
