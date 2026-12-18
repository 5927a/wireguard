#!/usr/bin/env bash
# WireGuard 用户管理 (安装后命令为 wg-user)
set -Eeuo pipefail
umask 077
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

WG_IF="${WG_IF:-wg0}"
WG_DIR="${WG_DIR:-/etc/wireguard}"
CLIENTS="$WG_DIR/clients/$WG_IF"

die() { echo "[x] $*" >&2; exit 1; }
usage() {
  cat <<USAGE
用法: wg-user <命令>
  add <用户名> [AllowedIPs]   创建用户, 例: wg-user add bob "10.8.0.0/24,192.168.1.0/24"
  batch <文件>                批量创建, 每行一个用户名
  list                        列出用户及最后握手时间
  show <用户名>               显示配置和二维码
  disable|enable <用户名>     临时停用 / 恢复
  del <用户名> [-y]           永久删除(吊销)
  fw reload|show              重载 / 查看转发放行规则 ($WG_DIR/$WG_IF.rules)
多接口时用 WG_IF=wg1 wg-user ...
USAGE
}

[[ $EUID -eq 0 || $WG_DIR != /etc/wireguard ]] || die "请用 root 运行 (su -)"
cmd="${1:-help}"
[[ $cmd == help || $cmd == -h || $cmd == --help ]] && { usage; exit 0; }
[[ -f $WG_DIR/$WG_IF.env ]] || die "未找到 $WG_IF, 请先运行 wg-install.sh"
# shellcheck disable=SC1090
. "$WG_DIR/$WG_IF.env"
mkdir -p "$CLIENTS" "$WG_DIR/backup"

exec 9>"$WG_DIR/.$WG_IF.lock"
flock -w 30 9 || die "另一个 wg-user 正在运行"

valid() { [[ ${1:-} =~ ^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$ ]] || die "用户名只能含字母数字_- (最长32)"; }
need()  { valid "${1:-}"; [[ -d $CLIENTS/$1 ]] || die "用户不存在: $1"; }

valid_cidrs() {
  local c o='(25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])' items
  IFS=',' read -ra items <<<"${1// /}"
  (( ${#items[@]} )) || return 1
  for c in "${items[@]}"; do
    [[ $c =~ ^($o\.){3}$o/(3[0-2]|[12]?[0-9])$ || $c =~ ^[0-9a-fA-F]*:[0-9a-fA-F:]*/[0-9]{1,3}$ ]] || return 1
  done
}

# 由 base + 启用中的用户重新生成服务端配置, 热加载不断开其他用户
apply() {
  local tmp d
  tmp="$(mktemp -d "$WG_DIR/.tmp.XXXXXX")"
  cp "$WG_DIR/$WG_IF.base" "$tmp/$WG_IF.conf"
  for d in "$CLIENTS"/*/; do
    [[ -f $d/peer.conf && ! -e $d/disabled ]] || continue
    { echo; cat "$d/peer.conf"; } >> "$tmp/$WG_IF.conf"
  done
  wg-quick strip "$tmp/$WG_IF.conf" > "$tmp/stripped" || { rm -rf "$tmp"; return 1; }
  if ip link show "$WG_IF" &>/dev/null; then
    wg syncconf "$WG_IF" "$tmp/stripped" || { rm -rf "$tmp"; return 1; }
  else
    echo "[!] $WG_IF 未运行, 配置将在启动后生效" >&2
  fi
  cp "$WG_DIR/$WG_IF.conf" "$WG_DIR/backup/$WG_IF.conf.$(date +%Y%m%d-%H%M%S-%N)" || { rm -rf "$tmp"; return 1; }
  mv "$tmp/$WG_IF.conf" "$WG_DIR/$WG_IF.conf" || return 1
  rm -rf "$tmp"
  # 仅保留最近 30 份备份
  ls -1t "$WG_DIR/backup/$WG_IF.conf."* | tail -n +31 | xargs -r rm -f
}

fw_reload() {
  if ip link show "$WG_IF" &>/dev/null && [[ -x $WG_DIR/scripts/firewall.sh ]]; then
    "$WG_DIR/scripts/firewall.sh" reload "$WG_IF" || echo "[!] 转发规则重载失败, 沿用旧规则" >&2
  fi
}

next_ip() {
  local i used
  used="$(cat "$CLIENTS"/*/ip 2>/dev/null || true)"
  for i in $(seq 2 254); do
    grep -qxF "$WG_NET.$i" <<<"$used" || { echo "$WG_NET.$i"; return; }
  done
  return 1
}

show() {
  cat "$CLIENTS/$1/$1.conf"
  if command -v qrencode >/dev/null; then qrencode -t ansiutf8 < "$CLIENTS/$1/$1.conf"; fi
  echo "配置文件: $CLIENTS/$1/$1.conf"
}

add() {
  local name=${1:-} allowed=${2:-$CLIENT_ALLOWED_IPS} ip key pub psk d
  valid "$name"
  [[ ! -e $CLIENTS/$name ]] || die "用户已存在: $name"
  valid_cidrs "$allowed" || die "AllowedIPs 格式错误, 应类似 10.8.0.0/24,192.168.1.0/24"
  ip="$(next_ip)" || die "地址池已满"
  key="$(wg genkey)"; pub="$(wg pubkey <<<"$key")"; psk="$(wg genpsk)"
  d="$CLIENTS/$name"; mkdir "$d"
  echo "$ip" > "$d/ip"
  echo "$pub" > "$d/pub"
  cat > "$d/peer.conf" <<PEER
# user: $name
[Peer]
PublicKey = $pub
PresharedKey = $psk
AllowedIPs = $ip/32
PEER
  cat > "$d/$name.conf" <<CONF
[Interface]
PrivateKey = $key
Address = $ip/32
DNS = $WG_DNS
MTU = $WG_MTU

[Peer]
PublicKey = $(cat "$WG_DIR/$WG_IF.pub")
PresharedKey = $psk
Endpoint = $WG_ENDPOINT:$WG_PORT
AllowedIPs = $allowed
PersistentKeepalive = 25
CONF
  apply || { rm -rf "$d"; die "加载失败, 已撤销 (请检查 AllowedIPs)"; }
  fw_reload
  echo "[+] 已创建 $name ($ip)"
}

list() {
  local d n state hs now
  now=$(date +%s)
  printf '%-20s %-15s %-8s %s\n' USER IP STATE HANDSHAKE
  for d in "$CLIENTS"/*/; do
    [[ -f $d/ip ]] || continue
    n=$(basename "$d"); state=enabled; [[ -e $d/disabled ]] && state=disabled
    hs=$(wg show "$WG_IF" latest-handshakes 2>/dev/null | awk -v k="$(cat "$d/pub")" '$1==k{print $2}' || true)
    if [[ ${hs:-0} -gt 0 ]]; then hs="$(( now - hs ))秒前"; else hs="-"; fi
    printf '%-20s %-15s %-8s %s\n' "$n" "$(cat "$d/ip")" "$state" "$hs"
  done
}

case "$cmd" in
  add)     add "${2:-}" "${3:-}"; show "$2" ;;
  batch)
    [[ -f ${2:-} ]] || die "文件不存在"
    while read -r u _ || [[ -n $u ]]; do
      u=${u%$'\r'}
      [[ -z $u || $u == \#* ]] && continue
      ( add "$u" ) || echo "[!] 跳过 $u" >&2
    done < "$2" ;;
  list)    list ;;
  show)    need "${2:-}"; show "$2" ;;
  disable) need "${2:-}"; touch "$CLIENTS/$2/disabled"
           apply || die "应用失败"; fw_reload; echo "[+] 已停用 $2" ;;
  enable)  need "${2:-}"; rm -f "$CLIENTS/$2/disabled"
           apply || die "应用失败"; fw_reload; echo "[+] 已启用 $2" ;;
  del)
    need "${2:-}"
    if [[ ${3:-} != -y ]]; then
      read -rp "确认永久删除 $2? [y/N] " a; [[ $a == [yY] ]] || exit 0
    fi
    touch "$CLIENTS/$2/disabled"
    apply || die "应用失败, 用户未删除"
    rm -rf "${CLIENTS:?}/$2"; fw_reload; echo "[+] 已删除 $2"
    if grep -Eqs "@$2([^A-Za-z0-9_-]|$)" "$WG_DIR/$WG_IF.rules"; then
      echo "[!] $WG_IF.rules 中仍有 @$2 的规则 (已失效), 请清理; 直接写 IP 的规则不会自动失效" >&2
    fi ;;
  fw)
    case "${2:-}" in
      reload) ip link show "$WG_IF" &>/dev/null || die "$WG_IF 未运行"
              "$WG_DIR/scripts/firewall.sh" reload "$WG_IF" ;;
      show)   "$WG_DIR/scripts/firewall.sh" show "$WG_IF" ;;
      *) usage; exit 1 ;;
    esac ;;
  *) usage; exit 1 ;;
esac
