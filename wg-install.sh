#!/usr/bin/env bash
# WireGuard 服务端一键安装 (不做 NAT, 转发默认拒绝, 按 wg0.rules 逐条放行)
#  (仅 Debian 11/12/13, 需以 root 运行)
# 用法: su - 切换到 root 后执行  WG_ENDPOINT=vpn.example.com bash wg-install.sh
set -Eeuo pipefail
umask 077
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

WG_IF="${WG_IF:-wg0}"
WG_PORT="${WG_PORT:-51820}"
WG_NET="${WG_NET:-10.8.0}"                  # /24 网段前三段
WG_DNS="${WG_DNS:-1.1.1.1, 8.8.8.8}"
WG_ENDPOINT="${WG_ENDPOINT:-}"              # 公网 IP 或域名, 建议显式指定
WG_MTU="${WG_MTU:-1420}"
CLIENT_ALLOWED_IPS="${CLIENT_ALLOWED_IPS:-0.0.0.0/0}"
WG_DIR=/etc/wireguard
SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

log() { echo "[+] $*"; }
die() { echo "[x] $*" >&2; exit 1; }

# ---------- 预检查 ----------
[[ $EUID -eq 0 ]] || die "请用 root 运行 (su -)"
[[ -f "$SRC_DIR/wg-user.sh" ]] || die "请把 wg-user.sh 放在本脚本同一目录"
[[ $WG_IF =~ ^[a-z][a-z0-9]{0,14}$ ]] || die "WG_IF 不合法"
[[ $WG_PORT =~ ^[0-9]+$ ]] && (( WG_PORT > 0 && WG_PORT < 65536 )) || die "WG_PORT 不合法"
[[ $WG_NET =~ ^([0-9]{1,3}\.){2}[0-9]{1,3}$ ]] || die "WG_NET 格式应类似 10.8.0"
[[ ! -e $WG_DIR/$WG_IF.conf && ! -e $WG_DIR/$WG_IF.env ]] \
  || die "$WG_IF 已存在配置, 为避免覆盖现有密钥, 已退出"
if ip -4 route | grep -q "^${WG_NET//./\\.}\.0/"; then die "网段 ${WG_NET}.0/24 与现有路由冲突"; fi
ss -lun | awk '{print $4}' | grep -q ":${WG_PORT}\$" && die "UDP 端口 $WG_PORT 已被占用"

# ---------- 安装依赖 ----------
. /etc/os-release
[[ $ID == debian ]] || die "仅支持 Debian"
case "${VERSION_ID:-}" in 11|12|13) ;; *) die "仅支持 Debian 11/12/13" ;; esac
systemctl is-active --quiet firewalld && die "检测到 firewalld, 本脚本按 iptables 管理规则, 请先处理"
log "安装依赖 ($PRETTY_NAME)"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends \
  wireguard-tools iproute2 iptables qrencode curl ca-certificates procps
ip link add wgtest0 type wireguard 2>/dev/null || die "内核不支持 WireGuard (常见于 OpenVZ/LXC)"
ip link del wgtest0

# ---------- 网络探测 ----------
if [[ -z $WG_ENDPOINT ]]; then
  WG_ENDPOINT="$(curl -4fsS --max-time 8 https://api.ipify.org || true)"
  [[ $WG_ENDPOINT =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || die "公网 IP 探测失败, 请设置 WG_ENDPOINT"
  echo "[!] 自动探测到公网 IP: $WG_ENDPOINT (请确认正确)"
fi
[[ $WG_ENDPOINT =~ ^[A-Za-z0-9.-]+$ ]] || die "WG_ENDPOINT 只支持 IPv4 或域名"

# 中途失败时清理本次生成的文件, 便于重跑
cleanup() {
  local rc=$?
  (( rc == 0 )) && return
  echo "[x] 安装失败, 回滚配置" >&2
  systemctl disable --now "wg-quick@$WG_IF" 2>/dev/null || true
  rm -f "$WG_DIR/$WG_IF".{conf,env,base,key,pub,rules} "/etc/sysctl.d/99-wireguard-$WG_IF.conf"
}
trap cleanup EXIT

# ---------- 生成配置 ----------
install -d -m 700 "$WG_DIR" "$WG_DIR/clients" "$WG_DIR/scripts" "$WG_DIR/backup"
wg genkey | tee "$WG_DIR/$WG_IF.key" | wg pubkey > "$WG_DIR/$WG_IF.pub"

{
  for v in WG_IF WG_PORT WG_NET WG_DNS WG_ENDPOINT WG_MTU CLIENT_ALLOWED_IPS; do
    printf '%s=%q\n' "$v" "${!v}"
  done
} > "$WG_DIR/$WG_IF.env"

{
  echo "[Interface]"
  echo "Address = ${WG_NET}.1/24"
  echo "ListenPort = ${WG_PORT}"
  echo "PrivateKey = $(cat "$WG_DIR/$WG_IF.key")"
  echo "MTU = ${WG_MTU}"
  echo "PostUp = $WG_DIR/scripts/firewall.sh up %i"
  echo "PostDown = $WG_DIR/scripts/firewall.sh down %i"
} > "$WG_DIR/$WG_IF.base"
cp "$WG_DIR/$WG_IF.base" "$WG_DIR/$WG_IF.conf"

cat > "$WG_DIR/scripts/firewall.sh" <<'FW'
#!/usr/bin/env bash
# WireGuard 转发防火墙: 默认全部拒绝, 只放行 <接口>.rules 中写明的流量, 不做 NAT
# 用法: firewall.sh up|down|reload|show <接口>
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
action=${1:-}; ifc=${2:-wg0}
WG_DIR="${WG_DIR:-/etc/wireguard}"
# shellcheck disable=SC1090
. "$WG_DIR/$ifc.env"
chain="WG-FWD-$ifc"
tag=(-m comment --comment "wg-$ifc")
ipt() { iptables -w "$@"; }

# ensure up|down 表 链 规则...   (先清除旧的同名规则, 再按需插入, 可重复执行)
ensure() {
  local mode=$1 t=$2 c=$3; shift 3
  while ipt -t "$t" -C "$c" "$@" "${tag[@]}" 2>/dev/null; do
    ipt -t "$t" -D "$c" "$@" "${tag[@]}"
  done
  if [[ $mode == up ]]; then ipt -t "$t" -I "$c" "$@" "${tag[@]}"; fi
}

# 把规则文件翻译成 iptables-restore 输入; 有语法问题返回非零
render() {
  local file="$WG_DIR/$ifc.rules" raw line n=0 bad=0 skip name ipf
  echo "*filter"
  echo ":$chain - [0:0]"
  echo "-A $chain -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT"
  if [[ -f $file ]]; then
    while IFS= read -r raw || [[ -n $raw ]]; do
      n=$((n+1))
      line=${raw%$'\r'}; line=${line%%#*}
      line="${line#"${line%%[![:space:]]*}"}"; line="${line%"${line##*[![:space:]]}"}"
      if [[ -z $line ]]; then continue; fi
      if [[ $line != -* || $line =~ (^|[[:space:]])-[AIDRNXFPEZLS]([[:space:]]|$) ]]; then
        echo "[x] $file 第 $n 行不合法 (只能写匹配条件和 -j 动作): $raw" >&2
        bad=1; continue
      fi
      skip=0
      while [[ $line =~ @([A-Za-z0-9_-]+) ]]; do
        name=${BASH_REMATCH[1]}; ipf="$WG_DIR/clients/$ifc/$name/ip"
        if [[ -f $ipf && ! -e $WG_DIR/clients/$ifc/$name/disabled ]]; then
          line=${line/@"$name"/$(<"$ipf")}
        else
          echo "[!] 第 $n 行: 用户 $name 不存在或已停用, 该规则已跳过" >&2
          skip=1; break
        fi
      done
      if (( skip )); then continue; fi
      echo "-A $chain $line"
    done < "$file"
  fi
  echo "-A $chain -j DROP"
  echo "COMMIT"
  if (( bad )); then return 1; fi
}

# 整体原子替换规则链内容: 有任何错误则一条都不应用, 旧规则保持不变
load() {
  local payload
  payload=$(render) || return 1
  printf '%s\n' "$payload" | iptables-restore -n --wait=5
}

case $action in
  up)
    ensure up filter INPUT -p udp --dport "$WG_PORT" -j ACCEPT
    ensure up mangle FORWARD -i "$ifc" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
    ensure up mangle FORWARD -o "$ifc" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
    if ! load; then
      echo "[x] 规则文件有误: 转发已全部拒绝, 修正后执行 wg-user fw reload" >&2
      printf '*filter\n:%s - [0:0]\n-A %s -j DROP\nCOMMIT\n' "$chain" "$chain" | iptables-restore -n --wait=5
    fi
    ensure up filter FORWARD -i "$ifc" -j "$chain"
    ensure up filter FORWARD -o "$ifc" -j "$chain"
    ;;
  down)
    ensure down filter FORWARD -i "$ifc" -j "$chain"
    ensure down filter FORWARD -o "$ifc" -j "$chain"
    ensure down mangle FORWARD -i "$ifc" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
    ensure down mangle FORWARD -o "$ifc" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
    ensure down filter INPUT -p udp --dport "$WG_PORT" -j ACCEPT
    ipt -F "$chain" 2>/dev/null || true
    ipt -X "$chain" 2>/dev/null || true
    ;;
  reload)
    ipt -n -L "$chain" >/dev/null 2>&1 || { echo "[x] $ifc 未运行或规则链不存在" >&2; exit 1; }
    load || { echo "[x] 规则有误, 已保留原有规则不变" >&2; exit 1; }
    echo "[+] 转发规则已重载"
    ;;
  show) ipt -n -v --line-numbers -L "$chain" ;;
  *) echo "用法: $0 up|down|reload|show <接口>" >&2; exit 1 ;;
esac
FW
cat > "$WG_DIR/$WG_IF.rules" <<'RULES'
# 转发默认全部拒绝(含客户端之间互访), 在此逐条放行。每行一条, 写 iptables 匹配条件和 -j 动作,
# 不要写 -A/链名。@用户名 会自动替换为该用户的 VPN 地址。改完执行: wg-user fw reload
# 注意: 本方案不做 NAT, 目标服务器必须有 10.8.0.0/24 回到本机的路由。
#
# -s @alice -d 192.168.2.10 -p tcp --dport 22 -j ACCEPT
# -s @alice -d 192.168.2.20 -p tcp -m multiport --dports 80,443 -j ACCEPT
# -s @bob   -d 192.168.2.0/24 -j ACCEPT
# -s @alice -d @bob -j ACCEPT
RULES
chmod 700 "$WG_DIR/scripts/firewall.sh"

echo "net.ipv4.ip_forward = 1" > "/etc/sysctl.d/99-wireguard-$WG_IF.conf"
chmod 644 "/etc/sysctl.d/99-wireguard-$WG_IF.conf"
sysctl -q -p "/etc/sysctl.d/99-wireguard-$WG_IF.conf"

install -m 700 "$SRC_DIR/wg-user.sh" /usr/local/sbin/wg-user
systemctl enable --now "wg-quick@$WG_IF"
wg show "$WG_IF" >/dev/null
trap - EXIT

log "安装完成: $WG_ENDPOINT:$WG_PORT/udp"
log "请在云厂商安全组放行 UDP $WG_PORT"
log "创建用户: wg-user add alice"
log "放行访问: 编辑 $WG_DIR/$WG_IF.rules 后执行 wg-user fw reload (默认全部拒绝)"
