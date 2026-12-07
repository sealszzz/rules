#!/usr/bin/env bash
set -euo pipefail

NFT_CONF=/etc/nftables.conf
IP_FORWARD_CONF=/etc/sysctl.d/99-nftables-ipforward.conf
NFT_TABLE=firewall

detect_ssh_ports() {
  {
    ss -H -lntp 2>/dev/null | awk '/"sshd"/ {sub(/.*:/, "", $4); print $4}' || true
    sshd -T 2>/dev/null | awk '$1 == "port" {print $2}' || true
    if systemctl is-active --quiet ssh.socket; then
      systemctl show -p Listen --value ssh.socket |
        awk '{for (i=1; i<=NF; i++) if ($i ~ /(^|:)[0-9]+$/) {sub(/.*:/, "", $i); print $i}}' || true
    fi
    awk 'NF == 4 {print $4}' <<<"${SSH_CONNECTION:-}"
  } | awk '
    /^[0-9]+$/ && $1 > 0 && $1 <= 65535 && !seen[$1+0]++ {
      printf "%s%d", sep, $1
      sep=", "
    }
    END {print sep ? "" : "22"}
  '
}

mode_name() {
  case "$1" in
    normal) printf '正常模式' ;;
    both)   printf 'TCP/UDP 443 转发' ;;
    tcp)    printf 'TCP 443 转发' ;;
    udp)    printf 'UDP 443 转发' ;;
  esac
}

read_config() {
  awk 'NR == 2 && $1 == "#" && $2 == "nftables" && $3 ~ /^(normal|both|tcp|udp)$/ {
    print $3, $4
  }
  NR == 2 { exit }' "$NFT_CONF" 2>/dev/null || true
}

forward_target() {
  case "$1" in
    both|"$2") printf '%s' "$3" ;;
  esac
}

read_target() {
  local target route default=${1:+ [$1]}
  while read -rp "目标 IPv4 地址$default：" target; do
    target=${target:-$1}
    if [[ "$target" =~ ^(0|[1-9][0-9]{0,2})(\.(0|[1-9][0-9]{0,2})){3}$ ]] &&
       route=$(ip -4 route get "$target" 2>/dev/null) &&
       [[ "$route" == "$target "* && "${target%%.*}" -gt 0 && "${target%%.*}" -lt 224 ]]; then
      printf '%s\n' "$target"
      return
    fi
    printf '请输入有路由的非本机 IPv4 地址。\n' >&2
  done
  return 1
}

write_rules() {
  local mode=$1 target=$2 ports=$3 protocols= tcp_scope= udp_scope=
  local ipv6='meta nfproto ipv6 '
  case "$mode" in
    both) protocols='{ tcp, udp }'; tcp_scope=$ipv6; udp_scope=$ipv6 ;;
    tcp)  protocols=tcp; tcp_scope=$ipv6 ;;
    udp)  protocols=udp; udp_scope=$ipv6 ;;
  esac

  cat <<EOF
#!/usr/sbin/nft -f
# nftables $mode${target:+ $target}
destroy table inet $NFT_TABLE

table inet $NFT_TABLE {
  set ssh_ports { type inet_service; elements = { $ports }; }
  set ssh4 { type ipv4_addr; flags dynamic,timeout; timeout 1m; size 4096; }
  set ssh6 { type ipv6_addr; flags dynamic,timeout; timeout 1m; size 4096; }

  chain input {
    type filter hook input priority filter; policy drop;
    iifname "lo" accept
    ct state invalid drop
    ct state { established, related } accept
    meta l4proto { icmp, ipv6-icmp } accept

    meta nfproto ipv4 tcp dport @ssh_ports ct state new update @ssh4 { ip saddr limit rate 15/minute burst 20 packets } accept
    meta nfproto ipv6 tcp dport @ssh_ports ct state new update @ssh6 { ip6 saddr limit rate 15/minute burst 20 packets } accept
    tcp dport @ssh_ports drop

    tcp dport 80 accept
    ${tcp_scope}tcp dport 443 accept
    ${udp_scope}udp dport 443 accept
  }

  chain forward {
    type filter hook forward priority filter; policy drop;
EOF
  if [[ -n "$protocols" ]]; then
    cat <<EOF
    ct state { new, established, related } ct status dnat ct protocol $protocols ct original proto-dst 443 ct reply ip saddr $target accept
  }

  chain prerouting {
    type nat hook prerouting priority dstnat; policy accept;
    meta nfproto ipv4 iifname != "lo" meta l4proto $protocols th dport 443 fib daddr type local dnat ip to $target:443
  }

  chain postrouting {
    type nat hook postrouting priority srcnat; policy accept;
    ct status dnat ip daddr $target meta l4proto $protocols th dport 443 masquerade
EOF
  fi
  printf '  }\n}\n'
}

clear_connections() {
  local destinations=$1 ssh_ports=$2 protocol address error status
  local -a filter
  shift 2

  for protocol in "$@"; do
    filter=()
    if [[ "$protocol" == tcp && ",${ssh_ports// /}," == *,443,* ]]; then
      filter=(--dst-nat)
    fi
    while IFS= read -r address; do
      [[ -n "$address" ]] || continue
      if error=$(LC_ALL=C conntrack -D -f ipv4 -p "$protocol" --orig-dst "$address" \
        --dport 443 "${filter[@]}" 2>&1 >/dev/null); then
        continue
      else
        status=$?
      fi
      # conntrack 在零条匹配时返回 1。
      if [[ "$status" == 1 && "$error" == conntrack\ v*": 0 flow entries have been deleted." &&
            "$error" != *$'\n'* ]]; then
        continue
      fi
      printf '清理 %s 的 %s 443 连接失败。\n%s\n' "$address" "${protocol^^}" "$error" >&2
      return 1
    done <<< "$destinations"
  done
}

apply_rules() (
  local mode=$1 target=$2 ports ip_forward=1 previous_forward tables workdir
  local previous_mode previous_target protocol previous_destination next_destination destinations=
  local -a changed=() packages=()
  ports=$(detect_ssh_ports) || exit 1
  if [[ "$mode" =~ ^(both|tcp)$ && ",${ports// /}," == *,443,* ]]; then
    printf 'SSH 使用 TCP 443，请选择仅 UDP 转发或先更换 SSH 端口。\n' >&2
    exit 1
  fi
  [[ "$mode" != normal ]] || ip_forward=0

  exec 9>/run/lock/nftables-config.lock || exit 1
  flock -n 9 || { printf '正在应用规则，请稍候再试。\n' >&2; exit 1; }

  read -r previous_mode previous_target < <(read_config) || true
  for protocol in tcp udp; do
    previous_destination=$(forward_target "$previous_mode" "$protocol" "$previous_target")
    next_destination=$(forward_target "$mode" "$protocol" "$target")
    if [[ "$previous_destination" != "$next_destination" ]]; then
      changed+=("$protocol")
    fi
  done
  if (( ${#changed[@]} )); then
    destinations=$(ip -o -4 route show table local type local |
      awk '$1 == "local" && $2 !~ /^127\./ && !seen[$2]++ {print $2}') || exit 1
    if [[ -n "$destinations" ]] && ! command -v conntrack >/dev/null; then
      packages+=(conntrack)
    fi
  fi
  command -v nft >/dev/null || packages+=(nftables)
  if (( ${#packages[@]} )); then
    apt-get update &&
      DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${packages[@]}" || exit 1
  fi

  workdir=$(mktemp -d "${NFT_CONF%/*}/.nftables.XXXXXX") || exit 1
  trap 'rm -rf -- "$workdir"' EXIT
  write_rules "$mode" "$target" "$ports" > "$workdir/rules" || exit 1
  printf 'net.ipv4.ip_forward = %s\n' "$ip_forward" > "$workdir/forward" || exit 1
  chmod 0644 "$workdir/rules" "$workdir/forward" || exit 1
  nft -c -f "$workdir/rules" || exit 1

  printf 'destroy table inet %s\n' "$NFT_TABLE" > "$workdir/previous" || exit 1
  tables=$(nft list tables) || exit 1
  if grep -Fxq "table inet $NFT_TABLE" <<<"$tables"; then
    nft list table inet "$NFT_TABLE" >> "$workdir/previous" || exit 1
  fi
  previous_forward=$(sysctl -n net.ipv4.ip_forward) || exit 1
  if [[ -f "$IP_FORWARD_CONF" ]]; then
    cp -p -- "$IP_FORWARD_CONF" "$workdir/forward.old" || exit 1
  fi
  systemctl enable nftables.service >/dev/null || exit 1
  nft -f "$workdir/rules" || exit 1

  if { [[ "$ip_forward" == "$previous_forward" ]] || sysctl -qw "net.ipv4.ip_forward=$ip_forward"; } &&
     clear_connections "$destinations" "$ports" "${changed[@]}" &&
     mv -fT -- "$workdir/forward" "$IP_FORWARD_CONF"; then
    if mv -fT -- "$workdir/rules" "$NFT_CONF"; then
      printf '已应用  %s\nSSH 端口  %s\n' "$(mode_name "$mode")" "$ports"
      exit 0
    fi
    if [[ -f "$workdir/forward.old" ]]; then
      mv -fT -- "$workdir/forward.old" "$IP_FORWARD_CONF" || printf '恢复 IPv4 转发配置失败。\n' >&2
    else
      rm -f -- "$IP_FORWARD_CONF" || printf '移除 IPv4 转发配置失败。\n' >&2
    fi
  fi
  nft -f "$workdir/previous" || printf '恢复防火墙规则失败。\n' >&2
  if [[ "$previous_forward" != "$ip_forward" ]]; then
    sysctl -qw "net.ipv4.ip_forward=$previous_forward" || printf '恢复原 IPv4 转发状态失败。\n' >&2
  fi
  printf '规则应用失败。\n' >&2
  exit 1
)

main_menu() {
  local choice mode target saved_mode saved_target
  (( EUID == 0 )) || { printf '请用 root 运行。\n' >&2; return 1; }

  while true; do
    read -r saved_mode saved_target < <(read_config) || true
    if [[ -n "$saved_mode" ]]; then
      printf '\n当前模式  %s\n' "$(mode_name "$saved_mode")"
      if [[ "$saved_mode" != normal && -n "$saved_target" ]]; then
        printf '转发目标  %s:443\n' "$saved_target"
      fi
    else
      printf '\nnftables\n'
    fi
    cat <<'MENU'
  1) 正常模式（TCP 80、TCP/UDP 443 和 SSH）
  2) 转发 TCP/UDP 443（IPv4）
  3) 仅转发 TCP 443（IPv4）
  4) 仅转发 UDP 443（IPv4）
  5) 查看当前规则
  0) 退出
MENU
    read -rp '请选择：' choice || return 0
    case "$choice" in
      1) apply_rules normal "$saved_target" || true; continue ;;
      2) mode=both ;;
      3) mode=tcp ;;
      4) mode=udp ;;
      5) nft list table inet "$NFT_TABLE" || true; continue ;;
      0) return 0 ;;
      *) printf '选项无效。\n'; continue ;;
    esac
    if target=$(read_target "$saved_target"); then
      apply_rules "$mode" "$target" || true
    fi
  done
}

main_menu
