#!/usr/bin/env bash
# tcpcraft.sh — a small scapy-style TCP/IPv4 packet crafter in bash.
#
# Builds an IPv4 + TCP packet byte by byte (with correct checksums), then
# shows it, hexdumps it, writes it to a pcap, and/or sends it over a raw socket.
#
# Examples:
#   ./tcpcraft.sh --dst 10.0.0.5 --dport 80 --flags S --mss 1460 --show
#   ./tcpcraft.sh --dst 10.0.0.5 --dport 80 --flags PA --data $'GET / HTTP/1.0\r\n\r\n' --pcap out.pcap
#   sudo ./tcpcraft.sh --dst 10.0.0.5 --dport 443 --flags S --count 3 --send
#
# Sending needs root and python3 (used only to open the raw socket).
# Only send packets to hosts you own or are authorized to test.

set -euo pipefail

# ---------- defaults ----------
SRC="" DST="" SPORT="" DPORT=80
FLAGS="S" SEQ="" ACK=0 WIN=65535 URG=0
TTL=64 IPID="" TOS=0 DF=1
MSS="" WSCALE="" SACKOK=0 RAWOPTS=""
DATA_HEX=""
DO_SHOW=0 DO_HEX=0 DO_SEND=0 PCAP="" COUNT=1 INTERVAL=0 INC_SPORT=0

usage() {
  cat <<'EOF'
 ______            _               ______             ___      
(_____ \          | |         _   / _____)           / __)_    
 _____) )___  ____| |  _ ____| |_| /       ____ ____| |__| |_  
|  ____/ _  |/ ___) | / ) _  )  _) |      / ___) _  |  __)  _) 
| |   ( ( | ( (___| |< ( (/ /| |_| \_____| |  ( ( | | |  | |__ 
|_|    \_||_|\____)_| \_)____)\___)______)_|   \_||_|_|   \___)
                                                               
v1.0 by Timmy

Usage: tcpcraft.sh --dst IP [options] [--show] [--hex] [--pcap FILE] [--send]

IP layer:
  --src IP           source address (default: auto-detect route source)
  --dst IP           destination address (required)
  --ttl N            time to live (default 64)
  --id N             IP identification (default random)
  --tos N            type of service byte (default 0)
  --no-df            clear the Don't Fragment bit

TCP layer:
  --sport N          source port (default random 1024-65535)
  --dport N          destination port (default 80)
  --flags STR        any of F S R P A U E C, e.g. S, SA, PA, FA, R (default S)
  --seq N            sequence number (default random)
  --ack N            acknowledgment number (default 0)
  --win N            window size (default 65535)
  --urg N            urgent pointer (default 0)

TCP options:
  --mss N            Maximum Segment Size option
  --wscale N         Window Scale option
  --sackok           SACK-Permitted option
  --tcpopt HEX       raw option bytes appended as-is (padded with NOPs)

Payload:
  --data STR         payload as text (use $'..\r\n' for escapes)
  --data-hex HEX     payload as hex, e.g. deadbeef

Actions (default: --show --hex):
  --show             print a field-by-field breakdown (like scapy .show())
  --hex              print a hexdump of the packet
  --pcap FILE        write packet(s) to a pcap file (linktype RAW IPv4)
  --send             send over a raw socket (root + python3 required)
  --count N          number of packets (default 1)
  --interval SEC     delay between packets (default 0)
  --inc-sport        increment the source port for each packet
EOF
  exit "${1:-0}"
}

die() { echo "tcpcraft: $*" >&2; exit 1; }

# ---------- arg parsing ----------
while (($#)); do
  case "$1" in
    --src) SRC=$2; shift ;;
    --dst) DST=$2; shift ;;
    --ttl) TTL=$2; shift ;;
    --id) IPID=$2; shift ;;
    --tos) TOS=$2; shift ;;
    --no-df) DF=0 ;;
    --sport) SPORT=$2; shift ;;
    --dport) DPORT=$2; shift ;;
    --flags) FLAGS=$2; shift ;;
    --seq) SEQ=$2; shift ;;
    --ack) ACK=$2; shift ;;
    --win) WIN=$2; shift ;;
    --urg) URG=$2; shift ;;
    --mss) MSS=$2; shift ;;
    --wscale) WSCALE=$2; shift ;;
    --sackok) SACKOK=1 ;;
    --tcpopt) RAWOPTS=$(echo "$2" | tr -d ' :' | tr 'A-F' 'a-f'); shift ;;
    --data) DATA_HEX=$(printf %s "$2" | od -An -v -tx1 | tr -d ' \n'); shift ;;
    --data-hex) DATA_HEX=$(echo "$2" | tr -d ' :' | tr 'A-F' 'a-f'); shift ;;
    --show) DO_SHOW=1 ;;
    --hex) DO_HEX=1 ;;
    --pcap) PCAP=$2; shift ;;
    --send) DO_SEND=1 ;;
    --count) COUNT=$2; shift ;;
    --interval) INTERVAL=$2; shift ;;
    --inc-sport) INC_SPORT=1 ;;
    -h|--help) usage 0 ;;
    *) echo "unknown option: $1" >&2; usage 1 ;;
  esac
  shift
done

[[ -n $DST ]] || { echo "tcpcraft: --dst is required" >&2; usage 1; }
if ((DO_SHOW + DO_HEX + DO_SEND == 0)) && [[ -z $PCAP ]]; then DO_SHOW=1 DO_HEX=1; fi
((${#DATA_HEX} % 2 == 0)) || die "hex payload has an odd number of digits"
((${#RAWOPTS} % 2 == 0)) || die "--tcpopt has an odd number of digits"

# ---------- helpers ----------
rand16() { echo $(( (RANDOM << 1 | RANDOM & 1) & 0xffff )); }
rand32() { echo $(( ((RANDOM << 17) | (RANDOM << 2) | (RANDOM & 3)) & 0xffffffff )); }

valid_ip() {
  local IFS=. o; local -a p
  read -r -a p <<<"$1"
  ((${#p[@]} == 4)) || return 1
  for o in "${p[@]}"; do [[ $o =~ ^[0-9]+$ ]] && ((o <= 255)) || return 1; done
}
ip2hex() { local IFS=.; set -- $1; printf '%02x%02x%02x%02x' "$1" "$2" "$3" "$4"; }
hex2ip() { local h=$1; printf '%d.%d.%d.%d' $((16#${h:0:2})) $((16#${h:2:2})) $((16#${h:4:2})) $((16#${h:6:2})); }

# RFC 1071 internet checksum over a hex string
csum() {
  local h=$1 s=0 i
  ((${#h} % 4)) && h+="00"
  for ((i = 0; i < ${#h}; i += 4)); do s=$((s + 16#${h:i:4})); done
  while ((s >> 16)); do s=$(((s & 0xffff) + (s >> 16))); done
  printf '%04x' $((~s & 0xffff))
}

detect_src() {
  case "$(uname -s)" in
    Darwin) route -n get "$DST" 2>/dev/null | awk '/interface:/{print $2}' | head -1 |
              xargs -I{} ipconfig getifaddr {} 2>/dev/null ;;
    *) ip route get "$DST" 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}' ;;
  esac
}

flags2num() {
  local f=$1 n=0 c i
  f=$(echo "$f" | tr 'a-z' 'A-Z')
  for ((i = 0; i < ${#f}; i++)); do
    c=${f:i:1}
    case $c in
      F) n=$((n | 1)) ;;  S) n=$((n | 2)) ;;  R) n=$((n | 4)) ;;   P) n=$((n | 8)) ;;
      A) n=$((n | 16)) ;; U) n=$((n | 32)) ;; E) n=$((n | 64)) ;; C) n=$((n | 128)) ;;
      *) die "bad TCP flag '$c' (use F S R P A U E C)" ;;
    esac
  done
  echo $n
}
num2flags() {
  local n=$1 s="" ; local names=(FIN SYN RST PSH ACK URG ECE CWR) i
  for i in 0 1 2 3 4 5 6 7; do ((n >> i & 1)) && s+="${names[i]} "; done
  echo "${s% }"
}

build_opts() {
  local o=""
  [[ -n $MSS ]] && o+=$(printf '0204%04x' "$MSS")
  [[ -n $WSCALE ]] && o+=$(printf '010303%02x' "$WSCALE")
  ((SACKOK)) && o+="0402"
  o+=$RAWOPTS
  while ((${#o} % 8)); do o+="01"; done   # pad with NOPs to 4-byte boundary
  ((${#o} / 2 <= 40)) || die "TCP options exceed 40 bytes"
  echo "$o"
}

# ---------- validation / defaults ----------
valid_ip "$DST" || die "bad --dst '$DST'"
[[ -n $SRC ]] || SRC=$(detect_src || true)
[[ -n $SRC ]] || die "could not detect source IP; pass --src"
valid_ip "$SRC" || die "bad --src '$SRC'"
[[ -n $SPORT ]] || SPORT=$((1024 + $(rand16) % 64512))
FLAGNUM=$(flags2num "$FLAGS")
OPTS=$(build_opts)

# ---------- packet builder ----------
# build_packet SPORT SEQ IPID -> hex of full IPv4+TCP packet
build_packet() {
  local sport=$1 seq=$2 ipid=$3
  local srch dsth tcplen totlen doff tcp_nocsum pseudo tcsum ip_nocsum icsum
  srch=$(ip2hex "$SRC"); dsth=$(ip2hex "$DST")
  tcplen=$((20 + ${#OPTS} / 2 + ${#DATA_HEX} / 2))
  totlen=$((20 + tcplen))
  ((totlen <= 65535)) || die "packet too large"
  doff=$(((20 + ${#OPTS} / 2) / 4))

  tcp_nocsum=$(printf '%04x%04x%08x%08x%02x%02x%04x' \
    "$sport" "$DPORT" "$seq" "$ACK" $((doff << 4)) "$FLAGNUM" "$WIN")
  local tcp_tail
  tcp_tail=$(printf '%04x' "$URG")$OPTS$DATA_HEX
  pseudo=$srch$dsth"0006"$(printf '%04x' "$tcplen")
  tcsum=$(csum "$pseudo${tcp_nocsum}0000$tcp_tail")

  local frag=$((DF ? 0x4000 : 0))
  ip_nocsum=$(printf '45%02x%04x%04x%04x%02x06' "$TOS" "$totlen" "$ipid" "$frag" "$TTL")
  icsum=$(csum "${ip_nocsum}0000$srch$dsth")

  echo "$ip_nocsum$icsum$srch$dsth$tcp_nocsum$tcsum$tcp_tail"
}

# ---------- output ----------
show_packet() {
  local p=$1 ihl doff fl ol
  ihl=$(((16#${p:1:1}) * 4))
  local t=${p:ihl*2} optstr
  doff=$(((16#${t:24:1}) * 4))
  fl=$((16#${t:26:2}))
  ol=$((doff - 20))
  optstr=${t:40:ol*2}; [[ -n $optstr ]] || optstr="(none)"
  cat <<EOF
###[ IP ]###
  version   = $((16#${p:0:1}))
  ihl       = $ihl
  tos       = 0x${p:2:2}
  len       = $((16#${p:4:4}))
  id        = $((16#${p:8:4}))
  flags     = $( ((16#${p:12:4} & 0x4000)) && echo DF || echo "")
  frag      = $((16#${p:12:4} & 0x1fff))
  ttl       = $((16#${p:16:2}))
  proto     = tcp
  chksum    = 0x${p:20:4}
  src       = $(hex2ip "${p:24:8}")
  dst       = $(hex2ip "${p:32:8}")
###[ TCP ]###
  sport     = $((16#${t:0:4}))
  dport     = $((16#${t:4:4}))
  seq       = $((16#${t:8:8}))
  ack       = $((16#${t:16:8}))
  dataofs   = $doff
  flags     = $(num2flags $fl)
  window    = $((16#${t:28:4}))
  chksum    = 0x${t:32:4}
  urgptr    = $((16#${t:36:4}))
  options   = $optstr
  payload   = $(( ${#t} / 2 - doff )) bytes
EOF
}

hexdump_packet() { echo "$1" | xxd -r -p | xxd -g1; }

pcap_init() {
  # magic, v2.4, tz 0, sigfigs 0, snaplen 65535, linktype 101 (RAW IP) — little endian
  printf 'd4c3b2a1020004000000000000000000ffff000065000000' | xxd -r -p >"$PCAP"
}
le32() { local v=$1; printf '%02x%02x%02x%02x' $((v & 255)) $((v >> 8 & 255)) $((v >> 16 & 255)) $((v >> 24 & 255)); }
pcap_add() {
  local p=$1 len=$((${#1} / 2)) now
  now=$(date +%s)
  { le32 "$now"; le32 0; le32 $len; le32 $len; echo "$p"; } | tr -d '\n' | xxd -r -p >>"$PCAP"
}

send_packet() {
  local p=$1
  if [[ $(uname -s) == Darwin && -z ${TCPCRAFT_NO_SWAP:-} ]]; then
    # BSD/macOS raw sockets with IP_HDRINCL want ip_len and ip_off in host byte order
    p=${p:0:4}${p:6:2}${p:4:2}${p:8:4}${p:14:2}${p:12:2}${p:16}
  fi
  python3 - "$DST" "$p" <<'PY'
import socket, sys
dst, pkt = sys.argv[1], bytes.fromhex(sys.argv[2])
s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
s.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
s.sendto(pkt, (dst, 0))
PY
}

if ((DO_SEND)); then
  ((EUID == 0)) || die "--send needs root (try sudo)"
  command -v python3 >/dev/null || die "--send needs python3"
fi
[[ -n $PCAP ]] && pcap_init

base_seq=${SEQ:-$(rand32)}
base_id=${IPID:-$(rand16)}
for ((n = 0; n < COUNT; n++)); do
  sp=$SPORT; ((INC_SPORT)) && sp=$(((SPORT + n - 1) % 65535 + 1))
  pkt=$(build_packet "$sp" "$base_seq" $(((base_id + n) & 0xffff)))
  ((COUNT > 1)) && ((DO_SHOW || DO_HEX)) && echo "--- packet $((n + 1))/$COUNT ---"
  ((DO_SHOW)) && show_packet "$pkt"
  ((DO_HEX)) && hexdump_packet "$pkt"
  [[ -n $PCAP ]] && pcap_add "$pkt"
  if ((DO_SEND)); then
    send_packet "$pkt"
    echo "sent $(( ${#pkt} / 2 )) bytes: $SRC:$sp -> $DST:$DPORT [$(num2flags "$FLAGNUM")]"
  fi
  ((n + 1 < COUNT)) && [[ $INTERVAL != 0 ]] && sleep "$INTERVAL"
done
[[ -n $PCAP ]] && echo "wrote $COUNT packet(s) to $PCAP"
exit 0
