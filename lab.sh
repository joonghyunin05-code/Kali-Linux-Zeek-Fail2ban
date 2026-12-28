#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
[[ $EUID == 0 ]] || { echo 'sudo bash lab.sh ...'; exit 1; }
D=/run/kz8
srv(){ ip netns exec kz8s "$@"; }
cli(){ ip netns exec kz8c "$@"; }
fb(){ fail2ban-client -c "$D/conf" -s "$D/sock" -p "$D/pid" "$@"; }
web(){ cli curl -q --noproxy '*' --interface "192.0.2.$1" --max-time 2 -sS -o /dev/null -w '%{http_code}' "http://192.0.2.1:8088/$2"; }
ok(){ local code; code=$(web "$1" "${2:-}") || return 1; echo "client .$1 HTTP $code"; [[ $code == 200 ]]; }
state(){ fb status zk8; srv nft list table ip zk8; }
banned(){ fb get zk8 banip | grep -Fwq '192.0.2.2'; }
member(){ srv nft get element ip zk8 denied '{ 192.0.2.2 }' >/dev/null 2>&1; }
opencheck(){
 fb status zk8 >/dev/null
 srv nft list set ip zk8 denied >/dev/null
 if banned || member; then echo 'still banned'; return 1; fi
 ok 2; ok 3
}
blocked(){
 for i in {1..15}; do if banned && member; then break; fi; sleep 1; done
 state
 banned && member || return 1
 local rc=0 code
 code=$(web 2 '') || rc=$?
 echo "client .2 HTTP $code curl=$rc"
 [[ $rc == 28 && $code == 000 ]]
 ok 3
 srv nft list chain ip zk8 protect | grep -E 'counter packets [1-9][0-9]* .*drop'
}
cleanup(){
 [[ -f $D/owned ]] || return 0
 if [[ -S $D/sock ]]; then fb stop || return 1; fi
 for n in kz8s kz8c; do
  if [[ -f $D/$n && -e /run/netns/$n ]]; then
   ip netns pids "$n" | xargs -r kill -TERM
   sleep 0.3
   ip netns del "$n"
  fi
 done
 local save; save=$(mktemp -d /run/kz8-saved.XXXXXX); mv "$D" "$save/evidence"; echo "$save/evidence"
}
setup(){
 for t in ip nft tcpdump curl python3 fail2ban-client fail2ban-regex; do command -v "$t"; done
 if ! command -v zeek; then docker image inspect zeek/zeek:latest >/dev/null; fi
 [[ ! -e /run/netns/kz8s && ! -e /run/netns/kz8c ]]
 mkdir -m 700 "$D"
 touch "$D/owned"
 mkdir -p "$D"/conf/{action.d,filter.d} "$D/www"
 echo OK > "$D/www/index.html"; echo marker > "$D/www/lab-check"
 cp jail.conf "$D/conf/"
 cp filter.conf "$D/conf/filter.d/zk8.conf"
 cp action.conf "$D/conf/action.d/zk8.conf"
 printf '[Definition]\nloglevel = INFO\nlogtarget = /run/kz8/fail.log\ndbfile = None\n' > "$D/conf/fail2ban.conf"
 touch "$D/events.log"
 for n in kz8s kz8c; do ip netns add "$n"; touch "$D/$n"; ip -n "$n" link set lo up; done
 ip -n kz8s link add kz8b type veth peer name kz8a netns kz8c
 ip -n kz8s addr add 192.0.2.1/29 dev kz8b
 for x in 2 3; do ip -n kz8c addr add "192.0.2.$x/29" dev kz8a; done
 ip -n kz8s link set kz8b up; ip -n kz8c link set kz8a up
 srv nft -f table.nft
 nohup ip netns exec kz8s python3 -m http.server 8088 --bind 192.0.2.1 --directory "$D/www" >"$D/web.log" 2>&1 </dev/null &
 sleep 1
 fb -t
 fb start
 sleep 2
 opencheck
}
batch(){
 local n=$1 dir pid
 dir=$(mktemp -d "$D/batch.XXXXXX")
 echo "$dir"
 mkdir "$dir/out"; chown 65534:65534 "$dir/out"
 srv tcpdump -Z root -i kz8b -s 0 -U -nn -w "$dir/in.pcap" 'tcp port 8088 and host 192.0.2.2' 2>"$dir/capture.txt" &
 pid=$!
 sleep 1
 kill -0 "$pid"
 for ((i=0;i<n;i++)); do ok 2 lab-check || { kill -INT "$pid"; return 1; }; done
 sleep 1
 kill -INT "$pid"; wait "$pid" || true
 chmod 644 "$dir/in.pcap"
 if command -v zeek >/dev/null; then
  (cd "$dir/out"; zeek -C -r ../in.pcap "$OLDPWD/marker.zeek" LogAscii::use_json=T)
 else
  docker run --rm --network none --cap-drop ALL --user 65534:65534 -e HOME=/out -v "$dir/in.pcap:/in.pcap:ro" -v "$PWD/marker.zeek:/marker.zeek:ro" -v "$dir/out:/out" -w /out --entrypoint zeek zeek/zeek:latest -C -r /in.pcap /marker.zeek LogAscii::use_json=T
 fi
 python3 bridge.py < "$dir/out/notice.log" > "$dir/accepted"
 cat "$dir/accepted"
 [[ $(wc -l < "$dir/accepted") == "$n" ]]
 cat "$dir/accepted" >> "$D/events.log"
 sleep 3
}
case ${1:-} in
 up) setup;;
 status) state;;
 baseline) opencheck;;
 two) batch 2; opencheck; state;;
 one) batch 1; blocked;;
 three) batch 3; blocked;;
 manual) banned; fb set zk8 unbanip 192.0.2.2; sleep 2; opencheck; state;;
 expire) banned; for i in {1..80}; do if ! banned && ! member; then break; fi; sleep 1; done; opencheck; state;;
 down) cleanup;;
 demo) setup; batch 2; opencheck; batch 1; blocked; fb set zk8 unbanip 192.0.2.2; sleep 2; opencheck; batch 3; blocked; for i in {1..80}; do if ! banned && ! member; then break; fi; sleep 1; done; opencheck; state; echo PASS;;
 *) echo 'up | baseline | status | two | one | manual | three | expire | demo | down'; exit 2;;
esac
