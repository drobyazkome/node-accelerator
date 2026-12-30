#!/usr/bin/env bash
#
# nft-behavior.sh — поведение per-IP лимитеров на НАСТОЯЩЕМ nft/ядре (два netns + veth).
#
# Юнит-тесты сверяют текст ruleset; здесь проверяется то, что текст не доказывает:
#   0. контроль: старая схема (meter без timeout, «в лимите → accept, иначе drop») на
#      полном наборе РЕЖЕТ новых клиентов — ровно отказ, найденный на флоте;
#   1. ruleset 4.1.3 встаёт поверх живой таблицы со старыми meter (переход 4.1.2 → 4.1.3);
#   2. наборы-лимитеры объявлены с timeout;
#   3. лимит работает: сверх burst новые SYN с одного адреса дропаются, счётчик растёт;
#   4. после простоя записи истекают;
#   5. ПОЛНЫЙ набор не режет новых клиентов (fail-open) — v4 и v6;
#   6. SSH: пара лишних попыток → только suspect, настоящий перебор → бан (ban-once v4.2),
#      а на полном наборе — общий потолок, а не открытая дверь для перебора;
#   7. опубликованный (DNAT) порт: забаненный адрес режется в forward, whitelist проходит;
#   8. SYNPROXY: рукопожатие на защищённом порту завершается (v4.2: synproxy до invalid-drop
#      + nf_conntrack_tcp_loose=0); SYN-rate, бан и whitelist решаются ДО synproxy;
#   9. автобан не отрезает клиентские порты (AUTOBAN_SKIP_CLIENT_PORTS): адрес, попавший в бан
#      по одним голым SYN, проходит на TCP 80/443 и UDP 443 с Hysteria2, а на 22, node-agent и
#      ping — нет; лимиты 443, наборы сканеров и ТСПУ на забаненного действуют как на всех.
#  10. MGMT_BLOCKLIST_URLS: адрес из списка не проходит на SSH и порт node-агента, а на клиентский
#      порт — проходит; whitelist сильнее списка.
# Размер набора и пол timeout ужаты ручками NA_RATE_SET_SIZE/NA_RATE_TO_*, чтобы проверить
# переполнение и истечение за секунды.
#
# Нужны: Linux, root, nft, ip, ping, python3. CI: job nft-behavior. Запуск: sudo bash tests/nft-behavior.sh
# Проверить на старой версии:  sudo NA_PROTECT_SH=<путь> bash tests/nft-behavior.sh  (упадёт)
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
[[ "$(uname -s)" == Linux ]] || { echo "SKIP: нужен Linux (netns + nftables)"; exit 0; }
[[ ${EUID:-$(id -u)} -eq 0 ]] || { echo "[x] нужен root (sudo bash $0)"; exit 1; }
for c in nft ip ping python3; do command -v "$c" >/dev/null || { echo "[x] нет $c"; exit 1; }; done

T="$(mktemp -d)"
SRV=na-t-srv; CLI=na-t-cli
cleanup() {
    [[ -n "${LPID:-}" ]] && kill "$LPID" 2>/dev/null || true
    [[ -n "${CPID:-}" ]] && kill "$CPID" 2>/dev/null || true
    ip netns del na-t-ctr 2>/dev/null || true
    ip netns del "$SRV" 2>/dev/null || true
    ip netns del "$CLI" 2>/dev/null || true
    rm -rf "$T"
}
trap cleanup EXIT

# ── Генерация ruleset тем же protect.sh (DRY_RUN: генерация + nft -c на этом ядре) ──
cp -R "$REPO_ROOT/scripts" "$T/scripts"
if [[ -n "${NA_PROTECT_SH:-}" ]]; then cp "$NA_PROTECT_SH" "$T/scripts/protect.sh"; fi
cat >> "$T/scripts/lib/common.sh" <<'STUB'
apt_install(){ :; }
default_iface(){ echo na-wan0; }
detect_ssh_port(){ echo 22; }
ssh_client_ip(){ :; }
STUB
# protect.conf машины стенда в генерацию не подмешиваем
printf 'CONF_DIR="%s/conf"\n' "$T" >> "$T/scripts/lib/common.sh"
SIZE=4; RATE=2; BURST=3
OUT="$(TERM=dumb NA_NO_LOCK=1 DRY_RUN=1 REMNAWAVE_NONINTERACTIVE=1 ENABLE_CROWDSEC=0 \
       TCP_PORTS=8443 UDP_PORTS=8443 NODE_PORT=2222 NODE_PORT_WHITELIST_ONLY=0 \
       SYN_RATE=$RATE SYN_BURST=$BURST SSH_RATE=6 SSH_BURST=2 ENABLE_BANONCE=1 \
       NA_RATE_SET_SIZE=$SIZE NA_RATE_TO_SEC=1s NA_RATE_TO_MIN=1s \
       bash "$T/scripts/protect.sh" 2>&1)" || { echo "$OUT" | tail -20; echo "[x] генерация/nft -c не прошли"; exit 1; }
F="$(sed -E 's/\x1B\[[0-9;]*[A-Za-z]//g' <<<"$OUT" | sed -nE 's/.*Генерация nftables → (\/tmp\/na_filter\.[A-Za-z0-9]+\.nft).*/\1/p' | tail -1)"
[[ -n "$F" && -s "$F" ]] || { echo "[x] не нашёл сгенерированный ruleset"; echo "$OUT" | tail -20; exit 1; }
cp "$F" "$T/ruleset.nft"; rm -f "$F"
# вариант с SYNPROXY — отдельный ruleset (synproxy меняет путь рукопожатия на TCP_PORTS)
OUT="$(TERM=dumb NA_NO_LOCK=1 DRY_RUN=1 REMNAWAVE_NONINTERACTIVE=1 ENABLE_CROWDSEC=0 \
       TCP_PORTS=8443 UDP_PORTS=none NODE_PORT=none ENABLE_SYNPROXY=1 \
       SYN_RATE=$RATE SYN_BURST=$BURST NA_RATE_TO_SEC=1s NA_RATE_TO_MIN=1s \
       bash "$T/scripts/protect.sh" 2>&1)" || { echo "$OUT" | tail -20; echo "[x] генерация SYNPROXY-варианта не прошла"; exit 1; }
F="$(sed -E 's/\x1B\[[0-9;]*[A-Za-z]//g' <<<"$OUT" | sed -nE 's/.*Генерация nftables → (\/tmp\/na_filter\.[A-Za-z0-9]+\.nft).*/\1/p' | tail -1)"
cp "$F" "$T/ruleset-sp.nft"; rm -f "$F"
# варианты для раздела 9 (форк) — порты прямого узла: с Hysteria2, без неё, с выключенной ручкой и с
# малым CONN_LIMIT (SYN-rate в нём не мешает). Поля: имя UDP_BULK_PORTS ручка CONN_LIMIT rate burst
for v in "ab 443 1 2048 $RATE $BURST" "ab-nohy2 none 1 2048 $RATE $BURST" \
         "ab-off 443 0 2048 $RATE $BURST" "ab-cc 443 1 2 100 200"; do
    read -r n bulk skip conn rate burst <<<"$v"
    OUT="$(TERM=dumb NA_NO_LOCK=1 DRY_RUN=1 REMNAWAVE_NONINTERACTIVE=1 ENABLE_CROWDSEC=0 \
           TCP_PORTS=80,443 UDP_PORTS=443 UDP_BULK_PORTS="$bulk" AUTOBAN_SKIP_CLIENT_PORTS="$skip" \
           NODE_PORT=2222 NODE_PORT_WHITELIST_ONLY=0 ENABLE_SCANNERS=1 PORTSCAN_SKIP_PORTS=443,2222 \
           CONN_LIMIT="$conn" SYN_RATE="$rate" SYN_BURST="$burst" SSH_RATE=30 SSH_BURST=20 \
           bash "$T/scripts/protect.sh" 2>&1)" || { echo "$OUT" | tail -20; echo "[x] генерация варианта $n не прошла"; exit 1; }
    F="$(sed -E 's/\x1B\[[0-9;]*[A-Za-z]//g' <<<"$OUT" | sed -nE 's/.*Генерация nftables → (\/tmp\/na_filter\.[A-Za-z0-9]+\.nft).*/\1/p' | tail -1)"
    cp "$F" "$T/ruleset-$n.nft"; rm -f "$F"
done
# вариант со списком оператора: SSH_PORT оставлен и в TCP_PORTS второго файла (путь через synproxy)
gen_mgmt() {   # gen_mgmt <файл> [VAR=знач…]
    local out="$1"; shift
    OUT="$(env TERM=dumb NA_NO_LOCK=1 DRY_RUN=1 REMNAWAVE_NONINTERACTIVE=1 ENABLE_CROWDSEC=0 UDP_PORTS=none \
           MGMT_BLOCKLIST_URLS=https://lists.example.com/ips.txt "$@" bash "$T/scripts/protect.sh" 2>&1)" || { echo "$OUT" | tail -20; echo "[x] генерация варианта MGMT_BLOCKLIST_URLS не прошла"; exit 1; }
    F="$(sed -E 's/\x1B\[[0-9;]*[A-Za-z]//g' <<<"$OUT" | sed -nE 's/.*Генерация nftables → (\/tmp\/na_filter\.[A-Za-z0-9]+\.nft).*/\1/p' | tail -1)"
    cp "$F" "$out"; rm -f "$F"
}
gen_mgmt "$T/ruleset-mgmt.nft" TCP_PORTS=8443 NODE_PORT=2222 NODE_PORT_WHITELIST_ONLY=0
gen_mgmt "$T/ruleset-mgmt-sp.nft" TCP_PORTS=22,8443 NODE_PORT=none ENABLE_SYNPROXY=1 FLEET_SYNC=1 REMNAWAVE_URL=https://panel.example.com REMNAWAVE_TOKEN=ci-token
# timeout набора = max(пол, 2× восстановление корзины): 3/2 с → 2 с × 2 = 4 с
SET_TO=4

# ── Стенд: srv ←veth→ cli (10 адресов v4 и 8 адресов v6) ─────────────────────────
CTR=na-t-ctr
ip netns add "$SRV"; ip netns add "$CLI"; ip netns add "$CTR"
ip link add na-t0 type veth peer name na-t1
ip link set na-t0 netns "$SRV"; ip link set na-t1 netns "$CLI"
ip -n "$SRV" addr add 10.77.0.1/24 dev na-t0
ip -n "$SRV" -6 addr add fd77::1/64 dev na-t0 nodad
for i in $(seq 11 20); do ip -n "$CLI" addr add "10.77.0.$i/24" dev na-t1; done
for i in $(seq 11 18); do ip -n "$CLI" -6 addr add "fd77::$i/64" dev na-t1 nodad; done
for ns in "$SRV" "$CLI"; do ip -n "$ns" link set lo up; done
ip -n "$SRV" link set na-t0 up; ip -n "$CLI" link set na-t1 up
# «контейнер» за DNAT: srv:9090 → ctr:80 (как docker -p 9090:80 в bridge-сети)
ip link add na-c0 type veth peer name na-c1
ip link set na-c0 netns "$SRV"; ip link set na-c1 netns "$CTR"
ip -n "$SRV" addr add 10.78.0.1/24 dev na-c0; ip -n "$CTR" addr add 10.78.0.2/24 dev na-c1
ip -n "$SRV" link set na-c0 up; ip -n "$CTR" link set na-c1 up; ip -n "$CTR" link set lo up
ip -n "$CTR" route add default via 10.78.0.1
ip netns exec "$SRV" sysctl -q -w net.ipv4.ip_forward=1
ip netns exec "$SRV" nft -f - <<'DNAT'
table ip t_docker {
    chain pre  { type nat hook prerouting priority dstnat; policy accept; tcp dport 9090 dnat to 10.78.0.2:80; }
}
DNAT
ip netns exec "$CTR" python3 - <<'CTRPY' &
import socket
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("10.78.0.2", 80)); s.listen(128)
while True:
    c, _ = s.accept(); c.close()
CTRPY
CPID=$!

ip netns exec "$SRV" python3 - <<'PY' &
import socket, threading
def serve(fam, addr, port):
    s = socket.socket(fam, socket.SOCK_STREAM); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((addr, port)); s.listen(512)
    while True:
        c, _ = s.accept(); c.close()
def echo(fam, addr, port):
    s = socket.socket(fam, socket.SOCK_DGRAM); s.bind((addr, port))
    while True:
        d, peer = s.recvfrom(2048); s.sendto(d, peer)
V4, V6 = (socket.AF_INET, "10.77.0.1"), (socket.AF_INET6, "fd77::1")
for f, where, port in ((serve, V4, 8443), (serve, V6, 8443), (serve, V4, 22), (serve, V6, 22), (serve, V4, 80),
                       (serve, V4, 443), (serve, V6, 443), (serve, V4, 2222), (echo, V4, 443), (echo, V6, 443)):
    threading.Thread(target=f, args=(*where, port), daemon=True).start()
threading.Event().wait()
PY
LPID=$!
sleep 1

connects() {   # connects <src> <dst> <port> <n> → число удачных TCP-соединений
    ip netns exec "$CLI" python3 - "$@" <<'PY'
import socket, sys
src, dst, port, n, ok = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), 0
fam = socket.AF_INET6 if ":" in dst else socket.AF_INET
for _ in range(n):
    s = socket.socket(fam, socket.SOCK_STREAM); s.settimeout(0.7)
    try:
        s.bind((src, 0)); s.connect((dst, port)); ok += 1
    except OSError:
        pass
    finally:
        s.close()
print(ok)
PY
}
elems() {   # elems <set|meter> <имя> → число адресов в наборе
    ip netns exec "$SRV" nft list "$1" inet na_filter "$2" 2>/dev/null | sed -n '/elements = {/,/^[[:space:]]*}/p' \
        | grep -oE '([0-9]{1,3}\.){3}[0-9]{1,3}|fd77::[0-9a-f]+' | sort -u | wc -l | tr -d ' '
}
in_set() { ip netns exec "$SRV" nft get element inet na_filter "$1" "{ $2 }" >/dev/null 2>&1; }

PASS=0; FAIL=0
check() { if [[ "$2" == "$3" ]]; then PASS=$((PASS+1)); echo "  ok   $1"; else FAIL=$((FAIL+1)); echo "  FAIL $1: ожидалось [$2], получено [$3]"; fi; }
ok_()   { PASS=$((PASS+1)); echo "  ok   $1"; }
fail_() { FAIL=$((FAIL+1)); echo "  FAIL $1"; }

echo "== 0. контроль: meter без timeout на полном наборе режет новых (схема ≤4.1.2) =="
ip netns exec "$SRV" nft -f - <<'LEGACY'
table inet na_filter {
    chain input {
        type filter hook input priority filter; policy accept;
        tcp dport 8443 ct state new meter syn4_8443 size 4 { ip saddr limit rate 200/second burst 400 packets } accept
        tcp dport 8443 ct state new drop
    }
}
LEGACY
okc=0
for i in $(seq 11 16); do okc=$(( okc + $(connects "10.77.0.$i" 10.77.0.1 8443 1) )); done
check "из 6 новых адресов прошли только 4 (размер набора) — отказ воспроизведён" 4 "$okc"

echo "== 1. ruleset 4.1.3 встаёт поверх живой таблицы со старыми meter =="
if ip netns exec "$SRV" nft -f "$T/ruleset.nft"; then ok_ "nft -f поверх таблицы с meter прошёл"; else fail_ "nft -f поверх таблицы с meter НЕ прошёл"; exit 1; fi

echo "== 2. наборы-лимитеры объявлены с timeout =="
for st in syn4_8443 syn6_8443 udp4_8443 ssh4 sshs4 icmp4 ps4; do
    hdr="$(ip netns exec "$SRV" nft list set inet na_filter "$st" 2>/dev/null | grep -E 'flags|timeout' | tr -s '\t ' ' ')"
    if [[ "$hdr" == *"dynamic,timeout"* && "$hdr" == *" timeout "* ]]; then ok_ "$st: flags dynamic,timeout + timeout"
    else fail_ "$st: нет timeout в объявлении набора ($hdr)"; fi
done

echo "== 3. лимит действует: сверх burst $BURST при $RATE/с новые SYN дропаются =="
okr="$(connects 10.77.0.19 10.77.0.1 8443 10)"
[[ "$okr" -lt 10 ]] && ok_ "из 10 быстрых соединений прошли не все (лимит сработал), прошло $okr" || fail_ "лимит не сработал: прошло $okr из 10"
[[ "$okr" -ge "$BURST" ]] && ok_ "burst отработал: прошло не меньше $BURST ($okr)" || fail_ "burst не отработал: прошло $okr < $BURST"
cnt() { ip netns exec "$SRV" nft list counter inet na_filter "$1" 2>/dev/null | grep -oE 'packets [0-9]+' | grep -oE '[0-9]+' | head -1; }
drops="$(cnt c_synflood)"
[[ "${drops:-0}" -gt 0 ]] && ok_ "именованный счётчик c_synflood вырос (${drops})" || fail_ "счётчик c_synflood не вырос"

echo "== 4. записи истекают после простоя (timeout ${SET_TO}s) =="
for _ in $(seq 1 20); do [[ "$(elems set syn4_8443)" == 0 ]] && break; sleep 1; done
check "набор syn4_8443 пуст после простоя" 0 "$(elems set syn4_8443)"
# листинг прячет истёкшие записи сразу, а счётчик набора ядро уменьшает только на сборке
# мусора (отложенно) — даём ей пройти, иначе тест ниже увидел бы «полный» набор раньше
sleep 5

echo "== 5. полный набор НЕ режет новых клиентов (fail-open), v4 и v6 =="
okc=0
for i in $(seq 11 18); do okc=$(( okc + $(connects "10.77.0.$i" 10.77.0.1 8443 1) )); done
check "v4: 8 новых адресов при наборе на $SIZE — все соединились" 8 "$okc"
check "v4: в наборе ровно $SIZE записей (потолок)" "$SIZE" "$(elems set syn4_8443)"
okc=0
for i in $(seq 11 18); do okc=$(( okc + $(connects "fd77::$i" fd77::1 8443 1) )); done
check "v6: 8 новых адресов при наборе на $SIZE — все соединились" 8 "$okc"

echo "== 6. SSH: ban-once и полный набор =="
# .19: burst 2, ещё 3 попытки сверх — это не перебор: suspect, но БЕЗ бана (v4.2)
connects 10.77.0.19 10.77.0.1 22 5 >/dev/null
in_set suspect_v4 10.77.0.19 && ok_ "пара лишних попыток → suspect" || fail_ "лишние попытки не дали suspect"
in_set autoban_v4 10.77.0.19 && fail_ "пара лишних попыток → бан (ban-once банит с первого превышения)" || ok_ "пара лишних попыток — без бана"
# .20: настоящий перебор — сверх лимита и дальше, пока suspect → бан
connects 10.77.0.20 10.77.0.1 22 14 >/dev/null
in_set autoban_v4 10.77.0.20 && ok_ "перебор SSH: адрес в autoban (suspect → повторный перебор → бан)" || fail_ "перебор SSH не привёл к бану"
[[ "$(cnt c_sshflood)" -gt 0 ]] && ok_ "счётчик c_sshflood вырос" || fail_ "счётчик c_sshflood не вырос"
# ssh4 полон (.19, .20 + два новых), новые адреса — под общий потолок 30/мин, а не открытая дверь
for i in 11 12; do connects "10.77.0.$i" 10.77.0.1 22 1 >/dev/null; done
check "ssh4 заполнен до $SIZE" "$SIZE" "$(elems set ssh4)"
okc=0
for i in 14 15 16 17; do okc=$(( okc + $(connects "10.77.0.$i" 10.77.0.1 22 1) )); done
check "полный ssh4: новые адреса проходят по общему потолку" 4 "$okc"
in_set autoban_v4 10.77.0.14 && fail_ "полный ssh4: невиновный адрес забанен" || ok_ "полный ssh4: без бана невиновных"

echo "== 7. опубликованный (DNAT) порт: вердикты по источнику в forward =="
check "DNAT: обычный адрес проходит к «контейнеру»" 1 "$(connects 10.77.0.18 10.77.0.1 9090 1)"
ip netns exec "$SRV" nft add element inet na_filter autoban_v4 '{ 10.77.0.18 timeout 5m }'
check "DNAT: забаненный адрес режется (до v4.2 проходил мимо na_filter)" 0 "$(connects 10.77.0.18 10.77.0.1 9090 1)"
[[ "$(cnt c_dnat_guard)" -gt 0 ]] && ok_ "счётчик c_dnat_guard вырос" || fail_ "счётчик c_dnat_guard не вырос"
ip netns exec "$SRV" nft add element inet na_filter whitelist_v4 '{ 10.77.0.18 }'
check "DNAT: whitelist сильнее autoban" 1 "$(connects 10.77.0.18 10.77.0.1 9090 1)"

echo "== 8. SYNPROXY: рукопожатие на защищённом порту завершается =="
IFS=. read -r KMAJ KMIN _ <<<"$(uname -r)"; KMIN="${KMIN%%[!0-9]*}"
if (( KMAJ < 5 || ( KMAJ == 5 && KMIN < 14 ) )); then
    # protect требует ядро 5.14+: на более старом ставит защиту без synproxy и говорит об этом
    grep -q 'synproxy mss' "$T/ruleset-sp.nft" && fail_ "ядро $(uname -r): synproxy в ruleset, хотя protect обещает его только с 5.14" \
        || ok_ "ядро $(uname -r) старше 5.14 — ruleset без synproxy, как и обещано"
elif modprobe nft_synproxy 2>/dev/null || [[ -d /sys/module/nft_synproxy ]]; then
    ip netns exec "$SRV" sysctl -q -w net.netfilter.nf_conntrack_tcp_loose=0
    grep -q 'synproxy mss' "$T/ruleset-sp.nft" && ok_ "SYNPROXY в ruleset (не degraded: до v4.2 проверялся несуществующий модуль nf_synproxy)" \
        || fail_ "SYNPROXY-вариант сгенерирован без synproxy (degraded)"
    if ip netns exec "$SRV" nft -f "$T/ruleset-sp.nft"; then
        ok_ "SYNPROXY-ruleset загружен"
        check "соединение через synproxy устанавливается (до v4.2 — нет)" 3 "$(connects 10.77.0.13 10.77.0.1 8443 3)"
        # после synproxy соединение уже established: лимиты на `ct state new` и блок-листы ниже
        # его не видят — всё, что решается до рукопожатия, стоит перед synproxy (ревью v4.2)
        okr="$(connects 10.77.0.15 10.77.0.1 8443 10)"
        [[ "$okr" -lt 10 ]] && ok_ "SYN-rate до synproxy: из 10 быстрых прошли не все ($okr)" || fail_ "SYN-rate до synproxy не сработал: прошло $okr из 10"
        ip netns exec "$SRV" nft add element inet na_filter autoban_v4 '{ 10.77.0.16 timeout 5m }'
        check "забаненный не завершает рукопожатие через synproxy" 0 "$(connects 10.77.0.16 10.77.0.1 8443 1)"
        ip netns exec "$SRV" nft add element inet na_filter whitelist_v4 '{ 10.77.0.16 }'
        check "whitelist сильнее бана и на synproxy-порту" 1 "$(connects 10.77.0.16 10.77.0.1 8443 1)"
    else
        fail_ "SYNPROXY-ruleset не загрузился"
    fi
else
    echo "  skip (нет nft_synproxy в ядре раннера)"
fi

echo "== 9. автобан не отрезает клиентские порты (AUTOBAN_SKIP_CLIENT_PORTS) =="
ip netns exec "$SRV" sysctl -q -w net.netfilter.nf_conntrack_tcp_loose=1
# забаненному режется и ответ на поиск соседа (ICMPv6), а на стенде он в одной сети с узлом —
# у настоящего узла между ними шлюз. Поэтому запись соседа постоянная.
ip -n "$SRV" -6 neigh replace fd77::12 lladdr "$(ip netns exec "$CLI" cat /sys/class/net/na-t1/address)" dev na-t0 nud permanent
load() { if ! ip netns exec "$SRV" nft -f "$T/ruleset-$1.nft"; then fail_ "ruleset-$1 не загрузился"; exit 1; fi; }
ban()  { ip netns exec "$SRV" nft add element inet na_filter "autoban_v$1" "{ $2 timeout 5m }"; }
tcp() {   # tcp <src> <порт…> → «1 0 …»: соединился ли с каждым портом
    local src="$1" dst=10.77.0.1 p out=""; shift
    [[ "$src" == *:* ]] && dst=fd77::1
    for p in "$@"; do out+="${out:+ }$(connects "$src" "$dst" "$p" 1)"; done
    echo "$out"
}
udp() {   # udp <src> → 1, если UDP 443 ответил эхом
    ip netns exec "$CLI" python3 - "$1" <<'PY'
import socket, sys
src = sys.argv[1]; v6 = ":" in src
s = socket.socket(socket.AF_INET6 if v6 else socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(0.7)
s.bind((src, 0)); s.sendto(b"x" * 64, ("fd77::1" if v6 else "10.77.0.1", 443))
try:
    print(int(s.recv(2048) == b"x" * 64))
except OSError:
    print(0)
PY
}
echo1() { if ip netns exec "$CLI" ping -n -q -c1 -W1 -I "$1" 10.77.0.1 >/dev/null 2>&1; then echo 1; else echo 0; fi; }
hold() {   # hold <src> <n> → сколько из n одновременно удерживаемых соединений на 443 открылось
    ip netns exec "$CLI" python3 - "$@" <<'PY'
import socket, sys
keep, ok = [], 0
for _ in range(int(sys.argv[2])):
    s = socket.socket(); s.settimeout(0.7); keep.append(s)
    try:
        s.bind((sys.argv[1], 0)); s.connect(("10.77.0.1", 443)); ok += 1
    except OSError:
        pass
print(ok)
PY
}
odd() {   # odd dstopts <src> → 1, если SYN на 22 с заголовком расширения IPv6 дал соединение; odd gre <src>
    ip netns exec "$CLI" python3 - "$@" <<'PY'
import socket, sys
kind, src = sys.argv[1:3]
if kind == "gre":      # протокол без портов: 8 байт GRE
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, 47); s.bind((src, 0))
    s.sendto(b"\x00\x00\x08\x00" + b"\x00" * 4, ("10.77.0.1", 0)); sys.exit()
s = socket.socket(socket.AF_INET6); s.settimeout(0.7)
s.setsockopt(socket.IPPROTO_IPV6, 59, b"\x00\x00\x01\x04\x00\x00\x00\x00")   # IPV6_DSTOPTS, PadN
try:
    s.bind((src, 0)); s.connect(("fd77::1", 22)); print(1)
except OSError:
    print(0)
PY
}
grew() { [[ "$(cnt "$2")" -gt "$3" ]] && ok_ "$1 ($2: $3 → $(cnt "$2"))" || fail_ "$1: $2 не вырос ($3)"; }
forge() {   # forge <src> <n>: n голых SYN на закрытые порты сырым сокетом — рукопожатия нет
    ip netns exec "$CLI" python3 - "$@" <<'PY'
import socket, struct, sys, time
src, n, dst = sys.argv[1], int(sys.argv[2]), "10.77.0.1"
def csum(b):
    t = sum(struct.unpack("!%dH" % (len(b) // 2), b))
    while t >> 16:
        t = (t & 0xffff) + (t >> 16)
    return ~t & 0xffff
s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
a, b = socket.inet_aton(src), socket.inet_aton(dst)
for i in range(n):
    seg = struct.pack("!HHIIBBHHH", 40000 + i, 10000 + i, 1, 0, 0x50, 0x02, 64240, 0, 0)
    c = csum(a + b + struct.pack("!BBH", 0, 6, len(seg)) + seg)
    seg = seg[:16] + struct.pack("!H", c) + seg[18:]
    s.sendto(struct.pack("!BBHHHBBH4s4s", 0x45, 0, 40, i, 0, 64, 6, 0, a, b) + seg, (dst, 0))
    time.sleep(0.002)
PY
}

load ab
check "до бана: TCP 80, 443, 22, 2222 открыты" "1 1 1 1" "$(tcp 10.77.0.12 80 443 22 2222)"
check "до бана: UDP 443 и ping отвечают" "1 1" "$(udp 10.77.0.12) $(echo1 10.77.0.12)"
in_set autoban_v4 10.77.0.12 && fail_ "адрес в бане ещё до SYN" || ok_ "адреса в autoban_v4 нет"
forge 10.77.0.12 80
in_set autoban_v4 10.77.0.12 && ok_ "80 голых SYN без рукопожатия — адрес в autoban_v4" || fail_ "голые SYN не дали бана"
c0="$(cnt c_autoban)"
check "забаненный: TCP 80 и 443 — accept" "1 1" "$(tcp 10.77.0.12 80 443)"
check "забаненный: UDP 443 (Hysteria2) — accept" 1 "$(udp 10.77.0.12)"
check "…и c_autoban на этих портах не растёт" "$c0" "$(cnt c_autoban)"
check "забаненный: 22 и 2222 — drop" "0 0" "$(tcp 10.77.0.12 22 2222)"
[[ "$(cnt c_autoban)" -gt "$c0" ]] && ok_ "…их считает c_autoban ($c0 → $(cnt c_autoban))" || fail_ "c_autoban не вырос на 22 и 2222"
check "забаненный: ping — drop" 0 "$(echo1 10.77.0.12)"
check "незабаненный сосед: 443 и 22 — accept" "1 1" "$(tcp 10.77.0.11 443 22)"
ban 6 fd77::12
check "v6, забаненный: TCP 443 — accept, 22 — drop" "1 0" "$(tcp fd77::12 443 22)"
check "v6, забаненный: UDP 443 — accept" 1 "$(udp fd77::12)"
# пакеты, у которых порт прочитать сложнее или нечего: бан обязан действовать и на них
c0="$(cnt c_autoban)"
check "забаненный: ping из фрагментов — drop" 0 "$(ip netns exec "$CLI" ping -n -q -c1 -W1 -s 4000 -I 10.77.0.12 10.77.0.1 >/dev/null 2>&1 && echo 1 || echo 0)"
grew "…его считает бан" c_autoban "$c0"
c0="$(cnt c_autoban)"; odd gre 10.77.0.12; sleep 0.2
grew "забаненный: протокол без портов (GRE) — drop баном" c_autoban "$c0"
check "v6 с заголовком расширения на 22: незабаненный — accept" 1 "$(odd dstopts fd77::11)"
c0="$(cnt c_autoban)"
check "…забаненный — drop" 0 "$(odd dstopts fd77::12)"
grew "…его считает бан" c_autoban "$c0"
ban 4 10.77.0.13; c0="$(cnt c_synflood)"; okr="$(connects 10.77.0.13 10.77.0.1 443 10)"
[[ "$okr" -ge "$BURST" && "$okr" -lt 10 ]] && ok_ "лимит syn4_443 действует и на забаненного: прошло $okr из 10" \
    || fail_ "лимит syn4_443 на забаненном: прошло $okr из 10, ждал от $BURST до 9"
grew "…остальные срезал SYN-rate" c_synflood "$c0"
# адрес и в бане, и в наборе: бан пропустил на 443 — решает набор
ip netns exec "$SRV" nft add element inet na_filter scanner_v4 '{ 10.77.0.14 }'; ban 4 10.77.0.14
c0="$(cnt c_scanner)"; a0="$(cnt c_autoban)"
check "забаненный из scanner_v4: 443 — drop" 0 "$(tcp 10.77.0.14 443)"
grew "…его считает набор сканеров" c_scanner "$c0"
check "…а не бан" "$a0" "$(cnt c_autoban)"
ip netns exec "$SRV" nft add element inet na_filter tspu_v4 '{ 10.77.0.15, 10.77.0.16 }'; ban 4 10.77.0.15
c0="$(cnt c_tspu)"
check "забаненный из tspu_v4: TCP 443 — accept, UDP 443 — drop" "1 0" "$(tcp 10.77.0.15 443) $(udp 10.77.0.15)"
grew "…его считает набор ТСПУ" c_tspu "$c0"
check "незабаненный из tspu_v4: 443 — accept, 22 — drop, как раньше" "1 0" "$(tcp 10.77.0.16 443 22)"
load ab-cc; ban 4 10.77.0.13
check "потолок одновременных соединений cc4_443 действует на забаненного: при CONN_LIMIT=2 из 5 открылись" 2 "$(hold 10.77.0.13 5)"
load ab-nohy2; ban 4 10.77.0.16
check "UDP 443 не объёмный: забаненному TCP 443 — accept, UDP 443 — drop" "1 0" "$(tcp 10.77.0.16 443) $(udp 10.77.0.16)"
load ab-off; ban 4 10.77.0.17
check "ручка 0: забаненному закрыто всё, как до правки (80, 443, 22, UDP 443)" "0 0 0 0" \
      "$(tcp 10.77.0.17 80 443 22) $(udp 10.77.0.17)"

echo "== 10. MGMT_BLOCKLIST_URLS: список действует только на порты управления =="
ip netns exec "$SRV" sysctl -q -w net.netfilter.nf_conntrack_tcp_loose=1
if ip netns exec "$SRV" nft -f "$T/ruleset-mgmt.nft"; then
    check "до списка адрес проходит на SSH, node-порт и клиентский" "1/1/1" "$(connects 10.77.0.17 10.77.0.1 22 1)/$(connects 10.77.0.17 10.77.0.1 2222 1)/$(connects 10.77.0.17 10.77.0.1 8443 1)"
    ip netns exec "$SRV" nft add element inet na_filter mgmt_blocklist_v4 '{ 10.77.0.17 }'
    check "адрес из списка: SSH и node-порт закрыты, клиентский порт открыт" "0/0/1" "$(connects 10.77.0.17 10.77.0.1 22 1)/$(connects 10.77.0.17 10.77.0.1 2222 1)/$(connects 10.77.0.17 10.77.0.1 8443 1)"
    check "адрес не из списка по-прежнему проходит на SSH" 1 "$(connects 10.77.0.18 10.77.0.1 22 1)"
    [[ "$(cnt c_mgmt_list)" -gt 0 ]] && ok_ "счётчик c_mgmt_list вырос" || fail_ "счётчик c_mgmt_list не вырос"
    ip netns exec "$SRV" nft add element inet na_filter whitelist_v4 '{ 10.77.0.17 }'
    check "whitelist сильнее списка" 1 "$(connects 10.77.0.17 10.77.0.1 22 1)"
else
    fail_ "ruleset с MGMT_BLOCKLIST_URLS не загрузился"
fi
if grep -q 'synproxy mss' "$T/ruleset-mgmt-sp.nft"; then
    ip netns exec "$SRV" sysctl -q -w net.netfilter.nf_conntrack_tcp_loose=0
    ip netns exec "$SRV" nft -f "$T/ruleset-mgmt-sp.nft" || fail_ "ruleset MGMT_BLOCKLIST_URLS + SYNPROXY не загрузился"
    ip netns exec "$SRV" nft add element inet na_filter mgmt_blocklist_v4 '{ 10.77.0.17 }'
    check "SSH оставлен и в TCP_PORTS под SYNPROXY: список решается до рукопожатия, клиентский порт открыт" "0/1" "$(connects 10.77.0.17 10.77.0.1 22 1)/$(connects 10.77.0.17 10.77.0.1 8443 1)"
    ip netns exec "$SRV" nft add element inet na_filter na_fleet_v4 '{ 10.77.0.17 }'
    check "нода флота сильнее списка и под SYNPROXY" 1 "$(connects 10.77.0.17 10.77.0.1 22 1)"
fi

echo
echo "  прогон: $PASS ok, $FAIL fail"
[[ "$FAIL" -eq 0 ]] || { echo "NFT-BEHAVIOR: FAIL"; exit 1; }
echo "NFT-BEHAVIOR: OK (старая схема режет новых, новая — нет; лимит, истечение, SSH ban-once и потолок работают; бан не режет клиентские порты)"
