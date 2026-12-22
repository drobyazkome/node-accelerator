#!/usr/bin/env bash
#
# fleet-sync-unit.sh — ИСПОЛНЯЕТ сгенерированный protect.sh хелпер `na-fleet-sync`
# против стабов curl/nft/logger. До этого теста хелперы проверялись только grep'ом по
# тексту: фикс утечки X-Api-Key на редиректе (v3.9.1) не имел ни одного поведенческого
# теста, хотя это ровно тот код, что ходит в сеть с секретом каждые 5 минут.
#
# Что стережём:
#   1. секреты НЕ уходят в argv curl (виден всей системе в /proc/<pid>/cmdline);
#   2. секреты РЕАЛЬНО отправляются — через файл заголовков (-H @file);
#   3. в journald пишется URL без userinfo (README предлагает basic-auth для NODES_URL);
#   4. при заданном Caddy-токене редиректы не следуются (--max-redirs 0, без -L);
#   5. разобранные адреса доезжают до nft-транзакции;
#   6. кэш DNS со сроком годности (22.12.2026): чтение не продлевает, удалённая запись
#      при живом DNS уходит через 6 ч, при мёртвом — через 7 суток.
#
# Не требует root/сети/systemd. Запуск: bash tests/fleet-sync-unit.sh
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT
mkdir -p "$T/bin" "$T/conf" "$T/state" "$T/rec"

PASSWORD='sup3rs3cret'
CADDY_TOKEN='caddy-token-xyz'
BEARER_TOKEN='panel-bearer-abc'

# ── Достаём сам хелпер из heredoc protect.sh (без запуска всего модуля) ──────────
awk "/cat > \/usr\/local\/sbin\/na-fleet-sync <<'FSYNC'/{f=1;next} f&&/^FSYNC\$/{exit} f" \
    "$REPO_ROOT/scripts/protect.sh" > "$T/na-fleet-sync.raw"
[ -s "$T/na-fleet-sync.raw" ] || { echo "[x] не смог извлечь na-fleet-sync из protect.sh"; exit 1; }
# системные пути → в песочницу
sed -e "s#/etc/node-accelerator#$T/conf#g" -e "s#/var/lib/node-accelerator#$T/state#g" \
    "$T/na-fleet-sync.raw" > "$T/na-fleet-sync"
chmod +x "$T/na-fleet-sync"

# ── Стабы ───────────────────────────────────────────────────────────────────────
export REC="$T/rec"
printf '203.0.113.10\n# комментарий\n203.0.113.11\r\n2001:db8::42\n' > "$REC/fixture.txt"

# curl: записывает argv и содержимое файла заголовков, отдаёт фикстуру и код 200
cat > "$T/bin/curl" <<'CURL'
#!/bin/sh
printf '%s\n' "$*" >> "$REC/curl.argv"
OUT=""; HDR=""
while [ $# -gt 0 ]; do
    case "$1" in
        -o) OUT="$2"; shift;;
        -H) case "$2" in @*) HDR="${2#@}";; *) printf '%s\n' "$2" >> "$REC/curl.inline-headers";; esac; shift;;
    esac
    shift
done
[ -n "$HDR" ] && [ -f "$HDR" ] && cat "$HDR" >> "$REC/curl.headers"
[ -n "$OUT" ] && cp "$REC/fixture.txt" "$OUT"
printf '200'
exit 0
CURL
# nft: сет «существует», транзакцию складываем в файл
cat > "$T/bin/nft" <<'NFT'
#!/bin/sh
case "$1" in
    list) exit 0;;
    -f)   cat "$2" >> "$REC/nft.applied"; exit 0;;
esac
exit 0
NFT
cat > "$T/bin/logger" <<'LOG'
#!/bin/sh
# logger [-t TAG] MESSAGE
while [ $# -gt 0 ]; do case "$1" in -t) shift;; *) printf '%s\n' "$1" >> "$REC/logger.out";; esac; shift; done
exit 0
LOG
chmod +x "$T/bin/curl" "$T/bin/nft" "$T/bin/logger"
export PATH="$T/bin:$PATH"

fail=0
check()   { if [ "$1" = 0 ]; then echo "  ✔ $2"; else echo "  ✘ $2"; fail=1; fi; }
nocontain() { if grep -qF "$2" "$1" 2>/dev/null; then return 1; else return 0; fi; }
# chk "описание" команда… — неудача отмечается, а не обрывает тест (set -e)
chk() { local d="$1"; shift; if "$@"; then check 0 "$d"; else check 1 "$d"; fi; }

# ── Кейс 1: NODES_URL с basic-auth + Caddy-токен ────────────────────────────────
echo "== NODES_URL (basic-auth в URL) + CADDY_AUTH_API_TOKEN =="
rm -f "$REC"/curl.* "$REC"/logger.out "$REC"/nft.applied
cat > "$T/conf/fleet.env" <<ENVF
REMNAWAVE_NODES_URL=https://fleetuser:$PASSWORD@panel.example.com/fleet/nodes.json
CADDY_AUTH_API_TOKEN=$CADDY_TOKEN
ENVF
bash "$T/na-fleet-sync"

nocontain "$REC/curl.argv" "$CADDY_TOKEN"; check $? "Caddy-токен НЕ попал в argv curl"
grep -qF "X-Api-Key: $CADDY_TOKEN" "$REC/curl.headers"; check $? "Caddy-токен отправлен через файл заголовков"
grep -qF -- '--max-redirs 0' "$REC/curl.argv"; check $? "при токене редиректы не следуются (--max-redirs 0)"
nocontain "$REC/curl.argv" "-L "; check $? "при токене нет -L"
grep -qF -- "--proto-redir =https" "$REC/curl.argv"; check $? "редирект на cleartext http запрещён"
nocontain "$REC/logger.out" "$PASSWORD"; check $? "пароль из URL НЕ попал в лог"
grep -qF '***@panel.example.com' "$REC/logger.out"; check $? "в логе URL с зачищенным userinfo"
grep -qF '203.0.113.10' "$REC/nft.applied"; check $? "адреса доехали до nft-транзакции"
grep -qF '203.0.113.11' "$REC/nft.applied"; check $? "CRLF-строка распарсилась"
grep -qF '2001:db8::42' "$REC/nft.applied"; check $? "IPv6-адрес попал в na_fleet_v6"
nocontain "$REC/nft.applied" '# комментарий'; check $? "комментарии отфильтрованы"
chk "штамп успешного синка проставлен" [ -f "$T/state/fleet-sync.last" ]

# ── Кейс 2: /api/nodes по Bearer ────────────────────────────────────────────────
echo "== REMNAWAVE_URL + REMNAWAVE_TOKEN (Bearer) =="
rm -f "$REC"/curl.* "$REC"/logger.out "$REC"/nft.applied
cat > "$T/conf/fleet.env" <<ENVF
REMNAWAVE_URL=https://panel.example.com
REMNAWAVE_TOKEN=$BEARER_TOKEN
ENVF
bash "$T/na-fleet-sync"

nocontain "$REC/curl.argv" "$BEARER_TOKEN"; check $? "Bearer-токен НЕ попал в argv curl"
grep -qF "Authorization: Bearer $BEARER_TOKEN" "$REC/curl.headers"; check $? "Bearer-токен отправлен через файл заголовков"
nocontain "$REC/curl.argv" "-L "; check $? "ветка /api/nodes не следует редиректам"

# ── Кейс 3: источник отвечает не-200 → last-known-good, nft не трогаем ──────────
echo "== источник недоступен → last-known-good =="
rm -f "$REC"/curl.* "$REC"/logger.out "$REC"/nft.applied
printf '#!/bin/sh\nprintf "503"\nexit 0\n' > "$T/bin/curl"; chmod +x "$T/bin/curl"
bash "$T/na-fleet-sync"
chk "при HTTP 503 nft-транзакция не выполняется" [ ! -f "$REC/nft.applied" ]
grep -qF 'last-known-good' "$REC/logger.out"; check $? "в лог ушёл fail-safe last-known-good"

# ── Кейс 4: сета na_fleet_v6 на узле нет ───────────────────────────────────────
# nft -f атомарен: flush несуществующего сета ронял ВСЮ транзакцию вместе с v4,
# и синк молча писал "nft apply не прошёл" каждый запуск, а список нод оставался
# замороженным. Поймано 28.08 на двух узлах, чей na_filter.nft старше набора v6.
echo "== узел без na_fleet_v6 → v4 всё равно применяется =="
rm -f "$REC"/curl.* "$REC"/logger.out "$REC"/nft.applied
printf '{"response":[{"address":"203.0.113.10"},{"address":"203.0.113.11"},{"address":"2001:db8::42"}]}\n' > "$REC/fixture-nodes.json"
cat > "$T/bin/curl" <<'CURL4'
#!/bin/sh
OUT=""
while [ $# -gt 0 ]; do
    case "$1" in -o) OUT="$2"; shift;; esac
    shift
done
[ -n "$OUT" ] && cp "$REC/fixture-nodes.json" "$OUT"
printf '200'
exit 0
CURL4
chmod +x "$T/bin/curl"
# nft: v4 есть, v6 нет; -f падает, если в транзакции упомянут v6
cat > "$T/bin/nft" <<'NFT4'
#!/bin/sh
case "$1" in
    list) case "$*" in *na_fleet_v6*) exit 1;; *) exit 0;; esac;;
    -f)   if grep -q na_fleet_v6 "$2"; then exit 1; fi
          cat "$2" >> "$REC/nft.applied"; exit 0;;
esac
exit 0
NFT4
chmod +x "$T/bin/nft"
bash "$T/na-fleet-sync"
chk "транзакция применилась, несмотря на отсутствие v6" [ -f "$REC/nft.applied" ]
grep -qF '203.0.113.10' "$REC/nft.applied"; check $? "адреса v4 доехали"
nocontain "$REC/nft.applied" 'na_fleet_v6'; check $? "v6 не упомянут в транзакции"
nocontain "$REC/logger.out" 'nft apply не прошёл'; check $? "нет ложного отказа в логе"

# ── Отказы, найденные ревью Codex 25.09 ────────────────────────────────────────
# Текстовый список: IP и имя хоста. curl отдаёт код из $REC/curl.rc, getent читает
# $REC/dns.fixture («имя адрес»), при $REC/dns.down отказывает.
printf '203.0.113.10\nrelay.example.net\n' > "$REC/fixture.txt"
printf 'relay.example.net 203.0.113.77\n' > "$REC/dns.fixture"
cat > "$T/bin/curl" <<'CURL5'
#!/bin/sh
OUT=""
while [ $# -gt 0 ]; do case "$1" in -o) OUT="$2"; shift;; esac; shift; done
[ -n "$OUT" ] && cp "$REC/fixture.txt" "$OUT"
printf '200'
exit "$(cat "$REC/curl.rc" 2>/dev/null || echo 0)"
CURL5
cat > "$T/bin/getent" <<'GETENT'
#!/bin/sh
[ -f "$REC/dns.down" ] && exit 2
case "$1" in ahostsv4) ;; *) exit 2;; esac
awk -v h="$2" '$1==h{print $2" STREAM "h; f=1} END{exit f?0:2}' "$REC/dns.fixture"
GETENT
cat > "$T/bin/nft" <<'NFT5'
#!/bin/sh
case "$1" in
    list) exit 0;;
    -f)   [ -f "$REC/nft.fail" ] && exit 1; cat "$2" >> "$REC/nft.applied"; exit 0;;
esac
exit 0
NFT5
chmod +x "$T/bin/curl" "$T/bin/getent" "$T/bin/nft"
printf 'REMNAWAVE_NODES_URL=https://panel.example.com/fleet/nodes.txt\n' > "$T/conf/fleet.env"
reset5() { rm -f "$REC"/logger.out "$REC"/nft.applied "$REC"/curl.rc "$REC"/dns.down "$REC"/nft.fail "$T/state/fleet-sync.last"; }

echo "== оборванная передача: HTTP 200, curl 18 → last-known-good =="
reset5; echo 18 > "$REC/curl.rc"
bash "$T/na-fleet-sync"
chk "огрызок списка не применён" [ ! -f "$REC/nft.applied" ]
grep -qF 'curl=18' "$REC/logger.out"; check $? "в логе код curl, а не только HTTP"

echo "== имя хоста разрешилось → в наборе и в кэше DNS =="
reset5; rm -f "$T/state/fleet-dns.cache"
bash "$T/na-fleet-sync"
grep -qF '203.0.113.77' "$REC/nft.applied"; check $? "адрес relay.example.net в транзакции"
grep -qF 'relay.example.net 203.0.113.77' "$T/state/fleet-dns.cache"; check $? "разрешение сохранено в кэш"
chk "полный список — штамп стоит" [ -f "$T/state/fleet-sync.last" ]

echo "== DNS отказал → адрес из кэша, узел не выпал =="
reset5; touch "$REC/dns.down"
bash "$T/na-fleet-sync"
grep -qF '203.0.113.77' "$REC/nft.applied"; check $? "relay.example.net остался в whitelist по кэшу"
grep -qF 'взято из кэша' "$REC/logger.out"; check $? "в логе — что взято из кэша"

echo "== A разрешился, AAAA отказал → IPv6 из кэша, штамп не ставится (ревью Codex N2) =="
# до 29.09 кэш читался, только когда не разрешилось ничего: живой A отключал кэш, и
# IPv6 узла выпадал из na_fleet_v6 со штампом полного успеха
reset5; printf '203.0.113.10\nrelay.example.net\n' > "$REC/fixture.txt"
printf 'relay.example.net 203.0.113.77\nrelay.example.net 2001:db8::77\n' > "$T/state/fleet-dns.cache"
bash "$T/na-fleet-sync"
grep -qF '203.0.113.77' "$REC/nft.applied"; check $? "IPv4 — живой"
grep -qF '2001:db8::77' "$REC/nft.applied"; check $? "IPv6 — из кэша, не выпал"
grep -qF 'relay.example.net(v6)' "$REC/logger.out"; check $? "в логе — какая семья взята из кэша"
chk "взятое из кэша — штамп успеха не ставится" [ ! -f "$T/state/fleet-sync.last" ]
grep -qF 'relay.example.net 2001:db8::77' "$T/state/fleet-dns.cache"; check $? "IPv6 остался в кэше"

echo "== новое имя не разрешилось и кэша нет → без него, штамп не ставится =="
reset5; touch "$REC/dns.down"; printf '203.0.113.10\nnew.example.net\n' > "$REC/fixture.txt"
bash "$T/na-fleet-sync"
grep -qF '203.0.113.10' "$REC/nft.applied"; check $? "остальной флот применён"
chk "неполный список — штамп успеха не ставится" [ ! -f "$T/state/fleet-sync.last" ]
grep -qF 'new.example.net' "$REC/logger.out"; check $? "неразрешённое имя названо в логе"

echo "== nft -f отказал → код 1 =="
reset5; touch "$REC/nft.fail"; printf '203.0.113.10\n' > "$REC/fixture.txt"
rc=0; bash "$T/na-fleet-sync" || rc=$?
chk "отказ применения виден systemd (код 1, а не 0)" [ "$rc" = 1 ]

# ── Срок годности кэша DNS (22.12.2026) ────────────────────────────────────────
# Адрес из кэша снова писался в кэш, и удалённая AAAA-запись жила в na_fleet (полный
# accept) бессрочно. getent: семья — по виду адреса в $REC/dns.fixture.
{   # printf, не heredoc: второй heredoc в тот же стаб сбивал shellcheck (SC2319 по всему файлу)
    printf '#!/bin/sh\n[ -f "$REC/dns.down" ] && exit 2\n'
    printf 'case "$1" in ahostsv4) v6=0 ;; ahostsv6) v6=1 ;; *) exit 2 ;; esac\n'
    printf '%s\n' "awk -v h=\"\$2\" -v v6=\"\$v6\" '\$1==h && (v6 == (\$2 ~ /:/)) {print \$2\" STREAM \"h; f=1} END{exit f?0:2}' \"\$REC/dns.fixture\""
} > "$T/bin/getent"
chmod +x "$T/bin/getent"
NOW=$(date +%s); H=3600; D=86400
printf '203.0.113.10\nrelay.example.net\n' > "$REC/fixture.txt"
printf 'relay.example.net 203.0.113.77\n' > "$REC/dns.fixture"   # A есть, AAAA удалена
cache_ts() { awk -v a="$1" '$2==a {print $3}' "$T/state/fleet-dns.cache"; }
fresh_ts() { local t; t="$(cache_ts "$1")"; [ -n "$t" ] && [ $((t - NOW)) -ge 0 ] && [ $((t - NOW)) -lt 60 ]; }

echo "== старая строка кэша без времени — время «сейчас», адрес не выпал =="
reset5; printf 'relay.example.net 2001:db8::77\n' > "$T/state/fleet-dns.cache"
bash "$T/na-fleet-sync"
chk "IPv6 из старого кэша взят" grep -qF '2001:db8::77' "$REC/nft.applied"
chk "строка дописана временем первого чтения" fresh_ts 2001:db8::77
chk "живой A — со временем разрешения" fresh_ts 203.0.113.77

echo "== DNS живой, AAAA пуста, кэшу 7 ч — адрес выпал =="
reset5; printf 'relay.example.net 203.0.113.77 %s\nrelay.example.net 2001:db8::77 %s\n' "$NOW" "$((NOW - 7 * H))" > "$T/state/fleet-dns.cache"
bash "$T/na-fleet-sync"
chk "удалённая AAAA не держится в na_fleet дольше FLEET_DNS_EMPTY_MAX_AGE" nocontain "$REC/nft.applied" '2001:db8::77'
chk "живой A на месте" grep -qF '203.0.113.77' "$REC/nft.applied"
chk "в логе — устаревший кэш и почему" grep -qF 'DNS живой, записи нет' "$REC/logger.out"
chk "просроченная строка ушла из кэша" nocontain "$T/state/fleet-dns.cache" '2001:db8::77'

echo "== DNS живой, AAAA пуста, кэшу 1 ч — адрес держится, время не продлевается =="
reset5; printf 'relay.example.net 2001:db8::77 %s\n' "$((NOW - H))" > "$T/state/fleet-dns.cache"
bash "$T/na-fleet-sync"
chk "разовый отказ AAAA пережит" grep -qF '2001:db8::77' "$REC/nft.applied"
chk "чтение из кэша время не продлило" [ "$(cache_ts 2001:db8::77)" = "$((NOW - H))" ]

echo "== DNS не отвечает: кэшу 3 суток — держится, 8 суток — выпал =="
reset5; touch "$REC/dns.down"
printf 'relay.example.net 203.0.113.77 %s\nrelay.example.net 2001:db8::77 %s\n' "$((NOW - 3 * D))" "$((NOW - 3 * D))" > "$T/state/fleet-dns.cache"
bash "$T/na-fleet-sync"
chk "3 суток без DNS — обе семьи из кэша" grep -qF '203.0.113.77' "$REC/nft.applied" && grep -qF '2001:db8::77' "$REC/nft.applied"
reset5; touch "$REC/dns.down"
printf 'relay.example.net 203.0.113.77 %s\nrelay.example.net 2001:db8::77 %s\n' "$((NOW - 8 * D))" "$((NOW - 8 * D))" > "$T/state/fleet-dns.cache"
bash "$T/na-fleet-sync"
nocontain "$REC/nft.applied" '203.0.113.77' && nocontain "$REC/nft.applied" '2001:db8::77'; check $? "8 суток без DNS — имя выпало (FLEET_DNS_MAX_AGE)"
chk "остальной флот применён" grep -qF '203.0.113.10' "$REC/nft.applied"
chk "в логе — устаревший кэш при мёртвом DNS" grep -qF 'DNS не отвечает' "$REC/logger.out"
chk "штамп успеха не ставится" [ ! -f "$T/state/fleet-sync.last" ]

if [ "$fail" -ne 0 ]; then echo "FLEET-SYNC-UNIT: FAIL"; exit 1; fi
echo "FLEET-SYNC-UNIT: OK (секреты не в argv, уходят через -H @file, URL в логе без userinfo, редиректы заблокированы, парсинг адресов и fail-safe работают)"
