#!/usr/bin/env bash
#
# protect-unit.sh — юнит-тесты кусков protect.sh, которые до этого нигде не исполнялись:
# сгенерированный хелпер `na-fw-status`, разбор WHITELIST и сборка анти-скан-правил.
# Все три блока правились по аудиту боевого флота v4.0.1:
#
#   1. na-fw-status (issue #32/#36): счётчики наборов считались `grep -c timeout` по
#      выводу nft, где строка `flags dynamic,timeout` есть ВСЕГДА → пустой набор давал
#      «1», непустой был завышен, а na-fw-status и na-diagnose расходились между собой.
#      Здесь хелпер РЕАЛЬНО исполняется против стаба nft, который печатает наборы так же,
#      как nft 1.0.9/1.1.x — пустой динамический, непустой, многострочный, v6.
#   2. add_wl (issue #38): дубликат из CSV оператора уезжал в ruleset/CrowdSec как есть,
#      а /24 и шире принимались молча — при том, что whitelist в na это полный обход
#      защиты. Проверяем дедуп, нормализацию /32 и /128, предупреждение о широком CIDR.
#   3. анти-скан-лог (issue #35): рейт лога вынесен в PORTSCAN_LOG_RATE (в МИНУТУ),
#      0 = не логировать вовсе; плюс оценка суточного объёма против капа journald.
#   6. fw_busy_check (28.09.2026): применение ждёт не только свой protect.lock — узел
#      не правится, пока его держит fleet-fw-apply (оркестратор vpn) или взведена
#      чужая страховка; под оркестратором (FWA_UNIT) его блокировка — не помеха.
#   7. PORTSCAN_SKIP_PORTS (28.09.2026): правила бана анти-скана не считают клиентские
#      порты, лог-правило считает все; без ручки — как в апстриме; мусор — отказ.
#   9. SSH_NET_RATE и OBS_NET_PORTS (29.09.2026): /24-метры syn4net_22 и obs4net
#      генерирует шаблон — на своих местах в цепочке, с именами, по которым их сверяет
#      vpn; без ручек — как в апстриме; мусор — отказ; ре-ран без ENV их не снимает.
#  10. ICMP из tspu_* (07.10.2026): echo-request из сетей ТСПУ не режется у входа, а идёт
#      к общему per-IP лимиту @icmp4/@icmp6; прочие типы ICMP и не-TCP от них — drop.
#  11. счётчики фидов (18.10.2026): c_scanner и c_tspu — правила без вердикта прямо перед
#      scanner_v4 drop; якорь scanner_v6 drop и блок ТСПУ за ним не сдвинуты.
#  12. два маршрута по умолчанию (18.10.2026): выбор шлюза для priv-out дочитывает вывод
#      ip до конца — ранний выход awk давал SIGPIPE, и protect падал с кодом 141.
#  13. na-fw-panic (16.12.2026): none в TCP_PORTS/UDP_PORTS — «портов нет», а не порт;
#      раньше nft отвергал `udp dport none` и аварийный режим не включался.
#  14. рост фида (21.12.2026); 22.12 — ответ без записей не заменяет кэш.
#   7. na-fw allow (22.12.2026): del находит записи с /32 и /128, v6 /32 — сеть.
#  15. страховка: сработала посреди прогона — код 3, а не «Готово»; взвод один, до nft -f;
#      кэши флота rw1–rw8 переезжают под имена v4.5.
#  16. na-scanner-restore.service: After без Wants — ребут не поднимает отвергнутые правила.
#  17. пиры панели переживают повторный прогон (auto сохраняется словом auto).
#  18. NODE_PORT в TCP_PORTS при whitelist-only — отказ до применения.
#  19. na-scanner-update: v6 custom-файла — в свой набор, пустой v6 очищает набор.
#  20. AUTOBAN_SKIP_CLIENT_PORTS (29.12.2026): автобан не режет TCP 80/443 и UDP 443 с HY2;
#      остальные правила input на своих местах, ручка 0 — прежний текст.
#
# Не требует root/сети/nft/systemd. Запуск: bash tests/protect-unit.sh
# Проверить на старой версии:  NA_PROTECT_SH=<путь> bash tests/protect-unit.sh  (упадёт)
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PROTECT="${NA_PROTECT_SH:-$REPO_ROOT/scripts/protect.sh}"
# shellcheck source=lib.sh
. "$REPO_ROOT/tests/lib.sh"
T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT
mkdir -p "$T/bin" "$T/etc" "$T/sbin"

# хелперам и protect.sh нужен bash ≥ 4.2 ([[ -v ]]) — на macOS системный древний
pick_bash() {
    local c
    for c in bash /opt/homebrew/bin/bash /usr/local/bin/bash; do
        command -v "$c" >/dev/null 2>&1 || continue
        if "$c" -c 'set -u; a=(); : "${a[@]}"; [[ -v HOME ]]' 2>/dev/null; then command -v "$c"; return 0; fi
    done
    return 1
}
WBASH="$(pick_bash)" || { echo "[x] не нашёл bash ≥ 4.4"; exit 1; }

PASS=0; FAIL=0
check() { # check "описание" <ожидание> <факт>
    if [[ "$2" == "$3" ]]; then PASS=$((PASS+1)); echo "  ok   $1"
    else FAIL=$((FAIL+1)); echo "  FAIL $1: ожидалось [$2], получено [$3]"; fi
}
checkf() { # checkf "описание" — фиксируем провал без сравнения
    FAIL=$((FAIL+1)); echo "  FAIL $1"
}

# ─── 1. Сгенерированный na-fw-status ─────────────────────────────────────────
echo "== 1. na-fw-status: счётчики наборов (issue #32/#36) =="

# Генератор хелпера — функция write_fw_status в protect.sh: вытаскиваем её целиком и
# исполняем с подсунутым lib/common.sh (оттуда declare -f вшивает nft_set_count).
awk '/^write_fw_status\(\) \{$/{f=1} f{print} f&&/^\}$/{exit}' "$PROTECT" > "$T/gen-fw-status.raw"
if [[ ! -s "$T/gen-fw-status.raw" ]]; then
    checkf "не нашёл генератор write_fw_status в $PROTECT (старая версия писала хелпер сырым heredoc'ом — счётчики там по grep -c)"
else
    sed -e "s#/usr/local/sbin/#$T/sbin/#g" "$T/gen-fw-status.raw" > "$T/gen-fw-status.sh"

    # стаб nft: печатает наборы ровно так, как настоящий nft 1.0.9/1.1.x
    cat > "$T/bin/nft" <<'NFT'
#!/usr/bin/env bash
# nft list table <family> <table>   |   nft list set <family> <table> <set>
if [[ "${1:-}" == "list" && "${2:-}" == "table" ]]; then
    case "${4:-}" in
        na_filter)  printf 'table inet na_filter {\n\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n\t}\n}\n'; exit 0;;
        na_ctguard) exit 0;;
        *) exit 1;;
    esac
fi
[[ "${1:-}" == "list" && "${2:-}" == "set" ]] || exit 1
hdr() { printf 'table inet %s {\n\tset %s {\n\t\ttype %s\n\t\tsize 65536\n\t\tflags dynamic,timeout\n' "$3" "$1" "$2"; }
case "${5:-}" in
    autoban_v4)
        hdr autoban_v4 ipv4_addr na_filter
        printf '\t\telements = { 203.0.113.10 timeout 1d expires 1h11m50s608ms,\n\t\t\t     198.51.100.22 timeout 1d expires 55m }\n\t}\n}\n';;
    autoban_v6|suspect_v4|suspect_v6|phantom_v4)
        # ПУСТОЙ динамический набор: заголовок со словом timeout есть, элементов нет
        printf 'table inet t {\n\tset %s {\n\t\ttype addr\n\t\tsize 65536\n\t\tflags dynamic,timeout\n\t\ttimeout 30m\n\t}\n}\n' "${5}";;
    phantom_v6)
        printf 'table inet na_ctguard {\n\tset phantom_v6 {\n\t\ttype ipv6_addr\n\t\tflags dynamic,timeout\n\t\telements = { 2001:db8::66 timeout 15m expires 12m3s }\n\t}\n}\n';;
    blocklist_v4)
        printf 'table inet na_filter {\n\tset blocklist_v4 {\n\t\ttype ipv4_addr\n\t\tflags interval\n\t\tauto-merge\n\t\telements = { 203.0.113.0/24, 198.51.100.0/24,\n\t\t\t     192.0.2.0/24 }\n\t}\n}\n';;
    blocklist_v6)
        printf 'table inet na_filter {\n\tset blocklist_v6 {\n\t\ttype ipv6_addr\n\t\tflags interval\n\t\tauto-merge\n\t}\n}\n';;
    na_fleet_v4)
        printf 'table inet na_filter {\n\tset na_fleet_v4 {\n\t\ttype ipv4_addr\n\t\tflags interval\n\t\tauto-merge\n\t\telements = { 203.0.113.5, 203.0.113.6 }\n\t}\n}\n';;
    na_fleet_v6)
        printf 'table inet na_filter {\n\tset na_fleet_v6 {\n\t\ttype ipv6_addr\n\t\tflags interval\n\t\tauto-merge\n\t\telements = { 2001:db8::5 }\n\t}\n}\n';;
    *) echo "Error: No such file or directory" >&2; exit 1;;
esac
NFT
    printf '#!/bin/sh\nexit 0\n' > "$T/bin/journalctl"
    chmod +x "$T/bin/nft" "$T/bin/journalctl"

    "$WBASH" -c "set -euo pipefail; . '$REPO_ROOT/scripts/lib/common.sh'; . '$T/gen-fw-status.sh'; write_fw_status" >/dev/null
    if [[ ! -x "$T/sbin/na-fw-status" ]]; then
        checkf "генератор не создал $T/sbin/na-fw-status"
    else
        check "тело nft_set_count вшито в хелпер (lib/common.sh рядом с ним не лежит)" \
              1 "$(grep -c '^nft_set_count ' "$T/sbin/na-fw-status")"
        OUT="$(PATH="$T/bin:$PATH" "$WBASH" "$T/sbin/na-fw-status" 2>&1)"
        check "autoban: 2 элемента v4 и ПУСТОЙ v6 (не «1» из-за flags dynamic,timeout)" \
              "v4: 2   v6: 0" "$(printf '%s\n' "$OUT" | sed -n 's/^\(v4: [0-9]*   v6: [0-9]*\)$/\1/p' | head -1)"
        check "suspect: оба набора пусты" \
              "suspect (наблюдение, ban-once) v4: 0   v6: 0" \
              "$(printf '%s\n' "$OUT" | grep -o 'suspect (наблюдение, ban-once) v4: [0-9]*   v6: [0-9]*')"
        check "blocklist: 3 интервала v4, пусто v6" "v4: 3   v6: 0" \
              "$(printf '%s\n' "$OUT" | grep -o 'v4: [0-9]*   v6: [0-9]*   (обновляет na-blocklist-update)' | sed 's/   (обновляет.*//')"
        check "fleet: 2 v4 + 1 v6" "v4: 2   v6: 1" \
              "$(printf '%s\n' "$OUT" | grep -o 'v4: [0-9]*   v6: [0-9]*   (последний синк' | sed 's/   (последний.*//')"
        check "ctguard: пусто v4, 1 фантом v6" "фантомов в блоке v4: 0   v6: 1" \
              "$(printf '%s\n' "$OUT" | grep -o 'фантомов в блоке v4: [0-9]*   v6: [0-9]*')"
        check "показаны сами баны (адрес + expires), а не только число" 2 \
              "$(printf '%s\n' "$OUT" | grep -c -E '^(203\.0\.113\.10|198\.51\.100\.22) timeout 1d expires')"
        check "строки заголовка набора в список банов не попадают" 0 \
              "$(printf '%s\n' "$OUT" | grep -c 'flags dynamic')"
    fi
fi

# ─── 2. add_wl: дедуп, нормализация, широкий CIDR ────────────────────────────
echo "== 2. WHITELIST: дедуп / нормализация / широкий CIDR (issue #38) =="
awk '/^WL4=""; WL6=""$/{f=1} /^add_wl "\$WHITELIST"/{f=0} f' "$PROTECT" > "$T/wl.sh"
if [[ ! -s "$T/wl.sh" ]]; then
    checkf "не смог извлечь блок разбора WHITELIST из $PROTECT"
else
    wl() { "$WBASH" -c "set -euo pipefail; . '$REPO_ROOT/scripts/lib/common.sh'; . '$T/wl.sh'; $1" 2>&1; }
    check "дубль в CSV → один элемент" "203.0.113.7" \
          "$(wl 'add_wl "203.0.113.7,203.0.113.7" >/dev/null; printf "%s" "$WL4"')"
    check "дубль замечен вслух (protect.conf не переписываем — чинит оператор)" 1 \
          "$(wl 'add_wl "203.0.113.7,203.0.113.7" | grep -c "указан дважды"')"
    check "о тройном повторе предупреждаем один раз, не простынёй" 1 \
          "$(wl 'add_wl "203.0.113.7,203.0.113.7,203.0.113.7" | grep -c "указан дважды"')"
    check "/32 и голый адрес — одно и то же значение" "203.0.113.7" \
          "$(wl 'add_wl "203.0.113.7/32,203.0.113.7" >/dev/null; printf "%s" "$WL4"')"
    check "/32 нормализован даже без дубля" "198.51.100.5" \
          "$(wl 'add_wl "198.51.100.5/32" >/dev/null; printf "%s" "$WL4"')"
    check "/128 нормализован, дубль по v6 ловится" "2001:db8::1" \
          "$(wl 'add_wl "2001:db8::1/128,2001:db8::1" >/dev/null; printf "%s" "$WL6"')"
    check "широкий v4 (/24) → warn про полный обход защиты" 1 \
          "$(wl 'add_wl "203.0.113.0/24" | grep -c "ПОЛНЫЙ обход защиты"')"
    check "в warn названо число адресов (2^8)" 1 \
          "$(wl 'add_wl "203.0.113.0/24" | grep -c "2\^8 адресов (256)"')"
    check "широкий v6 (/48) → warn" 1 \
          "$(wl 'add_wl "2001:db8:abc::/48" | grep -c "2\^80 адресов"')"
    check "/29 (порог) — молча" 0 \
          "$(wl 'add_wl "203.0.113.8/29" | grep -c "ПОЛНЫЙ обход"')"
    check "/64 v6 (порог) — молча" 0 \
          "$(wl 'add_wl "2001:db8:abc::/64" | grep -c "ПОЛНЫЙ обход"')"
    check "хост-адрес — молча" 0 \
          "$(wl 'add_wl "203.0.113.7,2001:db8::1" | grep -c "ПОЛНЫЙ обход\|дважды"')"
    check "auto-источник (IP текущей SSH-сессии) дублем не шумит" 0 \
          "$(wl 'add_wl "203.0.113.7" >/dev/null; add_wl "203.0.113.7" auto | grep -c "дважды"')"
    check "…и вторым элементом в набор не лезет" "203.0.113.7" \
          "$(wl 'add_wl "203.0.113.7" >/dev/null; add_wl "203.0.113.7" auto >/dev/null; printf "%s" "$WL4"')"
    check "мусор по-прежнему отвергается (rc=1)" "rc=1" \
          "$(wl 'add_wl "203.0.113.7; nft flush ruleset" >/dev/null 2>&1 || echo rc=1')"
    check "разделитель набора остаётся ', ' (формат elements = { … })" "203.0.113.7, 198.51.100.5" \
          "$(wl 'add_wl "203.0.113.7,198.51.100.5" >/dev/null; printf "%s" "$WL4"')"
fi

# ─── 3. Сборка анти-скан-правил: PORTSCAN_LOG_RATE ───────────────────────────
echo "== 3. анти-скан: рейт лога вынесен в ручку (issue #35) =="
awk '/^PORTSCAN=""/{f=1} f{print} f&&/^fi$/{exit}' "$PROTECT" > "$T/portscan.sh"
if [[ ! -s "$T/portscan.sh" ]]; then
    checkf "не смог извлечь сборку PORTSCAN из $PROTECT"
else
    ps_run() {   # ps_run "<переопределения через ;>"
        "$WBASH" -c "set -euo pipefail
ENABLE_PORTSCAN_BAN=1; FW_MODE=strict; ENABLE_BANONCE=1
PORTSCAN_RATE=15; PORTSCAN_BURST=30; PORTSCAN_BAN_TIME=1h; SUSPECT_TIME=30m
PORTSCAN_LOG_RATE=60; PORTSCAN_LOG_BURST=30
$1
. '$T/portscan.sh'
printf '%s\n' \"\$PORTSCAN\" \"\${PORTSCAN_CHAINS:-}\"" 2>&1
    }
    # v4.2: лог — только на переходе адреса в suspect/бан (цепочки ps_suspect*/ps_ban*), а не
    # на каждый SYN в закрытый порт: ban-once → 4 лог-правила (v4/v6 × suspect/ban)
    check "лог 60/минуту с burst 30 — в цепочках перехода (ban-once: 4)" 4 \
          "$(ps_run ':' | grep -c 'limit rate 60/minute burst 30 packets log prefix "\[na portscan\] "')"
    check "лога на КАЖДЫЙ SYN больше нет (правило с ct state new + log)" 0 \
          "$(ps_run ':' | grep -c 'ct state new limit rate .* log prefix "\[na portscan\]')"
    check "suspect логируется один раз: уже-suspect — return до лога" 1 \
          "$(ps_run ':' | grep -c 'ip saddr @suspect_v4 return')"
    check "прежние 5/second из правила ушли" 0 "$(ps_run ':' | grep -c '5/second log prefix "\[na portscan\]')"
    check "ручки доезжают до правила" 4 \
          "$(ps_run 'PORTSCAN_LOG_RATE=5; PORTSCAN_LOG_BURST=7' | grep -c 'limit rate 5/minute burst 7 packets')"
    check "PORTSCAN_LOG_RATE=0 → лог-правил нет вовсе" 0 \
          "$(ps_run 'PORTSCAN_LOG_RATE=0' | grep -c '\[na portscan\]')"
    check "…но бан продолжает работать (→ @autoban)" 1 \
          "$(ps_run 'PORTSCAN_LOG_RATE=0' | grep -c 'add @autoban_v4')"
    check "…и наблюдение ban-once тоже (→ @suspect)" 1 \
          "$(ps_run 'PORTSCAN_LOG_RATE=0' | grep -c 'add @suspect_v4 { ip saddr timeout 30m }')"
    check "бан считает именованный счётчик c_portscan" 2 \
          "$(ps_run ':' | grep -c 'counter name c_portscan drop')"
    check "в ruleset остаётся видно, ПОЧЕМУ лога нет" 4 \
          "$(ps_run 'PORTSCAN_LOG_RATE=0' | grep -c 'PORTSCAN_LOG_RATE=0')"
    check "без ban-once — лог только на бане (v4/v6)" 2 \
          "$(ps_run 'ENABLE_BANONCE=0' | grep -c 'limit rate 60/minute burst 30 packets log prefix "\[na portscan\] "')"
fi

# ─── 4. Бюджет журнала под лог анти-скана ────────────────────────────────────
echo "== 4. бюджет journald под [na portscan] (issue #35) =="
awk '/^NA_JOURNAL_LINE_BYTES=/{f=1} /^check_journal_budget$/{exit} f' "$PROTECT" > "$T/budget.raw"
if [[ ! -s "$T/budget.raw" ]]; then
    checkf "в $PROTECT нет оценки бюджета журнала (check_journal_budget)"
else
    sed -e "s#/etc/systemd/journald.conf#$T/etc/journald.conf#g" "$T/budget.raw" > "$T/budget.sh"
    mkdir -p "$T/etc/journald.conf.d"
    bud() {   # bud "<переопределения>" — окружение как у боевого прогона
        "$WBASH" -c "set -euo pipefail; . '$REPO_ROOT/scripts/lib/common.sh'; . '$T/budget.sh'
ENABLE_PORTSCAN_BAN=1; FW_MODE=strict; PORTSCAN_LOG_RATE=60
$1" 2>&1
    }
    printf '[Journal]\nSystemMaxUse=300M\nSystemKeepFree=500M\n' > "$T/etc/journald.conf.d/na-size.conf"
    check "кап 300M из drop-in optimize распознан" 314572800 "$(bud 'journald_cap_bytes')"
    check "дефолтный рейт 60/мин при капе 300M — тишина" "" "$(bud 'check_journal_budget')"
    check "300/мин (прежние 5/сек) при том же капе → warn" 1 \
          "$(bud 'PORTSCAN_LOG_RATE=300; check_journal_budget' | grep -c 'лог анти-скана')"
    check "…в warn названы оба числа: суточный объём и кап" 1 \
          "$(bud 'PORTSCAN_LOG_RATE=300; check_journal_budget' | grep -c 'МБ/сутки при капе journald 300 МБ')"
    check "…и сказано, что делать" 1 \
          "$(bud 'PORTSCAN_LOG_RATE=300; check_journal_budget' | grep -c 'снизь PORTSCAN_LOG_RATE')"
    check "PORTSCAN_LOG_RATE=0 → считать нечего" "" "$(bud 'PORTSCAN_LOG_RATE=0; check_journal_budget')"
    check "автобан за скан выключен → бюджет не при чём" "" \
          "$(bud 'ENABLE_PORTSCAN_BAN=0; PORTSCAN_LOG_RATE=300; check_journal_budget')"
    check "FW_MODE=open (анти-скан не ставится) → тишина" "" \
          "$(bud 'FW_MODE=open; PORTSCAN_LOG_RATE=300; check_journal_budget')"
    printf '[Journal]\nSystemMaxUse=2G\n' > "$T/etc/journald.conf.d/na-size.conf"
    check "суффикс G разбирается" 2147483648 "$(bud 'journald_cap_bytes')"
    check "большой кап — 300/мин уже не проблема" "" "$(bud 'PORTSCAN_LOG_RATE=300; check_journal_budget')"
    printf '[Journal]\nSystemMaxUse=64M\n' > "$T/etc/journald.conf.d/na-size.conf"
    check "маленький кап — предупреждаем даже на дефолтном рейте" 1 \
          "$(bud 'check_journal_budget' | grep -c 'лог анти-скана')"
    # drop-in перебивает основной конфиг (порядок чтения systemd)
    printf '[Journal]\nSystemMaxUse=1G\n' > "$T/etc/journald.conf"
    check "drop-in побеждает journald.conf" 67108864 "$(bud 'journald_cap_bytes')"
    rm -f "$T/etc/journald.conf.d/na-size.conf"
    check "без drop-in берётся journald.conf" 1073741824 "$(bud 'journald_cap_bytes')"
    printf '[Journal]\n#SystemMaxUse=4G\n' > "$T/etc/journald.conf"
    check "закомментированный кап игнорируется → дефолт 300M" 314572800 "$(bud 'journald_cap_bytes')"
    rm -f "$T/etc/journald.conf"
    check "конфига нет вовсе → дефолт 300M (столько ставит optimize)" 314572800 "$(bud 'journald_cap_bytes')"
fi

# ─── 5. Полный apply: дедуп доезжает до всех мест разом ──────────────────────
# Три места хранят whitelist: nft-сет (через na_filter.nft), CrowdSec-парсер и
# protect.conf. Первые два дедупим, третий обязан сохранить список оператора дословно.
echo "== 5. apply: whitelist в ruleset / CrowdSec-yaml / protect.conf (issue #38) =="
A="$T/apply"
mkdir -p "$A/bin" "$A/sys" "$A/sbin" "$A/modload" "$A/conf" "$A/state" "$A/backup" "$A/crowdsec"
cp -r "$REPO_ROOT/scripts" "$A/scripts"
cp "$PROTECT" "$A/scripts/protect.sh"
sed -e "s#/etc/systemd/system/#$A/sys/#g" -e "s#/usr/local/sbin/#$A/sbin/#g" \
    -e "s#/etc/modules-load.d/#$A/modload/#g" -e "s#/etc/crowdsec#$A/crowdsec#g" \
    "$A/scripts/protect.sh" > "$A/p.tmp" && mv "$A/p.tmp" "$A/scripts/protect.sh"
# ip — стаб и здесь: на маке его нет, и сборка OUTPUT_RULES роняла apply с кодом 127
for c in systemctl modprobe nft systemd-run sysctl conntrack cscli sleep ip; do
    printf '#!/bin/sh\nexit 0\n' > "$A/bin/$c"; chmod +x "$A/bin/$c"
done
for c in curl docker ss dpkg apt-get; do
    printf '#!/bin/sh\nexit 1\n' > "$A/bin/$c"; chmod +x "$A/bin/$c"
done
cat >> "$A/scripts/lib/common.sh" <<STUB
require_root(){ :; }
detect_os(){ OS_ID=debian; OS_VER=12; OS_CODENAME=bookworm; }
default_iface(){ echo eth0; }
detect_ssh_port(){ echo 22; }
ssh_client_ip(){ echo "203.0.113.9"; }
apt_install(){ :; }
backup_dir(){ echo "$A/backup"; }
CONF_DIR="$A/conf"
STATE_DIR="$A/state"
STUB
DUPWL='198.51.100.4,203.0.113.7,198.51.100.4,203.0.113.7/32,203.0.113.0/24'
set +e
PATH="$A/bin:$PATH" WHITELIST="$DUPWL" ENABLE_CROWDSEC=1 NA_FWA_LOCK="$A/state/fleet-fw-apply.lock" \
    REMNAWAVE_NONINTERACTIVE=1 DRY_RUN=0 "$WBASH" "$A/scripts/protect.sh" >"$A/apply.log" 2>&1
rc=$?
set -e
check "apply отработал (exit 0)" 0 "$rc"
check "unbound-переменных нет" 0 "$(grep -ciE 'unbound variable|bad substitution' "$A/apply.log")"
NFTF="$A/conf/na_filter.nft"
check "в ruleset адрес ровно один раз" 1 \
      "$(grep -o '198\.51\.100\.4' "$NFTF" | wc -l | tr -d ' ')"
check "…и нормализованный /32 не задвоил второй" 1 \
      "$(grep -o '203\.0\.113\.7\b' "$NFTF" | wc -l | tr -d ' ')"
check "авто-whitelist SSH-IP на месте" 1 "$(grep -c '203\.0\.113\.9' "$NFTF")"
YAML="$A/crowdsec/parsers/s02-enrich/na-whitelist.yaml"
if [[ ! -f "$YAML" ]]; then
    checkf "CrowdSec-whitelist не сгенерирован ($YAML)"
else
    check "в CrowdSec-yaml адрес один раз (а не как в CSV оператора)" 1 \
          "$(grep -c '"198\.51\.100\.4"' "$YAML")"
    check "…/32 нормализован в ip:, а не в cidr:" 1 "$(grep -c '"203\.0\.113\.7"' "$YAML")"
    check "…широкий /24 остался как cidr (оператор так решил, мы лишь предупредили)" 1 \
          "$(grep -c '"203\.0\.113\.0/24"' "$YAML")"
    check "…SSH-IP тоже в CrowdSec-whitelist" 1 "$(grep -c '"203\.0\.113\.9"' "$YAML")"
fi
check "protect.conf хранит WHITELIST дословно (это intent оператора)" 1 \
      "$(grep -c "WHITELIST:=$DUPWL}" "$A/conf/protect.conf")"
check "новые ручки персистятся" "60 30" \
      "$(grep -oE '^: "\$\{PORTSCAN_LOG_(RATE|BURST):=[0-9]+\}"$' "$A/conf/protect.conf" | grep -oE '[0-9]+' | paste -sd' ' -)"
check "дубли названы поимённо (оба, включая нормализованный /32)" 2 \
      "$(grep -c 'указан дважды' "$A/apply.log")"
check "широкий /24 предупреждён" 1 "$(grep -c 'ПОЛНЫЙ обход защиты' "$A/apply.log")"
check "хелпер na-fw-status собран со вшитым счётчиком" 1 \
      "$(grep -c '^nft_set_count ' "$A/sbin/na-fw-status")"

# ─── 6. Правка фаервола узла — одна за раз с оркестратором vpn ───────────────
# fleet-fw-apply.sh (vpn) держит /run/lock/fleet-fw-apply.lock и взводит
# fw-apply-safety-*, subnet-meter-rollout.sh — fw-safety, host-ssh-harden.sh —
# ssh-harden-rollback. protect.sh мимо них получал их откат поверх себя, а его
# na-fw-safety сносил их правку (vpn, остаток ревью Codex W, 28.09.2026). Под
# оркестратором (FWA_UNIT) его блокировка и страховка не чужие.
echo "== 6. fw_busy_check: блокировка fleet-fw-apply и чужие страховки =="
awk '/^NA_FWA_LOCK=/{f=1} f{print} f&&/^\}$/{exit}' "$PROTECT" > "$T/fwbusy.sh"
if ! grep -q '^fw_busy_check()' "$T/fwbusy.sh"; then
    checkf "нет fw_busy_check в $PROTECT — фаервол правится мимо блокировки fleet-fw-apply и чужих страховок"
else
    F="$T/fwb"
    mkdir -p "$F/bin" "$F/run"
    # systemctl list-units … ШАБЛОН… — юниты из $FWB_UNITS, совпавшие с шаблоном
    cat > "$F/bin/systemctl" <<'STUB'
#!/usr/bin/env bash
[[ "$1" == list-units ]] || exit 0
[[ -n "${FWB_SYSTEMCTL_FAIL:-}" ]] && exit 1      # D-Bus недоступен: ни строки, код 1
shift; pats=""
for a in "$@"; do [[ "$a" == --* ]] || pats="$pats $a"; done
while IFS= read -r n; do
    for p in $pats; do
        # shellcheck disable=SC2053 # сравнение с шаблоном юнитов — намеренно
        [[ $n == $p ]] && { echo "$n loaded active waiting stub"; break; }
    done
done < "$FWB_UNITS"
exit 0    # как настоящий systemctl: ничего не совпало — пустой вывод и код 0
STUB
    # flock -n FD — настоящий flock(2) на унаследованном дескрипторе, как у util-linux
    cat > "$F/bin/flock" <<'STUB'
#!/usr/bin/perl
use strict; use warnings; use Fcntl qw(:flock);
my $nb = 0;
while (@ARGV && $ARGV[0] =~ /^-/) { $nb = 1 if shift(@ARGV) eq '-n'; }
open(my $fh, '>&=', shift @ARGV) or die "flock-стаб: $!\n";
exit(flock($fh, LOCK_EX | ($nb ? LOCK_NB : 0)) ? 0 : 1);
STUB
    chmod +x "$F/bin/systemctl" "$F/bin/flock"
    LOCKF="$F/run/fleet-fw-apply.lock"
    fwb() {   # fwb "юнит…" [ПЕРЕМЕННАЯ=значение…] → «ok» или текст отказа
        printf '%s\n' $1 > "$F/units"; shift
        env PATH="$F/bin:$PATH" FWB_UNITS="$F/units" NA_FWA_LOCK="$LOCKF" "$@" \
            "$WBASH" -c "set -euo pipefail; err(){ echo \"\$*\"; }; . '$T/fwbusy.sh'; fw_busy_check; echo ok" 2>&1 \
            | tail -1 || true
    }
    hold()    { exec 7>"$LOCKF"; PATH="$F/bin:$PATH" flock -n 7; }
    release() { exec 7>&-; }
    FWA=fw-apply-safety-20260928-120000-a1b2c3
    check "узел свободен — ok" ok "$(fwb '')"
    check "своя na-fw-safety прошлого прогона не мешает (arm_safety перевзведёт)" ok "$(fwb 'na-fw-safety.timer')"
    hold
    check "блокировку держит fleet-fw-apply — отказ" 1 "$(fwb '' | grep -c 'узел занят: идёт fleet-fw-apply')"
    check "под оркестратором (FWA_UNIT) его блокировка и страховка — не помеха" ok \
          "$(fwb "$FWA.timer" FWA_UNIT="$FWA")"
    check "NA_NO_LOCK=1 — без проверки" ok "$(fwb 'fw-safety.timer' NA_NO_LOCK=1)"
    release
    check "взведена fw-apply-safety-* без FWA_UNIT — отказ" 1 \
          "$(fwb "$FWA.timer" | grep -c "чужая страховка: $FWA.timer —")"
    check "под оркестратором fw-safety всё равно чужая — отказ с её именем" 1 \
          "$(fwb "$FWA.timer fw-safety.timer" FWA_UNIT="$FWA" | grep -c 'чужая страховка: fw-safety.timer —')"
    check "взведена ssh-harden-rollback — отказ" 1 \
          "$(fwb 'ssh-harden-rollback.timer' | grep -c 'чужая страховка: ssh-harden-rollback.timer')"
    check "проверка стоит перед взводом na-fw-safety, до nft -f" 1 \
          "$(grep -A2 '^fw_busy_check$' "$PROTECT" | grep -c '^arm_safety$')"
    # ревью Codex N2 (29.09): упавший systemctl давал пустой список — применение шло;
    # таймер отработал, а его откат (.service) ещё идёт — проверка его не видела
    check "systemctl list-units отказал — отказ, а не «свободно»" 1 \
          "$(fwb '' FWB_SYSTEMCTL_FAIL=1 | grep -c 'не смог проверить чужие страховки')"
    check "идёт откат fw-safety.service — отказ" 1 \
          "$(fwb 'fw-safety.service' | grep -c 'чужая страховка: fw-safety.service')"
    check "идёт откат ssh-harden-rollback.service — отказ" 1 \
          "$(fwb 'ssh-harden-rollback.service' | grep -c 'чужая страховка: ssh-harden-rollback.service')"
    check "nohup-страховка закрывает обе блокировки (fd 8 и protect.lock на fd 9)" 1 \
          "$(grep -c '2>&1 8>&- 9>&- &$' "$PROTECT")"
fi

# ─── 8. Хелпер na-scanner-update: оборванный whois (ревью Codex N2, 29.09) ─────
# _whois_v4 отдавал код awk: whois, оборванный timeout после первых строк, возвращал
# огрызок как полный список, и тот перезаписывал исправный кэш ASN.
echo "== 8. na-scanner-update: оборванный whois — отказ, а не огрызок =="
awk '/^_whois_v4\(\) \{/{f=1} f{print} f&&/^\}$/{exit}' "$PROTECT" > "$T/whois.sh"
if ! grep -q '^_whois_v4()' "$T/whois.sh"; then
    checkf "нет _whois_v4 в $PROTECT"
else
    W="$T/wh"; mkdir -p "$W/bin"
    printf '#!/bin/sh\nprintf "route: 198.51.100.0/24\\nroute: 203.0.113.0/24\\n"\n' > "$W/bin/whois"
    # timeout: команда отработала, код — из WH_RC (124 — не уложился и убит)
    printf '#!/bin/sh\nwhile [ "${1#-}" != "$1" ]; do shift; done\nshift\n"$@"\nexit "${WH_RC:-0}"\n' > "$W/bin/timeout"
    chmod +x "$W/bin/whois" "$W/bin/timeout"
    wh() { env PATH="$W/bin:$PATH" WH_RC="$1" WHOIS_TIMEOUT=5 "$WBASH" -c ". '$T/whois.sh'; _whois_v4 AS64500; echo rc=\$?" 2>&1 | paste -sd' ' -; }
    check "whois уложился — оба префикса" "198.51.100.0/24 203.0.113.0/24 rc=0" "$(wh 0)"
    check "whois оборван timeout (124) — ничего и код ≠ 0" "rc=1" "$(wh 124)"
fi

# ─── 14. Хелпер na-scanner-update: фид резко вырос (21.12.2026) ────────────────
# Лишняя сеть в scanner_v4 закрывает новые соединения её клиентов на всех портах, а
# прежние предохранители берегли только свои адреса.
echo "== 14. na-scanner-update: резкий рост фида — прошлый ответ =="
awk '/^_(feed_volume|get_feed)\(\) \{/{f=1} f{print} f&&/^\}$/{f=0}' "$PROTECT" > "$T/feed.sh"
if ! grep -q '^_get_feed()' "$T/feed.sh" || ! grep -q '^_feed_volume()' "$T/feed.sh"; then
    checkf "нет _get_feed или _feed_volume в $PROTECT"
else
    F="$T/feed"; mkdir -p "$F/bin"
    # curl: -o ФАЙЛ … URL; ответ — $F/resp, нет его — код 22
    printf '#!/bin/sh\nwhile [ $# -gt 0 ]; do [ "$1" = -o ] && o="$2"; shift; done\n[ -f "$FEED_RESP" ] || exit 22\ncat "$FEED_RESP" > "$o"\n' > "$F/bin/curl"
    printf '#!/bin/sh\necho "$*" >> "$FEED_LOG"\n' > "$F/bin/logger"
    chmod +x "$F/bin/curl" "$F/bin/logger"
    fnets() { awk -v n="$1" -v l="$2" 'BEGIN { print "# фид"; for (i = 1; i <= n; i++) print "198.18." i ".0" l }'; }
    # прогон: код, число записей взятого ответа, число записей кэша
    fget() { : > "$F/log"; rm -f "$F/out"
        env PATH="$F/bin:$PATH" FEED_RESP="$F/resp" FEED_LOG="$F/log" TAG=na-scanner "$WBASH" -uc \
            ". '$T/feed.sh'; _get_feed https://feed.example.test/x '$F/cache' '$F/out'; echo rc=\$?" 2>&1 | paste -sd' ' -
        echo "$(grep -c '^198' "$F/out" 2>/dev/null) $(grep -c '^198' "$F/cache" 2>/dev/null)"; }
    fcase() { rm -f "$F/cache"; printf '%s\n' "$1" > "$F/cache"; printf '%s\n' "$2" > "$F/resp"; fget | paste -sd' ' -; }
    rm -f "$F/cache"; fnets 200 /24 > "$F/resp"
    check "первый ответ без кэша принят" "rc=0 200 200" "$(fget | paste -sd' ' -)"
    check "40 → 61: взят прошлый ответ, кэш прежний" "rc=0 40 40" "$(fcase "$(fnets 40 '')" "$(fnets 61 '')")"
    check "в журнале — числа и файл кэша" 1 \
          "$(grep -cF "вырос с 40 до 61 записей, с 40 до 61 адресов — взят прошлый ответ (проверить и принять — удалить $F/cache)" "$F/log")"
    check "второй прогон рост не принимает" "rc=0 40 40" "$(fget | paste -sd' ' -)"
    rm -f "$F/cache"
    check "кэш удалён — рост принят" "rc=0 61 61" "$(fget | paste -sd' ' -)"
    fcase "$(fnets 40 '')" "$(fnets 40 /24)" >/dev/null
    check "те же 40 записей, но /24 вместо /32 — отказ по адресам" 0 "$(grep -c '/24' "$F/out")"
    check "40 → 60 принято: ровно полтора" "rc=0 60 60" "$(fcase "$(fnets 40 '')" "$(fnets 60 '')")"
    check "5 → 24 принято: прибавка меньше 20" "rc=0 24 24" "$(fcase "$(fnets 5 '')" "$(fnets 24 '')")"
    check "60 → 5: сокращение порог не судит" "rc=0 5 5" "$(fcase "$(fnets 60 '')" "$(fnets 5 '')")"
    check "в кэше нет записей — ответ принят" "rc=0 200 200" "$(fcase '<html>' "$(fnets 200 /24)")"
    fcase "$(fnets 40 '')" x >/dev/null; printf '%s\n' "$(fnets 40 '')" > "$F/cache"; rm -f "$F/resp"
    check "фид недоступен — прошлый ответ, как раньше" "rc=0 40 40" "$(fget | paste -sd' ' -)"
    rm -f "$F/cache"
    check "нет ни ответа, ни кэша — код 1" "rc=1" "$(fget | head -1)"
    # 22.12.2026: HTTP 200 со страницей вместо списка заменял кэш, и порог роста в
    # следующий раз сравнивал с нулём
    check "ответ без записей при кэше — прошлый ответ, кэш прежний" "rc=0 40 40" "$(fcase "$(fnets 40 '')" '<html>')"
    check "…в журнале — что ответ пустой" 1 "$(grep -c 'ответил без записей — взят прошлый ответ' "$F/log")"
    fnets 61 '' > "$F/resp"
    check "…и следующий рост судится по прежнему кэшу" "rc=0 40 40" "$(fget | paste -sd' ' -)"
    rm -f "$F/cache"; printf '<html>\n' > "$F/resp"
    check "ответ без записей и кэша нет — код 1, кэш не создан" "rc=1 0" \
          "$(fget | head -1) $(find "$F" -name cache | wc -l | tr -d ' ')"
fi

# ─── 7. PORTSCAN_SKIP_PORTS: анти-скан не считает клиентские порты ───────────
# Порог 15 новых SYN в минуту ловил активных XHTTP-клиентов на 443/8444 и банил их на
# час вместе с UDP; флот чинил гвард после каждого ре-рана скриптом node-baseline (vpn),
# и минуты между ре-раном и правкой клиенты были под баном (28.09.2026). Генерация —
# DRY_RUN копии из раздела 5; `ip` — стаб (маршрута по умолчанию на стенде нет).
echo "== 7. PORTSCAN_SKIP_PORTS: исключение клиентских портов в правилах гварда =="
gen() {   # gen [ПЕРЕМЕННАЯ=значение…] → путь сгенерированного na_filter или «нет файла» и вывод
    local out f
    out=$(env PATH="$A/bin:$PATH" REMNAWAVE_NONINTERACTIVE=1 DRY_RUN=1 FW_MODE=strict ENABLE_CROWDSEC=0 "$@" \
          "$WBASH" "$A/scripts/protect.sh" 2>&1) || true
    f=$(printf '%s\n' "$out" | sed -n 's/.*Посмотреть: cat //p' | tail -1)
    if [[ -n "$f" && -f "$f" ]]; then echo "$f"; else echo "нет файла"; printf '%s\n' "$out" | tail -3; fi
}
SKIP='tcp dport != { 443, 8444, 2222 }'
f=$(gen PORTSCAN_SKIP_PORTS=443,8444,2222 | head -1)
if [[ ! -f "$f" ]]; then
    checkf "DRY_RUN с PORTSCAN_SKIP_PORTS не дал файла: $(gen PORTSCAN_SKIP_PORTS=443,8444,2222 | tail -2)"
else
    check "ban-once: исключение во всех четырёх правилах гварда (psc4, psc6, ps4, ps6)" 4 \
          "$(grep -E 'update @(ps4|psc4|ps6|psc6) ' "$f" | grep -cF "ct state new $SKIP ")"
    check "лог-правило анти-скана считает все порты — исключения в нём нет" 0 \
          "$(grep -F '[na portscan]' "$f" | grep -c 'dport !=')"
    rm -f "$f"
fi
f=$(gen | head -1)
if [[ -f "$f" ]]; then
    check "без ручки — как в апстриме: четыре правила гварда без исключения" "4 0" \
          "$(grep -cE 'update @(ps4|psc4|ps6|psc6) ' "$f") $(grep -c 'dport != { 443' "$f")"
    rm -f "$f"
else
    checkf "DRY_RUN без ручки не дал файла"
fi
f=$(gen PORTSCAN_SKIP_PORTS=443,8444,2222 ENABLE_BANONCE=0 | head -1)
if [[ -f "$f" ]]; then
    check "без ban-once: исключение в обоих правилах бана (ps4, ps6)" 2 \
          "$(grep -E 'update @(ps4|ps6) ' "$f" | grep -cF "ct state new $SKIP ")"
    rm -f "$f"
else
    checkf "DRY_RUN без ban-once не дал файла"
fi
out=$(gen 'PORTSCAN_SKIP_PORTS=443;rm -rf /')
check "мусор в PORTSCAN_SKIP_PORTS — отказ до генерации" "нет файла 1" \
      "$(printf '%s\n' "$out" | head -1) $(printf '%s\n' "$out" | grep -c 'ждал порты через запятую')"
check "ручка сохраняется в protect.conf (save_conf)" 1 "$(grep -c ' PORTSCAN_SKIP_PORTS ' "$PROTECT")"

# ─── 9. /24-метры syn4net_22 и obs4net из шаблона ───────────────────────────
# Флот ставил их скриптом subnet-meter-rollout (vpn) после каждого ре-рана protect, и
# до этой правки их не было (29.09.2026). Имена метров прежние: по ним сверяют
# fleet-consistency, node-facts и na-perekatka-verify (vpn), а subnet-meter-rollout
# находит правило и не ставит второе. Генерация — та же gen из раздела 7.
echo "== 9. SSH_NET_RATE и OBS_NET_PORTS: /24-метры в шаблоне =="
line() { grep -n -e "$1" "$2" | head -1 | cut -d: -f1; }
f=$(gen SSH_NET_RATE=20 SSH_NET_BURST=40 OBS_NET_PORTS=443,8444 TCP_PORTS=443,8444 | head -1)
if [[ ! -f "$f" ]]; then
    checkf "DRY_RUN с /24-метрами не дал файла: $(gen SSH_NET_RATE=20 OBS_NET_PORTS=443 | tail -2)"
else
    check "syn4net_22: /24, 20 в минуту, burst 40, drop" 1 \
          "$(grep -cF 'tcp dport { 22 } ct state new update @syn4net_22 { ip saddr and 255.255.255.0 limit rate over 20/minute burst 40 packets } counter name c_sshflood drop' "$f")"
    s=$(line 'update @syn4net_22 ' "$f"); h=$(line 'update @ssh4 ' "$f")
    check "syn4net_22 стоит перед пер-IP ssh4" 1 "$(( ${s:-0} > 0 && ${s:-0} < ${h:-0} ))"
    check "obs4net: клиентские порты, 300 в минуту, burst 600, лог [na subnet-client]" 1 \
          "$(grep -cF 'tcp dport { 443, 8444 } ct state new update @obs4net { ip saddr and 255.255.255.0 limit rate over 300/minute burst 600 packets } limit rate 5/second log prefix "[na subnet-client] " level info' "$f")"
    o=$(line 'update @obs4net ' "$f"); c=$(line '# сервисные TCP-порты' "$f"); k=$(line 'meter cc4_' "$f")
    check "obs4net под комментарием сервисных портов и до первого cc4_ (якоря subnet-meter-rollout)" 1 \
          "$(( ${c:-0} > 0 && ${c:-0} < ${o:-0} && ${o:-0} < ${k:-0} ))"
    # v4.2-rw1: /24-наборы — с timeout, как остальные лимитеры v4.1.3 (голый meter копил
    # подсети до ребута; на полном наборе «rate over» молча перестаёт срабатывать)
    check "syn4net_22 и obs4net — объявленные наборы с timeout" 2 \
          "$(grep -cE 'set (syn4net_22|obs4net) \{ type ipv4_addr; size [0-9]+; flags dynamic,timeout; timeout [0-9]+s; \}' "$f")"
    check "голых meter с limit не осталось" 0 "$(grep -c 'meter [a-z0-9_]* .*limit rate' "$f")"
    check "у obs4net нет вердикта — только лог" 0 "$(grep 'update @obs4net ' "$f" | grep -cE ' (drop|accept)$')"
    rm -f "$f"
fi
f=$(gen | head -1)
if [[ -f "$f" ]]; then
    check "без ручек — как в апстриме: ни syn4net_22, ни obs4net" "0 0" \
          "$(grep -c 'syn4net_22' "$f") $(grep -c 'obs4net' "$f")"
    rm -f "$f"
else
    checkf "DRY_RUN без ручек не дал файла"
fi
out=$(env PATH="$A/bin:$PATH" REMNAWAVE_NONINTERACTIVE=1 DRY_RUN=1 FW_MODE=strict ENABLE_CROWDSEC=0 \
      OBS_NET_PORTS=443,8444 TCP_PORTS=443,2087 "$WBASH" "$A/scripts/protect.sh" 2>&1) || true
check "порт наблюдения вне TCP_PORTS — предупреждение с номером" 1 \
      "$(printf '%s\n' "$out" | grep -c 'OBS_NET_PORTS: порта 8444 нет в TCP_PORTS')"
rm -f "$(printf '%s\n' "$out" | sed -n 's/.*Посмотреть: cat //p' | tail -1)"
out=$(gen 'OBS_NET_PORTS=443;rm -rf /')
check "мусор в OBS_NET_PORTS — отказ до генерации" "нет файла 1" \
      "$(printf '%s\n' "$out" | head -1) $(printf '%s\n' "$out" | grep -c 'OBS_NET_PORTS:')"
out=$(gen SSH_NET_RATE=abc)
check "SSH_NET_RATE не число — отказ" "нет файла 1" \
      "$(printf '%s\n' "$out" | head -1) $(printf '%s\n' "$out" | grep -c "SSH_NET_RATE='abc'")"
out=$(gen SSH_NET_RATE=20 SSH_NET_BURST=0)
check "включённый метр с burst 0 — отказ" "нет файла 1" \
      "$(printf '%s\n' "$out" | head -1) $(printf '%s\n' "$out" | grep -c 'SSH_NET_BURST=0 при SSH_NET_RATE=20')"
out=$(gen OBS_NET_PORTS=443 OBS_NET_RATE=0)
check "наблюдение с порогом 0 — отказ" "нет файла 1" \
      "$(printf '%s\n' "$out" | head -1) $(printf '%s\n' "$out" | grep -c 'OBS_NET_RATE=0 ')"
check "пять ручек сохраняются в protect.conf (save_conf)" 1 \
      "$(grep -c ' SSH_NET_RATE SSH_NET_BURST OBS_NET_PORTS OBS_NET_RATE OBS_NET_BURST ' "$PROTECT")"
check "пустой OBS_NET_PORTS из ENV переживает чтение conf (NA_CONF_EMPTY_OK)" 1 \
      "$(grep -cE '^NA_CONF_EMPTY_OK=".* OBS_NET_PORTS( |")' "$REPO_ROOT/scripts/lib/common.sh")"
# Полный apply с ручками, затем ре-ран без ENV: метры берутся из protect.conf. Раздел
# последний — дальше этот conf никому не мешает.
set +e
PATH="$A/bin:$PATH" SSH_NET_RATE=20 SSH_NET_BURST=40 OBS_NET_PORTS=443 TCP_PORTS=443 ENABLE_CROWDSEC=0 \
    NA_FWA_LOCK="$A/state/fleet-fw-apply.lock" REMNAWAVE_NONINTERACTIVE=1 DRY_RUN=0 \
    "$WBASH" "$A/scripts/protect.sh" >"$A/apply9.log" 2>&1
rc=$?
set -e
check "apply с /24-метрами отработал (exit 0)" 0 "$rc"
check "protect.conf: SSH_NET_RATE и OBS_NET_PORTS записаны" 2 \
      "$(grep -cE '^: "\$\{(SSH_NET_RATE:=20|OBS_NET_PORTS=443)\}"$' "$A/conf/protect.conf")"
f=$(gen | head -1)
if [[ -f "$f" ]]; then
    check "ре-ран без ENV: оба метра на месте (из protect.conf)" "1 1" \
          "$(grep -c 'update @syn4net_22 ' "$f") $(grep -c 'update @obs4net ' "$f")"
    rm -f "$f"
else
    checkf "ре-ран без ENV не дал файла"
fi
f=$(gen OBS_NET_PORTS= | head -1)
if [[ -f "$f" ]]; then
    check "пустой OBS_NET_PORTS в ENV снимает наблюдение поверх conf" "1 0" \
          "$(grep -c 'update @syn4net_22 ' "$f") $(grep -c 'update @obs4net ' "$f")"
    rm -f "$f"
else
    checkf "ре-ран с пустым OBS_NET_PORTS не дал файла"
fi

# ─── 10. ICMP из tspu_*: пинг под общим лимитом, прочее — drop ──────────────
# Решение владельца vpn 07.10.2026: узел, отвечающий на пинг всем, кроме госсетей,
# выделяется так же, как тишина на 443. Правило — в генераторе, иначе ре-ран protect
# снимет живую вставку. Генерация — gen из раздела 7, порядок — номера строк файла.
echo "== 10. tspu_*: ICMP echo-request — под общий лимит @icmp4/@icmp6 =="
f=$(gen ENABLE_SCANNERS=1 | head -1)
if [[ ! -f "$f" ]]; then
    checkf "DRY_RUN с ENABLE_SCANNERS=1 не дал файла: $(gen ENABLE_SCANNERS=1 | tail -2)"
else
    has() { grep -cF -- "$1" "$f"; }
    check "v4: не-TCP и не-ICMP из tspu_v4 — drop" 1 "$(has 'ip  saddr @tspu_v4 meta l4proto != { tcp, icmp } drop')"
    check "v4: ICMP из tspu_v4, кроме echo-request, — drop" 1 "$(has 'ip  saddr @tspu_v4 icmp type != echo-request drop')"
    check "v4: TCP из tspu_v4 вне 80/443 — drop" 1 "$(has 'ip  saddr @tspu_v4 tcp dport != { 80, 443 } drop')"
    check "v6: не-TCP и не-ICMPv6 из tspu_v6 — drop" 1 "$(has 'ip6 saddr @tspu_v6 meta l4proto != { tcp, ipv6-icmp } drop')"
    check "v6: ICMPv6 из tspu_v6, кроме echo-request (и NDP), — drop" 1 "$(has 'ip6 saddr @tspu_v6 icmpv6 type != echo-request drop')"
    check "v6: TCP из tspu_v6 вне 80/443 — drop" 1 "$(has 'ip6 saddr @tspu_v6 tcp dport != { 80, 443 } drop')"
    check "прежней формы «всё не-TCP — drop» нет" 0 "$(grep -cE 'saddr @tspu_v[46] meta l4proto != tcp drop' "$f")"
    check "правил drop с @tspu_v4 и @tspu_v6 — по три (vpn node-facts считает tspu_rules)" "3 3" \
          "$(grep -c '@tspu_v4.* drop$' "$f") $(grep -c '@tspu_v6.* drop$' "$f")"
    # echo-request из tspu доходит до общего лимитера: между правилами tspu и лимитером
    # нет ни accept для ICMP, ни другого вердикта по ICMP; лимитер стоит перед accept
    # правила своего семейства: v4 — icmp без icmpv6/ipv6-icmp, v6 — только они
    for fam in 4 6; do
        if [[ $fam == 4 ]]; then
            t=$(line 'saddr @tspu_v4 icmp type != echo-request drop' "$f")
            m=$(line 'echo-request update @icmp4 ' "$f"); a=$(line 'icmp type echo-request accept' "$f")
            pat='(^|[^-])icmp($|[^v])'
        else
            t=$(line 'saddr @tspu_v6 icmpv6 type != echo-request drop' "$f")
            m=$(line 'echo-request update @icmp6 ' "$f"); a=$(line 'icmpv6 type echo-request accept' "$f")
            pat='icmpv6|ipv6-icmp'
        fi
        check "v$fam: tspu → лимитер @icmp$fam → accept — в этом порядке" 1 \
              "$(( ${t:-0} > 0 && ${t:-0} < ${m:-0} && ${m:-0} < ${a:-0} ))"
        check "v$fam: между tspu и лимитером ICMP никто не принимает и не режет" 0 \
              "$(sed -n "$(( ${t:-1} + 1 )),$(( ${m:-1} - 1 ))p" "$f" | grep -v '@tspu_v' | grep -cE "$pat")"
    done
    rm -f "$f"
fi
f=$(gen | head -1)
if [[ -f "$f" ]]; then
    check "без ENABLE_SCANNERS — ни наборов, ни правил tspu" 0 "$(grep -c 'tspu_v' "$f")"
    rm -f "$f"
else
    checkf "DRY_RUN без ENABLE_SCANNERS не дал файла"
fi

# ─── 11. счётчики фидов c_scanner и c_tspu ──────────────────────────────────
# vpn 18.10.2026 (аудит портов и РКН, п. 7): сколько режут наборы-фиды, было не видно.
# Счётчики — отдельные правила без вердикта прямо перед `ip saddr @scanner_v4 drop`:
# drop-правила остаются как были, якорь `ip6 saddr @scanner_v6 drop` — один, блок ТСПУ —
# сразу за ним (по этому vpn tspu-split-rollout.sh сверяет разделение фидов).
echo "== 11. счётчики фидов c_scanner / c_tspu =="
f=$(gen ENABLE_SCANNERS=1 | head -1)
if [[ ! -f "$f" ]]; then
    checkf "DRY_RUN с ENABLE_SCANNERS=1 не дал файла: $(gen ENABLE_SCANNERS=1 | tail -2)"
else
    has() { grep -cF -- "$1" "$f"; }
    check "объявлены counter c_scanner и c_tspu" "1 1" \
          "$(has 'counter c_scanner { packets 0 bytes 0 }') $(has 'counter c_tspu { packets 0 bytes 0 }')"
    check "четыре правила-счётчика без вердикта" "1 1 1 1" \
          "$(has 'ip  saddr @scanner_v4 counter name c_scanner') $(has 'ip6 saddr @scanner_v6 counter name c_scanner') $(has 'ip  saddr @tspu_v4 ip  saddr != @scanner_v4 counter name c_tspu') $(has 'ip6 saddr @tspu_v6 ip6 saddr != @scanner_v6 counter name c_tspu')"
    check "у правил-счётчиков вердикта нет" 0 "$(grep -E 'counter name c_(scanner|tspu)' "$f" | grep -cE ' (drop|accept|jump|goto|return)')"
    c1=$(line 'ip  saddr @scanner_v4 counter name c_scanner' "$f")
    c4=$(line 'ip6 saddr @tspu_v6 ip6 saddr != @scanner_v6 counter name c_tspu' "$f")
    d4=$(line '^ *ip  saddr @scanner_v4 drop$' "$f")
    a6=$(line '^ *ip6 saddr @scanner_v6 drop$' "$f")
    t1=$(line 'ip  saddr @tspu_v4 meta l4proto' "$f")
    check "счётчики подряд, сразу перед scanner_v4 drop; якорь и блок ТСПУ — как были" 1 \
          "$(( ${c1:-0} > 0 && ${c4:-0} == ${c1:-0} + 3 && ${d4:-0} == ${c4:-0} + 1 && ${a6:-0} == ${d4:-0} + 1 && ${t1:-0} == ${a6:-0} + 2 ))"
    check "якорь ip6 saddr @scanner_v6 drop — один" 1 "$(grep -cE '^ *ip6 saddr @scanner_v6 drop$' "$f")"
    rm -f "$f"
fi
f=$(gen | head -1)
if [[ -f "$f" ]]; then
    check "без ENABLE_SCANNERS — правил-счётчиков фидов нет" 0 "$(grep -cE 'counter name c_(scanner|tspu)' "$f")"
    rm -f "$f"
else
    checkf "DRY_RUN без ENABLE_SCANNERS не дал файла"
fi

# ─── 12. два маршрута по умолчанию: SIGPIPE в выборе шлюза ──────────────────
# vpn 18.10.2026: на timeweb маршрутов по умолчанию два (наш с initcwnd 30 и DHCP), и
# `ip route show default | awk '…{print; exit}'` под set -e/pipefail ронял protect
# с кодом 141 в 26 и 12 из 2000 прогонов: awk выходил после первого маршрута, ip писал
# второй в закрытый пайп. Стаб пишет маршруты двумя write с паузой между ними — старая
# версия падает на каждом прогоне. Вывод gen — в переменную, а не `| head`: падение
# здесь печатает хвост лога вторым write.
echo "== 12. два маршрута по умолчанию: шлюз без SIGPIPE (rc=141) =="
mkdir -p "$T/ip2"
cat > "$T/ip2/ip" <<'IP'
#!/bin/sh
if [ "$*" = "-4 route show default" ]; then
    printf 'default via 192.0.2.1 dev eth0 proto static initcwnd 30\n'
    /bin/sleep 0.3
    printf 'default via 192.0.2.254 dev eth0 proto dhcp src 192.0.2.10 metric 100\n'
fi
exit 0
IP
chmod +x "$T/ip2/ip"
out=$(gen PATH="$T/ip2:$A/bin:$PATH")
f=${out%%$'\n'*}
if [[ ! -f "$f" ]]; then
    checkf "DRY_RUN с двумя маршрутами по умолчанию не дал файла: $(printf '%s\n' "$out" | tail -2 | tr '\n' ' ')"
else
    check "priv-out исключает первый шлюз (лог и drop)" 2 "$(grep -cF 'ip daddr != 192.0.2.1 ip daddr {' "$f")"
    check "второй шлюз в правила не попал" 0 "$(grep -cF '192.0.2.254' "$f")"
    rm -f "$f"
fi

# ─── 13. na-fw-panic: слово none в списке портов ─────────────────────────────
# vpn 16.12.2026: UDP_PORTS=none (портов UDP нет) na-fw-panic принимал за порт и писал
# `udp dport none`; nft отвергал всю таблицу, аварийный режим не включался. Хелпер здесь
# исполняется целиком; стаб nft, как настоящий, отвергает нечисловой dport, а принятый
# файл сохраняет.
echo "== 13. na-fw-panic: none в TCP_PORTS/UDP_PORTS — не порт =="
P="$T/panic"; mkdir -p "$P/bin" "$P/etc" "$P/state" "$P/tmp"
sed -n "/cat > \/usr\/local\/sbin\/na-fw-panic <<'PANIC'/,/^PANIC\$/p" "$PROTECT" | sed '1d;$d' \
    | sed -e "s#/etc/node-accelerator#$P/etc#g" -e "s#/var/lib/node-accelerator#$P/state#g" \
          -e "s#/tmp/na-panic#$P/tmp/na-panic#g" > "$P/na-fw-panic"
if [[ ! -s "$P/na-fw-panic" ]]; then
    checkf "в $PROTECT нет генератора na-fw-panic"
else
    cat > "$P/bin/nft" <<'NFTP'
#!/usr/bin/env bash
case "${1:-}" in
    list) exit 1 ;;
    -c) if grep -E 'dport' "$3" | grep -qvE 'dport [0-9]+ '; then echo "Error: Could not resolve service" >&2; exit 1; fi ;;
    -f) cp "$2" "$NA_T_PANIC_OUT" ;;
esac
exit 0
NFTP
    chmod +x "$P/bin/nft"
    # panic TCP UDP BULK → код возврата; применённый файл — $P/out.nft
    panic() {
        rm -f "$P/out.nft" "$P/tmp"/*
        printf ': "${TCP_PORTS:=%s}"\n: "${UDP_PORTS:=%s}"\n: "${UDP_BULK_PORTS:=%s}"\n: "${SSH_PORT:=22}"\n: "${NODE_PORT:=2222}"\n' \
            "$1" "$2" "$3" > "$P/etc/protect.conf"
        local rc=0
        env -u TCP_PORTS -u UDP_PORTS -u UDP_BULK_PORTS -u SSH_PORT -u NODE_PORT \
            PATH="$P/bin:$PATH" NA_T_PANIC_OUT="$P/out.nft" "$WBASH" "$P/na-fw-panic" on > "$P/log" 2>&1 || rc=$?
        echo "$rc"
    }
    # число правил TCP, UDP и правил с none в применённом файле
    cnt() { if [[ -f "$P/out.nft" ]]; then echo "$(grep -c 'tcp dport' "$P/out.nft") $(grep -c 'udp dport' "$P/out.nft") $(grep -c 'dport none' "$P/out.nft")"; else echo "не применён"; fi; }
    check "обычные порты: включается" 0 "$(panic 443,8443 443,2087 443)"
    check "…по 4 правила на TCP-порт, по 2 на UDP" "8 4 0" "$(cnt)"
    check "UDP_PORTS=none: включается" 0 "$(panic 443,8443 none none)"
    check "…TCP-правила на месте, UDP нет" "8 0 0" "$(cnt)"
    check "TCP_PORTS=none: включается" 0 "$(panic none 443 443)"
    check "…UDP-правила на месте, TCP нет" "0 2 0" "$(cnt)"
    check "UDP_BULK_PORTS=none: лимит UDP обычный (200/4)" "0 2" \
          "$(panic 443 443 none) $(grep -cE 'udp dport 443 .*over 50/second' "$P/out.nft" 2>/dev/null || true)"
    check "оба none: отказ, таблица не применяется" "1 не применён" "$(panic none none none) $(cnt)"
    check "…с причиной" 1 "$(grep -c 'нет портов, которые имеет смысл ужесточать' "$P/log")"
fi

# ─── 6. v4.2: CROWDSEC_SCOPE — блок-листы только на SSH ───────────────────────
echo "== 6. CrowdSec scope: set-only bouncer + правило только на SSH (v4.2) =="
CS="$T/cs"; mkdir -p "$CS/bin" "$CS/conf" "$CS/sys" "$CS/backup"
cat > "$CS/bouncer.yaml" <<'YML'
mode: nftables
deny_action: DROP
blacklists_ipv4: crowdsec-blacklists
blacklists_ipv6: crowdsec6-blacklists
nftables:
  ipv4:
    enabled: true
    set-only: false
    table: crowdsec
    chain: crowdsec-chain
    priority: -10
  ipv6:
    enabled: true
    set-only: false
    table: crowdsec6
    chain: crowdsec6-chain
    priority: -10
YML
# NA_TEST_SCOPE_FAIL=1 — правила проходят nft -c, но не загружаются (ни юнитом, ни напрямую)
printf '#!/bin/sh\necho "$*" >> "%s/nft.log"\ncase "$*" in "-f "*) [ "${NA_TEST_SCOPE_FAIL:-0}" = 1 ] && exit 1;; esac\nexit 0\n' "$CS" > "$CS/bin/nft"
# NA_TEST_BOUNCER_DOWN=1 — bouncer не поднимается (set-only без таблицы): is-active ≠ 0
printf '#!/bin/sh\necho "$*" >> "%s/systemctl.log"\ncase "$*" in "is-enabled --quiet crowdsec-nft-scope.service") exit 1;; "is-active --quiet crowdsec-firewall-bouncer") [ "${NA_TEST_BOUNCER_DOWN:-0}" = 1 ] && exit 3; c="'"$CS"'/polls"; n=$(cat "$c" 2>/dev/null || echo 0); echo $((n+1)) > "$c"; [ "$n" -ge "${NA_TEST_BOUNCER_LATE:-0}" ] || exit 3;; "restart na-crowdsec-scope.service") [ "${NA_TEST_SCOPE_FAIL:-0}" = 1 ] && exit 1;; esac\nexit 0\n' "$CS" > "$CS/bin/systemctl"
printf '#!/bin/sh\nexit 0\n' > "$CS/bin/sleep"
chmod +x "$CS/bin"/*
sed -n '/^# ─── Область действия блок-листов CrowdSec/,/^# ─── Сейфти-таймер/p' "$PROTECT" | sed '$d' \
    | sed -e "s#/etc/systemd/system/#$CS/sys/#g" > "$CS/scope.sh"
if [[ ! -s "$CS/scope.sh" ]]; then
    checkf "в $PROTECT нет crowdsec_scope_apply (CROWDSEC_SCOPE)"
else
    cs_run() {   # cs_run <CROWDSEC_SCOPE>
        PATH="$CS/bin:$PATH" "$WBASH" -c "set -euo pipefail
. '$REPO_ROOT/scripts/lib/common.sh'
CONF_DIR='$CS/conf'; BACKUP='$CS/backup'; CS_BOUNCER_YAML='$CS/bouncer.yaml'
CROWDSEC_SCOPE='$1'; SSH_NFT='22, 2200'; SSH_EFF='22,2200'; WL4='203.0.113.7, 198.51.100.0/29'; WL6=''
. '$CS/scope.sh'
crowdsec_scope_apply
echo \"eff=\$CROWDSEC_SCOPE_EFF\"" 2>&1
    }
    OUT="$(cs_run ssh)"
    check "ssh: bouncer переведён в set-only (обе семьи)" 2 "$(grep -c 'set-only: true' "$CS/bouncer.yaml")"
    check "ssh: правило дропа — только на SSH-портах" 1 \
          "$(grep -c 'tcp dport { 22, 2200 } ip saddr @crowdsec-blacklists counter drop' "$CS/conf/na-crowdsec-scope.nft")"
    check "ssh: whitelist — именованный интервальный набор (auto-merge)" 1 \
          "$(grep -c 'set na_wl4 { type ipv4_addr; flags interval; auto-merge; elements = { 203.0.113.7, 198.51.100.0/29 } } # na-wl4' "$CS/conf/na-crowdsec-scope.nft")"
    check "ssh: whitelist исключён раньше дропа (CAPI-адрес админа не режет SSH)" 1 "$(grep -c 'ip saddr @na_wl4 return' "$CS/conf/na-crowdsec-scope.nft")"
    check "ssh: пустой v6-whitelist — пустой набор с меткой для na-fw" 1 "$(grep -c 'set na_wl6 { type ipv6_addr; flags interval; auto-merge; } # na-wl6' "$CS/conf/na-crowdsec-scope.nft")"
    check "ssh: таблица/набор из конфига bouncer'а" 2 \
          "$(grep -cE '^table ip crowdsec \{$|set crowdsec-blacklists \{' "$CS/conf/na-crowdsec-scope.nft")"
    check "ssh: юнит грузит правила ДО bouncer'а" 1 "$(grep -c 'Before=crowdsec-firewall-bouncer.service' "$CS/sys/na-crowdsec-scope.service")"
    # включённый дистрибутивный nftables.service начинает с flush ruleset: грузясь вторым, стирал их
    check "ssh: юнит упорядочен после nftables.service" 1 "$(grep -cE '^After=.*nftables\.service' "$CS/sys/na-crowdsec-scope.service")"
    # до v4.4 правила грузил голый nft -f, а юнит оставался enabled/inactive — жив ли он, выяснялось на ребуте
    check "ssh: правила подняты самим юнитом" 1 "$(grep -c '^restart na-crowdsec-scope.service$' "$CS/systemctl.log")"
    # порядок: stop bouncer → свои таблицы → start (рестарт ПОСЛЕ таблиц убивал их на выходе
    # старого процесса, и bouncer в set-only не стартовал — CrowdSec не блокировал ничего)
    check "ssh: bouncer остановлен ДО загрузки таблиц и запущен после" "stop start" \
          "$(grep -oE '^(stop|start|restart) crowdsec-firewall-bouncer' "$CS/systemctl.log" | cut -d' ' -f1 | paste -sd' ' -)"
    : > "$CS/systemctl.log"; : > "$CS/nft.log"
    OUT="$(cs_run all)"
    check "all: set-only снят" 0 "$(grep -c 'set-only: true' "$CS/bouncer.yaml")"
    check "all: наш юнит и правила убраны" 0 "$(ls "$CS/sys/na-crowdsec-scope.service" "$CS/conf/na-crowdsec-scope.nft" 2>/dev/null | wc -l | tr -d ' ')"
    check "all: наши таблицы удалены (цепочка na-scope-input не висит)" 2 \
          "$(grep -cE '^delete table ip6? crowdsec6?$' "$CS/nft.log")"
    check "all: stop → start (не restart)" "stop start" \
          "$(grep -oE '^(stop|start|restart) crowdsec-firewall-bouncer' "$CS/systemctl.log" | cut -d' ' -f1 | paste -sd' ' -)"
    : > "$CS/systemctl.log"
    OUT="$(cs_run all)"
    check "all на обычном bouncer'е — без лишнего stop/start (окна без блок-листов)" 0 \
          "$(grep -cE '^(stop|start|restart) crowdsec-firewall-bouncer' "$CS/systemctl.log")"
    # bouncer не поднялся в set-only (нет таблицы, старый процесс снёс и т.п.) — назад на all
    : > "$CS/systemctl.log"
    # LAPI перечитывает настройки: первый запуск баунсера отвергнут, systemd повторит через 10 с — ждём дольше и поднимаем сами
    rm -f "$CS/polls"; : > "$CS/systemctl.log"; OUT="$(NA_TEST_BOUNCER_LATE=13 cs_run ssh)"
    check "баунсер поднялся не сразу — область всё равно SSH" "1|0" "$(grep -c 'eff=ssh' <<<"$OUT")|$(grep -c 'возвращаю CROWDSEC_SCOPE=all' <<<"$OUT")"
    check "…и поднимали его сами, не дожидаясь systemd" да "$([[ "$(grep -c '^start crowdsec-firewall-bouncer$' "$CS/systemctl.log")" -ge 3 ]] && echo да || echo нет)"
    # область уже стояла: баунсер не поднялся вовсе — клиентские порты блок-листам не открываем
    OUT="$(NA_TEST_BOUNCER_DOWN=1 cs_run ssh)"
    check "баунсер не поднялся на ре-ране — область остаётся на SSH и об этом сказано" "1|1|0" \
          "$(grep -c 'eff=ssh' <<<"$OUT")|$(grep -c 'область остаётся на SSH' <<<"$OUT")|$(grep -c 'возвращаю CROWDSEC_SCOPE=all' <<<"$OUT")"
    rm -f "$CS/sys/na-crowdsec-scope.service"   # первое переключение: прежней области нет — как раньше, назад на all
    OUT="$(NA_TEST_BOUNCER_DOWN=1 cs_run ssh)"
    check "ssh, bouncer не поднялся → предупреждение и откат на all" 1 \
          "$(printf '%s\n' "$OUT" | grep -c 'возвращаю CROWDSEC_SCOPE=all')"
    check "…set-only снят, наш юнит убран" "0 0" \
          "$(grep -c 'set-only: true' "$CS/bouncer.yaml") $(ls "$CS/sys/na-crowdsec-scope.service" 2>/dev/null | wc -l | tr -d ' ')"
    # правила не загрузились: на месте могла остаться таблица прошлого прогона со старым портом SSH —
    # bouncer с ней «жив», и раньше маркер обещал новый порт
    OUT="$(NA_TEST_SCOPE_FAIL=1 cs_run ssh)"
    check "ssh, правила не загрузились → откат на all, а не «только на SSH»" "1|0" \
          "$(printf '%s\n' "$OUT" | grep -c 'возвращаю CROWDSEC_SCOPE=all')|$(printf '%s\n' "$OUT" | grep -c 'блок-листы — только на SSH')"

    # allowlist: whitelist парсера действует лишь на журнал этой ноды, а решения CAPI приходят
    # готовыми — адрес админа из чужого списка bouncer резал, хотя тот стоял в WHITELIST
    cat > "$CS/bin/cscli" <<CSCLI
#!/bin/sh
echo "\$*" >> "$CS/cscli.log"
[ "\${NA_TEST_CS_OLD:-0}" = 1 ] && { echo 'unknown command "allowlists" for "cscli"' >&2; exit 1; }
case "\$*" in
    "allowlists create"*) exit 1 ;;   # уже есть
    "allowlists inspect"*) printf 'expiration,comment,value\n,,198.51.100.0/29\n,,192.0.2.200\n' ;;
    "collections list"*) printf 'name,status,version,description\n'; for c in \${NA_TEST_COLL:-}; do echo "\$c,enabled,0.4,x"; done ;;
    "collections install"*) exit "\${NA_TEST_COLL_RC:-0}" ;;
esac
exit 0
CSCLI
    chmod +x "$CS/bin/cscli"
    al_run() {
        : > "$CS/cscli.log"
        PATH="$CS/bin:$PATH" "$WBASH" -c "set -euo pipefail
. '$REPO_ROOT/scripts/lib/common.sh'
CONF_DIR='$CS/conf'; BACKUP='$CS/backup'; CROWDSEC_SCOPE=ssh; WL4='203.0.113.7, 198.51.100.0/29'; WL6='2001:db8::9'
. '$CS/scope.sh'
cs_allowlist_sync" 2>&1
    }
    rc=0; OUT="$(al_run)" || rc=$?
    check "allowlist: недостающие добавлены, лишний убран, имеющийся не тронут" \
          "0|add node-accelerator 2001:db8::9;add node-accelerator 203.0.113.7;remove node-accelerator 192.0.2.200" \
          "$rc|$(grep -oE '(add|remove) node-accelerator .*' "$CS/cscli.log" | sort | paste -sd';' -)"
    rc=0; OUT="$(NA_TEST_CS_OLD=1 al_run)" || rc=$?
    check "allowlist: старый CrowdSec без этой команды — тихо пропускаем" "0|0" "$rc|$(grep -c 'allowlists add' "$CS/cscli.log")"

    # коллекции: установка обновляет индекс Hub из сети — на ре-ране это две минуты ожидания, если Hub не отвечает
    co_run() {
        : > "$CS/cscli.log"
        PATH="$CS/bin:$PATH" "$WBASH" -c "set -euo pipefail
. '$REPO_ROOT/scripts/lib/common.sh'
CONF_DIR='$CS/conf'; BACKUP='$CS/backup'; CROWDSEC_SCOPE=ssh; WL4=''; WL6=''
. '$CS/scope.sh'
cs_collections" 2>&1
    }
    rc=0; OUT="$(NA_TEST_COLL='crowdsecurity/linux crowdsecurity/sshd' co_run)" || rc=$?
    check "коллекции стоят — в сеть не ходим" "0|0" "$rc|$(grep -c 'collections install' "$CS/cscli.log")"
    rc=0; OUT="$(NA_TEST_COLL='crowdsecurity/linux crowdsecurity/sshd-extra' co_run)" || rc=$?
    check "коллекции: ставим только недостающую" "0|collections install crowdsecurity/sshd" "$rc|$(grep 'collections install' "$CS/cscli.log")"
    rc=0; OUT="$(NA_TEST_COLL_RC=1 co_run)" || rc=$?
    check "коллекции не поставились — прогон идёт дальше, но об этом сказано" "0|1" "$rc|$(grep -c 'коллекции не поставились (crowdsecurity/sshd crowdsecurity/linux)' <<<"$OUT")"

    sed -i.bak '/set-only/d' "$CS/bouncer.yaml"; rm -f "$CS/bouncer.yaml.bak"
    OUT="$(cs_run ssh)"
    check "старый bouncer без set-only → честный откат на all" 1 "$(printf '%s\n' "$OUT" | grep -c 'без опции set-only')"
fi

# ─── 7. v4.2: na-fw — whitelist во всех слоях одной командой ──────────────────
echo "== 7. na-fw allow/unban/confirm =="
F="$T/nafw"; mkdir -p "$F/bin" "$F/etc" "$F/state" "$F/live" "$F/crowdsec/parsers/s02-enrich"
if ! gen_helper "$REPO_ROOT" write_na_fw "$F/gen"; then
    checkf "в $PROTECT нет генератора na-fw"
else
    sed -e "s#/etc/node-accelerator#$F/etc#g" -e "s#/var/lib/node-accelerator#$F/state#g" \
        -e "s#/etc/crowdsec/parsers/s02-enrich#$F/crowdsec/parsers/s02-enrich#g" \
        -e 's#\[\[ \${EUID:-\$(id -u)} -eq 0 \]\] || die "нужен root"#:#' "$F/gen/na-fw" > "$F/na-fw"
    # nft с памятью: элементы наборов лежат в live/<таблица>.<набор> по строке. add/delete/get/flush
    # меняют и читают их, как настоящий; notable — таблицы na_filter нет; nosync — nft -f отказывает
    cat > "$F/bin/nft" <<NFT
#!/bin/sh
D="$F/live"
echo "\$*" >> "$F/nft.log"
one() {   # one <команда> element <семейство> <таблица> <набор> { <элементы> }
    op="\$1"; f="\$D/\$4.\$5"; shift 5
    for e in \$(echo "\$*" | tr -d '{},' ); do
        case "\$op" in
            add) grep -qxF -- "\$e" "\$f" 2>/dev/null || echo "\$e" >> "\$f" ;;
            get) grep -qxF -- "\$e" "\$f" 2>/dev/null || exit 1 ;;
            delete) grep -qxF -- "\$e" "\$f" 2>/dev/null || exit 1
                    grep -vxF -- "\$e" "\$f" > "\$f.n"; mv "\$f.n" "\$f" ;;
        esac
    done
}
[ "\$1" = -c ] && exit 0
case "\$*" in *na_filter*) [ -e "$F/notable" ] && exit 1 ;; esac
case "\$1" in
    -t) exit 0 ;;
    -f) sed 's/^/stdin: /' > "$F/stdin"; cat "$F/stdin" >> "$F/nft.log"
        [ -e "$F/nosync" ] && exit 1
        while read -r _ l; do set -- \$l
            case "\$1" in flush) : > "\$D/\$4.\$5" ;; add) one "\$@" ;; esac
        done < "$F/stdin" ;;
    add|get|delete) one "\$@" ;;
esac
exit 0
NFT
    # systemctl: активность юнитов — по файлам active/<юнит>
    cat > "$F/bin/systemctl" <<SC
#!/bin/sh
echo "\$*" >> "$F/systemctl.log"
case "\$1" in
    is-active) shift; [ "\$1" = --quiet ] && shift; [ -e "$F/active/\$1" ] || exit 3 ;;
    stop) rm -f "$F/active/\$2" ;;
esac
exit 0
SC
    printf 'name,created,value\nna,x,203.0.113.7\nna,x,2001:db8::77\n' > "$F/cslist"
    printf '#!/bin/sh\necho "$*" >> "%s/cscli.log"\ncase "$*" in "allowlists add "*) [ ! -e "'"$F/csaddfail"'" ] || exit 1;; "allowlists inspect node-accelerator -o raw") cat "'"$F/cslist"'" 2>/dev/null || exit 1;; "allowlists list -o raw") [ -e "'"$F/cslist"'" ] || exit 1;; "decisions delete --ip 192.0.2.66") echo "3 decision(s) deleted";; "decisions delete"*) echo "0 decision(s) deleted";; esac\n[ ! -e "%s/csfail" ]\n' "$F" "$F" > "$F/bin/cscli"
    printf '#!/bin/sh\nexit 0\n' > "$F/bin/sleep"
    chmod +x "$F/bin"/*; mkdir -p "$F/active"
    printf ': "${FW_MODE:=strict}"\n: "${WHITELIST:=203.0.113.7}"\n' > "$F/etc/protect.conf"
    cat > "$F/etc/na_filter.nft" <<'NF'
table inet na_filter {
    set whitelist_v4 { type ipv4_addr; flags interval; auto-merge; elements = { 203.0.113.7 } }
    set whitelist_v6 { type ipv6_addr; flags interval; auto-merge;  }
}
NF
    echo 203.0.113.7 > "$F/live/na_filter.whitelist_v4"
    printf 'nft_sha256=%s\n' "$(sha256sum "$F/etc/na_filter.nft" | awk '{print $1}')" > "$F/state/protect.installed"
    sha0="$(cat "$F/state/protect.installed")"
    fw() { PATH="$F/bin:$PATH" "$WBASH" "$F/na-fw" "$@" 2>&1; }
    live() { paste -sd' ' "$F/live/$1" 2>/dev/null || true; }   # live <таблица.набор>
    # только v4 при пустом v6-whitelist: под pipefail grep по пустой семье ронял na-fw посередине
    # (живой сет и v4-строка изменены, conf/CrowdSec/маркер — нет)
    rc=0; fw allow add 198.51.100.8 >/dev/null || rc=$?
    check "allow add только v4 (v6 пуст) — rc=0" 0 "$rc"
    check "…и conf обновлён (не оборвалось посередине)" 1 "$(grep -c 'WHITELIST:=203.0.113.7,198.51.100.8}' "$F/etc/protect.conf")"
    fw allow del 198.51.100.8 >/dev/null
    check "отказ на /0" 1 "$(fw allow add 0.0.0.0/0 | grep -c 'слишком широко')"
    # правило CROWDSEC_SCOPE=ssh стоит — его whitelist-наборы правятся поэлементно (nft 0.9.x
    # отвергал `flush` + `add` всем списком, когда адрес внутри CIDR того же списка)
    cat > "$F/etc/na-crowdsec-scope.nft" <<'SCN'
table ip crowdsec {
    set crowdsec-blacklists { type ipv4_addr; flags timeout; }
    set na_wl4 { type ipv4_addr; flags interval; auto-merge; elements = { 203.0.113.7 } } # na-wl4
}
table ip6 crowdsec6 {
    set crowdsec6-blacklists { type ipv6_addr; flags timeout; }
    set na_wl6 { type ipv6_addr; flags interval; auto-merge; } # na-wl6
}
SCN
    echo 203.0.113.7 > "$F/live/crowdsec.na_wl4"; echo 198.51.100.9 > "$F/live/na_filter.autoban_v4"
    : > "$F/nft.log"; : > "$F/cscli.log"
    fw allow add 198.51.100.9 2001:db8::5 >/dev/null
    check "scope: строка-набор v4 в файле переписана" 1 \
          "$(grep -c 'set na_wl4 { type ipv4_addr; flags interval; auto-merge; elements = { 198.51.100.9, 203.0.113.7 } } # na-wl4' "$F/etc/na-crowdsec-scope.nft")"
    check "scope: живые наборы — поэлементно, обе семьи" "203.0.113.7 198.51.100.9|2001:db8::5" "$(live crowdsec.na_wl4)|$(live crowdsec6.na_wl6)"
    check "scope: без flush всего набора" 0 "$(grep -c 'flush set' "$F/nft.log")"
    check "allow add: protect.conf дополнен" 1 "$(grep -c 'WHITELIST:=203.0.113.7,198.51.100.9,2001:db8::5}' "$F/etc/protect.conf")"
    check "allow add: v4 в na_filter.nft" 1 "$(grep -c 'elements = { 198.51.100.9, 203.0.113.7 }' "$F/etc/na_filter.nft")"
    check "allow add: v6 в na_filter.nft" 1 "$(grep -c 'set whitelist_v6 { type ipv6_addr; flags interval; auto-merge; elements = { 2001:db8::5 } }' "$F/etc/na_filter.nft")"
    check "allow add: живой сет" "203.0.113.7 198.51.100.9" "$(live na_filter.whitelist_v4)"
    check "allow add: снят из autoban" "" "$(live na_filter.autoban_v4)"
    check "allow add: CrowdSec-yaml пересобран" 1 "$(grep -c '"198.51.100.9"' "$F/crowdsec/parsers/s02-enrich/na-whitelist.yaml")"
    # парсер действует только на журнал этой ноды — решения CAPI снимает лишь allowlist
    check "allow add: адрес в allowlist CrowdSec" 1 "$(grep -c '^allowlists add node-accelerator 198.51.100.9$' "$F/cscli.log")"
    check "allow add: хэш в маркере обновлён" "нет|да" "$([[ "$(cat "$F/state/protect.installed")" == "$sha0" ]] && echo да || echo нет)|$(grep -qx "nft_sha256=$(sha256sum "$F/etc/na_filter.nft" | awk '{print $1}')" "$F/state/protect.installed" && echo да || echo нет)"
    # файл уже правлен руками: метку не освежаем — иначе диагностика перестаёт об этом говорить
    cp "$F/state/protect.installed" "$F/marker.keep"; echo 'nft_sha256=рука' > "$F/state/protect.installed"
    fw allow add 198.51.100.200 >/dev/null; fw allow del 198.51.100.200 >/dev/null
    check "na-fw поверх ручной правки метку не освежает" "nft_sha256=рука" "$(cat "$F/state/protect.installed")"
    cp "$F/marker.keep" "$F/state/protect.installed"
    fw allow del 203.0.113.7 >/dev/null
    check "allow del: убран из conf" 1 "$(grep -c 'WHITELIST:=198.51.100.9,2001:db8::5}' "$F/etc/protect.conf")"
    check "allow del: убран из файла" 0 "$(grep -c '203.0.113.7' "$F/etc/na_filter.nft")"
    check "allow del: убран из живого сета и из набора scope" "198.51.100.9|198.51.100.9" "$(live na_filter.whitelist_v4)|$(live crowdsec.na_wl4)"
    check "allow del: убран из allowlist CrowdSec" 1 "$(grep -c '^allowlists remove node-accelerator 203.0.113.7$' "$F/cscli.log")"
    check "мусор вместо адреса — отказ" 1 "$(fw allow add '1.2.3.4;rm' | grep -c 'не IPv4/IPv6/CIDR')"
    check "опечатка 1.2.3.400 — отказ, а не битый whitelist CrowdSec" 1 "$(fw allow add 1.2.3.400 | grep -c 'не IPv4/IPv6/CIDR')"

    # v4.4: один IPv6 в другой записи — del рапортовал «снят», а адрес оставался в conf и файле
    fw allow del 2001:0db8:0:0:0:0:0:5 >/dev/null
    check "del: тот же IPv6 в другой записи снят из conf и файла" 0 "$(cat "$F/etc/na_filter.nft" "$F/etc/protect.conf" | grep -c '2001:db8::5')"
    fw allow add 2001:db8::6 >/dev/null; fw allow add 2001:0db8::6 >/dev/null
    check "add: тот же IPv6 в другой записи не задваивается" 1 "$(grep -o '2001:[0-9a-f:]*' "$F/etc/na_filter.nft" | wc -l | tr -d ' ')"
    fw allow del 2001:db8::6 >/dev/null
    # del перечитывает набор из файла: поэлементное удаление из склеенного auto-merge набора у
    # разных nft стирает лишнее или выбивает дыру в сети (на настоящем nft — tests/lists-nft.sh)
    fw allow add 198.51.100.10 >/dev/null; : > "$F/nft.log"
    rc=0; fw allow del 198.51.100.10 >/dev/null || rc=$?
    check "del: набор перечитан из файла, а не правлен поэлементно" "0|198.51.100.9|0" \
          "$rc|$(live na_filter.whitelist_v4)|$(grep -c 'delete element inet na_filter whitelist' "$F/nft.log")"
    fw allow add 198.51.100.10 >/dev/null; : > "$F/nosync"
    rc=0; OUT="$(fw allow del 198.51.100.10)" || rc=$?
    check "…не вышло и так — сказано прямо, код 2 (а не «во всех слоях»)" "2|1|0" \
          "$rc|$(grep -c 'не удалён из живого сета' <<<"$OUT")|$(grep -c 'во всех слоях (' <<<"$OUT")"
    rm -f "$F/nosync"; echo 198.51.100.9 > "$F/live/na_filter.whitelist_v4"; echo 198.51.100.9 > "$F/live/crowdsec.na_wl4"
    # сейфти снял таблицу, а файл остался: раньше add печатал «обновлён во всех слоях» при пустом фаерволе
    : > "$F/notable"
    rc=0; OUT="$(fw allow add 198.51.100.11)" || rc=$?
    check "живой таблицы нет → сказано, код 2" "2|1" "$rc|$(grep -c 'живой таблицы na_filter нет' <<<"$OUT")"
    check "…а в файл и conf адрес записан" 2 "$(cat "$F/etc/na_filter.nft" "$F/etc/protect.conf" | grep -c '198.51.100.11')"
    rm -f "$F/notable"; fw allow del 198.51.100.11 >/dev/null

    # адрес записан в другой форме — это та же запись: и в conf, и в файле, и в allowlist CrowdSec
    fw allow add 2001:db8::77 198.51.100.0/24 2001:db8:5::/64 >/dev/null; : > "$F/cscli.log"
    rc=0; OUT="$(fw allow del 2001:0db8::0077)" || rc=$?
    check "del другой записью IPv6: снят и из allowlist CrowdSec" "0|1|0" \
          "$rc|$(grep -c '^allowlists remove node-accelerator 2001:db8::77$' "$F/cscli.log")|$(cat "$F/etc/na_filter.nft" "$F/etc/protect.conf" | grep -c '2001:db8::77')"
    rc=0; OUT="$(fw allow del 198.51.100.77/24 2001:db8:5::9/64)" || rc=$?
    check "del сети с битами хоста — та же сеть" "0|0" "$rc|$(cat "$F/etc/na_filter.nft" "$F/etc/protect.conf" | grep -cE '198.51.100.0/24|2001:db8:5::')"
    fw allow add 2001:db8:6::/64 >/dev/null; rc=0; OUT="$(fw allow del 2001:db8:6::/064)" || rc=$?
    check "del с ведущим нулём в префиксе IPv6" "0|0" "$rc|$(cat "$F/etc/na_filter.nft" "$F/etc/protect.conf" | grep -c '2001:db8:6::')"
    fw allow add 198.51.100.13 >/dev/null; mv "$F/cslist" "$F/cslist.off"; rc=0; OUT="$(fw allow del 198.51.100.13)" || rc=$?; mv "$F/cslist.off" "$F/cslist"
    check "allowlist CrowdSec не прочитан — сказано, код 2" "2|1" "$rc|$(grep -c 'не прочитан' <<<"$OUT")"
    rc=0; OUT="$(fw allow del 192.0.2.250)" || rc=$?
    check "del того, чего нет: сказано, код 2, без «снят»" "2|1|0" "$rc|$(grep -c 'снимать нечего' <<<"$OUT")|$(grep -c 'снят' <<<"$OUT")"
    : > "$F/csaddfail"; rc=0; OUT="$(fw allow add 198.51.100.12)" || rc=$?; rm -f "$F/csaddfail"
    check "allowlist CrowdSec отказал — код 2, а не «во всех слоях»" "2|1|0" "$rc|$(grep -c 'allowlist CrowdSec не обновлён' <<<"$OUT")|$(grep -c 'во всех слоях (' <<<"$OUT")"
    fw allow del 198.51.100.12 >/dev/null || true

    # v4.4: unban — по факту
    echo 192.0.2.66 > "$F/live/na_filter.suspect_v4"; echo 192.0.2.66 > "$F/live/na_ctguard.phantom_v4"
    OUT="$(fw unban 192.0.2.66)"
    check "unban: снят отовсюду, где был, и перечислено где" "1||" \
          "$(grep -c 'снят из suspect, phantom, CrowdSec (3)' <<<"$OUT")|$(live na_filter.suspect_v4)|$(live na_ctguard.phantom_v4)"
    check "unban: решения CrowdSec" 1 "$(grep -c 'decisions delete --ip 192.0.2.66' "$F/cscli.log")"
    check "unban незабаненного — так и сказано" 1 "$(fw unban 192.0.2.67 | grep -c 'забанен не был')"
    : > "$F/csfail"; rc=0; fw unban 192.0.2.66 >/dev/null || rc=$?; rm -f "$F/csfail"
    check "unban: cscli не ответил — код 2" 2 "$rc"
    if command -v flock >/dev/null 2>&1; then
        # protect снимает копию банов и возвращает её в новую таблицу: разбан между ними пропадал
        rc=0; ( exec 7>"$F/state/protect.lock"; flock -n 7; fw unban 192.0.2.66 >/dev/null ) || rc=$?
        check "unban во время прогона protect — отказ, а не разбан, который вернётся" 1 "$rc"
    fi

    # v4.4: confirm
    printf 'token=17-42\ndeadline=1\ndelay=300\nboot_id=x\n' > "$F/state/safety.pending"
    : > "$F/active/na-fw-safety.timer"; : > "$F/systemctl.log"
    rc=0; OUT="$(fw confirm)" || rc=$?
    # запись о взводе уходит ПЕРЕИМЕНОВАНИЕМ и до остановки таймера: откат, стартовавший в ту же секунду, её не найдёт
    check "confirm: таймер остановлен, взвод снят" "0|1|1|token=17-42|0" \
          "$rc|$(grep -c 'доступ подтверждён' <<<"$OUT")|$(grep -c '^stop na-fw-safety.timer$' "$F/systemctl.log")|$(head -1 "$F/state/safety.confirmed")|$(ls "$F/state/safety.pending" 2>/dev/null | wc -l | tr -d ' ')"
    check "confirm без взвода — «подтверждать нечего»" 1 "$(fw confirm | grep -c 'подтверждать нечего')"
    : > "$F/notable"; rc=0; OUT="$(fw confirm)" || rc=$?; rm -f "$F/notable"
    # откат уже идёт: ждём его конца — таблица исчезнет, и «подтверждено» было бы неправдой
    : > "$F/active/na-fw-safety.service"; printf '#!/bin/sh\nrm -f "%s/active/na-fw-safety.service"; : > "%s/notable"\n' "$F" "$F" > "$F/bin/sleep"
    rc2=0; fw confirm >/dev/null || rc2=$?; rm -f "$F/notable"; printf '#!/bin/sh\nexit 0\n' > "$F/bin/sleep"
    check "confirm во время отката: дождались и сказали правду" 1 "$rc2"
    # оборванный откат оставил safety.firing — подтверждение снимает и его
    echo token=F > "$F/state/safety.firing"; fw confirm >/dev/null || true
    check "confirm снимает след оборванного отката" "token=F|0" "$(cat "$F/state/safety.confirmed")|$(ls "$F/state/safety.firing" 2>/dev/null | wc -l | tr -d ' ')"
    check "confirm, когда сейфти уже сработал, — ошибка, а не «подтверждено»" "1|1" "$rc|$(grep -c 'защиты сейчас НЕТ' <<<"$OUT")"
    # protect ждёт ответа «Соединение работает?» с локом в руках — подтверждают из второго окна
    if command -v flock >/dev/null 2>&1; then
        rc=0; ( exec 7>"$F/state/protect.lock"; flock -n 7; fw confirm >/dev/null ) || rc=$?
        check "confirm работает, пока protect держит лок" 0 "$rc"
    fi

    # v4.3: WHITELIST в protect.conf — дословно, как задал оператор: protect режет его и по
    # запятым, и по пробелам («a, b» — естественный ввод в интерактиве) и сам срезает /32.
    # na-fw сравнивал элемент conf со строкой целиком: del оставлял адрес в conf, рапортовал
    # «во всех слоях», а ре-ран protect молча возвращал его в whitelist (полный обход защиты).
    printf ': "${FW_MODE:=strict}"\n: "${WHITELIST:=203.0.113.7, 198.51.100.9/32 192.0.2.44}"\n' > "$F/etc/protect.conf"
    printf 'table inet na_filter {\n    set whitelist_v4 { type ipv4_addr; flags interval; auto-merge; elements = { 203.0.113.7, 198.51.100.9, 192.0.2.44 } }\n    set whitelist_v6 { type ipv6_addr; flags interval; auto-merge; }\n}\n' > "$F/etc/na_filter.nft"
    printf '203.0.113.7\n198.51.100.9\n192.0.2.44\n' > "$F/live/na_filter.whitelist_v4"
    cp "$F/live/na_filter.whitelist_v4" "$F/live/crowdsec.na_wl4"
    fw allow del 198.51.100.9 >/dev/null
    check "del: адрес, записанный в conf с /32, оттуда снят" 0 "$(grep -c '198\.51\.100\.9' "$F/etc/protect.conf")"
    fw allow del 192.0.2.44 >/dev/null
    check "del: адрес после «, » и пробела снят из conf, остальные на месте" 1 \
          "$(grep -cxF ': "${WHITELIST:=203.0.113.7}"' "$F/etc/protect.conf")"
    fw allow add 203.0.113.7/32 >/dev/null
    check "add: адрес, который в conf уже есть, не задваивается" 1 \
          "$(grep -cxF ': "${WHITELIST:=203.0.113.7}"' "$F/etc/protect.conf")"
    # v6 /32 — префикс на 2^96 адресов, а не хост: norm срезал /32 у любого адреса
    fw allow add 2001:db8::/32 >"$F/out6" 2>&1 || true
    check "add v6 /32: в файл уходит префикс, а не хост 2001:db8::" 1 \
          "$(grep -c 'set whitelist_v6 { type ipv6_addr; flags interval; auto-merge; elements = { 2001:db8::/32 } }' "$F/etc/na_filter.nft")"
    check "…и о широком префиксе сказано вслух" 1 "$(grep -c 'ПОЛНЫЙ обход защиты' "$F/out6")"
    fw allow del 2001:db8::/32 >/dev/null
    check "del v6 /32: префикс снят и из файла, и из conf" 0 "$(cat "$F/etc/na_filter.nft" "$F/etc/protect.conf" | grep -c '2001:db8::')"
    # protect.conf нет (сброс к дефолтам — `rm protect.conf`, так советует шапка самого файла):
    # conf_list под pipefail ронял na-fw молча — rc≠0 без единого слова, хотя conf_set умеет
    # создать файл сам
    rm -f "$F/etc/protect.conf"
    rc=0; fw allow add 198.51.100.20 >/dev/null || rc=$?
    check "нет protect.conf: allow add не падает молча (rc=0)" 0 "$rc"
    check "…и создаёт conf с адресом" 1 "$(grep -cxF ': "${WHITELIST:=198.51.100.20}"' "$F/etc/protect.conf" 2>/dev/null || true)"
    # 22.12.2026: del 1.2.3.4 не находил в protect.conf запись 1.2.3.4/32 (и v6 в другой
    # записи с /128) — из файла адрес уходил, в конфиге оставался, ре-ран возвращал доступ
    rm -f "$F/etc/na-crowdsec-scope.nft"
    printf ': "${FW_MODE:=strict}"\n: "${WHITELIST:=198.51.100.20/32,2001:DB8:0::20/128,203.0.113.7}"\n' > "$F/etc/protect.conf"
    cat > "$F/etc/na_filter.nft" <<'NF'
table inet na_filter {
    set whitelist_v4 { type ipv4_addr; flags interval; auto-merge; elements = { 198.51.100.20, 203.0.113.7 } }
    set whitelist_v6 { type ipv6_addr; flags interval; auto-merge; elements = { 2001:db8::20 } }
}
NF
    rc=0; fw allow del 198.51.100.20 2001:db8::20 >/dev/null || rc=$?
    check "allow del: /32 и /128 в conf — rc=0" 0 "$rc"
    check "…эквивалентные записи ушли из conf" 1 "$(grep -c 'WHITELIST:=203.0.113.7}' "$F/etc/protect.conf")"
    check "…и из файла" 0 "$(grep -cE '198\.51\.100\.20|2001:db8::20' "$F/etc/na_filter.nft")"
    fw allow add 203.0.113.7/32 2001:db8::/32 >/dev/null
    check "allow add: 203.0.113.7/32 при 203.0.113.7 в conf — без дубля" 1 "$(grep -c 'WHITELIST:=203.0.113.7,2001:db8::/32}' "$F/etc/protect.conf")"
    check "allow add: v6 /32 — сеть, а не адрес" 1 "$(grep -c 'elements = { 2001:db8::/32 }' "$F/etc/na_filter.nft")"
    check "без аргументов — справка с командами" 1 "$(fw | grep -c 'na-fw confirm')"
fi

# ─── 8. v4.2: активные баны переживают ре-ран ────────────────────────────────
echo "== 8. перенос autoban/suspect через ре-ран (v4.2) =="
B="$T/bans"; mkdir -p "$B/bin" "$B/state"
cat > "$B/bin/nft" <<'NFTB'
#!/bin/sh
case "$*" in
  "list set inet na_filter autoban_v4")
    printf 'table inet na_filter {\n\tset autoban_v4 {\n\t\ttype ipv4_addr\n\t\tsize 65536\n\t\tflags dynamic,timeout\n\t\telements = { 203.0.113.10 timeout 1h expires 59m10s608ms,\n\t\t\t     198.51.100.22 timeout 1d expires 220ms }\n\t}\n}\n' ;;
  "list set inet na_filter suspect_v4")
    printf 'table inet na_filter {\n\tset suspect_v4 {\n\t\ttype ipv4_addr\n\t\tflags dynamic,timeout\n\t\telements = { 192.0.2.5 timeout 30m expires 12m3s }\n\t}\n}\n' ;;
  "-f "*) cp "$2" "$NA_T_BANS_OUT" ;;
esac
exit 0
NFTB
chmod +x "$B/bin/nft"
sed -n '/^# ─── Активные баны переживают ре-ран/,/^snapshot_bans$/p' "$PROTECT" | sed '$d' > "$B/bans.sh"
if [[ ! -s "$B/bans.sh" ]]; then
    checkf "в $PROTECT нет snapshot_bans/restore_bans"
else
    OUT="$(PATH="$B/bin:$PATH" NA_T_BANS_OUT="$B/restored.nft" "$WBASH" -c "set -euo pipefail
. '$REPO_ROOT/scripts/lib/common.sh'
STATE_DIR='$B/state'; ENABLE_BANONCE=1
. '$B/bans.sh'
snapshot_bans; restore_bans" 2>&1)"
    check "бан с остатком срока возвращён (мс отброшены)" 1 \
          "$(grep -c 'add element inet na_filter autoban_v4 { 203.0.113.10 timeout 59m10s }' "$B/restored.nft" 2>/dev/null || true)"
    check "бан, которому осталось < 1с, не возвращается" 0 "$(grep -c '198.51.100.22' "$B/restored.nft" 2>/dev/null || true)"
    check "suspect возвращён" 1 "$(grep -c 'add element inet na_filter suspect_v4 { 192.0.2.5 timeout 12m3s }' "$B/restored.nft" 2>/dev/null || true)"
    check "временный файл убран" 0 "$(ls "$B/state"/.bans.* 2>/dev/null | wc -l | tr -d ' ')"
fi

# ─── 15–18. Прогон apply в песочнице, как в разделе 5, со стабами раздела ────
# mk_apply <каталог>: копия protect.sh с путями в песочнице. Стабы: systemctl пишет
# вызовы в systemctl.log и на `enable na-firewall.service` изображает
# сработавшую страховку — SIM=fired кладёт safety-fired.last, SIM=notable убирает таблицу
# (nft -t list table отвечает «нет»); ss на `state established` отдаёт пира из $A/peer.
mk_apply() {
    local A="$1" c
    rm -rf "$A"; mkdir -p "$A/bin" "$A/sys" "$A/sbin" "$A/modload" "$A/conf" "$A/state" "$A/backup" "$A/crowdsec"
    cp -R "$REPO_ROOT/scripts" "$A/scripts"
    sed -e "s#/etc/systemd/system/#$A/sys/#g" -e "s#/usr/local/sbin/#$A/sbin/#g" \
        -e "s#/etc/modules-load.d/#$A/modload/#g" -e "s#/etc/crowdsec#$A/crowdsec#g" \
        "$PROTECT" > "$A/scripts/protect.sh"
    for c in modprobe sysctl conntrack cscli sleep ip; do printf '#!/bin/sh\nexit 0\n' > "$A/bin/$c"; done
    for c in curl docker dpkg apt-get; do printf '#!/bin/sh\nexit 1\n' > "$A/bin/$c"; done
    printf '#!/bin/sh\nexit 0\n' > "$A/bin/systemd-run"
    cat > "$A/bin/systemctl" <<SC
#!/bin/sh
echo "\$*" >> "$A/systemctl.log"
if [ "\$*" = "enable na-firewall.service" ]; then
    case "\${SIM:-}" in fired) touch "$A/state/safety-fired.last";; notable) touch "$A/no-table";; esac
fi
exit 0
SC
    cat > "$A/bin/nft" <<NFTS
#!/bin/sh
[ "\$*" = "-t list table inet na_filter" ] && [ -f "$A/no-table" ] && exit 1
exit 0
NFTS
    cat > "$A/bin/ss" <<SSS
#!/bin/sh
case "\$*" in *established*) [ -f "$A/peer" ] && printf '0 0 203.0.113.1:2222 %s:40000\n' "\$(cat "$A/peer")";; esac
exit 0
SSS
    chmod +x "$A/bin"/*
    cat >> "$A/scripts/lib/common.sh" <<STUB
require_root(){ :; }
detect_os(){ OS_ID=debian; OS_VER=12; OS_CODENAME=bookworm; }
default_iface(){ echo eth0; }
detect_ssh_port(){ echo 22; }
ssh_client_ip(){ echo "203.0.113.9"; }
apt_install(){ :; }
backup_dir(){ echo "$A/backup"; }
CONF_DIR="$A/conf"
STATE_DIR="$A/state"
STUB
}
run_apply() {   # run_apply <каталог> [VAR=знач…] — код в $rc, вывод в <каталог>/apply.log
    local A="$1"; shift
    set +e
    env PATH="$A/bin:$PATH" NA_FWA_LOCK="$A/state/fleet-fw-apply.lock" ENABLE_CROWDSEC=0 \
        REMNAWAVE_NONINTERACTIVE=1 DRY_RUN=0 "$@" "$WBASH" "$A/scripts/protect.sh" >"$A/apply.log" 2>&1
    rc=$?
    set -e
}

# ─── 15. Страховка сработала до конца прогона (22.12.2026) ───────────────────
# Неинтерактивный прогон печатал «Готово» с кодом 0 и тогда, когда таблицы уже не было.
# До v4.5-rw1 форк перевзводил таймер вокруг долгих шагов; теперь зависимости ставятся до
# взвода, наборы грузятся в фоне — взвод один, сразу перед nft -f.
echo "== 15. страховка: сработала посреди прогона — код 3; взвод один =="
A="$T/safety"
mk_apply "$A"; run_apply "$A" WHITELIST=198.51.100.4 SIM=fired
check "safety-fired.last после применения — код 3" 3 "$rc"
check "…об этом сказано" 1 "$(grep -c 'Сейфти-таймер УЖЕ сработал' "$A/apply.log")"
check "…и «Готово» не напечатано" 0 "$(grep -c 'Готово' "$A/apply.log")"
mk_apply "$A"; run_apply "$A" WHITELIST=198.51.100.4 SIM=notable
check "таблицы na_filter к концу нет — код 3" 3 "$rc"
mk_apply "$A"; run_apply "$A" WHITELIST=198.51.100.4 ENABLE_SCANNERS=1
check "страховка не сработала — код 0" 0 "$rc"
check "таймер взведён ровно один раз" 1 "$(grep -c '^restart na-fw-safety.timer$' "$A/systemctl.log")"
check "…до применения правил" 1 "$(( $(line '^restart na-fw-safety.timer$' "$A/systemctl.log") < $(line '^enable na-firewall.service$' "$A/systemctl.log") ))"
check "первая загрузка сканеров — в фоне, окно страховки не ест" 1 "$(grep -c '^start --no-block na-scanner.service$' "$A/systemctl.log")"
check "запасной таймер rw7–rw8 гасится" 1 "$(( $(grep -c '^stop na-fw-safety-hold.timer$' "$A/systemctl.log") > 0 ))"
# кэши флота прежних версий форка — под именами v4.5, иначе первый прогон начинался с пустого флота
A="$T/migr"; mk_apply "$A"; echo old > "$A/state/fleet-cache.nft"; echo n1 > "$A/state/fleet-dns.cache"
run_apply "$A" WHITELIST=198.51.100.4 FLEET_SYNC=1 REMNAWAVE_NODES_URL=https://panel.example.com/nodes.txt
check "fleet-cache.nft и fleet-dns.cache (rw1–rw8) переехали" "0 old n1 0" \
      "$rc $(cat "$A/state/fleet.nft") $(cat "$A/state/fleet-names") $(find "$A/state" -name 'fleet-cache.nft' -o -name 'fleet-dns.cache' | wc -l | tr -d ' ')"

# ─── 16. na-scanner-restore не тянет na-firewall (22.12.2026) ────────────────
# Страховка выключает na-firewall, а Wants= поднимал его при ребуте — отвергнутые правила
# возвращались и закрывали вход.
echo "== 16. na-scanner-restore.service: After без Wants, без таблицы не падает =="
RU="$T/safety/sys/na-scanner-restore.service"
if [[ ! -f "$RU" ]]; then
    checkf "na-scanner-restore.service не сгенерирован ($RU)"
else
    check "нет Wants/Requires/BindsTo на na-firewall" 0 "$(grep -cE '^(Wants|Requires|BindsTo|Requisite)=.*na-firewall' "$RU")"
    check "порядок за na-firewall сохранён" 1 "$(grep -c '^After=na-firewall.service' "$RU")"
    check "при загрузке включается сам (multi-user)" 1 "$(grep -c '^WantedBy=multi-user.target$' "$RU")"
    check "каждый ExecStart с «-»: без таблицы юнит не падает" 0 "$(grep '^ExecStart=' "$RU" | grep -vc '^ExecStart=-' || true)"
fi
check "других юнитов, тянущих na-firewall, protect не пишет" 0 \
      "$(grep -cE '^(Wants|Requires|BindsTo|Requisite)=.*na-firewall' "$PROTECT" || true)"

# ─── 17. Пиры панели переживают повторный прогон (22.12.2026) ────────────────
# Первый прогон сохранял выведенное из auto значение 1, второй читал его как явный выбор,
# и na_nodeport_wl_v4 пустел при сохранённом NODE_PORT_PEERS.
echo "== 17. NODE_PORT_WHITELIST_ONLY=auto: пиры панели на повторном прогоне =="
A="$T/npwl"
npwl_set() { grep -oE 'set na_nodeport_wl_v4 \{[^}]*\}' "$A/conf/na_filter.nft" 2>/dev/null | grep -oE '([0-9]{1,3}\.){3}[0-9]{1,3}' | paste -sd, -; }
legacy_conf() {   # legacy_conf <NODE_PORT_AUTOWL> — protect.conf с узлов до rw7
    printf ': "${WHITELIST:=198.51.100.4}"\n: "${NODE_PORT:=2222}"\n: "${NODE_PORT_WHITELIST_ONLY:=1}"\n: "${NODE_PORT_AUTOWL:=%s}"\n: "${NODE_PORT_PEERS:=198.51.100.50}"\n' "$1" > "$A/conf/protect.conf"
}
mk_apply "$A"; echo 198.51.100.60 > "$A/peer"
run_apply "$A" WHITELIST=198.51.100.4 NODE_PORT=2222
check "первый прогон: живой пир в наборе" "198.51.100.60" "$(npwl_set)"
check "…выведенный whitelist-only сохранён словом auto" 1 "$(grep -c 'NODE_PORT_WHITELIST_ONLY:=auto}' "$A/conf/protect.conf")"
rm -f "$A/peer"; run_apply "$A"
check "второй прогон без ENV, пир молчит — сохранённый пир в наборе" "198.51.100.60" "$(npwl_set)"
mk_apply "$A"; legacy_conf auto; run_apply "$A"
check "старый protect.conf (1 + AUTOWL=auto + PEERS) — допуск сохранён" "198.51.100.50" "$(npwl_set)"
check "…и пир остаётся в protect.conf" 1 "$(grep -c 'NODE_PORT_PEERS:=198.51.100.50}' "$A/conf/protect.conf")"
mk_apply "$A"; legacy_conf 1; run_apply "$A"
check "старый protect.conf с AUTOWL=1 — допуск сохранён" "198.51.100.50" "$(npwl_set)"
mk_apply "$A"; legacy_conf 0; run_apply "$A"
check "NODE_PORT_AUTOWL=0 — пиров в наборе нет" "" "$(npwl_set)"
mk_apply "$A"; echo 198.51.100.60 > "$A/peer"
run_apply "$A" WHITELIST=198.51.100.4 NODE_PORT=2222 NODE_PORT_WHITELIST_ONLY=1
check "явный 1: свежий пир по-прежнему не берётся" "" "$(npwl_set)"
check "…и явный 1 сохраняется как 1" 1 "$(grep -c 'NODE_PORT_WHITELIST_ONLY:=1}' "$A/conf/protect.conf")"

# ─── 18. NODE_PORT в TCP_PORTS при whitelist-only — отказ (22.12.2026) ────────
# Общий accept TCP_RULES стоит раньше node-port drop: whitelist-only на таком порту не
# действовал, порт был открыт миру.
echo "== 18. NODE_PORT в TCP_PORTS при whitelist-only — отказ до применения =="
A="$T/npovl"
mk_apply "$A"; run_apply "$A" WHITELIST=198.51.100.4 NODE_PORT=2222 TCP_PORTS=443,2222
check "пересечение — код ≠ 0" 1 "$(( rc != 0 ))"
check "…причина названа" 1 "$(grep -c 'NODE_PORT 2222 входит в TCP_PORTS' "$A/apply.log")"
check "…правила не применены (файла нет, страховка не взводилась)" "0 0" \
      "$(find "$A/conf" -name na_filter.nft | wc -l | tr -d ' ') $(cat "$A/systemctl.log" 2>/dev/null | grep -c 'restart na-fw-safety.timer' || true)"
mk_apply "$A"; run_apply "$A" WHITELIST=198.51.100.4 NODE_PORT=2222 TCP_PORTS=443,2222 NODE_PORT_WHITELIST_ONLY=0
check "мягкий лимит (whitelist-only=0) с тем же пересечением — как раньше, код 0" 0 "$rc"
mk_apply "$A"; run_apply "$A" WHITELIST=198.51.100.4 NODE_PORT=2222 TCP_PORTS=443,22220
check "22220 — не 2222: совпадение по порту целиком" 0 "$rc"

# ─── 19. na-scanner-update, NA_SET=tspu: IPv6 custom-файла (22.12.2026) ──────
# IPv6-строки custom-tspu.txt шли в v4.raw и ломали арифметику ip2int, tspu_v6 не
# наполнялся, при N6=0 старый набор не очищался.
echo "== 19. na-scanner-update: v6 из custom-файла — в свой набор, пустой v6 очищает =="
awk "/cat > \/usr\/local\/sbin\/na-scanner-update <<'SCUP'/{f=1;next} f&&/^SCUP\$/{exit} f" "$PROTECT" > "$T/scup.raw"
if [[ ! -s "$T/scup.raw" ]]; then
    checkf "нет генератора na-scanner-update в $PROTECT"
else
    S="$T/scup"; mkdir -p "$S/bin" "$S/etc" "$S/state"
    sed -e "s#/etc/node-accelerator#$S/etc#g" -e "s#/var/lib/node-accelerator#$S/state#g" "$T/scup.raw" > "$S/na-scanner-update"
    printf '#!/bin/sh\ncase "$1" in -f) cp "$2" "%s/applied.nft";; esac\nexit 0\n' "$S" > "$S/bin/nft"
    printf '#!/bin/sh\necho "$*" >> "%s/log"\n' "$S" > "$S/bin/logger"
    cat > "$S/bin/ip" <<'IPS'
#!/bin/sh
case "$*" in
    "-4 -o addr show scope global") echo '2: eth0    inet 192.0.2.10/24 brd 192.0.2.255 scope global eth0' ;;
    "-4 route show default") echo 'default via 192.0.2.1 dev eth0' ;;
esac
IPS
    # curl: фид — из $S/feed, RIPEstat и прочее — отказ
    printf '#!/bin/sh\nfor a; do case "$a" in -o) n=1;; *) [ -n "$n" ] && { o="$a"; n=; };; esac; done\ncase "$*" in *gcp-drop*) [ -f "%s/feed" ] && cat "%s/feed" > "$o" && exit 0;; esac\nexit 22\n' "$S" "$S" > "$S/bin/curl"
    chmod +x "$S/bin"/*
    scup() { rm -f "$S/applied.nft" "$S/log"; env PATH="$S/bin:$PATH" "$@" "$WBASH" "$S/na-scanner-update" > "$S/out" 2>&1; echo "rc=$?"; }
    printf '# ТСПУ\n198.51.100.0/24\n2001:db8:100::/48\n203.0.113.5  # хост\n2001:db8:200::1\n2001:db8::/16\n' > "$S/etc/custom-tspu.txt"
    check "tspu: прогон прошёл" "rc=0" "$(scup NA_SET=tspu)"
    check "…без ошибок выражений" 0 "$(grep -ciE 'syntax error|invalid|unbound' "$S/out" || true)"
    check "…v4 — только v4" 1 "$(grep -c '^add element inet na_filter tspu_v4 { 198.51.100.0/24,203.0.113.5/32 }$' "$S/applied.nft" 2>/dev/null || true)"
    check "…v6 — в tspu_v6, хост как /128" 1 "$(grep -c '^add element inet na_filter tspu_v6 { 2001:db8:100::/48,2001:db8:200::1/128 }$' "$S/applied.nft" 2>/dev/null || true)"
    check "…v6 короче /32 не взят" 0 "$(grep -c '2001:db8::/16' "$S/applied.nft" 2>/dev/null || true)"
    printf '198.51.100.0/24\n' > "$S/etc/custom-tspu.txt"
    check "tspu: v6 из файла убрали — прогон прошёл" "rc=0" "$(scup NA_SET=tspu)"
    check "…tspu_v6 очищен" 1 "$(grep -c '^flush set inet na_filter tspu_v6$' "$S/applied.nft" 2>/dev/null || true)"
    check "…и не наполнен" 0 "$(grep -c 'add element inet na_filter tspu_v6' "$S/applied.nft" 2>/dev/null || true)"
    # сканеры: ASN не разрешился, кэша нет, custom-файла нет — v6-источник не ответил
    printf 'AS64500\n' > "$S/etc/scanner-asns.txt"; printf '198.18.0.0/24\n' > "$S/feed"
    check "сканеры: v6-источник не ответил — прогон прошёл" "rc=0" "$(scup SCANNER_ASN_SOURCE=ripestat)"
    check "…scanner_v4 из фида" 1 "$(grep -c '^add element inet na_filter scanner_v4 { 198.18.0.0/24 }$' "$S/applied.nft" 2>/dev/null || true)"
    check "…scanner_v6 не тронут" 0 "$(grep -c 'scanner_v6' "$S/applied.nft" 2>/dev/null || true)"
fi

# ─── 20. AUTOBAN_SKIP_CLIENT_PORTS: бан не отрезает клиентские порты ─────────
# В autoban_* адрес попадает по голым SYN, источник которых подделывается: ≈ 62 пакета с
# чужого адреса на час отрезали от узла клиента, NAT оператора или мониторинг (29.12.2026).
# Окружение — как у прямого узла флота: 80/443, node-agent 2222, анти-спуф-фрагмент соседей
# в input.d, наборы сканеров и ТСПУ. Поведение на настоящем ядре — tests/nft-behavior.sh, 9.
echo "== 20. AUTOBAN_SKIP_CLIENT_PORTS: бан не действует на TCP 80/443 и UDP 443 (HY2) =="
A="$T/ab"; mk_apply "$A"
mkdir -p "$A/conf/na_filter.d/input" "$A/conf/na_filter.d/table"
printf '    set neighbor_v4 { type ipv4_addr; flags interval; elements = { 192.0.2.0/24 } }\n    counter c_neighbor { packets 0 bytes 0 }\n' \
    > "$A/conf/na_filter.d/table/zz-neighbor-drop.nft"
printf '        ip saddr @neighbor_v4 tcp dport 443 counter name c_neighbor drop\n' \
    > "$A/conf/na_filter.d/input/zz-neighbor-drop.nft"
DIRECT=("TCP_PORTS=80,443" NODE_PORT=2222 WHITELIST=198.51.100.4 ENABLE_SCANNERS=1
        "PORTSCAN_SKIP_PORTS=443,2222" SSH_NET_RATE=20 OBS_NET_PORTS=443)
HY2=(UDP_PORTS=443 UDP_BULK_PORTS=443)
OLD4='ip saddr @autoban_v4 counter name c_autoban drop'
OLD6='ip6 saddr @autoban_v6 counter name c_autoban drop'
# правило бана в input (в forward у dnat_guard своё, со счётчиком c_dnat_guard)
ban() { grep -E "^ *$1 +saddr @autoban_.*c_autoban drop\$" "$2" | tr -s ' ' | sed 's/^ //' || true; }
abgen() {   # abgen <файл> [VAR=знач…] → сгенерированный ruleset в <файл>; не вышло — пустой файл и провал
    local dst="$1" src; shift
    # вывод целиком, потом первая строка: gen | head -1 на отказе генерации — SIGPIPE под pipefail
    src=$(gen "${DIRECT[@]}" "$@"); src="${src%%$'\n'*}"
    : > "$dst"
    if [[ -f "$src" ]]; then cat "$src" > "$dst"; rm -f "$src"
    else checkf "DRY_RUN не дал файла ($*): $(gen "${DIRECT[@]}" "$@" | tail -2)"; fi
}
R="$T/ab-on.nft"; abgen "$R" "${HY2[@]}"
SKIPSET='meta l4proto . th dport != { tcp . 80, tcp . 443, udp . 443 }'
check "по умолчанию, HY2 включён: v4 пропускает TCP 80/443 и UDP 443" \
      "ip saddr @autoban_v4 $SKIPSET counter name c_autoban drop" "$(ban ip "$R")"
check "…v6 — так же" "ip6 saddr @autoban_v6 $SKIPSET counter name c_autoban drop" "$(ban ip6 "$R")"
# neighbor-drop.sh (vpn) вставляет фрагмент перед «# уже забаненные» — якорь один, правило сразу под ним
n=$(line '# уже забаненные' "$R" || true); b=$(line '^ *ip  saddr @autoban_v4 .*c_autoban drop$' "$R" || true)
check "«# уже забаненные» — одна, правило бана сразу под ней" "1 1" \
      "$(grep -c '# уже забаненные' "$R" || true) $(( ${b:-0} - ${n:-0} ))"
# порядок input: каждый якорь — строкой ниже предыдущего
prev=0; bad=""
while IFS= read -r pat; do
    n=$(line "$pat" "$R" || true)
    if [[ -z "$n" ]]; then bad+=" нет[$pat]"; elif (( n <= prev )); then bad+=" выше[$pat]"; else prev=$n; fi
done <<'ORDER'
ip  saddr @whitelist_v4 accept
ip saddr @neighbor_v4 tcp dport 443
^ *ip  saddr @autoban_v4 .*c_autoban drop$
^ *ip6 saddr @autoban_v6 .*c_autoban drop$
ip  saddr @scanner_v4 counter
^ *ip  saddr @scanner_v4 drop
ip  saddr @tspu_v4 tcp dport != { 80, 443 } drop
ip saddr @bogon_v4 counter
update @syn4net_22
update @ssh4
update @obs4net
meter cc4_443
update @syn4_443
tcp dport 443 ct state new accept
update @udp4_443
tcp dport { 2222 } ct state new counter name c_nodeport drop
update @psc4
ORDER
check "порядок input: whitelist, соседи, бан, сканеры, ТСПУ, bogon, SSH, лимиты 443, node-agent, анти-скан" "" "$bad"
O="$T/ab-off.nft"; abgen "$O" "${HY2[@]}" AUTOBAN_SKIP_CLIENT_PORTS=0
check "ручка 0 — прежние правила" "$OLD4|$OLD6" "$(ban ip "$O")|$(ban ip6 "$O")"
d=$(diff <(grep -v '^# node-accelerator' "$O") <(grep -v '^# node-accelerator' "$R") | grep '^[<>]' || true)
check "ручка меняет в ruleset ровно два правила — бан v4 и v6" "4 4" \
      "$(printf '%s\n' "$d" | grep -c . || true) $(printf '%s\n' "$d" | grep -c '@autoban_v[46] .*c_autoban drop$' || true)"
only() {   # only «описание» «ожидаемый набор или пусто» [VAR=знач…]
    local what="$1" set_="$2" w4="$OLD4" w6="$OLD6"; shift 2
    if [[ -n "$set_" ]]; then
        w4="ip saddr @autoban_v4 meta l4proto . th dport != { $set_ } counter name c_autoban drop"
        w6="ip6 saddr @autoban_v6 meta l4proto . th dport != { $set_ } counter name c_autoban drop"
    fi
    abgen "$T/ab-v.nft" "$@"
    check "$what" "$w4|$w6" "$(ban ip "$T/ab-v.nft")|$(ban ip6 "$T/ab-v.nft")"
}
only "HY2 нет (UDP_PORTS=none): только TCP 80 и 443" "tcp . 80, tcp . 443" UDP_PORTS=none
only "UDP 443 открыт, но не объёмный — под баном остаётся" "tcp . 80, tcp . 443" UDP_PORTS=443
only "80 не в TCP_PORTS — исключение только у 443" "tcp . 443" TCP_PORTS=443,2087 UDP_PORTS=none
only "клиентских 80/443 нет — прежние правила" "" TCP_PORTS=2087,4430 OBS_NET_PORTS= UDP_PORTS=none
only "443 занят и под SSH — под баном остаётся" "tcp . 80" SSH_PORT=443 UDP_PORTS=none
only "443 занят и под node-agent, открытый всем, — под баном остаётся" "tcp . 80" \
    NODE_PORT=443 NODE_PORT_WHITELIST_ONLY=0 UDP_PORTS=none
only "80 занят и под node-agent — под баном остаётся" "tcp . 443" \
    NODE_PORT=80 NODE_PORT_WHITELIST_ONLY=0 UDP_PORTS=none
# SYNPROXY: бан перед synproxy — только для портов, которые он и должен резать
sp() { grep -cE "$1" "$T/ab-sp.nft" || true; }
abgen "$T/ab-sp.nft" UDP_PORTS=none ENABLE_SYNPROXY=1
check "SYNPROXY на 80,443: пары бана перед synproxy нет, сам synproxy есть" "0 1" \
      "$(sp '^ *tcp dport \{[^}]*\} +ip6? +saddr @autoban_') $(sp 'synproxy mss')"
abgen "$T/ab-sp.nft" UDP_PORTS=none ENABLE_SYNPROXY=1 TCP_PORTS=80,443,8443
check "SYNPROXY на 80,443,8443: пара бана — только на 8443" "2 2" \
      "$(sp '^ *tcp dport \{[^}]*\} +ip6? +saddr @autoban_') $(sp '^ *tcp dport \{ 8443 \} +ip6? +saddr @autoban_v[46] ip6? +saddr != @whitelist_v[46] counter name c_autoban drop$')"
out=$(gen "${DIRECT[@]}" AUTOBAN_SKIP_CLIENT_PORTS=да)
check "мусор в AUTOBAN_SKIP_CLIENT_PORTS — отказ до генерации" "нет файла 1" \
      "$(printf '%s\n' "$out" | head -1) $(printf '%s\n' "$out" | grep -c "AUTOBAN_SKIP_CLIENT_PORTS='да'" || true)"
# старая версия ручки не знает и файл создаёт; на macOS он занял бы имя следующему прогону
out=$(head -1 <<<"$out"); if [[ -f "$out" ]]; then rm -f "$out"; fi
# ре-ран: ручка живёт в protect.conf, иначе следующий прогон без ENV вернул бы умолчание
run_apply "$A" "${DIRECT[@]}" UDP_PORTS=none
check "настоящий прогон прошёл, ручка сохранена в protect.conf" "0 1" \
      "$rc $(grep -c 'AUTOBAN_SKIP_CLIENT_PORTS:=1' "$A/conf/protect.conf" 2>/dev/null || true)"
run_apply "$A" "${DIRECT[@]}" UDP_PORTS=none AUTOBAN_SKIP_CLIENT_PORTS=0; run_apply "$A"
check "ре-ран без ENV держит сохранённый 0" "0 $OLD4" "$rc $(ban ip "$A/conf/na_filter.nft" 2>/dev/null || true)"

echo "== v4.3: списки портов и лок в фоновом сейфти =="
sed -n '/^_norm_port_list() {/,/^}/p' "$PROTECT" > "$T/normports.sh"
np() { "$WBASH" -c "set -euo pipefail; . '$T/normports.sh'; _norm_port_list \"\$1\"" _ "$1" 2>&1; }
check "«443, 8443» → 443,8443"            "443,8443"  "$(np '443, 8443')"
check "«443 80» → 443,80 (пробел — разделитель, а не склейка в 44380)" "443,80" "$(np '443 80')"
check "«22<TAB>80» → 22,80"                "22,80"     "$(np $'22\t80')"
check "«,22,,2222,» → 22,2222"            "22,2222"   "$(np ',22,,2222,')"
check "« 22 » → 22"                        "22"        "$(np ' 22 ')"
check "none/auto не трогаются"             "none auto" "$(np none) $(np auto)"
check "«,» → пусто (протект отвергает)"    ""          "$(np ',')"
# nohup-фолбэк сейфти (нет systemd-run) не должен наследовать лок protect (fd 9): `sleep`
# держал его весь SAFETY_DELAY, и ре-ран/na-fw отказывались «идёт прогон protect»
check "nohup-таймер сейфти закрывает fd 9" 1 "$(grep -c '>"$logf" 2>&1 8>&- 9>&- &$' "$PROTECT")"

# ── lost_rules: файлы прошлых генераторов — не ручные правки ──
sed -n '/^lost_rules() {/,/^}/p' "$PROTECT" > "$T/lost.sh"
if [ ! -s "$T/lost.sh" ]; then
    checkf "в $PROTECT нет lost_rules"
else
    . "$T/lost.sh"
    for f in "$REPO_ROOT"/tests/fixtures/na_filter-v*.nft; do
        check "lost_rules: ${f##*/} против нового файла — ничего своего" "" "$(lost_rules "$f" "$REPO_ROOT/tests/fixtures/na_filter-new.nft")"
    done
    printf 'table inet na_filter {\n chain input {\n  ip saddr 198.51.100.68 tcp dport { 21117, 21118 } counter packets 5 bytes 6 accept comment "a"\n  tcp dport 443 accept\n  ip protocol gre accept\n  jump mine\n  log prefix "x 198.51.100.1 " accept\n }\n chain mine {\n  ip6 saddr 2001:db8:9::1 drop\n }\n}\n' > "$T/hand.nft"
    printf 'table inet na_filter {\n chain input {\n  tcp dport != 8443 drop\n  ip saddr 198.51.100.1 ct state new accept\n  ip saddr 198.51.100.1 ct state established accept\n  ip  saddr 198.51.100.1 ct state new counter packets 1 bytes 2 accept\n  tcp dport vmap @web\n }\n map web {\n }\n flowtable fast {\n }\n chain ps_ban4 {\n }\n}\n' > "$T/hand2.nft"
    check "lost_rules: отрицание порта, разные ct state, карта и flowtable; снятая цепочка генератора — не ручная" \
          "input:tcp dport != 8443 drop|input:ip saddr 198.51.100.1 ct state new accept|input:ip saddr 198.51.100.1 ct state established accept|input:tcp dport vmap @web|map:web|flowtable:fast" \
          "$(lost_rules "$T/hand2.nft" "$REPO_ROOT/tests/fixtures/na_filter-new.nft" | tr '\t' ':' | paste -sd'|' -)"
    check "lost_rules: свои порты, адреса, протокол и цепочка — названы, остальное нет" \
          "input:ip saddr 198.51.100.68 tcp dport { 21117, 21118 } counter accept comment \"a\"|input:ip protocol gre accept|input:jump mine|chain:mine|mine:ip6 saddr 2001:db8:9::1 drop" \
          "$(lost_rules "$T/hand.nft" "$REPO_ROOT/tests/fixtures/na_filter-new.nft" | tr '\t' ':' | paste -sd'|' -)"
    grep -v 'c_udp_amp drop' "$REPO_ROOT/tests/fixtures/na_filter-new.nft" > "$T/off.nft"
    # форк: сканеры, ТСПУ и /24-метры выключили — их наборы и цепочка лога не ручные
    printf 'table inet na_filter {\n set scanner_v4 { type ipv4_addr; flags interval; }\n set tspu_v6 { type ipv6_addr; flags interval; }\n set syn4net_22 { type ipv4_addr; }\n set obs4net { type ipv4_addr; }\n chain udpflood_drop {\n  counter name c_udpflood drop\n }\n chain input {\n  ip saddr @scanner_v4 drop\n  tcp dport 443 ct state new update @syn4net_22 { ip saddr limit rate over 20/minute } counter name c_sshflood drop\n }\n}\n' > "$T/fork.nft"
    cat >> "$T/fork.nft" <<'OWN'
table inet na_filter {
 chain input {
  ip  saddr @autoban_v4 meta l4proto . th dport != { tcp . 80, tcp . 443, udp . 443 } counter name c_autoban drop
  ip6 saddr @autoban_v6 meta l4proto . th dport != { tcp . 80, tcp . 443 } counter name "c_autoban" drop
  ip saddr @tspu_v4 tcp dport != { 80, 443 } drop
  meta nfproto ipv4 tcp flags & (fin | syn | rst | ack) == syn ct state new tcp dport != { 443, 2222 } update @psc4 { ip saddr limit rate over 15/minute burst 20 packets } jump scan_drop
 }
 chain output {
  tcp dport { 25, 465, 587 } ct state new counter packets 5 bytes 6 drop
  oifname "eth0" ip daddr != 192.0.2.1 ip daddr { 10.0.0.0/8, 172.16.0.0/12 } ct state new counter packets 0 bytes 0 drop
 }
}
OWN
    check "lost_rules: чужой порт в исключении и своё правило в output — ручные" "input:tcp dport != 8443 drop|output:tcp dport 6881 drop" \
          "$(printf 'table inet na_filter {\n chain input {\n  tcp dport != 8443 drop\n }\n chain output {\n  tcp dport 6881 drop\n }\n}\n' > "$T/hand4.nft"; lost_rules "$T/hand4.nft" "$T/off.nft" | tr '\t' ':' | paste -sd'|' -)"
    check "lost_rules: ENABLE_SCANNERS=0, SSH_NET_RATE=0 — наборы форка не ручные" "" "$(lost_rules "$T/fork.nft" "$T/off.nft")"
    # настройку выключили: свои правила — в виде файла и живой таблицы (nft 0.9.3, 1.0.9, 1.1.x) — не ручные
    cat > "$T/own.nft" <<'OWN'
table inet na_filter {
 chain input {
  udp sport { 17, 19, 53, 123, 389, 1900, 11211 } udp dport { 443, 8443 } ct state new counter name c_udp_amp drop
  udp sport { 17, 19, 53, 123, 389, 1900, 11211 } udp dport 443 ct state new counter name "c_udp_amp" drop
  meta l4proto tcp ct state new meter occ4 { ip saddr ct count over 2048 } drop
  meta l4proto tcp ct state new meter occ6 size 65535 { ip6 saddr ct count over 2048 } drop
  meta l4proto tcp ct state new add @occ4 { ip saddr ct count over 2048 } drop
  meta l4proto tcp ct state new update @osyn4 { ip saddr limit rate over 200/second burst 400 packets } jump synflood_drop
  meta l4proto udp update @oudp6 { ip6 saddr limit rate over 200/second burst 400 packets } counter name "c_udpflood" drop
  ip protocol 1 icmp type echo-request accept
 }
}
OWN
    check "lost_rules: UDP_PORTS=none, UDP_AMP_DROP=0, open → strict — свои правила не ручные (#51)" "" "$(lost_rules "$T/own.nft" "$T/off.nft")"
    printf 'table inet na_filter {\n chain input {\n  udp dport 53 accept\n  meta l4proto tcp accept\n  ip protocol 47 accept\n  udp sport { 53, 5353 } udp dport 443 ct state new counter name c_udp_amp drop\n  ip saddr 198.51.100.9 meta l4proto udp update @oudp4 { ip saddr limit rate over 9/second } drop\n }\n}\n' > "$T/hand3.nft"
    check "lost_rules: …а DNS-порт, «весь tcp», GRE номером, лишний порт и адрес в своих правилах — ручные" \
          "input:udp dport 53 accept|input:meta l4proto tcp accept|input:ip protocol 47 accept|input:udp sport { 53, 5353 } udp dport 443 ct state new counter name c_udp_amp drop|input:ip saddr 198.51.100.9 meta l4proto udp update @oudp4 { ip saddr limit rate over 9/second } drop" \
          "$(lost_rules "$T/hand3.nft" "$T/off.nft" | tr '\t' ':' | paste -sd'|' -)"
fi

echo
echo "итого: ok=$PASS fail=$FAIL"
[[ "$FAIL" -eq 0 ]]
