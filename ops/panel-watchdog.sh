#!/bin/bash
# Хостовый сторож Amnezia Control (dead-man's-switch, вне docker).
#
# Панель не может сама сообщить о собственной смерти по своему же каналу, поэтому
# нужен наблюдатель ВНЕ её процесса. Этот скрипт — такой наблюдатель на самом
# хосте панели: он читает «пульс», который панель пишет раз в минуту в
# $ACONTROL_HEARTBEAT (backend/app/heartbeat.py), и НЕЗАВИСИМО шлёт в
# Telegram/webhook, если:
#   • пульс протух (>MAX_AGE) — контейнер/БД мертвы или зависли;
#   • alerts_ok=0 — self-тест канала алертов панели не прошёл.
# Креды (токен/чат/зеркало) берёт из самого пульса, поэтому достучится даже когда
# панель и БД уже не отвечают. Алертит только на переходе (без спама).
#
# НАСТРОЙКА через переменные окружения (по умолчанию значения ниже):
#   ACONTROL_DIR         каталог установки панели (где compose.yml и data/),
#                        по умолчанию /app/acontrol
#   ACONTROL_HEARTBEAT   файл пульса, по умолчанию $ACONTROL_DIR/data/heartbeat
#   ACONTROL_WD_DIR      куда сторож пишет свое состояние, по умолчанию /lib65/acontrol
#   ACONTROL_WD_STATE    файл состояния, по умолчанию $ACONTROL_WD_DIR/watchdog.state
#   ACONTROL_HB_MAX_AGE  через сколько секунд пульс считается протухшим (600)
#   ACONTROL_WD_STRIKES  сколько проверок подряд с проблемой до тревоги (2)
# Свои пути можно задать прямо в строке cron, например:
#   */5 * * * * root ACONTROL_DIR=/opt/acontrol ACONTROL_WD_DIR=/var/lib/acontrol /opt/acontrol/ops/panel-watchdog.sh
#
# УСТАНОВКА с путями по умолчанию (на хосте панели, от root):
#   install -D -m755 ops/panel-watchdog.sh /lib65/acontrol/panel-watchdog.sh
#   echo '*/5 * * * * root /lib65/acontrol/panel-watchdog.sh' > /etc/cron.d/acontrol-watchdog
#   chmod 644 /etc/cron.d/acontrol-watchdog

set -u
ACONTROL_DIR="${ACONTROL_DIR:-/app/acontrol}"
HB="${ACONTROL_HEARTBEAT:-$ACONTROL_DIR/data/heartbeat}"
WD_DIR="${ACONTROL_WD_DIR:-/lib65/acontrol}"
STATE="${ACONTROL_WD_STATE:-$WD_DIR/watchdog.state}"
MAX_AGE="${ACONTROL_HB_MAX_AGE:-600}"
STRIKES="${ACONTROL_WD_STRIKES:-2}"                       # проверок ПОДРЯД с проблемой до тревоги
NOW=$(date +%s)

# Пульс пишет контейнер, а сторож работает от root: читаем только обычный файл,
# не символьную ссылку (на чужой файл) и не FIFO (grep ждал бы вечно), и с таймаутом.
hb_ok(){ [ -f "$HB" ] && [ ! -L "$HB" ]; }
val(){ hb_ok && timeout 5 grep -m1 "^$1=" "$HB" 2>/dev/null | cut -d= -f2-; }

# {"text": ...} для вебхука. Раньше экранировали sed'ом построчно, переводы
# строк оставались как есть, и JSON многострочной карточки был битым всегда.
# python3 или jq, без них - экранирование самим bash
json_text(){
  if command -v python3 >/dev/null 2>&1; then
    printf '%s' "$1" | python3 -c 'import json, sys; print(json.dumps({"text": sys.stdin.read()}, ensure_ascii=False))'
  elif command -v jq >/dev/null 2>&1; then
    printf '%s' "$1" | jq -cRs '{text: .}'
  else
    local s=$1
    s=${s//\\/\\\\}; s=${s//\"/\\\"}
    s=${s//$'\n'/\\n}; s=${s//$'\r'/\\r}; s=${s//$'\t'/\\t}
    printf '{"text": "%s"}' "$s"
  fi
}

# 0 - сообщение принял хотя бы один канал
send(){
  local msg="$1" token chat topic api hook sent=1
  token=$(val tg_token); chat=$(val tg_chat); topic=$(val tg_topic); api=$(val tg_api); hook=$(val webhook)
  [ -z "$api" ] && api="https://api.telegram.org"
  # The heartbeat is written from inside the container and this script runs as
  # root: a value is only ever a URL for --url, never an argument curl could read
  # as an option (-K file, -o file). Anything else is skipped.
  web_url "$api" || api=""
  web_url "$hook" || hook=""
  [[ "$token" =~ ^[0-9]+:[A-Za-z0-9_-]+$ ]] || token=""
  if [ -n "$api" ] && [ -n "$token" ] && [ -n "$chat" ]; then
    # topic of a group with topics, digits only; without it the message goes to General
    local thread=()
    case "$topic" in ''|*[!0-9]*) ;; *) thread=(--data-urlencode "message_thread_id=$topic") ;; esac
    # -g: скобки и фигурные скобки в адресе - текст, а не шаблон curl
    curl -q -g -s -f --max-time 15 --proto =https,http --url "$api/bot$token/sendMessage" \
      --data-urlencode "chat_id=$chat" ${thread[@]+"${thread[@]}"} --data-urlencode "text=$msg" \
      --data-urlencode "disable_web_page_preview=true" >/dev/null 2>&1 && sent=0
  fi
  if [ -n "$hook" ]; then
    curl -q -g -s -f --max-time 15 --proto =https,http -H 'Content-Type: application/json' \
      --data "$(json_text "$msg")" --url "$hook" >/dev/null 2>&1 && sent=0
  fi
  return "$sent"
}

# http(s) URL without spaces or quotes: the only form the panel accepts.
WEB_URL_RE='^https?://[^[:space:]"'\''\\<>`]+$'
web_url(){ [[ "$1" =~ $WEB_URL_RE ]]; }

# язык алертов из пульса (настройка алертов панели), без пульса - русский
lang=$(val lang)
say(){ if [ "$lang" = en ]; then printf '%s' "$2"; else printf '%s' "$1"; fi; }

# проблема карточкой, как алерты панели: уровень, заголовок, подробность
problem=""
kind=""  # dead - панель молчит, channel - жива, но сломан канал алертов
if ! hb_ok; then
  problem="🔴|$(say 'Панель не пишет пульс' 'The panel writes no heartbeat')|$(say     'файла heartbeat нет, похоже, панель не запущена' 'no heartbeat file, the panel is probably not running')"
  kind=dead
else
  ts=$(val ts); ok=$(val alerts_ok)
  # digits only: bash arithmetic would run $(...) hidden in an array index
  case "$ts" in ''|*[!0-9]*) ts=0 ;; esac
  age=$(( NOW - ts ))
  if [ "${ts:-0}" -eq 0 ] || [ "$age" -gt "$MAX_AGE" ]; then
    problem="🔴|$(say "Панель молчит $(( age / 60 )) мин" "The panel is silent for $(( age / 60 )) min")|$(say       'контейнер или база упали либо зависли' 'the container or the database is down or stuck')"
    kind=dead
  elif [ "$ok" = "0" ]; then
    problem="⚠️|$(say 'Канал алертов сломан' 'The alert channel is broken')|$(say       'панель жива, но Telegram не отвечает или токен неверный' 'the panel is up, but Telegram does not answer or the token is wrong')"
    kind=channel
  fi
fi

# какая именно панель (из пульса): в один чат пишут несколько панелей, первая
# строка алерта - домен панели, ссылка - последней строкой
panel=$(val panel)
host=${panel#*://}; host=${host%%/*}
[ -z "$host" ] && host="$(hostname)"

card(){  # card "уровень|заголовок|подробность"
  local level title detail
  IFS='|' read -r level title detail <<< "$1"
  printf '%s🚑 %s\n%s' "$level" "$host" "$title"
  [ -n "$detail" ] && printf '\n%s' "$detail"
  [ -n "$panel" ] && printf '\n%s' "$panel"
}

# Дебаунс: тревогу шлём лишь после STRIKES проверок ПОДРЯД с проблемой — чтобы
# кратковременные события (рестарт панели при деплое, разовый блип канала) не
# будили сторожа. Состояние: строка1 = о чем уже сообщили (ok|dead|channel),
# строка2 = стрик, строка3 = вид проблемы, которую считает стрик. Виды раздельно:
# иначе после "сломан канал" сторож промолчал бы о смерти самой панели.
# Диск полон - обычная причина упавшей панели, и тогда состояние не записать:
# серия не набиралась бы никогда. Запасная копия лежит в /run (память).
SPARE="/run/$(printf %s "${STATE#/}" | tr / _)"
[ -s "$SPARE" ] && STATE_FROM="$SPARE" || STATE_FROM="$STATE"
alerted=$(sed -n 1p "$STATE_FROM" 2>/dev/null); [ -z "$alerted" ] && alerted=ok
strikes=$(sed -n 2p "$STATE_FROM" 2>/dev/null); case "$strikes" in ''|*[!0-9]*) strikes=0;; esac
counted=$(sed -n 3p "$STATE_FROM" 2>/dev/null)

if [ -n "$problem" ]; then
  # состояние прежней версии сторожа (problem, без вида): о текущей беде уже сообщили
  [ "$alerted" = "problem" ] && alerted=$kind
  [ -n "$counted" ] && [ "$counted" != "$kind" ] && strikes=0
  strikes=$((strikes + 1))
  if [ "$alerted" != "$kind" ] && [ "$strikes" -ge "$STRIKES" ]; then
    # не доставили - состояние не меняем, следующая проверка повторит тревогу
    send "$(card "$problem")" && alerted=$kind
  fi
else
  strikes=0
  if [ "$alerted" != "ok" ]; then
    send "$(card "✅|$(say 'Панель снова в норме' 'The panel is fine again')|")" && alerted=ok
  fi
fi
mkdir -p "$(dirname "$STATE")" 2>/dev/null
save(){ printf '%s\n%s\n%s\n' "$alerted" "$strikes" "$kind" > "$1" && [ -s "$1" ]; } 2>/dev/null
if save "$STATE"; then rm -f "$SPARE"; else save "$SPARE"; fi
