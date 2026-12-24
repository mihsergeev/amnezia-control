#!/bin/sh
# Процесс панели держит SSH-ключ ко всем нодам, поэтому работает не от root.
# Root нужен только на старте: отдать /data пользователю панели (у установок
# до 0.57 файлы там созданы root'ом), после чего права сбрасываются. От root
# панель не запускается никогда: не вышло отдать файлы - контейнер падает
# и пишет, что сделать.
set -e
APP_UID=10001

as_app() {
  setpriv --reuid="$APP_UID" --regid="$APP_UID" --clear-groups "$@"
}

# что в /data не принадлежит панели или ей не видно (первые строки);
# ./data/postgres в compose лежит внутри того же каталога, это база со своим
# владельцем, ее не трогаем. ./data/caddy - ключи TLS/ACME контейнера caddy
# (compose.tls.yml): процессу панели они не нужны, отдавать их ему нельзя.
# heartbeat панель перезаписывает сама
foreign() {
  as_app find /data -mindepth 1 \( -path '/data/postgres*' -o -path '/data/pgdata*' -o -path /data/caddy -o -path /data/heartbeat \) \
    -prune -o ! -user "$APP_UID" -print 2>&1 | head -n 5
}

# Каталоги базы и caddy docker монтирует с хоста от root. Пока /data принадлежал
# панели, ее процесс мог подменить их символьной ссылкой на любой каталог хоста.
# Поэтому сам /data - root с группой панели и sticky-битом: свои файлы панель
# создает и меняет, чужие переименовать или удалить не может.
lock_data() {
  chown "0:$APP_UID" /data 2>/dev/null && chmod g+rwx,+t /data 2>/dev/null &&
    as_app sh -c 'test -w /data && test -x /data' || return 1
  for d in postgres caddy; do
    [ -e "/data/$d" ] || [ -L "/data/$d" ] || mkdir -m 755 "/data/$d" 2>/dev/null || true
  done
  # пульс от старой версии мог остаться от root: заменить его панель уже не
  # сможет. Содержимое не читаем, ссылку не разыменовываем
  [ ! -e /data/heartbeat ] || chown -h "$APP_UID:$APP_UID" /data/heartbeat 2>/dev/null || true
}

if [ "$(id -u)" = "0" ]; then
  [ -d /data ] || mkdir /data
  if ! lock_data; then
    # NFS и подобное: владельца не сменить, работаем как раньше
    echo "acontrol: каталог /data не удалось закрыть от подмены, продолжаю с прежними правами" >&2
    chown "$APP_UID:$APP_UID" /data 2>/dev/null || true
  fi
  if [ -n "$(foreign)" ]; then
    # root здесь без DAC_OVERRIDE и DAC_READ_SEARCH, т.е. проходит только свои
    # каталоги: у старых установок там все от root, а в закрытые каталоги
    # панели он не попадет, но там и так все ее. -depth отдает каталог после
    # содержимого, чтобы прерванный старт не оставил каталог панели с чужими
    # файлами внутри. Что не вышло, покажет повторная проверка
    find /data -mindepth 1 -depth ! -path '/data/postgres*' ! -path '/data/pgdata*' \
      ! -path /data/caddy ! -path '/data/caddy/*' ! -path /data/heartbeat \
      ! -user "$APP_UID" -exec chown -h "$APP_UID:$APP_UID" {} + 2>/dev/null || true
    left=$(foreign)
    if [ -n "$left" ]; then
      echo "acontrol: в /data есть файлы не пользователя панели ($APP_UID), отдать их не вышло:" >&2
      echo "$left" >&2
      echo "acontrol: контейнеру нужны cap_add CHOWN, SETUID, SETGID (см. compose.yml), либо на хосте в каталоге панели:" >&2
      echo "acontrol:   sudo find data \\( -path 'data/postgres*' -o -path 'data/pgdata*' -o -path data/caddy -o -path data/heartbeat \\) -prune -o -exec chown -h $APP_UID:$APP_UID {} +" >&2
      exit 1
    fi
  fi
  exec setpriv --reuid="$APP_UID" --regid="$APP_UID" --clear-groups \
    env HOME=/data "$@"
fi
exec "$@"
