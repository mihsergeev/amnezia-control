"""Shell helpers: replace a protocol container and bring the old one back on failure.

The old container is renamed and stopped, never removed, until the new one
answers. Any exit before ac_done restores the containers, the changed files and
the image tag, so a full disk or a refused `docker run` leaves the node as it was.
"""

DNS_NET = "amnezia-dns-net"

# The node rebooted in the middle of an earlier replacement. Both containers have
# restart=always, so either of them may have taken the port: the running one
# keeps the main name, the other goes.
RECOVER = r'''
ac_recover() {
  local left main old
  left=$(sudo docker ps -a --format '{{.Names}}' | grep -E "^$1-previous-[0-9]+$" | head -n 1 || true)
  [ -n "$left" ] || return 0
  if sudo docker container inspect "$1" >/dev/null 2>&1; then
    main=$(sudo docker container inspect -f '{{.State.Running}}' "$1") || return 0
    old=$(sudo docker container inspect -f '{{.State.Running}}' "$left") || return 0
    case "$main $old" in
      "true false") sudo docker rm "$left" >/dev/null || true; return 0 ;;
      "false true") sudo docker rm "$1" >/dev/null || return 0 ;;
      *) return 0 ;;
    esac
  fi
  sudo docker rename "$left" "$1" && sudo docker start "$1" >/dev/null
}
'''.strip()

SHELL = RECOVER + "\n" + r'''
AC_PUB=(); AC_BIND=()
AC_BINDINGS='{{range $k, $v := .HostConfig.PortBindings}}{{range $v}}{{printf "%s|%s|%s\n" $k .HostIp .HostPort}}{{end}}{{end}}'
AC_OLD=(); AC_FILES=(); AC_NAME=; AC_IMG=; AC_IMG_ID=; AC_DNS=; AC_NEW=; AC_DONE=
# ac_swap_begin CONTAINER IMAGE: before the build moves the image tag
ac_swap_begin() {
  AC_NAME=$1; AC_IMG=$2
  AC_IMG_ID=$(sudo docker image inspect -f '{{.Id}}' "$AC_IMG" 2>/dev/null || true)
  trap ac_swap_exit EXIT
  ac_recover "$AC_NAME" || true
}
# ac_publish SOURCE PORT PROTO HOST_PORT [move]: arguments for `docker run`. The
# address and port published by SOURCE stay, HOST_PORT is for a new container;
# "move" changes the port and keeps the address
ac_publish() {
  local key ip host spec bind=
  AC_PUB=(); AC_BIND=()
  [ -z "$1" ] || bind=$(sudo docker container inspect -f "$AC_BINDINGS" "$1" 2>/dev/null || true)
  while IFS='|' read -r key ip host; do
    if [ "$key" != "$2/$3" ] || [ -z "$host" ]; then continue; fi
    [ -z "${5:-}" ] || host=$4
    case " ${AC_BIND[*]} " in *" $ip|$host "*) continue ;; esac
    case "$ip" in *:*) spec="[$ip]:" ;; ?*) spec="$ip:" ;; *) spec= ;; esac
    AC_PUB+=(-p "$spec$host:$2/$3"); AC_BIND+=("$ip|$host")
  done <<< "$bind"
  if [ "${#AC_PUB[@]}" = 0 ]; then AC_PUB=(-p "$4:$2/$3"); AC_BIND=("|$4"); fi
}
# ac_port_taken PROTO OWN...: a running container of someone else on the same address and port
ac_port_taken() {
  local proto=$1 entry ip host other theirs key i h
  shift
  for entry in "${AC_BIND[@]}"; do
    ip=${entry%%|*}; host=${entry#*|}
    for other in $(sudo docker ps --filter "publish=$host/$proto" --format '{{.Names}}' 2>/dev/null); do
      case " $* " in *" $other "*) continue ;; esac
      theirs=$(sudo docker container inspect -f "$AC_BINDINGS" "$other" 2>/dev/null || true)
      while IFS='|' read -r key i h; do
        if [ "${key#*/}" != "$proto" ] || [ "$h" != "$host" ]; then continue; fi
        case "$ip" in ""|0.0.0.0|::) echo "$other"; return 0 ;; esac
        case "$i" in ""|0.0.0.0|::|"$ip") echo "$other"; return 0 ;; esac
      done <<< "$theirs"
    done
  done
}
# ac_open PROTO: published ports in ufw and firewalld. No --reload: it drops runtime rules
ac_open() {
  local entry host
  for entry in "${AC_BIND[@]}"; do
    case "${entry%%|*}" in 127.*|::1) continue ;; esac
    host=${entry#*|}
    if command -v ufw >/dev/null 2>&1; then
      sudo ufw allow "$host/$1" >/dev/null 2>&1 || true
      sudo ufw route allow proto "$1" from any to any port "$host" >/dev/null 2>&1 || true
    fi
    if command -v firewall-cmd >/dev/null 2>&1; then
      sudo firewall-cmd --permanent --add-port="$host/$1" >/dev/null 2>&1 \
        && sudo firewall-cmd --add-port="$host/$1" >/dev/null 2>&1 || true
    fi
  done
}
# ac_keep FILE: the file is about to change
ac_keep() {
  if sudo test -f "$1"; then
    sudo cp -a -- "$1" "$1.ac-previous" || return 1
    AC_FILES+=("old|$1")
  else
    AC_FILES+=("new|$1")
  fi
}
# ac_set_aside CONTAINER...: names or ids
ac_set_aside() {
  local id name run nets
  for id in "$@"; do
    name=$(sudo docker container inspect -f '{{.Name}}' "$id") || return 1
    name=${name#/}
    run=$(sudo docker container inspect -f '{{.State.Running}}' "$id") || return 1
    nets=$(sudo docker container inspect -f '{{range $n, $_ := .NetworkSettings.Networks}}{{$n}} {{end}}' "$id") || return 1
    case " $nets " in *" @DNS@ "*) AC_DNS=@DNS@ ;; esac
    sudo docker rename "$id" "$name-previous-$$" || return 1
    AC_OLD+=("$run|$name")
    if [ "$run" = true ]; then sudo docker stop -t 2 "$name-previous-$$" >/dev/null || return 1; fi
  done
}
# clients of the Amnezia application use the resolver in this network
ac_dns() {
  [ -z "$AC_DNS" ] || sudo docker network connect "$AC_DNS" "$AC_NAME" >/dev/null
}
ac_done() {
  local entry
  AC_DONE=1
  for entry in "${AC_OLD[@]}"; do sudo docker rm "${entry#*|}-previous-$$" >/dev/null || true; done
  for entry in "${AC_FILES[@]}"; do sudo rm -f -- "${entry#*|}.ac-previous" || true; done
}
ac_swap_exit() {
  local rc=$? entry file bad=
  trap - EXIT ERR
  set +e
  [ -z "$AC_DONE" ] || exit "$rc"
  if [ "${#AC_OLD[@]}" -gt 0 ] && [ -n "$AC_NEW" ]; then sudo docker rm -f "$AC_NAME" >/dev/null 2>&1; fi
  for entry in "${AC_FILES[@]}"; do
    file=${entry#*|}
    if [ "${entry%%|*}" = old ]; then sudo mv -f -- "$file.ac-previous" "$file" || bad=1
    elif [ "${#AC_OLD[@]}" -gt 0 ]; then sudo rm -f -- "$file"; fi
  done
  [ -z "$AC_IMG_ID" ] || sudo docker tag "$AC_IMG_ID" "$AC_IMG" >/dev/null 2>&1
  for entry in "${AC_OLD[@]}"; do
    file=${entry#*|}
    sudo docker rename "$file-previous-$$" "$file" || bad=1
    if [ "${entry%%|*}" = true ]; then sudo docker start "$file" >/dev/null || bad=1; fi
  done
  if [ "${#AC_OLD[@]}" -gt 0 ]; then
    if [ -z "$bad" ]; then echo "прежний контейнер возвращен"
    else echo "прежний контейнер вернуть не удалось, проверьте docker ps -a на сервере"; fi
  fi
  exit "$rc"
}
'''.replace("@DNS@", DNS_NET).strip()
