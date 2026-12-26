"""Shell helpers: replace a protocol container and bring the old one back on failure.

The old container is renamed and stopped, never removed, until the new one
answers. Any exit before ac_done restores the containers, the changed files and
the image tag, so a full disk or a refused `docker run` leaves the node as it was.
"""

DNS_NET = "amnezia-dns-net"

SHELL = r'''
AC_OLD=(); AC_FILES=(); AC_NAME=; AC_IMG=; AC_IMG_ID=; AC_DNS=; AC_NEW=; AC_DONE=
# ac_swap_begin CONTAINER IMAGE: before the build moves the image tag
ac_swap_begin() {
  local left
  AC_NAME=$1; AC_IMG=$2
  AC_IMG_ID=$(sudo docker image inspect -f '{{.Id}}' "$AC_IMG" 2>/dev/null || true)
  trap ac_swap_exit EXIT
  # the node rebooted in the middle of an earlier replacement
  if ! sudo docker container inspect "$AC_NAME" >/dev/null 2>&1; then
    left=$(sudo docker ps -a --format '{{.Names}}' | grep -E "^$AC_NAME-previous-[0-9]+$" | head -n 1 || true)
    if [ -n "$left" ]; then
      sudo docker rename "$left" "$AC_NAME" && sudo docker start "$AC_NAME" >/dev/null || true
    fi
  fi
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
