"""Установка Docker на чистую ноду из официального репозитория.

Раньше скрипт get.docker.com качался и сразу выполнялся от root: подмена ответа
давала root на ноде. Теперь ключ репозитория сверяется с известным отпечатком, а
подписи пакетов проверяет сам apt или dnf."""

import base64

DEB_SIGNER = "9DC858229FC7DD38854AE2D88D81803C0EBFCD88"
RPM_SIGNER = "060A61C51B558A7F742B77AAC52FEB6B621E9F35"
_PACKAGES = "docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin"

SCRIPT = f"""#!/bin/bash
set -euo pipefail
fail() {{ echo "docker: $1" >&2; exit 1; }}
[ -r /etc/os-release ] || fail 'unknown system, install Docker manually'
. /etc/os-release
FAMILY=""; REPO=""
case "$ID" in
  ubuntu|debian|raspbian) FAMILY=deb; REPO=$ID ;;
  fedora|centos|rhel|rocky) FAMILY=rpm; REPO=$ID ;;
  almalinux) FAMILY=rpm; REPO=alma ;;
  ol) FAMILY=rpm; REPO=oracle ;;
  *) case " ${{ID_LIKE:-}} " in
       *" ubuntu "*) FAMILY=deb; REPO=ubuntu ;;
       *" debian "*) FAMILY=deb; REPO=debian ;;
       *" rhel "*|*" centos "*) FAMILY=rpm; REPO=centos ;;
     esac ;;
esac
[ -n "$FAMILY" ] || fail "no Docker packages for $ID, install Docker manually"
URL="https://download.docker.com/linux/$REPO"
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
get_key() {{
  curl -fsSL --retry 3 --connect-timeout 15 --max-time 60 "$URL/gpg" -o "$TMP/key" || fail 'repository key download'
  mkdir -m 700 "$TMP/gnupg"
  FPR=$(GNUPGHOME="$TMP/gnupg" gpg --batch --show-keys --with-colons "$TMP/key" | awk -F: '$1=="pub"{{n++}} $1=="fpr" && !f{{f=$10}} END{{if(n==1) print f}}')
  [ "$FPR" = "$1" ] || fail 'the repository key does not match the known fingerprint'
}}
if [ "$FAMILY" = deb ]; then
  export DEBIAN_FRONTEND=noninteractive
  # on a fresh server unattended-upgrades holds the lock for minutes
  APT="apt-get -o DPkg::Lock::Timeout=300 -qq"
  $APT update
  $APT install -y ca-certificates curl gnupg
  get_key {DEB_SIGNER}
  CODENAME=${{VERSION_CODENAME:-}}
  if [ "$REPO" = ubuntu ]; then CODENAME=${{UBUNTU_CODENAME:-$CODENAME}}; fi
  if [ "$REPO" = debian ] && [ "$ID" != debian ]; then CODENAME=${{DEBIAN_CODENAME:-$CODENAME}}; fi
  [ -n "$CODENAME" ] || fail 'unknown release name, install Docker manually'
  install -d -m 755 /etc/apt/keyrings
  install -m 644 "$TMP/key" /etc/apt/keyrings/docker.asc
  echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] $URL $CODENAME stable" \\
    > /etc/apt/sources.list.d/docker.list
  chmod 644 /etc/apt/sources.list.d/docker.list
  $APT update
  $APT install -y {_PACKAGES}
else
  DNF=$(command -v dnf || command -v yum) || fail 'dnf not found'
  command -v gpg >/dev/null || "$DNF" -y -q install gnupg2
  get_key {RPM_SIGNER}
  install -m 644 "$TMP/key" /etc/pki/rpm-gpg/RPM-GPG-KEY-docker
  curl -fsSL --retry 3 --connect-timeout 15 --max-time 60 "$URL/docker-ce.repo" -o "$TMP/repo" || fail 'repository file download'
  # only the key checked above, not whatever the server returns later
  sed -i 's|^gpgkey=.*|gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-docker|; s|^gpgcheck=.*|gpgcheck=1|' "$TMP/repo"
  install -m 644 "$TMP/repo" /etc/yum.repos.d/docker-ce.repo
  "$DNF" -y -q install {_PACKAGES}
fi
if command -v systemctl >/dev/null && [ -d /run/systemd/system ]; then systemctl enable --now docker >/dev/null 2>&1 || fail 'the service did not start'; fi
command -v docker >/dev/null || fail 'not installed'
"""


def command() -> str:
    """Однострочник для скриптов установки протоколов: ненулевой код при сбое."""
    encoded = base64.b64encode(SCRIPT.encode()).decode()
    return ("{ command -v docker >/dev/null 2>&1 || "
            f"echo {encoded} | base64 -d | sudo bash >/dev/null; }}")
