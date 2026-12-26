"""Shared pieces of node-side image builds: package mirrors and a time limit.

The Alpine CDN is unusably slow from some networks: apk keeps the connection
open and the build never ends. Mirrors serve the same signed packages, apk
checks the signatures with the keys of the base image.
"""

APK_MIRRORS = (
    "mirror.leaseweb.com/alpine",
    "ftp.halifax.rwth-aachen.de/alpine",
)
BUILD_MINUTES = 20
# timeout inside sudo: sudo before 1.9.13 does not pass on a TERM sent from its own
# process group, so docker build went on and kept the script waiting
DOCKER_BUILD = f"sudo timeout --kill-after=10s {BUILD_MINUTES * 60}s docker build"
TIMED_OUT = (
    f"сборка образа не уложилась в {BUILD_MINUTES} минут: нода слишком медленно "
    "скачивает файлы. Рабочий контейнер не тронут"
)


def apk_add(packages: str, *, upgrade: bool = False) -> str:
    """Shell command for a Dockerfile RUN or a quoted sh -c: no single quotes here.

    The first attempt uses the repositories of the image as they are.
    """
    apk = "timeout $t apk {} --no-cache --repositories-file /tmp/apk-repos"
    run = f"{apk.format('add')} {packages}"
    if upgrade:
        run = f"{apk.format('upgrade')} && {run}"
    return (
        "{ apk_ok=; t=120; cp /etc/apk/repositories /tmp/apk-repos; "
        f"for m in {' '.join(APK_MIRRORS)} none; do "
        f"if {run}; then apk_ok=1; break; fi; "
        'echo "apk: failed or too slow, next mirror: $m" >&2; t=240; '
        '[ "$m" != none ] || break; '
        'sed "s#^http.*/v#https://$m/v#" /etc/apk/repositories > /tmp/apk-repos; '
        'done; rm -f /tmp/apk-repos; [ -n "$apk_ok" ]; }'
    )
