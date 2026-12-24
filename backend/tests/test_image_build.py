"""Package mirrors of node-side image builds, without Docker or the network."""

import shutil
import subprocess

import pytest

from app import deploy, image_build, native_deploy, openvpn, xray

# as shipped in the official alpine:3.25 image; older ones use dl-cdn.alpinelinux.org/alpine
DEFAULTS = ("cdn.alpinelinux.org", "dl-cdn.alpinelinux.org/alpine")
FAKES = r"""
timeout() { echo "limit $1" >> calls; shift; "$@"; }
apk() {
    echo "apk $*" >> calls; cat repos >> calls
    ! grep -qE "$SLOW" repos
}
"""


@pytest.mark.skipif(shutil.which("bash") is None, reason="Bash is required")
@pytest.mark.parametrize("default", DEFAULTS)
@pytest.mark.parametrize("slow,served_by", [
    ("nothing", 0), ("cdn", 1), ("cdn|leaseweb", 2), ("alpine", None),
])
def test_apk_moves_to_the_next_mirror(tmp_path, default, slow, served_by):
    repositories = f"https://{default}/v3.25/main\nhttps://{default}/v3.25/community\n"
    sources = (default, *image_build.APK_MIRRORS)
    (tmp_path / "repositories").write_text(repositories, encoding="utf-8", newline="\n")
    command = image_build.apk_add("git make").replace("/etc/apk/repositories", "repositories").replace(
        "/tmp/apk-repos", "repos")
    result = subprocess.run(
        [shutil.which("bash"), "-s"], input=f"SLOW='{slow}'\n{FAKES}\n{command} && echo READY\n".encode(),
        cwd=tmp_path, capture_output=True, timeout=20,
    )
    calls = (tmp_path / "calls").read_text(encoding="utf-8").splitlines()
    tried = [line for line in calls if line.endswith("/v3.25/main")]
    count = len(sources) if served_by is None else served_by + 1
    assert tried == [f"https://{mirror}/v3.25/main" for mirror in sources[:count]]
    assert [line for line in calls if line.startswith("limit")] == ["limit 120", "limit 240", "limit 240"][:count]
    assert (b"READY" in result.stdout) == (served_by is not None)
    assert (tmp_path / "repositories").read_text(encoding="utf-8") == repositories
    assert not (tmp_path / "repos").exists()


@pytest.mark.parametrize("dockerfile", [
    deploy._dockerfile_v3(), deploy._dockerfile_v3_prebuilt(), native_deploy.WG_DOCKERFILE,
    native_deploy.OVPN_DOCKERFILE, openvpn._OVPN_DOCKERFILE, xray._XRAY_DOCKERFILE,
])
def test_every_image_can_use_the_mirrors(dockerfile):
    assert "RUN apk " not in dockerfile
    assert dockerfile.count("RUN { apk_ok=;") == dockerfile.count("FROM ") >= 1


def test_mirror_command_fits_into_single_quotes():
    assert "'" not in image_build.apk_add("git make", upgrade=True)
