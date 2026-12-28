set -eu
has() { command -v "$1" >/dev/null; }
unsupported() {
    echo "--docker is not supported on this image: $1" >&2
    exit 1
}

if has apt-get; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -q
    # What belongs to `docker.io` and what has a package of its own depends on the release.
    packages="docker.io iptables"
    for p in docker-cli docker-buildx; do
        ! apt-cache show "$p" >/dev/null 2>&1 || packages="$packages $p"
    done
    for p in docker-compose-v2 docker-compose; do
        if apt-cache show "$p" >/dev/null 2>&1; then
            packages="$packages $p"
            break
        fi
    done
    apt-get install -qy --no-install-recommends $packages
    apt-get clean
    rm -rf /var/lib/apt/lists/*
elif has apk; then
    apk add --no-cache docker docker-cli-buildx docker-cli-compose iptables
elif has dnf; then
    dnf install -y moby-engine iptables || unsupported "there is no package moby-engine"
    for p in docker-cli docker-buildx docker-compose; do
        has "$p" || dnf install -y "$p" || echo "continuing without $p"
    done
elif has zypper; then
    zypper --non-interactive install docker docker-buildx docker-compose iptables
elif has pacman; then
    pacman -Sy --noconfirm docker docker-buildx docker-compose iptables
else
    unsupported "unknown package manager"
fi
has dockerd || unsupported "its docker package contains no dockerd"

user=$(awk -F: '$3 == 1000 { print $1; exit }' /etc/passwd)
grep -q '^docker:' /etc/group || groupadd -r docker 2>/dev/null || addgroup -S docker
if has usermod; then
    usermod -aG docker "$user"
else
    addgroup "$user" docker
fi
