set -eu
need=
for tool in bash curl git tar; do
    command -v "$tool" >/dev/null || need="$need $tool"
done
[ -e /etc/ssl/certs/ca-certificates.crt ] || [ -e /etc/pki/tls/certs/ca-bundle.crt ] || need="$need ca-certificates"
if [ -n "$need" ]; then
    if command -v apt-get >/dev/null; then
        export DEBIAN_FRONTEND=noninteractive
        apt-get update -q
        apt-get install -qy --no-install-recommends $need
        rm -rf /var/lib/apt/lists/*
    elif command -v apk >/dev/null; then
        apk add --no-cache $need
    elif command -v dnf >/dev/null; then
        dnf install -y $need
    elif command -v zypper >/dev/null; then
        zypper --non-interactive install $need
    elif command -v pacman >/dev/null; then
        pacman -Sy --noconfirm $need
    else
        echo "cannot install$need: unknown package manager" >&2
        exit 1
    fi
fi
if ! command -v sudo >/dev/null; then
    { command -v apt-get && apt-get update -q && apt-get install -qy --no-install-recommends sudo &&
        rm -rf /var/lib/apt/lists/*; } || { command -v apk && apk add --no-cache sudo; } ||
        { command -v dnf && dnf install -y sudo; } || echo "continuing without sudo"
fi
mkdir -p /etc/ssl/certs
[ -e /etc/ssl/certs/ca-certificates.crt ] ||
    cp /etc/pki/tls/certs/ca-bundle.crt /etc/ssl/certs/ca-certificates.crt
command -v git >/dev/null && git config --system safe.directory '*'
