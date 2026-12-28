set -eu
export DEBIAN_FRONTEND=noninteractive
printf 'path-exclude=/usr/share/doc/*\npath-exclude=/usr/share/man/*\n' >/etc/dpkg/dpkg.cfg.d/banka
apt-get update -q
apt-get install -qy --no-install-recommends \
    bash-completion build-essential bzip2 ca-certificates curl dnsutils fd-find file fzf gh git \
    git-lfs gnupg iproute2 iputils-ping jq less libssl-dev lsof make nano openssh-client patch \
    pkg-config procps psmisc python3 python3-dev python3-pip python3-venv ripgrep rsync sqlite3 \
    strace sudo tmux tree unzip vim-tiny wget xz-utils zip zstd
ln -sf /usr/bin/fdfind /usr/local/bin/fd

dir=https://nodejs.org/dist/latest-v24.x
tarball=$(curl -fsSL "$dir/SHASUMS256.txt" | grep 'linux-x64.tar.xz$')
name=${tarball##* }
curl -fsSL "$dir/$name" -o "/tmp/$name"
(cd /tmp && echo "$tarball" | sha256sum -c -)
tar -xJf "/tmp/$name" -C /usr/local --strip-components=1 --no-same-owner \
    --exclude=CHANGELOG.md --exclude=README.md --exclude=LICENSE
rm "/tmp/$name"
corepack enable || true
curl -fsSL https://astral.sh/uv/install.sh | env UV_INSTALL_DIR=/usr/local/bin UV_NO_MODIFY_PATH=1 sh

git config --system safe.directory '*'
git config --system init.defaultBranch main
# `banka secret set github` puts a placeholder into $GH_TOKEN, which works for git as well.
git config --system credential.https://github.com.helper \
    '!f() { [ -z "$GH_TOKEN" ] || printf "username=x-access-token\npassword=%s\n" "$GH_TOKEN"; }; f'
apt-get clean
rm -rf /var/lib/apt/lists/* /var/cache/debconf/*-old /var/log/apt /var/log/dpkg.log
