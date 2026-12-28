#!/usr/bin/env bash
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
version=$(cat "$here/VERSION")
sha256=$(cat "$here/SHA256")
out=$(mkdir -p "${1:-$here/../dist}" && cd "${1:-$here/../dist}" && pwd)
cache=${BANKA_KERNEL_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/banka-kernel}
format=${FORMAT:-vmlinux}
jobs=${JOBS:-$(nproc)}
patches=("$here"/patches/*.patch ${EXTRA_PATCH:+"$EXTRA_PATCH"})
patched=$version-$(cat "${patches[@]}" | sha256sum | head -c 8)
src=$cache/linux-$patched
build=${BUILD_DIR:-$cache/build-$patched-$format}

mkdir -p "$cache" "$build"
if [[ ! -d $src ]]; then
    tarball=$cache/linux-$version.tar.xz
    if [[ ! -f $tarball ]]; then
        curl -fL --retry 5 --retry-all-errors -o "$tarball.part" \
            "https://cdn.kernel.org/pub/linux/kernel/v${version%%.*}.x/linux-$version.tar.xz"
        mv "$tarball.part" "$tarball"
    fi
    echo "$sha256  $tarball" | sha256sum -c -
    # Unfinished sources must not look like finished ones.
    rm -rf "$src.part" && mkdir "$src.part"
    tar -xf "$tarball" -C "$src.part" --strip-components=1
    for p in "${patches[@]}"; do
        patch -d "$src.part" -p1 <"$p"
    done
    mv "$src.part" "$src"
fi

fragment=$build/banka.config
cat "$here/banka-x86_64.config" ${EXTRA_CONFIG:+"$EXTRA_CONFIG"} >"$fragment"

# Reproducible output: no build host, user or time in the image.
export KBUILD_BUILD_USER=banka KBUILD_BUILD_HOST=banka
export KBUILD_BUILD_TIMESTAMP="2026-01-01 00:00:00 UTC" KBUILD_BUILD_VERSION=1

make -s -C "$src" O="$build" KCONFIG_ALLCONFIG="$fragment" allnoconfig

# Kconfig silently drops options with unmet dependencies; make that an error.
missing=0
while read -r want; do
    key=${want%%=*}
    last=$(grep "^$key=" "$fragment" | tail -n1)
    [[ $want == "$last" ]] || continue
    if [[ $want == *=n ]]; then
        ! grep -q "^$key=" "$build/.config" && continue
    elif grep -qxF "$want" "$build/.config"; then
        continue
    fi
    echo "error: $want not honoured (got: $(grep -E "^(# )?$key[= ]" "$build/.config" || echo unset))" >&2
    missing=1
done < <(grep '^CONFIG_' "$fragment")
[[ $missing == 0 || -n ${ALLOW_MISSING:-} ]] || exit 1
[[ -z ${CONFIG_ONLY:-} ]] || exit 0

if [[ $format == bzImage ]]; then
    make -s -C "$src" O="$build" -j"$jobs" bzImage
    cp "$build/arch/x86/boot/bzImage" "$out/"
    exit 0
fi

make -s -C "$src" O="$build" -j"$jobs" vmlinux
strip --strip-all -o "$out/vmlinux" "$build/vmlinux"
if command -v zstd >/dev/null; then
    zstd -q -f -19 -T0 "$out/vmlinux" -o "$out/vmlinux.zst"
fi
ls -l "$out"/vmlinux*
