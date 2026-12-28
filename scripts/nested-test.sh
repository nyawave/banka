#!/usr/bin/env bash
set -euo pipefail

scratch=$(cd "$1" && pwd); shift
: "${L1_KERNEL:?path to the bzImage of the L1 kernel}"
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
mkdir -p "$work/root/bin"
cp "$(command -v busybox)" "$work/root/bin/busybox"
printf '%q ' "$@" >"$work/root/command"
printf '%s' "$PWD" >"$work/root/cwd"
cat >"$work/root/init" <<'INIT'
#!/bin/busybox sh
b=/bin/busybox
$b mkdir -p /proc /sys /dev /lower /rw /new
$b mount -t proc proc /proc; $b mount -t sysfs sys /sys; $b mount -t devtmpfs dev /dev
$b mount -t 9p -o trans=virtio,version=9p2000.L,ro,cache=loose,msize=512000 root /lower
$b mount -t tmpfs tmpfs /rw; $b mkdir /rw/u /rw/w
$b mount -t overlay -o lowerdir=/lower,upperdir=/rw/u,workdir=/rw/w ov /new
for d in proc sys dev; do $b mount --move /$d /new/$d; done
$b mkdir -p /new/scratch /new/dev/shm /new/dev/pts
$b mount -t 9p -o trans=virtio,version=9p2000.L,cache=none,msize=512000 scratch /new/scratch
$b mount -t tmpfs tmpfs /new/tmp; $b mount -t tmpfs tmpfs /new/run; $b mount -t tmpfs tmpfs /new/dev/shm
$b mount -t devpts devpts /new/dev/pts
for l in fd:/proc/self/fd stdin:/proc/self/fd/0 stdout:/proc/self/fd/1 stderr:/proc/self/fd/2; do $b ln -sf ${l#*:} /new/dev/${l%%:*}; done
$b ifconfig lo up; $b ifconfig eth0 10.0.2.15 up 2>/dev/null; $b route add default gw 10.0.2.2 2>/dev/null
cmd=$($b cat /command); cwd=$($b cat /cwd)
$b chroot /new /bin/bash -c "export HOME=/root PATH=$HOST_PATH; cd '$cwd'; $cmd; echo \$? >/scratch/.exit" </dev/null
$b sync; $b poweroff -f
INIT
sed -i "s#\$HOST_PATH#$PATH#" "$work/root/init"
chmod +x "$work/root/init"
(cd "$work/root" && find . | cpio -o -H newc --quiet) >"$work/initrd"
rm -f "$scratch/.exit"
timeout "${TIMEOUT:-600}" qemu-system-x86_64 -M q35 -accel tcg,thread=multi -cpu "${L1_CPU:-EPYC,+svm,+npt}" \
    -smp "${L1_CPUS:-4}" -m "${L1_MEMORY:-4096}" -nographic -no-reboot -netdev user,id=n0 -device virtio-net-pci,netdev=n0,romfile= \
    -kernel "$L1_KERNEL" -initrd "$work/initrd" \
    -append "console=ttyS0 quiet loglevel=4 mitigations=off tsc=reliable" \
    -virtfs local,path=/,mount_tag=root,security_model=none,readonly=on,multidevs=remap \
    -virtfs local,path="$scratch",mount_tag=scratch,security_model=none \
    2> >(grep -v "TCG doesn't support" >&2)
exit "$(cat "$scratch/.exit" 2>/dev/null || echo 1)"
