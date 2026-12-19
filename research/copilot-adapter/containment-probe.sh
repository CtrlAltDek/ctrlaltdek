#!/bin/sh
# Synthetic host-boundary experiment only; this does not launch the SDK or CLI.
set -eu

if [ "$(id -u)" -eq 0 ]; then
    echo "Run as an unprivileged user with separately authenticated sudo." >&2
    exit 1
fi

sudo -n true
root=$(mktemp -d)
cleanup() {
    chmod 700 "$root"
    rm -f -- "$root/probe"
    rmdir -- "$root/var/tmp" "$root/var" "$root/etc" "$root/root" \
        "$root/run" "$root/proc" "$root/usr" "$root/tmp" "$root/sys" \
        "$root/dev" "$root"
}
trap cleanup EXIT

mkdir -p "$root/var/tmp" "$root/etc" "$root/root" "$root/run" \
    "$root/proc" "$root/usr" "$root/tmp" "$root/sys" "$root/dev"

cc -static -x c - -o "$root/probe" - <<'EOF'
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <unistd.h>

static int failed;

static void check(const char *name, int pass) {
    printf("%s: %s\n", name, pass ? "pass" : "FAIL");
    if (!pass) failed = 1;
}

static int missing(const char *path) {
    errno = 0;
    return access(path, F_OK) == -1 && errno == ENOENT;
}

static int blocked_socket(int family) {
    int fd = socket(family, SOCK_STREAM, 0);
    if (fd < 0) return 1;
    close(fd);
    return 0;
}

int main(void) {
    int fd, extra = 0;
    check("unprivileged uid", getuid() != 0 && geteuid() != 0);
    check("host home absent", missing("/home"));
    check("host configuration absent", missing("/etc/hostname"));
    check("host service socket absent", missing("/run/dbus/system_bus_socket"));
    check("shell absent", missing("/bin/sh"));
    check("synthetic host environment absent", getenv("CAD_HOST_CANARY") == NULL);
    for (fd = 3; fd < 1024; fd++) {
        if (fcntl(fd, F_GETFD) != -1 || errno != EBADF) extra++;
    }
    check("no extra descriptors below 1024", extra == 0);
    check("IPv4 socket blocked", blocked_socket(AF_INET));
    check("IPv6 socket blocked", blocked_socket(AF_INET6));
    fd = socket(AF_UNIX, SOCK_STREAM, 0);
    check("Unix socket available", fd >= 0);
    if (fd >= 0) close(fd);
    return failed;
}
EOF

chmod 555 "$root"
export CAD_HOST_CANARY=synthetic
sudo -n systemd-run --wait --pipe --collect --expand-environment=no \
    -p "User=$(id -u)" -p "Group=$(id -g)" -p "RootDirectory=$root" \
    -p PrivateNetwork=yes -p PrivateTmp=yes -p PrivateDevices=yes \
    -p ProtectSystem=strict -p ProtectHome=yes -p NoNewPrivileges=yes \
    -p 'CapabilityBoundingSet=' -p RestrictAddressFamilies=AF_UNIX \
    -p MemoryMax=32M -p TasksMax=32 -p CPUQuota=50% /probe
