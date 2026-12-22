#!/bin/bash
# runpod.sh -- the Phase 1 Vivado checks on a RunPod pod, in one command:
#
#   bash runpod.sh [INSTALLER.bin]
#
# Each time it runs, it carries on from where things stand:
#   1. Installs the packages Vivado needs, if any are missing (they are lost when a pod restarts).
#   2. If Vivado is not installed: finds AMD's web installer in /workspace, or asks for its download
#      link and fetches it; unpacks it; asks for your AMD sign-in and for the product (choose Vivado,
#      and Vivado ML Standard if asked).  Those two questions are the only ones.
#   3. In a tmux session named vivado, so that a dropped connection does not stop it: installs Vivado
#      (about an hour, only the Zynq UltraScale+ MPSoC devices), then runs the checks (30-90 minutes).
#   4. Prints the command that copies the reports back to your Mac.
#
# Vivado 2025.2 and earlier need no licence for this part.  2026.1 and later start only with a licence
# file, even for the free Basic tier: put it in /workspace as a .lic file (or name it in
# XILINXD_LICENSE_FILE), and this script uses it.  `bash runpod.sh hostid` prints the host IDs for
# AMD's licence form.  The licence is tied to the pod's network address, which a new pod changes.
#
#   bash runpod.sh status       how far it has got
#   bash runpod.sh hostid       the host IDs to give AMD's licence form
#   bash runpod.sh setup | install [FILE] | run [ARGS]   one step only (ARGS as for run.sh)
#
# WORKSPACE=... names another directory than /workspace.  README.md in this folder explains each step.

set -euo pipefail

WS=${WORKSPACE:-/workspace}
XILINX=$WS/Xilinx
INSTALLER_DIR=$WS/installer
LOG=$WS/runpod.log
SESSION=vivado
MIN_FREE_GB=60
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# In the tarball this script sits at the top, beside edge/; in the repository, in board/zcu106.
if [ -f "$HERE/run.sh" ]; then BOARD=$HERE; else BOARD=$HERE/edge/fpga/board/zcu106; fi
[ -f "$BOARD/run.sh" ] || { echo "runpod.sh: no run.sh in $BOARD" >&2; exit 1; }

# AMD's archives record their files as owned by AMD's build account, and tar run as root restores that
# owner.  A RunPod container refuses ("Cannot change ownership ... Invalid argument"), which the
# installer takes for a failed extraction.  GNU tar reads TAR_OPTIONS, so every tar run from here,
# including the installer's own, keeps root as the owner.
export TAR_OPTIONS="${TAR_OPTIONS:+$TAR_OPTIONS }--no-same-owner"

say() { echo "#### runpod.sh: $*"; }
die() { echo "runpod.sh: $*" >&2; exit 1; }

use_locale() {
    if locale -a 2>/dev/null | grep -qi '^en_US\.utf-\?8$'; then export LANG=en_US.UTF-8 LC_ALL=en_US.UTF-8; fi
}

# The newest Vivado settings64.sh under $XILINX, or nothing.  Vivado 2025.1 and later install it in
# Xilinx/<version>/Vivado/; earlier versions in Xilinx/Vivado/<version>/.
settings() {
    { find "$XILINX" -maxdepth 4 -name settings64.sh -path '*Vivado*' 2>/dev/null || true; } | sort | tail -1
}

# AMD's settings64.sh reads variables that may be unset, so it is sourced without `set -u`.
source_vivado() {
    set +u
    # shellcheck disable=SC1090
    source "$1"
    set -u
}

session_running() { command -v tmux >/dev/null && tmux has-session -t "$SESSION" 2>/dev/null; }

# ---------------------------------------------------------------------------------------------------------
# Licences.  From 2026.1, Vivado starts only with a licence file, even for the free Basic tier (which
# covers the ZU7EV).  2025.2 and earlier need none for this part.

# The year of a Vivado version found in TEXT (a path or a file name), e.g. 2026; empty if none.
version_year() { { echo "$1" | grep -oE '20[0-9]{2}\.[0-9]' || true; } | head -1 | cut -d. -f1; }

# Whether the installed Vivado (or, given TEXT, that version) needs a licence file.
needs_license() {
    local y
    y=$(version_year "${1:-$(settings)}")
    [ -n "$y" ] && [ "$y" -ge 2026 ]
}

# The licence file to use: XILINXD_LICENSE_FILE if set, else the newest .lic file in $WS; else nothing.
license_file() {
    if [ -n "${XILINXD_LICENSE_FILE:-}" ]; then echo "$XILINXD_LICENSE_FILE"; return; fi
    { ls -t "$WS"/*.lic 2>/dev/null || true; } | head -1
}

# ---------------------------------------------------------------------------------------------------------
# Containers.  Vivado's licence library lists the machine's devices through the system libudev, and
# inside a Docker container (a RunPod pod) that call aborts: "realloc(): invalid pointer", then
# "Abnormal program termination (6)", a second after Vivado starts (systemd issue 19733).
#
# udev_stub.py builds a stand-in libudev.so.1 that finds nothing, with the SONAME and the symbol
# versions that Vivado's binaries ask for (read from them with objdump).  It is preloaded, and the
# system's libudev.so.1 is pointed at it as well, since a preload alone did not reach the licence
# library.  The real library stays on disk: `ls -l /lib/x86_64-linux-gnu/libudev.so.1*` shows it, and
# runpod.sh puts the link back if asked (bash runpod.sh udev-restore).  The pod is disposable, and
# nothing else on it uses libudev.  Returns 1 if the stand-in cannot be built.
UDEV_DIR=$WS/udev_stub
SYSTEM_LIBUDEV=${RUNPOD_SYSTEM_LIBUDEV:-"/lib/x86_64-linux-gnu/libudev.so.1 /usr/lib/x86_64-linux-gnu/libudev.so.1"}

udev_stub() {
    local root=$1 so=$UDEV_DIR/libudev.so.1 sys
    if [ ! -f "$so" ]; then
        command -v gcc >/dev/null || { echo "runpod.sh: gcc missing; run: bash runpod.sh setup" >&2; return 1; }
        python3 "$BOARD/udev_stub.py" "$root" "$UDEV_DIR" || return 1
    fi
    for sys in $SYSTEM_LIBUDEV; do
        [ -e "$sys" ] || [ -L "$sys" ] || continue
        [ "$(readlink -f "$sys")" = "$(readlink -f "$so")" ] && continue
        if [ ! -L "$sys" ]; then mv -f "$sys" "$sys.real"; fi
        ln -sf "$so" "$sys"
        say "pointed $sys at the stand-in ($so)"
    done
    export LD_PRELOAD="$so${LD_PRELOAD:+:$LD_PRELOAD}"
    export LD_LIBRARY_PATH="$UDEV_DIR${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
}

# Points the system's libudev.so.1 back at the real library.
cmd_udev_restore() {
    local sys real
    for sys in $SYSTEM_LIBUDEV; do
        if [ -e "$sys.real" ]; then mv -f "$sys.real" "$sys"; say "restored $sys"; continue; fi
        [ -L "$sys" ] || continue
        real=$( { ls "$(dirname "$sys")"/libudev.so.1.* 2>/dev/null || true; } | grep -v '\.real$' | sort -V | tail -1)
        [ -n "$real" ] && ln -sf "$(basename "$real")" "$sys" && say "restored $sys -> $(basename "$real")"
    done
}

# The host IDs of this pod: FlexNet's own view if Vivado's lmutil is installed, else the network
# interfaces' MAC addresses, which is what AMD's form calls the Ethernet MAC host ID.
cmd_hostid() {
    local lmutil
    lmutil=$( { find "$XILINX" -name lmutil -type f 2>/dev/null || true; } | head -1)
    if [ -n "$lmutil" ] && ( udev_stub "$(dirname "$(settings)")" >/dev/null 2>&1 || true; "$lmutil" lmhostid ) 2>/dev/null; then return 0; fi
    local f mac
    for f in /sys/class/net/*/address; do
        [ -f "$f" ] || continue
        mac=$(tr -d ':\n' < "$f")
        case $mac in ''|000000000000) continue ;; esac
        echo "$(basename "$(dirname "$f")"): $mac"
    done
}

license_help() {
    cat >&2 <<EOF

Vivado $(echo "$1" | grep -oE '20[0-9]{2}\.[0-9]+' | head -1) starts only with a licence file, even for the free Basic tier.  Either:

  A. Use Vivado 2025.2 instead, which needs no licence for this part: delete $XILINX and the
     installer in $WS, download the 2025.2 Linux Self Extracting Web Installer (from AMD's download
     page, "Vivado Archive"), and run this script again.  Best if the pod will be recreated.

  B. Get a free Basic licence for this pod:
     1. Sign in at https://account.amd.com/en/forms/license/license-form.html
     2. Under "Create New Licenses", tick only "Vivado Basic Tier License", then Generate Node-Locked
        License, with host ID type "Ethernet MAC" and this host ID:
$(cmd_hostid | sed 's/^/          /')
     3. Download the .lic file and copy it to the pod:
          scp -P ${RUNPOD_TCP_PORT_22:-PORT} ~/Downloads/Xilinx.lic root@${RUNPOD_PUBLIC_IP:-IP}:$WS/
     4. Run this script again.
     The licence is tied to this pod's network address: a new pod needs a new licence.
EOF
}

# Stops with the explanation above if the installed Vivado needs a licence and there is none.
check_license() {
    local s lic
    s=$(settings)
    needs_license "$s" || return 0
    lic=$(license_file)
    if [ -z "$lic" ] || [ ! -f "$lic" ]; then
        license_help "$s"
        die "no licence file for Vivado $(version_year "$s"); see above"
    fi
    export XILINXD_LICENSE_FILE=$lic
    say "licence: $lic"
}

# ---------------------------------------------------------------------------------------------------------
# 1. Packages.

PACKAGES="locales libncurses5 libx11-6 libxext6 libxrender1 libxtst6 libxi6 libfreetype6 fontconfig
          make git tmux rsync python3 wget ca-certificates gcc libc6-dev binutils"

cmd_setup() {
    [ "$(id -u)" = 0 ] || die "run as root (the pod's default user)"
    local missing="" p
    for p in $PACKAGES libtinfo5; do dpkg -s "$p" >/dev/null 2>&1 || missing="$missing $p"; done
    if [ -z "$missing" ]; then
        say "packages already installed"
    else
        say "installing:$missing"
        apt-get update -qq
        # shellcheck disable=SC2086
        DEBIAN_FRONTEND=noninteractive apt-get install -y -qq $PACKAGES
        # Ubuntu 24.04 has no libtinfo5.  Vivado's tools run with version 6 under the old names.
        if ! DEBIAN_FRONTEND=noninteractive apt-get install -y -qq libtinfo5 2>/dev/null; then
            say "libtinfo5 is not available here; linking the version 6 libraries under its names"
            DEBIAN_FRONTEND=noninteractive apt-get install -y -qq libtinfo6 libncurses6
            local lib=/usr/lib/x86_64-linux-gnu
            [ -e $lib/libtinfo.so.5 ]   || ln -s $lib/libtinfo.so.6 $lib/libtinfo.so.5
            [ -e $lib/libncurses.so.5 ] || ln -s $lib/libncurses.so.6 $lib/libncurses.so.5
        fi
    fi
    locale -a 2>/dev/null | grep -qi '^en_US\.utf-\?8$' || locale-gen en_US.UTF-8 >/dev/null
    use_locale
}

# ---------------------------------------------------------------------------------------------------------
# 2. The installer.

# Whether FILE is a self-extracting installer that is complete: makeself checks its own checksums.
installer_ok() { [ -f "$1" ] && bash "$1" --check >/dev/null 2>&1; }

size_gb() { echo $(( $(wc -c < "$1") / 1024 / 1024 / 1024 )); }

# The installer to use: the argument, else one already in $WS, else one downloaded from a pasted link.
find_installer() {
    local f
    if [ $# -ge 1 ] && [ -n "$1" ]; then
        [ -f "$1" ] || die "no file $1"
        f=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
    else
        f=$( { ls -t "$WS"/*Lin64.bin "$WS"/vivado_installer.bin 2>/dev/null || true; } | head -1)
    fi
    if [ -z "$f" ]; then
        f=$WS/vivado_installer.bin
        {
        echo
        echo "No installer in $WS.  On AMD's Vivado download page (amd.com, Support, Downloads), open"
        echo "'Vivado Archive', pick 2025.2 and its entry 'Linux Self Extracting Web Installer' (BIN, a few"
        echo "hundred MB), not the full image (TAR, over 100 GB).  2025.2 needs no licence for this part;"
        echo "2026.1 and later need a licence file tied to this pod (bash runpod.sh hostid).  Sign in and"
        echo "fill in AMD's form, then right-click the download button, copy the link, and paste it here."
        echo "Links expire after a few minutes."
        echo
        } >&2
        local url
        read -r -p "Download link: " url
        url=${url//[$'\r\n ']/}
        [ -n "$url" ] || die "no link given"
        case ${url%%\?*} in
            *.tar|*.tar.gz|*.tgz) die "that link is the full image (TAR).  Copy the link of the Linux Self Extracting Web Installer (BIN) instead" ;;
        esac
        say "downloading the installer" >&2
        wget -q --show-progress -O "$f" "$url" || { rm -f "$f"; die "the download failed: the link may have expired; copy a fresh one and run again"; }
    fi
    case $f in *.tar|*.tar.gz|*.tgz) die "$f is the full image (TAR), not the web installer (BIN)" ;; esac
    if [ "$(size_gb "$f")" -ge 5 ]; then
        die "$f is $(size_gb "$f") GB: that is AMD's full image, not the web installer of a few hundred MB"
    fi
    if ! installer_ok "$f"; then
        mv -f "$f" "$f.bad"
        die "$f is not a complete installer (an expired link gives an error page instead); it is now $f.bad.  Run again with a fresh link"
    fi
    echo "$f"
}

# The sign-in and the choice of product, which need you; then the long install in tmux.
cmd_install() {
    local bin
    bin=$(find_installer "${1:-}")
    say "installer: $bin"
    if needs_license "$(basename "$bin")" && [ -z "$(license_file)" ]; then
        say "warning: this installer is Vivado $(version_year "$(basename "$bin")") or later, which starts only with a"
        say "licence file, and there is no .lic file in $WS.  The install goes ahead; before the checks"
        say "run, the script stops and explains how to get one (bash runpod.sh hostid prints the host ID)."
        say "Vivado 2025.2 needs no licence: to use it instead, press Ctrl-C now and see the README."
        sleep 10
    fi

    local free
    free=$(df -Pk "$WS" | awk 'NR == 2 { print int($4 / 1024 / 1024) }')
    [ "$free" -ge "$MIN_FREE_GB" ] || die "only $free GB free in $WS; Vivado needs about $MIN_FREE_GB GB"
    if ! mountpoint -q "$WS"; then
        say "warning: $WS is not a separate volume, so Vivado will be lost when this pod stops"
        say "(give the pod a Volume Disk mounted at $WS to keep it).  Carrying on."
    fi

    say "unpacking the installer"
    rm -rf "$INSTALLER_DIR"
    bash "$bin" --keep --noexec --nox11 --target "$INSTALLER_DIR" >/dev/null || die "unpacking failed"

    local token=$HOME/.Xilinx/wi_authentication_key
    if [ -f "$token" ] && [ -n "$(find "$token" -mtime -6 2>/dev/null)" ]; then
        say "using the AMD sign-in saved in $token (less than 6 days old)"
    else
        say "sign in with your AMD account (e-mail and password)"
        (cd "$INSTALLER_DIR" && ./xsetup -b AuthTokenGen)
    fi

    say "choose the product Vivado, then the edition Vivado ML Standard"
    (cd "$INSTALLER_DIR" && ./xsetup -b ConfigGen)
    local cfg=$HOME/.Xilinx/install_config.txt
    [ -f "$cfg" ] || cfg=$( { find "$HOME/.Xilinx" -name install_config.txt 2>/dev/null || true; } | head -1)
    [ -n "$cfg" ] && [ -f "$cfg" ] || die "ConfigGen wrote no install_config.txt under $HOME/.Xilinx"
    trim_config "$cfg"
}

# Install in $XILINX, with only the Zynq UltraScale+ MPSoC devices (and Vivado itself, if the list
# names it): every other module off.
trim_config() {
    python3 - "$1" "$XILINX" <<'EOF'
import sys
path, dest = sys.argv[1], sys.argv[2]
lines = open(path).read().split("\n")
kept = []
for i, line in enumerate(lines):
    if line.startswith("Destination="):
        lines[i] = "Destination=" + dest
    elif line.startswith("Modules="):
        mods = []
        for m in line[len("Modules="):].split(","):
            name, sep, _ = m.rpartition(":")
            if not sep:
                mods.append(m)
                continue
            on = "Zynq UltraScale+ MPSoC" in name or name.strip() == "Vivado"
            if on:
                kept.append(name)
            mods.append(f"{name}:{1 if on else 0}")
        lines[i] = "Modules=" + ",".join(mods)
if not any("Zynq UltraScale+ MPSoC" in k for k in kept):
    sys.exit("runpod.sh: no 'Zynq UltraScale+ MPSoC' module in " + path + ": was Vivado chosen as the product? "
             "Run again, or edit the file by hand")
open(path, "w").write("\n".join(lines))
print("#### runpod.sh: will install in", dest, "with:", ", ".join(kept))
EOF
    grep -E '^(Edition|Product)=' "$1" || true
}

# The long part, run inside tmux: the install, unless Vivado is there already.
do_install() {
    [ -n "$(settings)" ] && { say "Vivado already installed"; return 0; }
    local cfg=$HOME/.Xilinx/install_config.txt
    [ -f "$cfg" ] || cfg=$( { find "$HOME/.Xilinx" -name install_config.txt 2>/dev/null || true; } | head -1)
    say "installing Vivado in $XILINX (about an hour)"
    (cd "$INSTALLER_DIR" && ./xsetup -b Install -a XilinxEULA,3rdPartyEULA -c "$cfg")
    [ -n "$(settings)" ] || die "the install finished but there is no Vivado settings64.sh under $XILINX"
    rm -rf "$INSTALLER_DIR"
    say "Vivado installed"
}

# ---------------------------------------------------------------------------------------------------------
# 3. The checks.

do_run() {
    local s
    s=$(settings)
    [ -n "$s" ] || die "no Vivado under $XILINX"
    check_license
    use_locale
    source_vivado "$s"
    udev_stub "$(dirname "$s")" || die "cannot build the libudev stand-in that Vivado needs in a container"
    say "using the libudev stand-in in $UDEV_DIR (Vivado's licence check aborts in a container without it)"
    vivado -version | head -1
    say "running the checks (30 to 90 minutes)"
    (cd "$BOARD" && sh run.sh "$@") || true
    say "finished"
    scp_hint
}

scp_hint() {
    local tgz=$BOARD/phase1_reports.tgz
    [ -f "$tgz" ] || return 0
    local ip=${RUNPOD_PUBLIC_IP:-IP} port=${RUNPOD_TCP_PORT_22:-PORT}
    echo
    echo "Copy the reports to your Mac with, on the Mac:"
    echo "    scp -P $port root@$ip:$tgz ~/Downloads/"
}

# Runs this script with the given internal step inside tmux, logging to $LOG.
in_tmux() {
    session_running && die "already running: bash runpod.sh status, or tmux attach -t $SESSION"
    local script
    script="cd $(printf %q "$BOARD"); bash $(printf %q "$BOARD/runpod.sh")$(printf ' %q' "$@") 2>&1 | tee -a $(printf %q "$LOG")"
    : > "$LOG"
    tmux new-session -d -s "$SESSION" bash -c "$script"
    echo
    say "now running in the background, in tmux; it carries on if you disconnect"
    echo "    follow it:   tmux attach -t $SESSION      (leave again with Ctrl-b then d)"
    echo "    or check:    bash $0 status"
}

cmd_status() {
    if [ -f "$LOG" ]; then tail -15 "$LOG"; else echo "(no log yet: $LOG)"; fi
    if session_running; then echo "(still running)"; else echo "(not running)"; scp_hint; fi
}

cmd_all() {
    cmd_setup
    if [ -z "$(settings)" ]; then
        cmd_install "${1:-}"
        in_tmux _install_and_run
    else
        say "Vivado is installed: $(settings)"
        check_license
        in_tmux _run
    fi
}

case ${1:-} in
    setup)            cmd_setup ;;
    install)          shift; cmd_setup; cmd_install "${1:-}"; in_tmux _install_only ;;
    run)              shift; cmd_setup; check_license; in_tmux _run "$@" ;;
    status)           cmd_status ;;
    hostid)           cmd_hostid ;;
    udev-restore)     cmd_udev_restore ;;
    _install_and_run) do_install; do_run ;;
    _install_only)    do_install ;;
    _run)             shift; do_run "$@" ;;
    -h|--help|help)   sed -n '2,25p' "$0" | sed 's/^# \{0,1\}//' ;;
    *)                cmd_all "${1:-}" ;;
esac
