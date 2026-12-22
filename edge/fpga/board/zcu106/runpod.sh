#!/bin/bash
# runpod.sh -- the Phase 1 Vivado checks on a RunPod pod, in one command:
#
#   bash runpod.sh [INSTALLER.bin]
#
# Each time it runs, it carries on from where things stand:
#   1. Installs the packages Vivado needs, if any are missing (they are lost when a pod restarts).
#   2. If Vivado is not installed: finds AMD's web installer in /workspace, or asks for its download
#      link and fetches it; unpacks it; asks for your AMD sign-in and for the product (choose Vivado,
#      then Vivado ML Standard).  Those two questions are the only ones.
#   3. In a tmux session named vivado, so that a dropped connection does not stop it: installs Vivado
#      (about an hour, only the Zynq UltraScale+ MPSoC devices), then runs the checks (30-90 minutes).
#   4. Prints the command that copies the reports back to your Mac.
#
#   bash runpod.sh status       how far it has got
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
# 1. Packages.

PACKAGES="locales libncurses5 libx11-6 libxext6 libxrender1 libxtst6 libxi6 libfreetype6 fontconfig
          make git tmux rsync python3 wget ca-certificates"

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
        echo "No installer in $WS.  On AMD's Vivado download page (amd.com, Support, Downloads), pick the"
        echo "latest release and its entry 'Linux Self Extracting Web Installer' (BIN, a few hundred MB),"
        echo "not the full image (TAR, over 100 GB).  Sign in and fill in AMD's form, then right-click the"
        echo "download button, copy the link, and paste it here.  Links expire after a few minutes."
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
    use_locale
    source_vivado "$s"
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
        in_tmux _run
    fi
}

case ${1:-} in
    setup)            cmd_setup ;;
    install)          shift; cmd_setup; cmd_install "${1:-}"; in_tmux _install_only ;;
    run)              shift; cmd_setup; in_tmux _run "$@" ;;
    status)           cmd_status ;;
    _install_and_run) do_install; do_run ;;
    _install_only)    do_install ;;
    _run)             shift; do_run "$@" ;;
    -h|--help|help)   sed -n '2,19p' "$0" | sed 's/^# \{0,1\}//' ;;
    *)                cmd_all "${1:-}" ;;
esac
