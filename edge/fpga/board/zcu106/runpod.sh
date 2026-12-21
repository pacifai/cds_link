#!/bin/bash
# runpod.sh -- the Phase 1 Vivado checks on a RunPod CPU pod (Ubuntu 22.04, network volume at /workspace).
#
#   bash runpod.sh setup               packages and locale; run again after every start of the pod
#   bash runpod.sh install FILE.bin    unpack AMD's web installer, sign in, install Vivado ML Standard
#                                      with only the Zynq UltraScale+ MPSoC devices, in /workspace/Xilinx
#   bash runpod.sh run [ARGS]          run.sh in a tmux session named vivado (ARGS as for run.sh)
#   bash runpod.sh status              the last lines of the run's output
#
# The install asks twice for you: your AMD e-mail and password (AuthTokenGen), and the product and
# edition (ConfigGen: choose Vivado, then Vivado ML Standard).  The rest is automatic.
# README.md in this folder explains each step.

set -euo pipefail

WS=${WORKSPACE:-/workspace}
XILINX=$WS/Xilinx
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# In the tarball this script sits at the top, beside edge/; in the repository, in board/zcu106.
if [ -f "$HERE/run.sh" ]; then BOARD=$HERE; else BOARD=$HERE/edge/fpga/board/zcu106; fi
LOG=$BOARD/runpod_run.log

die() { echo "runpod.sh: $*" >&2; exit 1; }

settings() {
    # Vivado 2025.1 and later: Xilinx/<version>/Vivado/settings64.sh; before: Xilinx/Vivado/<version>/.
    find "$XILINX" -maxdepth 4 -name settings64.sh -path '*Vivado*' 2>/dev/null | sort | tail -1
}

cmd_setup() {
    [ "$(id -u)" = 0 ] || die "run as root (the pod's default user)"
    grep -q 'VERSION_ID="22.04"' /etc/os-release || echo "runpod.sh: warning: not Ubuntu 22.04; libtinfo5 may be missing"
    apt-get update
    DEBIAN_FRONTEND=noninteractive apt-get install -y \
        locales libtinfo5 libncurses5 libx11-6 libxext6 libxrender1 libxtst6 libxi6 \
        libfreetype6 fontconfig make git tmux rsync python3
    locale-gen en_US.UTF-8
    echo "runpod.sh: setup done.  Free space on $WS:"
    df -h "$WS" | tail -1
}

cmd_install() {
    local bin=${1:-}
    [ -n "$bin" ] && [ -f "$bin" ] || die "usage: bash runpod.sh install FPGAs_AdaptiveSoCs_Unified_..._Lin64.bin"
    export LANG=en_US.UTF-8 LC_ALL=en_US.UTF-8
    local inst=$WS/installer
    rm -rf "$inst"
    chmod +x "$bin"
    "$bin" --keep --noexec --target "$inst"
    cd "$inst"

    echo "#### runpod.sh: sign in with your AMD account"
    ./xsetup -b AuthTokenGen

    echo "#### runpod.sh: choose Vivado, then Vivado ML Standard"
    ./xsetup -b ConfigGen
    local cfg=$HOME/.Xilinx/install_config.txt
    [ -f "$cfg" ] || die "ConfigGen wrote no $cfg"

    # Install in /workspace, and keep only the Zynq UltraScale+ MPSoC devices: every other module off.
    python3 - "$cfg" "$XILINX" <<'EOF'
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
            name, _, _ = m.rpartition(":")
            on = "Zynq UltraScale+ MPSoC" in name
            if on:
                kept.append(name)
            mods.append(f"{name}:{1 if on else 0}")
        lines[i] = "Modules=" + ",".join(mods)
if not kept:
    sys.exit("runpod.sh: no 'Zynq UltraScale+ MPSoC' module in " + path + "; edit it by hand, then run "
             "./xsetup -b Install -a XilinxEULA,3rdPartyEULA -c " + path)
open(path, "w").write("\n".join(lines))
print("runpod.sh: installing in", dest, "with:", ", ".join(kept))
EOF
    grep -E '^(Edition|Product|Destination|Modules)=' "$cfg" || true

    ./xsetup -b Install -a XilinxEULA,3rdPartyEULA -c "$cfg"
    local s
    s=$(settings)
    [ -n "$s" ] || die "the install finished but no Vivado settings64.sh is under $XILINX"
    # shellcheck disable=SC1090
    source "$s"
    vivado -version
    echo "runpod.sh: Vivado installed; next: bash runpod.sh run"
}

cmd_run() {
    local s
    s=$(settings)
    [ -n "$s" ] || die "no Vivado under $XILINX; run: bash runpod.sh install FILE.bin"
    command -v tmux >/dev/null || die "tmux missing; run: bash runpod.sh setup"
    tmux has-session -t vivado 2>/dev/null && die "a run is already going: tmux attach -t vivado"
    local args="$*"
    tmux new-session -d -s vivado \
        "export LANG=en_US.UTF-8 LC_ALL=en_US.UTF-8; source '$s'; cd '$BOARD';
         sh run.sh $args 2>&1 | tee '$LOG';
         echo; echo 'runpod.sh: finished; this window closes when you press Enter'; read"
    echo "runpod.sh: running in tmux.  Watch: tmux attach -t vivado (leave with Ctrl-b d)"
    echo "           or: bash runpod.sh status.  Output: $LOG"
    echo "           At the end, copy back $BOARD/phase1_reports.tgz"
}

cmd_status() {
    [ -f "$LOG" ] || die "no run yet ($LOG)"
    tail -20 "$LOG"
    tmux has-session -t vivado 2>/dev/null && echo "(still running)" || echo "(not running)"
}

case ${1:-} in
    setup)   cmd_setup ;;
    install) shift; cmd_install "$@" ;;
    run)     shift; cmd_run "$@" ;;
    status)  cmd_status ;;
    *)       sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'; exit 1 ;;
esac
