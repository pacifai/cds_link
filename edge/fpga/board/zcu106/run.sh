#!/bin/sh
# run.sh -- the Phase 1 Vivado checks, one after another, each even when one before it failed:
#
#   1. clock_check.tcl same_quad    the two diodes' channels on the two SFP cages (quad 225)
#   2. clock_check.tcl split_quad   the receive diode's channel moved to quad 226
#   3. synth_prims.tcl              each primitive synthesized, placed and routed on its own
#
#   sh run.sh                 all three
#   sh run.sh clock           1 and 2 only
#   sh run.sh prims [NAME..]  3 only (NAME: a build of synth_prims.tcl, e.g. rs_decode)
#   sh run.sh simplex         clock_check.tcl simplex: as 1, each core a transmitter alone or a receiver
#                             alone.  Vivado 2026.1's wizard refuses that, so no other run includes it.
#
# Needs Vivado on PATH (source .../Vivado/<version>/settings64.sh first).  Everything goes to reports/,
# packed at the end into phase1_reports.tgz, the one file to send back.

set -u
cd "$(dirname "$0")" || exit 1
command -v vivado >/dev/null 2>&1 || { echo "run.sh: vivado not on PATH; source settings64.sh first"; exit 1; }

mkdir -p reports
# Vivado leaves hs_err_pid*.log here when it crashes: last run's are cleared, this run's kept in reports/.
rm -f hs_err_pid*.log reports/hs_err_pid*.log
vivado -version > reports/vivado_version.txt 2>&1
status=0

step() {
    name=$1; shift
    echo "#### run.sh: $name"
    start=$(date +%s)
    if vivado -mode batch -nojournal -log "reports/$name.log" -source "$@"; then r=ok; else r=FAILED; status=1; fi
    echo "$name: $r in $(( $(date +%s) - start )) s" | tee -a reports/run_summary.txt
}

what=${1:-all}
[ $# -gt 0 ] && shift
rm -f reports/run_summary.txt
case $what in
    all|clock)
        step clock_check_same_quad  clock_check.tcl -tclargs same_quad
        step clock_check_split_quad clock_check.tcl -tclargs split_quad ;;
    simplex)
        step clock_check_simplex    clock_check.tcl -tclargs simplex ;;
esac
case $what in
    all)   step synth_prims synth_prims.tcl ;;
    prims) if [ $# -gt 0 ]; then step synth_prims synth_prims.tcl -tclargs "$@"; else step synth_prims synth_prims.tcl; fi ;;
    clock|simplex) ;;
    *)     echo "run.sh: unknown step $what (all, clock, simplex or prims)"; exit 1 ;;
esac

for f in hs_err_pid*.log; do [ -f "$f" ] && mv "$f" reports/; done
tar czf phase1_reports.tgz reports
echo "#### run.sh: done; send back $(pwd)/phase1_reports.tgz"
cat reports/run_summary.txt
exit $status
