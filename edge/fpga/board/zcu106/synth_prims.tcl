# synth_prims.tcl -- synthesize, place and route each primitive of rtl/prim on its own, for the ZCU106's part.
#
#   vivado -mode batch -source synth_prims.tcl [-tclargs [-synth-only] [NAME...]]
#
# Each build is out of context: no I/O buffers, the ports left as partition pins.  The clock port `clk` is
# constrained to CLOCK_PERIOD_NS (16 ns, 62.5 MHz: the user clock of a gigabit transceiver, decision 19).
# The builds are those of the Makefile's testbenches, without ref/: rs_encode_add_rx and rs_decode_tx are
# the Reed-Solomon modules at the other channel's block size, K and R read from the generated package.
# ram is built at 4,096 words (16 KB), the size of one symbol buffer region, not the testbench's 48.
#
# Writes reports/prims/NAME/{synth_utilization,utilization,timing}.txt and reports/prims/summary.{csv,md}:
# per build, the primitives used, the worst setup slack and the clock rate that slack allows.  A build that
# fails is reported and the next one runs.

set here [file dirname [file normalize [info script]]]
set rtl  [file normalize $here/../../rtl]
set pkg  $rtl/pkg/cds_edge_pkg.sv
set out  $here/reports/prims
set part xczu7ev-ffvc1156-2-e
set CLOCK_PERIOD_NS 16.0

set synth_only 0
set only {}
foreach a $argv {
    if {$a eq "-synth-only"} { set synth_only 1 } else { lappend only $a }
}

# The value of a constant of the generated package.
proc pkg_value {name} {
    set f [open $::pkg]
    set text [read $f]
    close $f
    if {![regexp "localparam int unsigned\\s+$name\\s*=\\s*(\\d+);" $text -> v]} {
        error "$name not found in $::pkg"
    }
    return $v
}

set P pkg/cds_edge_pkg.sv
set G prim/gf256_pkg.sv
# name, top module, clocked, files (from rtl/, in compile order), generics
set builds [list \
    [list gf256_mul             gf256_mul             0 [list $P $G prim/gf256_mul.sv] {}] \
    [list ram                   ram                   1 [list prim/ram.sv] {WORDS=4096}] \
    [list chacha20_block        chacha20_block        1 [list $P prim/chacha20_block.sv] {}] \
    [list poly1305              poly1305              1 [list $P prim/poly1305.sv] {}] \
    [list aead_chacha20poly1305 aead_chacha20poly1305 1 \
        [list $P prim/chacha20_block.sv prim/poly1305.sv prim/aead_chacha20poly1305.sv] {}] \
    [list sha256                sha256                1 [list $P prim/sha256.sv] {}] \
    [list hkdf_sha256           hkdf_sha256           1 [list $P prim/sha256.sv prim/hkdf_sha256.sv] {}] \
    [list rs_encode_add         rs_encode_add         1 [list $P $G prim/rs_encode_add.sv] {}] \
    [list rs_decode             rs_decode             1 [list $P $G prim/rs_decode.sv] {}] \
    [list rs_encode_add_rx      rs_encode_add         1 [list $P $G prim/rs_encode_add.sv] \
        [list K=[pkg_value RX_K] R=[pkg_value RX_R]]] \
    [list rs_decode_tx          rs_decode             1 [list $P $G prim/rs_decode.sv] \
        [list K=[pkg_value TX_K] R=[pkg_value TX_R]]] \
]

proc count {pattern} {
    return [llength [get_cells -hierarchical -quiet -filter "IS_PRIMITIVE && REF_NAME =~ $pattern"]]
}

proc run_build {b} {
    lassign $b name top clocked files generics
    set dir $::out/$name
    file mkdir $dir
    close_project -quiet
    create_project -in_memory -part $::part
    foreach f $files { read_verilog -sv $::rtl/$f }
    if {$clocked} {
        set xdc $dir/clock.xdc
        set f [open $xdc w]
        puts $f "create_clock -period $::CLOCK_PERIOD_NS -name clk \[get_ports clk\]"
        close $f
        read_xdc $xdc
    }
    set args [list -top $top -part $::part -mode out_of_context]
    foreach g $generics { lappend args -generic $g }
    synth_design {*}$args
    report_utilization -file $dir/synth_utilization.txt
    set stage synth
    if {!$::synth_only} {
        opt_design
        place_design
        route_design
        set stage routed
    }
    report_utilization -file $dir/utilization.txt
    report_utilization -hierarchical -file $dir/utilization_hierarchy.txt
    report_timing_summary -max_paths 10 -file $dir/timing.txt

    # A build with no path from a register to a register (ram, whose one register is inside the memory
    # block) has no slack: the path exists but SLACK is empty, reported as "-".
    set wns -
    set fmax -
    if {$clocked} {
        set path [get_timing_paths -quiet -max_paths 1 -nworst 1 -setup]
        if {[llength $path]} {
            set slack [get_property SLACK $path]
            if {[string is double -strict $slack]} {
                set wns $slack
                set fmax [format %.1f [expr {1000.0 / ($::CLOCK_PERIOD_NS - $wns)}]]
            }
        }
    }
    set lut    [count LUT*]
    set lutram [expr {[count RAMD*] + [count RAMS*]}]
    set ff     [count FD*]
    set b36    [count RAMB36*]
    set b18    [count RAMB18*]
    set uram   [count URAM288]
    set dsp    [count DSP48E2]
    set carry  [count CARRY8]
    return [list $name $stage ok $lut $lutram $ff $b36 $b18 $uram $dsp $carry $wns $fmax [join $generics " "]]
}

set_param general.maxThreads 8
file mkdir $out
set rows {}
foreach b $builds {
    set name [lindex $b 0]
    if {[llength $only] && [lsearch -exact $only $name] < 0} { continue }
    puts "#### synth_prims: $name"
    if {[catch {run_build $b} row]} {
        puts "#### synth_prims: $name FAILED: $row"
        set row [list $name - "FAILED: [string map {"\n" " "} $row]" - - - - - - - - - - [join [lindex $b 4] " "]]
    }
    lappend rows $row
}

set header {build stage result lut lutram_cells ff ramb36 ramb18 uram288 dsp48e2 carry8 wns_ns fmax_mhz generics}

# A run of some builds only keeps the other builds' rows of the last summary, in the order of $builds.
if {[llength $only] && [file exists $out/summary.csv]} {
    set f [open $out/summary.csv]
    set old [lrange [split [string trim [read $f]] "\n"] 1 end]
    close $f
    set by_name [dict create]
    foreach line $old {
        set r [split $line ,]
        if {[llength $r] == [llength $header]} { dict set by_name [lindex $r 0] $r }
    }
    foreach r $rows { dict set by_name [lindex $r 0] $r }
    set rows {}
    foreach b $builds {
        set name [lindex $b 0]
        if {[dict exists $by_name $name]} { lappend rows [dict get $by_name $name] }
    }
}

set csv [open $out/summary.csv w]
puts $csv [join $header ,]
foreach r $rows { puts $csv [join $r ,] }
close $csv

set md [open $out/summary.md w]
puts $md "Part $part, out of context, clk constrained to $CLOCK_PERIOD_NS ns.  Fmax = 1000 / (period - WNS).\n"
puts $md "| [join $header { | }] |"
puts $md "|[string repeat { --- |} [llength $header]]"
foreach r $rows { puts $md "| [join $r { | }] |" }
close $md
puts "#### synth_prims: summary in $out/summary.md"
