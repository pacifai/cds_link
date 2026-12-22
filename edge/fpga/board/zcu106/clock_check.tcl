# clock_check.tcl -- the Phase 1 clock check of decision 19 (docs/FPGA-PLAN-edge.md), on the ZCU106's part.
#
#   vivado -mode batch -source clock_check.tcl -tclargs same_quad|split_quad|simplex
#
# Two GTH channels at gigabit Ethernet's line rate (1.25 Gb/s, 8b/10b, 16-bit user data, so a 62.5 MHz
# user clock), each from its own Transceivers Wizard core, one per diode:
#
#   gt_tx  the transmit diode's channel: its receiver powered down (RXPD = 3).  A stand-in for the
#          transmit diode, a counter feeding the transmitter, runs on the transmitter's user clock.
#   gt_rx  the receive diode's channel: its transmitter powered down (TXPD = 3).  A stand-in for the
#          receive diode runs on a free-running 62.5 MHz clock, and takes one bit from the recovered
#          clock through a two-flop synchronizer: the one crossing, which pcs_rx.sv will hold.
#
# Variants:
#   same_quad   gt_tx on SFP0 (GTHE4_CHANNEL_X0Y10), gt_rx on SFP1 (X0Y11): both cages, quad 225.
#   split_quad  gt_tx on SFP0 (X0Y10, quad 225), gt_rx on X0Y12 (quad 226, an FMC HPC0 lane), for the
#               fencing question: a quad in only one fenced region.
#   simplex     the channels of same_quad, each core with the wizard's undocumented GT_DIRECTION setting:
#               gt_tx a transmitter alone (TX), gt_rx a receiver alone (RX).  Nothing is powered down by
#               hand.  The ports of such cores are not documented either, so the top connects whichever of
#               them exist; the two .veo files list them.  Vivado 2026.1 refuses it ("GT_DIRECTION must
#               be set to BOTH"), and the run stops there, so run.sh runs this variant only when asked.
#
# The reference clock is the board's default for the SFP cages: the Si570 (U56) at 156.25 MHz through the
# SI53340 (U51) on MGTREFCLK1 of quad 226, pins U10/U9; a quad-225 channel takes it from the quad above.
# Pins and sites are from UG1244 as used by published ZCU106 designs.  The free-running clock stands for the
# board's 125 MHz oscillator, halved (the wizard accepts at most 62.5 MHz); its pin and the LED pins are
# left unplaced, since no bitstream is written.
#
# The wizard has no usable setting for a transmitter or a receiver alone (its GT_DIRECTION lists TX and RX
# but accepts only BOTH), so each core is full duplex and the unused half is powered down through its TXPD
# or RXPD port, as UG576 describes.  Every CONFIG
# value of each core is written out, to show whether a simplex setting exists.  Each group of settings the
# core refuses is logged, and the run stops unless each core ends with the line rate, PLL, reference clock,
# widths and channel asked for: a check of another configuration would mean nothing.
#
# Writes reports/clock_check_VARIANT/: summary.txt (what to read first), the sites and attributes of the
# transceiver cells, the clock of each stand-in, the clock reports, CDC, timing, utilization, DRC, and the
# cores' CONFIG values.

set variant [expr {[llength $argv] ? [lindex $argv 0] : "same_quad"}]
switch -- $variant {
    same_quad  { set tx_chan X0Y10; set rx_chan X0Y11; set tx_src "X0Y10 clk1+1"; set rx_src "X0Y11 clk1+1" }
    split_quad { set tx_chan X0Y10; set rx_chan X0Y12; set tx_src "X0Y10 clk1+1"; set rx_src "X0Y12 clk1" }
    simplex    { set tx_chan X0Y10; set rx_chan X0Y11; set tx_src "X0Y10 clk1+1"; set rx_src "X0Y11 clk1+1" }
    default    { error "clock_check: unknown variant $variant (same_quad, split_quad or simplex)" }
}
set simplex [expr {$variant eq "simplex"}]

set here  [file dirname [file normalize [info script]]]
set build $here/build/clock_check_$variant
set out   $here/reports/clock_check_$variant
set part  xczu7ev-ffvc1156-2-e
file delete -force $build
# create_ip -dir refuses a directory that does not exist yet.
file mkdir $build/ip $out
set_param general.maxThreads 8

set notes {}
proc note {text} { lappend ::notes $text; puts "#### clock_check: $text" }

create_project -in_memory -part $part
set_property target_language Verilog [current_project]

# ---------------------------------------------------------------------------------------------------------
# The two wizard cores.

# dir: BOTH for a two-way core, TX or RX for a core of one direction (the simplex variant).
proc make_gt {name chan src dir} {
    create_ip -name gtwizard_ultrascale -vendor xilinx.com -library ip -module_name $name -dir $::build/ip
    set ip [get_ips $name]
    # The cores report GT_DIRECTION = BOTH.  To learn its other values, if any, ask once for a value it
    # cannot have: the wizard's refusal, an ERROR line in the log, lists the valid ones.  Nothing changes.
    if {$name eq "gt_tx"} {
        puts "#### clock_check: probing CONFIG.GT_DIRECTION (the ERROR that follows is expected)"
        catch {set_property CONFIG.GT_DIRECTION probe $ip}
    }
    # The wizard checks the transmitter's and the receiver's settings against each other (they share the
    # channel's CPLL and its reference clock), so settings go in groups, each set in one command.  Its
    # free-running clock may be at most 62.5 MHz: half the board's 125 MHz.
    set sides [expr {$dir eq "BOTH" ? {TX RX} : [list $dir]}]
    set g_chan [list CONFIG.CHANNEL_ENABLE $chan]
    set g_line {}
    set g_src {}
    set g_misc [list CONFIG.FREERUN_FREQUENCY 62.5 CONFIG.LOCATE_RESET_CONTROLLER CORE]
    if {$dir eq "BOTH"} {
        lappend g_misc CONFIG.ENABLE_OPTIONAL_PORTS {rxpd_in txpd_in}
    } else {
        set g_chan [linsert $g_chan 0 CONFIG.GT_DIRECTION $dir]
    }
    foreach side $sides {
        set coding [expr {$side eq "TX" ? "CONFIG.TX_DATA_ENCODING" : "CONFIG.RX_DATA_DECODING"}]
        lappend g_chan CONFIG.${side}_MASTER_CHANNEL $chan
        lappend g_line CONFIG.${side}_LINE_RATE 1.25 CONFIG.${side}_PLL_TYPE CPLL \
                       CONFIG.${side}_REFCLK_FREQUENCY 156.25 $coding 8B10B \
                       CONFIG.${side}_USER_DATA_WIDTH 16 CONFIG.${side}_INT_DATA_WIDTH 20
        lappend g_src  CONFIG.${side}_REFCLK_SOURCE $src
        lappend g_misc CONFIG.LOCATE_${side}_USER_CLOCKING CORE
    }
    set groups [list $g_chan $g_line $g_src $g_misc]
    # All at once first, as the GUI does; if the core refuses that, group by group, logging each refusal.
    # The wizard's own reasons are the ERROR lines just above each note in the log.
    if {[catch {set_property -dict [concat {*}$groups] $ip} e]} {
        note "$name: the settings together were refused; trying group by group"
        foreach g $groups {
            if {[catch {set_property -dict $g $ip} e]} { note "$name: refused: $g" }
        }
    }

    # Every CONFIG value, written before anything can stop the run.
    set f [open $::out/ip_${name}_config.txt w]
    foreach p [lsort [list_property $ip CONFIG.*]] { puts $f "$p = {[get_property $p $ip]}" }
    close $f

    # The check means nothing on another configuration: stop unless the core holds what was asked.
    set wrong {}
    foreach {k v} [concat {*}[lrange $groups 0 2] [list CONFIG.FREERUN_FREQUENCY 62.5]] {
        set got [get_property $k $ip]
        set same [expr {[string is double -strict $v] && [string is double -strict $got] ? $v == $got : $v eq $got}]
        if {!$same} { lappend wrong "$k is {$got}, wanted {$v}" }
    }
    if {[llength $wrong]} {
        error "clock_check: $name is not configured as asked (all values in $::out/ip_${name}_config.txt):\n    [join $wrong "\n    "]"
    }

    set_property GENERATE_SYNTH_CHECKPOINT false [get_files [get_property IP_FILE $ip]]
    generate_target all $ip
    return $ip
}

# The ports of a core, from its instantiation template: a dict of name -> {direction width}.
proc ports_of {ip} {
    set veo [lindex [get_files -quiet -all -of_objects $ip *.veo] 0]
    if {$veo eq ""} { set veo [lindex [glob -nocomplain [file dirname [get_property IP_FILE $ip]]/*.veo] 0] }
    if {$veo eq ""} { error "no instantiation template for $ip" }
    file copy -force $veo $::out/
    set f [open $veo]
    set text [read $f]
    close $f
    set ports [dict create]
    foreach line [split $text "\n"] {
        if {[regexp {\.(\w+)\s*\([^)]*\)\s*,?\s*//\s*(input|output|inout)\s+wire\s*\[\s*(\d+)\s*:\s*(\d+)\s*\]} \
                $line -> port dir hi lo]} {
            dict set ports $port [list $dir [expr {abs($hi - $lo) + 1}]]
        }
    }
    if {![dict size $ports]} { error "no ports found in $veo" }
    return $ports
}

set ip_tx [make_gt gt_tx $tx_chan $tx_src [expr {$simplex ? "TX" : "BOTH"}]]
set ip_rx [make_gt gt_rx $rx_chan $rx_src [expr {$simplex ? "RX" : "BOTH"}]]
set ports_tx [ports_of $ip_tx]
set ports_rx [ports_of $ip_rx]

# The ports the top cannot do without.  A two-way core needs both lists and the two power-down ports.
set needed_tx {gtwiz_userclk_tx_reset_in gtwiz_userclk_tx_usrclk2_out gtwiz_userclk_tx_active_out
               gtwiz_reset_clk_freerun_in gtwiz_reset_all_in gtwiz_reset_tx_done_out
               gtwiz_userdata_tx_in gthtxn_out gthtxp_out txpmaresetdone_out}
set needed_rx {gtwiz_userclk_rx_reset_in gtwiz_userclk_rx_usrclk2_out gtwiz_userclk_rx_active_out
               gtwiz_reset_clk_freerun_in gtwiz_reset_all_in gtwiz_reset_rx_done_out
               gtwiz_userdata_rx_out gthrxn_in gthrxp_in rxpmaresetdone_out}
set needed_both [concat $needed_tx $needed_rx {rxpd_in txpd_in}]
foreach {name ports needed} [list gt_tx $ports_tx [expr {$simplex ? $needed_tx : $needed_both}] \
                                  gt_rx $ports_rx [expr {$simplex ? $needed_rx : $needed_both}]] {
    foreach p $needed {
        if {![dict exists $ports $p]} {
            error "clock_check: $name has no port $p; its ports are listed in $out/$name.veo"
        }
    }
}

# ---------------------------------------------------------------------------------------------------------
# The top: the reference clock buffer, the two cores, and the two stand-ins.  Each input of a core not
# named here is tied to 0; each output goes to a wire NAME_PORT.  A connection named for a port the core
# does not have (the other direction's, in a simplex core) is not used.

proc instance {name ports connect} {
    set decl ""
    set conns {}
    dict for {p info} $ports {
        lassign $info dir width
        if {[dict exists $connect $p]} {
            set sig [dict get $connect $p]
        } elseif {$dir eq "output"} {
            set sig ${name}_$p
            append decl "    wire \[[expr {$width - 1}]:0\] $sig;\n"
        } elseif {[string match gtrefclk*_in $p]} {
            set sig "{$width{refclk}}"
        } elseif {[string match drpclk*_in $p]} {
            # The wizard's CPLL calibration runs on the DRP clock: the free-running clock.
            set sig "{$width{freerun_clk}}"
        } else {
            set sig "${width}'d0"
        }
        lappend conns "        .${p}($sig)"
    }
    return "$decl    $name u_$name (\n[join $conns ",\n"]\n    );\n"
}

set tx_connect [dict create \
    gtwiz_userclk_tx_reset_in  "~&gt_tx_txpmaresetdone_out" \
    gtwiz_userclk_rx_reset_in  "1'b1" \
    gtwiz_reset_clk_freerun_in "freerun_clk" \
    gtwiz_reset_all_in         "por" \
    gtwiz_userdata_tx_in       "tx_data" \
    gthrxn_in "tx_chan_rxn" gthrxp_in "tx_chan_rxp" gthtxn_out "tx_chan_txn" gthtxp_out "tx_chan_txp" \
    rxpd_in "2'b11" txpd_in "2'b00" \
]
if {[dict exists $ports_tx tx8b10ben_in]} { dict set tx_connect tx8b10ben_in "1'b1" }
if {[dict exists $ports_tx rx8b10ben_in]} { dict set tx_connect rx8b10ben_in "1'b0" }

set rx_connect [dict create \
    gtwiz_userclk_tx_reset_in  "1'b1" \
    gtwiz_userclk_rx_reset_in  "~&gt_rx_rxpmaresetdone_out" \
    gtwiz_reset_clk_freerun_in "freerun_clk" \
    gtwiz_reset_all_in         "por" \
    gthrxn_in "rx_chan_rxn" gthrxp_in "rx_chan_rxp" gthtxn_out "rx_chan_txn" gthtxp_out "rx_chan_txp" \
    rxpd_in "2'b00" txpd_in "2'b11" \
]
if {[dict exists $ports_rx rx8b10ben_in]} { dict set rx_connect rx8b10ben_in "1'b1" }
if {[dict exists $ports_rx tx8b10ben_in]} { dict set rx_connect tx8b10ben_in "1'b0" }
foreach p {rxcommadeten_in rxmcommaen_in rxpcommaen_in} {
    if {[dict exists $ports_rx $p]} { dict set rx_connect $p "1'b1" }
}

set tx_width [lindex [dict get $ports_tx gtwiz_userdata_tx_in] 1]
# The serial pads the top has: those of the halves the cores have.
set pads ""
foreach {chan ports} [list tx_chan $ports_tx rx_chan $ports_rx] {
    if {[dict exists $ports gthrxp_in]}  { append pads "    input  wire       ${chan}_rxp, ${chan}_rxn,\n" }
    if {[dict exists $ports gthtxp_out]} { append pads "    output wire       ${chan}_txp, ${chan}_txn,\n" }
}
set top_v $build/clock_check_top.v
set f [open $top_v w]
puts $f "// Generated by clock_check.tcl ($variant): the Phase 1 clock check, not part of a diode.
`default_nettype none
module clock_check_top (
    input  wire       refclk_p,        // MGTREFCLK1P_226, U10: Si570 156.25 MHz via SI53340
    input  wire       refclk_n,        // MGTREFCLK1N_226, U9
    input  wire       freerun_clk_in,  // 125 MHz, stands for the board's oscillator
$pads    output wire \[3:0\] led
);
    wire refclk;
    IBUFDS_GTE4 #(.REFCLK_HROW_CK_SEL(2'b00)) u_refclk (
        .I(refclk_p), .IB(refclk_n), .CEB(1'b0), .O(refclk), .ODIV2());

    // Half the 125 MHz clock, 62.5 MHz: the most the cores' reset controllers and DRP accept, and the
    // receive diode's free-running clock.
    wire freerun_clk;
    BUFGCE_DIV #(.BUFGCE_DIVIDE(2)) u_freerun (.I(freerun_clk_in), .CE(1'b1), .CLR(1'b0), .O(freerun_clk));
    wire rx_diode_clk = freerun_clk;

    reg \[7:0\] por_count = 8'd0;
    always @(posedge freerun_clk) if (!por_count\[7\]) por_count <= por_count + 8'd1;
    wire por = !por_count\[7\];

    wire \[[expr {$tx_width - 1}]:0\] tx_data;
"
puts $f [instance gt_tx $ports_tx $tx_connect]
puts $f [instance gt_rx $ports_rx $rx_connect]
puts $f "    // The transmit diode's stand-in, on the transmitter's user clock, held in reset until it is steady.
    wire tx_diode_clk = gt_tx_gtwiz_userclk_tx_usrclk2_out;
    (* ASYNC_REG = \"TRUE\" *) reg \[1:0\] tx_active_sync = 2'b00;
    always @(posedge tx_diode_clk) tx_active_sync <= {tx_active_sync\[0\], gt_tx_gtwiz_userclk_tx_active_out};
    reg \[[expr {$tx_width - 1}]:0\] tx_count = 0;
    always @(posedge tx_diode_clk) tx_count <= tx_active_sync\[1\] ? tx_count + 1'b1 : 0;
    assign tx_data = tx_count;

    // The recovered clock's side of the one crossing: a bit that toggles on each received word.
    wire rec_clk = gt_rx_gtwiz_userclk_rx_usrclk2_out;
    reg rx_toggle = 1'b0;
    always @(posedge rec_clk) if (|gt_rx_gtwiz_userdata_rx_out) rx_toggle <= ~rx_toggle;

    // The receive diode's stand-in, on the free-running clock: the synchronizer, then a counter.
    (* ASYNC_REG = \"TRUE\" *) reg \[2:0\] rx_sync = 3'b000;
    always @(posedge rx_diode_clk) rx_sync <= {rx_sync\[1:0\], rx_toggle};
    reg \[15:0\] rx_count = 16'd0;
    always @(posedge rx_diode_clk) if (rx_sync\[2\] ^ rx_sync\[1\]) rx_count <= rx_count + 16'd1;

    assign led = {gt_rx_gtwiz_reset_rx_done_out\[0\], gt_tx_gtwiz_reset_tx_done_out\[0\],
                  rx_count\[15\], tx_count\[[expr {$tx_width - 1}]\]};
endmodule
`default_nettype wire"
close $f
file copy -force $top_v $out/

set xdc $build/clock_check.xdc
set f [open $xdc w]
puts $f "set_property PACKAGE_PIN U10 \[get_ports refclk_p\]
set_property PACKAGE_PIN U9  \[get_ports refclk_n\]
create_clock -period 6.400 -name refclk  \[get_ports refclk_p\]
create_clock -period 8.000 -name freerun \[get_ports freerun_clk_in\]
set_property IOSTANDARD LVCMOS18 \[get_ports {freerun_clk_in led\[*\]}\]
set_false_path -to \[get_ports led\[*\]\]"
close $f
read_verilog $top_v
read_xdc $xdc

# ---------------------------------------------------------------------------------------------------------
# Build and report.

synth_design -top clock_check_top -part $part
# The one crossing: the toggle, on the recovered clock, into the first synchronizer flop.
set_max_delay -datapath_only -from [get_cells rx_toggle_reg] -to [get_cells {rx_sync_reg[0]}] 16.0
opt_design
place_design
route_design
write_checkpoint -force $build/routed.dcp

report_clocks                   -file $out/clocks.txt
report_clock_networks           -file $out/clock_networks.txt
report_clock_interaction        -file $out/clock_interaction.txt
report_clock_utilization        -file $out/clock_utilization.txt
report_cdc -details             -file $out/cdc.txt
report_timing_summary -max_paths 10 -file $out/timing.txt
report_utilization              -file $out/utilization.txt
report_drc                      -file $out/drc.txt
report_methodology              -file $out/methodology.txt

# The transceiver cells: where each is, and the attributes that set its clocks.
set f [open $out/gt_sites.txt w]
foreach c [lsort [get_cells -hierarchical -filter {REF_NAME =~ GTHE4_* || REF_NAME =~ IBUFDS_GTE4 || REF_NAME =~ BUFG_GT*}]] {
    puts $f "[get_property REF_NAME $c]  [get_property LOC $c]  $c"
    if {[get_property REF_NAME $c] eq "GTHE4_CHANNEL"} {
        foreach a {CPLL_FBDIV CPLL_FBDIV_45 CPLL_REFCLK_DIV TXOUT_DIV RXOUT_DIV TX_DATA_WIDTH RX_DATA_WIDTH
                   TX_INT_DATAWIDTH RX_INT_DATAWIDTH TXBUF_EN RXBUF_EN TX_PROGDIV_CFG RX_PROGDIV_CFG} {
            puts $f "    $a = [get_property -quiet $a $c]"
        }
        foreach p {CPLLREFCLKSEL GTREFCLK0 GTREFCLK1 GTNORTHREFCLK0 GTNORTHREFCLK1 GTSOUTHREFCLK0
                   GTSOUTHREFCLK1 RXPD TXPD TXOUTCLK RXOUTCLK} {
            foreach pin [get_pins -quiet $c/$p*] {
                set net [get_nets -quiet -of_objects $pin]
                puts $f "    pin [file tail $pin] <- [expr {$net eq "" ? "(unconnected)" : $net}]"
            }
        }
    }
}
close $f

# The clock of each stand-in, and what the two diodes share.
proc clock_of {cell} {
    set pin [get_pins -quiet $cell/C]
    if {$pin eq ""} { return "(no cell $cell)" }
    set clk [get_clocks -quiet -of_objects $pin]
    if {$clk eq ""} { return "(no clock)" }
    return "$clk, [get_property PERIOD $clk] ns"
}
set gts [get_cells -hierarchical -filter {REF_NAME =~ GTHE4_*}]
set commons [get_cells -quiet -hierarchical -filter {REF_NAME == GTHE4_COMMON}]
set wns [get_property SLACK [get_timing_paths -max_paths 1 -nworst 1 -setup]]

set f [open $out/summary.txt w]
puts $f "Phase 1 clock check, variant $variant, part $part, Vivado [version -short]"
puts $f "GT_DIRECTION: gt_tx [get_property -quiet CONFIG.GT_DIRECTION $ip_tx], gt_rx [get_property -quiet CONFIG.GT_DIRECTION $ip_rx]"
puts $f "gt_tx on $tx_chan (TX_REFCLK_SOURCE = [get_property -quiet CONFIG.TX_REFCLK_SOURCE $ip_tx]),\
         gt_rx on $rx_chan (RX_REFCLK_SOURCE = [get_property -quiet CONFIG.RX_REFCLK_SOURCE $ip_rx])"
puts $f ""
puts $f "Clock of the transmit diode's stand-in (tx_count): [clock_of {tx_count_reg[0]}]"
puts $f "Clock of the recovered side (rx_toggle):           [clock_of rx_toggle_reg]"
puts $f "Clock of the receive diode's stand-in (rx_count):  [clock_of {rx_count_reg[0]}]"
puts $f "Clock of the first synchronizer flop (rx_sync[0]): [clock_of {rx_sync_reg[0]}]"
puts $f ""
puts $f "Transceiver cells:"
foreach c [lsort $gts] { puts $f "    [get_property REF_NAME $c] at [get_property LOC $c]  ($c)" }
puts $f "GTHE4_COMMON cells (a QPLL shared within a quad): [expr {[llength $commons] ? [llength $commons] : "none"}]"
puts $f ""
puts $f "Worst setup slack, whole design: $wns ns"
puts $f ""
puts $f "Notes (settings the wizard refused, if any):"
if {[llength $notes]} { foreach n $notes { puts $f "    $n" } } else { puts $f "    none" }
puts $f ""
puts $f "Clock interaction, CDC and the transceivers' attributes are in clock_interaction.txt, cdc.txt and gt_sites.txt."
close $f
puts "#### clock_check: $variant done; see $out/summary.txt"
