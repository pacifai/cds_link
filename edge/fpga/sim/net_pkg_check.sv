// net_pkg_check.sv: the functions of rtl/net/net_pkg.sv with ports, for tb_net_pkg_check.cpp.
//
// Note:      For simulation only; no diode holds it. A package's functions cannot be called
//            from a testbench, so this module calls each one on its inputs.

module net_pkg_check (
    // encode_8b10b
    input  logic [ 7:0] value,
    input  logic        special,
    input  logic        disparity,
    output logic [10:0] encoded,
    output logic        value_is_special,
    // decode_8b10b, with the same disparity
    input  logic [ 9:0] code,
    output logic [10:0] decoded,
    // crc32_byte, on `value`
    input  logic [31:0] crc,
    output logic [31:0] crc_next,
    output logic [31:0] crc_residue
);

    assign encoded = net_pkg::encode_8b10b(value, special, disparity);
    assign value_is_special = net_pkg::is_special(value);
    assign decoded = net_pkg::decode_8b10b(code, disparity);
    assign crc_next = net_pkg::crc32_byte(crc, value);
    assign crc_residue = net_pkg::CRC32_RESIDUE;

endmodule
