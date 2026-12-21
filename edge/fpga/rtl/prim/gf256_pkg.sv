// gf256_pkg.sv: GF(2^8) arithmetic as functions, for the modules that multiply in the field.
//
// The field: An element of GF(2^8) is a byte, read as a polynomial with one-bit coefficients: bit n
//            is the coefficient of x^n. Adding two elements is XOR. Multiplying is polynomial
//            multiplication, reduced by the field's polynomial (GF_PRIMITIVE_POLYNOMIAL) whenever an
//            x^8 term appears, so that the product is a byte again. Every element except 0 has an
//            inverse. The Reed-Solomon code computes its repair symbols with this arithmetic.
// Copies:    core/primitives/src/gf256.c: gf256_init, gf_mul_bitwise, gf_mul_add_row, gf_inv;
//            core/primitives/src/rs.c: the Cauchy matrix entry of rs_init.
// Spec:      PROTOCOL-edge.md 1, 5.2.
// Tested by: gf_mul_bitwise through gf256_mul.sv: gf256_vectors.h, from the Python; all 65,536
//            input pairs compared with the C function on the same inputs. The other functions
//            through rs_encode_add.sv and rs_decode.sv, compared with rs_encode, rs_encode_add
//            and rs_decode.
// Differs:   The C's loop variable `bit` is `bit_index`, because `bit` is a keyword in
//            SystemVerilog.
//            gf256_init's tables GF_EXP and GF_LOG are not kept. gf_inv_table runs
//            gf256_init's loop at elaboration and keeps only what gf_inv reads from them, the
//            inverse of each of the 256 bytes, so gf_inv is one lookup in a constant table.
//            gf_inv(0) is 1, as in the C.
//            gf_mul_add_row is split in two: gf_multiples is its first loop (the eight
//            multiples of the coefficient) and gf_mul_add_byte is one pass of its second loop
//            (one byte). The loop over the bytes is in the modules that call them.
//            rs_cauchy is the expression that rs_init stores in rs->C; the RTL computes an
//            entry when it needs it instead of keeping the table.
//            gf_mul, the C's multiplication by tables, is not copied; the modules use
//            gf_mul_bitwise, which gives the same products.
// Comments:  The statements of each function are the C's, with SystemVerilog's casts and widths.
//            A comment that starts with "C:" gives the C line, where the RTL line is not a plain
//            transcription of it.
//
// Written: Phase 1 of docs/FPGA-PLAN-edge.md.

package gf256_pkg;

    // gf_mul_bitwise: the product of a and b in the field.
    //
    // This is long multiplication, one bit of b per pass of the loop. `shifted` holds a * x^bit_index
    // and is added to the product when that bit of b is 1. A mask of all ones or all zeros takes the
    // place of an `if`, so that every pass is the same logic whatever the inputs are.
    function automatic logic [7:0] gf_mul_bitwise(input logic [7:0] a, input logic [7:0] b);
        logic [31:0] product;
        logic [31:0] shifted;
        logic [31:0] mask;
        product = 0;
        shifted = 32'(a);
        for (int bit_index = 0; bit_index < 8; bit_index++) begin
            // The mask is all ones if this bit of b is 1, and all zeros if it is 0.
            mask = 0 - ((32'(b) >> bit_index) & 1);
            // Add a * x^bit_index to the product, or add nothing.
            product ^= shifted & mask;
            // Multiply `shifted` by x for the next pass. If that produced an x^8 term (bit 8), XOR
            // the field's polynomial in, which removes the term.
            shifted <<= 1;
            shifted ^= cds_edge_pkg::GF_PRIMITIVE_POLYNOMIAL & (0 - ((shifted >> 8) & 1));
        end
        return product[7:0];
    endfunction

    // gf_inv_table: the inverse of every byte. It runs once, at elaboration.
    //
    // It works through logarithms. Every element except 0 is a power of 2 (the element x). The
    // function lists the powers, GF_EXP[i] = 2^i, and the reverse table, GF_LOG[a] = i where
    // 2^i = a, exactly as gf256_init does. Because 2^255 = 1, the inverse of a = 2^i is
    // 2^(255 - i), which is the lookup that the C's gf_inv makes.
    function automatic logic [cds_edge_pkg::GF_ORDER-1:0][7:0] gf_inv_table();
        logic [2*cds_edge_pkg::GF_ORDER-1:0][7:0] GF_EXP;
        logic [cds_edge_pkg::GF_ORDER-1:0][7:0] GF_LOG;
        logic [cds_edge_pkg::GF_ORDER-1:0][7:0] inverse;
        logic [31:0] x;
        GF_EXP = 0;
        GF_LOG = 0;
        // Walk the powers of 2: x starts at 2^0 = 1, and each step multiplies by 2 (shift left),
        // reducing by the primitive polynomial when the x^8 bit appears.
        x = 1;
        for (int i = 0; i < cds_edge_pkg::GF_MULTIPLICATIVE_ORDER; i++) begin
            GF_EXP[i] = x[7:0];
            GF_LOG[x[7:0]] = 8'(i);
            x <<= 1;
            if ((x & 'h100) != 0) begin
                x ^= cds_edge_pkg::GF_PRIMITIVE_POLYNOMIAL;
            end
        end
        // A second copy of the powers, as in gf256_init, where it lets gf_mul add two logarithms
        // (up to 508) without reducing the sum. Here only GF_EXP[255] is read from it.
        for (int i = cds_edge_pkg::GF_MULTIPLICATIVE_ORDER; i < 2 * cds_edge_pkg::GF_ORDER; i++) begin
            GF_EXP[i] = GF_EXP[i-cds_edge_pkg::GF_MULTIPLICATIVE_ORDER];
        end
        // 0 has no logarithm. Its entry is given a value so that the loop below reads a defined one.
        GF_LOG[0] = 0;
        // The inverse of each byte a, 2^(255 - log a). For a = 1 the logarithm is 0, and GF_EXP[255]
        // is GF_EXP[0] = 1. For a = 0 the result is 1, which means nothing, as in the C.
        for (int a = 0; a < cds_edge_pkg::GF_ORDER; a++) begin
            inverse[a] = GF_EXP[cds_edge_pkg::GF_MULTIPLICATIVE_ORDER-32'(GF_LOG[a])];
        end
        return inverse;
    endfunction

    // GF_INV[a] is the inverse of a. The tools compute this table from the function above when they
    // build the design, so no table is typed in.
    localparam logic [cds_edge_pkg::GF_ORDER-1:0][7:0] GF_INV = gf_inv_table();

    // gf_inv: the inverse of a. For a = 0, which has no inverse, it returns 1, as the C does.
    function automatic logic [7:0] gf_inv(input logic [7:0] a);
        return GF_INV[a];  // C: return GF_EXP[GF_MULTIPLICATIVE_ORDER - GF_LOG[a]];
    endfunction

    // gf_multiples: the eight multiples c * 2^bit_index of a coefficient c. This is the first loop
    // of gf_mul_add_row. The multiples are computed once for a row of bytes; multiplying each byte
    // of the row by c then needs only masked XORs (gf_mul_add_byte).
    function automatic logic [7:0][7:0] gf_multiples(input logic [7:0] c);
        logic [7:0][7:0] multiple;
        for (int bit_index = 0; bit_index < 8; bit_index++) begin
            multiple[bit_index] = gf_mul_bitwise(c, 8'(1 << bit_index));
        end
        return multiple;
    endfunction

    // gf_mul_add_byte: dest XOR (c * x), for one byte x of a source row and the matching byte dest
    // of a destination row (the C's src[b] and dest[b]). This is one pass of the second loop of
    // gf_mul_add_row. `multiple` holds the eight multiples of c, from gf_multiples.
    //
    // The product c * x is the XOR of the multiples c * 2^bit_index over the bits of x that are 1.
    // Masks take the place of branches, so the logic is the same whatever x is.
    function automatic logic [7:0] gf_mul_add_byte(input logic [7:0] dest, input logic [7:0][7:0] multiple,
                                                   input logic [7:0] x);
        logic [7:0] product;
        product = 0;
        for (int bit_index = 0; bit_index < 8; bit_index++) begin
            product ^= multiple[bit_index] & 8'(0 - ((32'(x) >> bit_index) & 1));
        end
        return dest ^ product;  // C: dest[b] ^= product;
    endfunction

    // rs_cauchy: the entry C[i][j] of the Reed-Solomon code's Cauchy matrix, for k source symbols:
    // the inverse of (k + i) XOR j, where i is the repair symbol and j the source symbol. rs_init
    // fills its table rs->C with these entries; the RTL computes an entry when it needs one.
    // k + i is in k ... m-1 and j in 0 ... k-1, so (k + i) XOR j is never 0 and the inverse exists.
    function automatic logic [7:0] rs_cauchy(input int unsigned k, input int unsigned i,
                                             input int unsigned j);
        return gf_inv(8'((k + i) ^ j));  // C: rs->C[i][j] = gf_inv((uint8_t)((k + i) ^ j));
    endfunction

endpackage
