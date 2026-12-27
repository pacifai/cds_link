// net_pkg.sv: what the Ethernet halves share: the 8B/10B code, the frame check sequence, and
//            the names of what the receive coding passes to the receive MAC.
//
// The code:  Gigabit Ethernet over fiber sends each byte as a code group of ten bits, chosen so
//            that the line carries as many ones as zeros and never more than five alike in a
//            row. Most bytes have two code groups, one with more ones and one with more zeros;
//            the running disparity, which records whether more ones or more zeros have been
//            sent so far, says which to send. Twelve special code groups that no data byte
//            uses mark the idle line and the start and end of a frame. A code group's bits are
//            named a b c d e i f g h j and are sent in that order: here bit 0 is a, the first
//            on the fiber, and bit 9 is j.
// Copies:    no C function. The network card does this for the C.
// Spec:      IEEE 802.3 clause 36 (tables 36-1a to 36-2, 36.2.4.4 to 36.2.4.6); clause 3.2.9
//            for the frame check sequence.
// Tested by: tb_net_pkg_check.cpp: every data byte and special code group at both
//            disparities, and every ten-bit value decoded, against the tables written out in
//            sim/net_model.h and the properties the standard states of the code; the check
//            sequence against known values.
// Note:      A running disparity is one bit: 0 is negative (more zeros sent), 1 is positive.

package net_pkg;

    // The special code groups that 1000BASE-X uses, as the bytes they are named for (Kx.y is
    // the byte y * 32 + x).
    localparam logic [7:0] K28_5 = 8'hBC;  // the comma: starts an idle pair
    localparam logic [7:0] K27_7 = 8'hFB;  // /S/, the start of a frame
    localparam logic [7:0] K29_7 = 8'hFD;  // /T/, the end of a frame
    localparam logic [7:0] K23_7 = 8'hF7;  // /R/, carrier extend: follows /T/
    localparam logic [7:0] D5_6 = 8'hC5;  // the second code group of an idle pair that corrects the disparity
    localparam logic [7:0] D16_2 = 8'h50;  // the second code group of an idle pair that keeps it

    // The seven bits a b c d e i f of a comma, at either disparity. They appear in the code
    // groups K28.1, K28.5 and K28.7 and across no boundary between two other code groups, so
    // they show where code groups begin.
    localparam logic [6:0] COMMA_NEGATIVE = 7'b1111100;  // a b = 0 0, c d e i f = 1 1 1 1 1
    localparam logic [6:0] COMMA_POSITIVE = 7'b0000011;

    // What the receive coding passes to the receive MAC: at most one of these a cycle.
    localparam logic [2:0] PAIR_NONE = 3'd0;
    localparam logic [2:0] PAIR_START = 3'd1;  // a frame begins; no byte
    localparam logic [2:0] PAIR_DATA2 = 3'd2;  // two bytes of the frame
    localparam logic [2:0] PAIR_DATA1_END = 3'd3;  // the frame's last byte, and its end
    localparam logic [2:0] PAIR_END = 3'd4;  // the frame's end; no byte
    localparam logic [2:0] PAIR_ERROR = 3'd5;  // the frame is cut off: discard it

    // The six bits a b c d e i of the data byte's low five bits, for a negative running
    // disparity, written with a on the left as in table 36-1.
    function automatic logic [5:0] six_of(input logic [4:0] x);
        unique case (x)
            5'd0: return 6'b100111;
            5'd1: return 6'b011101;
            5'd2: return 6'b101101;
            5'd3: return 6'b110001;
            5'd4: return 6'b110101;
            5'd5: return 6'b101001;
            5'd6: return 6'b011001;
            5'd7: return 6'b111000;
            5'd8: return 6'b111001;
            5'd9: return 6'b100101;
            5'd10: return 6'b010101;
            5'd11: return 6'b110100;
            5'd12: return 6'b001101;
            5'd13: return 6'b101100;
            5'd14: return 6'b011100;
            5'd15: return 6'b010111;
            5'd16: return 6'b011011;
            5'd17: return 6'b100011;
            5'd18: return 6'b010011;
            5'd19: return 6'b110010;
            5'd20: return 6'b001011;
            5'd21: return 6'b101010;
            5'd22: return 6'b011010;
            5'd23: return 6'b111010;
            5'd24: return 6'b110011;
            5'd25: return 6'b100110;
            5'd26: return 6'b010110;
            5'd27: return 6'b110110;
            5'd28: return 6'b001110;
            5'd29: return 6'b101110;
            5'd30: return 6'b011110;
            default: return 6'b101011;  // 31
        endcase
    endfunction

    // Whether those six bits have more ones than zeros: the positive disparity then sends
    // their complement, and the running disparity changes.
    function automatic logic six_unbalanced(input logic [4:0] x);
        return x == 0 || x == 1 || x == 2 || x == 4 || x == 8 || x == 15 || x == 16 || x == 23 || x == 24 ||
            x == 27 || x == 29 || x == 30 || x == 31;
    endfunction

    // Whether the byte names one of the twelve special code groups.
    function automatic logic is_special(input logic [7:0] value);
        return value[4:0] == 28 ||
            (value[7:5] == 7 && (value[4:0] == 23 || value[4:0] == 27 || value[4:0] == 29 || value[4:0] == 30));
    endfunction

    // The code group of one byte: bits 9..0 are j h g f i e d c b a, and bit 10 is the running
    // disparity after it. `special` chooses the special code group of that name; the byte
    // must then be one that is_special accepts. `disparity` is the running disparity before.
    function automatic logic [10:0] encode_8b10b(input logic [7:0] value, input logic special,
                                                 input logic disparity);
        logic [4:0] x;
        logic [2:0] y;
        logic [5:0] six;  // a b c d e i, a on the left
        logic [3:0] four;  // f g h j, f on the left
        logic       four_unbalanced;
        logic       middle;  // the running disparity after the six bits
        logic       after;
        logic [9:0] code;
        x = value[4:0];
        y = value[7:5];
        four_unbalanced = 0;
        if (special) begin
            // Table 36-2. The column for a negative disparity; the positive column is its
            // complement.
            six = x == 28 ? 6'b001111 : six_of(x);
            unique case (y)
                3'd0: four = 4'b0100;
                3'd1: four = 4'b1001;
                3'd2: four = 4'b0101;
                3'd3: four = 4'b0011;
                3'd4: four = 4'b0010;
                3'd5: four = 4'b1010;
                3'd6: four = 4'b0110;
                default: four = 4'b1000;
            endcase
            if (disparity) begin
                six  = ~six;
                four = ~four;
            end
            // K28.0, K28.4 and the four Kx.7 have as many ones as zeros; the others change the
            // disparity.
            after = (y == 0 || y == 4 || y == 7) ? disparity : !disparity;
        end else begin
            // Table 36-1, the first six bits.
            six = six_of(x);
            if (disparity && (six_unbalanced(x) || x == 7)) begin
                six = ~six;
            end
            middle = six_unbalanced(x) ? !disparity : disparity;
            // The last four bits.
            unique case (y)
                3'd0: begin
                    four = 4'b1011;
                    four_unbalanced = 1;
                end
                3'd1: four = 4'b1001;
                3'd2: four = 4'b0101;
                3'd3: four = 4'b1100;
                3'd4: begin
                    four = 4'b1101;
                    four_unbalanced = 1;
                end
                3'd5: four = 4'b1010;
                3'd6: four = 4'b0110;
                default: begin
                    // Dx.7 has a second form, for where the first would put five alike in a row.
                    if ((!middle && (x == 17 || x == 18 || x == 20)) ||
                        (middle && (x == 11 || x == 13 || x == 14))) begin
                        four = 4'b0111;
                    end else begin
                        four = 4'b1110;
                    end
                    four_unbalanced = 1;
                end
            endcase
            if (middle && (four_unbalanced || y == 3)) begin
                four = ~four;
            end
            after = four_unbalanced ? !middle : middle;
        end
        code = {four[0], four[1], four[2], four[3], six[0], six[1], six[2], six[3], six[4], six[5]};
        return {after, code};
    endfunction

    // The running disparity after a received code group, by the rule of 36.2.4.4, which applies
    // to any ten bits: each sub-block with more ones makes it positive, with more zeros
    // negative, and 000111 and 0011 count as positive, 111000 and 1100 as negative.
    function automatic logic disparity_after(input logic [9:0] code, input logic disparity);
        logic [2:0] ones6;
        logic [2:0] ones4;
        logic       middle;
        ones6 = 0;
        for (int unsigned n = 0; n < 6; n++) begin
            ones6 = ones6 + 3'(code[n]);
        end
        ones4 = 0;
        for (int unsigned n = 6; n < 10; n++) begin
            ones4 = ones4 + 3'(code[n]);
        end
        middle = disparity;
        if (ones6 > 3 || code[5:0] == 6'b111000) begin  // a b c d e i = 000111
            middle = 1;
        end else if (ones6 < 3 || code[5:0] == 6'b000111) begin  // 111000
            middle = 0;
        end
        if (ones4 > 2 || code[9:6] == 4'b1100) begin  // f g h j = 0011
            return 1;
        end else if (ones4 < 2 || code[9:6] == 4'b0011) begin  // 1100
            return 0;
        end
        return middle;
    endfunction

    // The byte a received code group stands for. Bits 7..0 are the byte; bit 8 says that it is
    // a special code group; bit 9 that the ten bits are a code group of the column for
    // `disparity`; bit 10 is the running disparity after it. The ten bits are a code group
    // of a byte if encoding that byte gives them back, so each candidate is encoded and
    // compared: the low five bits come from the first six, and the high three are tried in
    // turn.
    function automatic logic [10:0] decode_8b10b(input logic [9:0] code, input logic disparity);
        logic [5:0] six;
        logic [4:0] x;
        logic       k28;
        logic       found_six;
        logic [7:0] value;
        logic       special;
        logic       valid;
        logic [7:0] candidate;
        six = {code[0], code[1], code[2], code[3], code[4], code[5]};
        x = 0;
        found_six = 0;
        k28 = six == 6'b001111 || six == 6'b110000;
        for (int unsigned n = 0; n < 32; n++) begin
            if (six == six_of(5'(n)) || ((six_unbalanced(5'(n)) || n == 7) && six == ~six_of(5'(n)))) begin
                x = 5'(n);
                found_six = 1;
            end
        end
        if (k28) begin
            x = 28;
        end
        value   = 0;
        special = 0;
        valid   = 0;
        for (int unsigned n = 0; n < 8; n++) begin
            candidate = {3'(n), x};
            if (k28 || found_six) begin
                for (int unsigned column = 0; column < 2; column++) begin
                    if (code == encode_8b10b(candidate, k28, 1'(column)) [9:0]) begin
                        value   = candidate;
                        special = k28;
                        valid   = valid || (1'(column) == disparity);
                    end
                end
            end
        end
        // K23.7, K27.7, K29.7 and K30.7 share their first six bits with data bytes.
        candidate = {3'd7, x};
        if (found_six && !k28 && is_special(candidate)) begin
            for (int unsigned column = 0; column < 2; column++) begin
                if (code == encode_8b10b(candidate, 1'b1, 1'(column)) [9:0]) begin
                    value   = candidate;
                    special = 1;
                    valid   = valid || (1'(column) == disparity);
                end
            end
        end
        return {disparity_after(code, disparity), valid, special, value};
    endfunction

    // The frame check sequence, one byte further: CRC-32 with the low bit first. A frame's
    // check starts from all ones; its complement is sent after the frame, low byte first.
    function automatic logic [31:0] crc32_byte(input logic [31:0] crc, input logic [7:0] value);
        logic [31:0] next;
        next = crc ^ {24'd0, value};
        for (int unsigned n = 0; n < 8; n++) begin
            next = next[0] ? (next >> 1) ^ 32'hEDB88320 : next >> 1;
        end
        return next;
    endfunction

    // What the check is after a whole frame and its check sequence, if nothing changed on the way.
    localparam logic [31:0] CRC32_RESIDUE = 32'hDEBB20E3;

endpackage
