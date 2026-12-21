// tb_gf256_mul.cpp -- rtl/prim/gf256_mul.sv against the C in core/primitives/src/gf256.c and the
// Python's tables in gf256_vectors.h.

#include "Vgf256_mul.h"
#include "tb_common.h"

extern "C" {
#include "gf256.h"
#include "vectors/gf256_vectors.h"
}

static Vgf256_mul *top;

static uint8_t rtl_mul(uint8_t a, uint8_t b)
{
    top->a = a;
    top->b = b;
    top->eval();
    return top->product;
}

// Every pair of inputs against gf_mul_bitwise, the function the RTL copies.
static void test_all_pairs_vs_gf_mul_bitwise()
{
    for (unsigned a = 0; a < GF_ORDER; a++) {
        for (unsigned b = 0; b < GF_ORDER; b++) {
            uint8_t got = rtl_mul((uint8_t)a, (uint8_t)b), want = gf_mul_bitwise((uint8_t)a, (uint8_t)b);
            TB_CHECK_MSG(got == want, "gf256_mul(0x%02x, 0x%02x) = 0x%02x, want 0x%02x", a, b, got, want);
        }
    }
}

// Every pair against gf_mul, the C's table-driven multiply.
static void test_all_pairs_vs_gf_mul()
{
    gf256_init();
    for (unsigned a = 0; a < GF_ORDER; a++) {
        for (unsigned b = 0; b < GF_ORDER; b++) {
            uint8_t got = rtl_mul((uint8_t)a, (uint8_t)b), want = gf_mul((uint8_t)a, (uint8_t)b);
            TB_CHECK_MSG(got == want, "gf256_mul(0x%02x, 0x%02x) = 0x%02x, want 0x%02x", a, b, got, want);
        }
    }
}

// gf256_vectors.h has the Python's tables of powers and logarithms, not products.  The products
// they imply: 2^i * 2^j = 2^((i + j) mod 255) for every i and j, which covers every pair of
// non-zero inputs, and 2^log(x) = x.
static void test_python_tables()
{
    for (unsigned i = 0; i < GF_MULTIPLICATIVE_ORDER; i++) {
        for (unsigned j = 0; j < GF_MULTIPLICATIVE_ORDER; j++) {
            uint8_t got = rtl_mul(PYV_GF_EXP[i], PYV_GF_EXP[j]);
            uint8_t want = PYV_GF_EXP[(i + j) % GF_MULTIPLICATIVE_ORDER];
            TB_CHECK_MSG(got == want, "2^%u * 2^%u = 0x%02x, want 0x%02x", i, j, got, want);
        }
    }
    for (unsigned x = 1; x < GF_ORDER; x++) {
        // x * 1 = 2^log(x)
        TB_CHECK_EQ(rtl_mul((uint8_t)x, PYV_GF_EXP[0]), PYV_GF_EXP[PYV_GF_LOG[x]]);
    }
}

int main(int argc, char **argv)
{
    tb::init(argc, argv);
    top = new Vgf256_mul{tb::context.get()};
    tb::run("test_all_pairs_vs_gf_mul_bitwise", test_all_pairs_vs_gf_mul_bitwise);
    tb::run("test_all_pairs_vs_gf_mul", test_all_pairs_vs_gf_mul);
    tb::run("test_python_tables", test_python_tables);
    top->final();
    delete top;
    return tb::finish();
}
