module crypto.blake2.blake2s;

// only supported sse2
// to do: sse3, sse4, avx

import core.stdc.string : memset, memcpy;
import inteli.types;

import crypto.blake2.impl;
import crypto.blake2.blake2s_round;
import crypto.utils;

immutable B128 = 16;
immutable B256 = 32;

enum CONSTANT {
    BLOCKBYTES = 64,
    OUTBYTES = 32,
    KEYBYTES = 32,
    SALTBYTES = 8,
    PERSONALBYTES = 8
}

struct State {
    uint[8] h;
    uint[2] t;
    uint[2] f;
    ubyte[CONSTANT.BLOCKBYTES] buf;
    size_t buflen;
    size_t outlen;
    ubyte lastNode;
}

State state;

struct Param {
align(1):

    ubyte digestLength; /* 1 */
    ubyte keyLength; /* 2 */
    ubyte fanout; /* 3 */
    ubyte depth; /* 4 */
    uint leafLength; /* 8 */
    uint nodeOffset; /* 12 */
    ushort xofLength; /* 14 */
    ubyte nodeDepth; /* 15 */
    ubyte innerLength; /* 16 */
    //ubyte[0]   reserved;
    ubyte[CONSTANT.SALTBYTES] salt; /* 24 */
    ubyte[CONSTANT.PERSONALBYTES] personal; /* 32 */
}

private Param param;

private immutable uint[8] IV =
    [
        0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
        0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19
];

nothrow @nogc {
    private void setLastnode(State* S) {
        S.f[1] = uint.max;
    }

    private int isLastblock(const State* S) {
        return S.f[0] != 0;
    }

    private void setLastblock(State* S) {
        if (S.lastNode)
            setLastnode(S);

        S.f[0] = uint.max;
    }

    private void incrementCounter(State* S, uint inc) {
        ulong t = (cast(ulong)S.t[1] << 32) | S.t[0];
        t += inc;
        S.t[0] = cast(uint)(t >> 0);
        S.t[1] = cast(uint)(t >> 32);
    }

    private void compress(State* S, const ubyte[CONSTANT.BLOCKBYTES] block) {
        import inteli.emmintrin;

        //__m128i row1, row2, row3, row4;
        //__m128i buf1, buf2, buf3, buf4;
        __m128i[4] rows;
        __m128i[4] bufs;
        __m128i ff0, ff1;

        const(uint)[16] m = [
            load32(block.ptr + 0 * uint.sizeof),
            load32(block.ptr + 1 * uint.sizeof),
            load32(block.ptr + 2 * uint.sizeof),
            load32(block.ptr + 3 * uint.sizeof),
            load32(block.ptr + 4 * uint.sizeof),
            load32(block.ptr + 5 * uint.sizeof),
            load32(block.ptr + 6 * uint.sizeof),
            load32(block.ptr + 7 * uint.sizeof),
            load32(block.ptr + 8 * uint.sizeof),
            load32(block.ptr + 9 * uint.sizeof),
            load32(block.ptr + 10 * uint.sizeof),
            load32(block.ptr + 11 * uint.sizeof),
            load32(block.ptr + 12 * uint.sizeof),
            load32(block.ptr + 13 * uint.sizeof),
            load32(block.ptr + 14 * uint.sizeof),
            load32(block.ptr + 15 * uint.sizeof)
        ];

        rows[0] = ff0 = LOADU(cast(__m128i*)(&S.h[0]));
        rows[1] = ff1 = LOADU(cast(__m128i*)(&S.h[4]));
        rows[2] = _mm_loadu_si128(cast(const(__m128i)*)&IV[0]);
        rows[3] = _mm_xor_si128(_mm_loadu_si128(cast(const(__m128i)*)&IV[4]), LOADU(
                cast(const(__m128i)*)&S.t[0]));

        // fix issue #18 https://github.com/shove70/crypto/issues/18
        version (LDC) {
            mixin(tmplRound!0);
            mixin(tmplRound!1);
            mixin(tmplRound!2);
            mixin(tmplRound!3);
            mixin(tmplRound!4);
            mixin(tmplRound!5);
            mixin(tmplRound!6);
            mixin(tmplRound!7);
            mixin(tmplRound!8);
            mixin(tmplRound!9);
        } else {
            for (int i = 0; i < 10; i++) {
                round(m, i, rows, bufs);
            }
        }

        STOREU(cast(__m128i*)(&S.h[0]), _mm_xor_si128(ff0, _mm_xor_si128(rows[0], rows[2])));
        STOREU(cast(__m128i*)(&S.h[4]), _mm_xor_si128(ff1, _mm_xor_si128(rows[1], rows[3])));
    }

    /* init xors IV with input parameter block */
    int blake2sInitParam(State* S, const Param* P) {
        size_t i;
        /*blake2s_init0(S); */
        auto v = cast(const(ubyte)*)(IV);
        auto p = cast(const(ubyte)*)(P);
        auto h = cast(ubyte*)(S.h);
        /* IV XOR ParamBlock */
        memset(S, 0, state.sizeof);

        for (i = 0; i < CONSTANT.OUTBYTES; ++i)
            h[i] = v[i] ^ p[i];

        S.outlen = P.digestLength;
        return 0;
    }

    /* Some sort of default parameter block initialization, for sequential blake2s */
    int blake2sInit(State* S, size_t outlen) {
        Param P;

        assert(!(!outlen || outlen > CONSTANT.OUTBYTES), "Invalid outlen length");
        if (!outlen || outlen > CONSTANT.OUTBYTES)
            return -1;

        P.digestLength = cast(ubyte)outlen;
        P.keyLength = 0;
        P.fanout = 1;
        P.depth = 1;
        store32(&P.leafLength, 0);
        store32(&P.nodeOffset, 0);
        store32(&P.xofLength, 0);
        P.nodeDepth = 0;
        P.innerLength = 0;
        //memset(P.reserved.ptr, 0, P.reserved.sizeof);
        memset(P.salt.ptr, 0, P.salt.sizeof);
        memset(P.personal.ptr, 0, P.personal.sizeof);

        return blake2sInitParam(S, &P);
    }

    int blake2sInitKey(State* S, size_t outlen, const(void)* key, size_t keylen) {
        Param P;

        assert(!(!outlen || outlen > CONSTANT.OUTBYTES), "Invalid outlen length");
        if (!outlen || outlen > CONSTANT.OUTBYTES)
            return -1;
        assert(!(!keylen || keylen > CONSTANT.KEYBYTES), "Invalid keylen length");
        if (!keylen || keylen > CONSTANT.KEYBYTES)
            return -1;

        P.digestLength = cast(ubyte)outlen;
        P.keyLength = cast(ubyte)keylen;
        P.fanout = 1;
        P.depth = 1;
        store32(&P.leafLength, 0);
        store32(&P.nodeOffset, 0);
        store32(&P.xofLength, 0);
        P.nodeDepth = 0;
        P.innerLength = 0;
        /*memset(P.reserved.ptr, 0, P.reserved.sizeof);*/
        memset(P.salt.ptr, 0, P.salt.sizeof);
        memset(P.personal.ptr, 0, P.personal.sizeof);

        if (blake2sInitParam(S, &P) < 0)
            return -1;

        ubyte[CONSTANT.BLOCKBYTES] block;
        memset(block.ptr, 0, CONSTANT.BLOCKBYTES);
        memcpy(block.ptr, key, keylen);
        blake2sUpdate(S, block.ptr, CONSTANT.BLOCKBYTES);
        secureZeroMemory(block.ptr, CONSTANT.BLOCKBYTES); /* Burn the key from stack */

        return 0;
    }

    int blake2sUpdate(State* S, const(void)* pin, size_t inlen) {
        auto bpin = cast(const(ubyte)*)pin;
        if (inlen > 0) {
            size_t left = S.buflen;
            size_t fill = CONSTANT.BLOCKBYTES - left;
            if (inlen > fill) {
                S.buflen = 0;
                memcpy(S.buf.ptr + left, bpin, fill); /* Fill buffer */
                incrementCounter(S, CONSTANT.BLOCKBYTES);
                compress(S, S.buf); /* Compress */
                bpin += fill;
                inlen -= fill;
                while (inlen > CONSTANT.BLOCKBYTES) {
                    incrementCounter(S, CONSTANT.BLOCKBYTES);
                    compress(S, bpin[0 .. CONSTANT.BLOCKBYTES]);
                    bpin += CONSTANT.BLOCKBYTES;
                    inlen -= CONSTANT.BLOCKBYTES;
                }
            }
            memcpy(S.buf.ptr + S.buflen, bpin, inlen);
            S.buflen += inlen;
        }
        return 0;
    }

    int blake2sFinal(State* S, void* pout, size_t outlen) {
        ubyte[CONSTANT.OUTBYTES] buffer;
        size_t i;

        assert(!(pout == null || outlen < S.outlen), "Invalid pout or outlen length");
        if (pout == null || outlen < S.outlen)
            return -1;

        assert(!isLastblock(S), "Invalid block. It is the last");
        if (isLastblock(S))
            return -1;

        incrementCounter(S, cast(uint)S.buflen);
        setLastblock(S);
        memset(S.buf.ptr + S.buflen, 0, CONSTANT.BLOCKBYTES - S.buflen); /* Padding */
        compress(S, S.buf);

        for (i = 0; i < 8; ++i) /* Output full hash to temp buffer */
            store32(buffer.ptr + S.h[i].sizeof * i, S.h[i]);

        memcpy(pout, buffer.ptr, S.outlen);
        secureZeroMemory(buffer.ptr, buffer.sizeof);
        return 0;
    }

    int blake2s(void* pout, size_t outlen, const(void)* pin, size_t inlen, const(void)* key, size_t keylen) {
        State S;

        /* Verify parameters */
        assert(!(null == pin && inlen > 0), "Invalid input");
        if (null == pin && inlen > 0)
            return -1;

        assert(!(null == pout), "Invalid output");
        if (null == pout)
            return -1;

        assert(!(null == key && keylen > 0), "Invalid key");
        if (null == key && keylen > 0)
            return -1;

        assert(!(!outlen || outlen > CONSTANT.OUTBYTES), "Invalid output length");
        if (!outlen || outlen > CONSTANT.OUTBYTES)
            return -1;

        assert(!(keylen > CONSTANT.KEYBYTES), "Invalid key length");
        if (keylen > CONSTANT.KEYBYTES)
            return -1;

        if (keylen) {
            if (blake2sInitKey(&S, outlen, key, keylen) < 0)
                return -1;
        } else {
            if (blake2sInit(&S, outlen) < 0)
                return -1;
        }

        blake2sUpdate(&S, pin, inlen);
        blake2sFinal(&S, pout, outlen);
        return 0;
    }

    int blake2s(ubyte* hash, int size, in ubyte[] input, in ubyte[] key = null)
        => blake2s(hash, size, input.ptr, input.length, key.ptr, key.length);
}

int blake2s(int size = B256)(ubyte[] hash, in ubyte[] input, in ubyte[] key = null) {
    assert(hash.length >= size);
    return blake2s(hash.ptr, size, input.ptr, input.length, key.ptr, key.length);
}

unittest
{
    ubyte[32] hash1;
    ubyte[32] hash2;
    assert(blake2s!B256(hash1[], cast(ubyte[])"Blake2s") == 0);
    assert(blake2s!B256(hash2[], cast(ubyte[])"Blake2s") == 0);
    assert(hash1 == hash2);

    ubyte[32] hash3;
    assert(blake2s!B256(hash3[], cast(ubyte[])[]) == 0);
    assert(hash1 != hash3);

    ubyte[32] key = 0;
    key[0] = 1; key[1] = 2; key[2] = 3; key[3] = 4;
    ubyte[32] hash4;
    assert(blake2s!B256(hash4[], cast(ubyte[])"Blake2s", key[]) == 0);
    assert(hash1 != hash4);

    ubyte[256] buf = 0;
    for (int i = 1; i <= 20; ++i)
    {
        ubyte[CONSTANT.OUTBYTES] test;
        State S;
        ubyte * p = buf.ptr;
        size_t mlen = i;

        assert(blake2sInitKey(&S, CONSTANT.OUTBYTES, &key, CONSTANT.KEYBYTES) == 0);
        assert(blake2sUpdate(&S, p, mlen) == 0);
        assert(blake2sFinal(&S, &test, CONSTANT.OUTBYTES) == 0);
    }
}
