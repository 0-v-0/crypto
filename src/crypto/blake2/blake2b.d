module crypto.blake2.blake2b;

// only supported sse2
// to do: sse3, sse4, avx

import core.stdc.string: memset, memcpy;
import inteli.types;

import crypto.blake2.impl;
import crypto.blake2.blake2b_round;
import crypto.utils;


immutable B160 = 20;
immutable B256 = 32;
immutable B384 = 48;
immutable B512 = 64;

nothrow @nogc
{

    enum CONSTANT
    {
        BLOCKBYTES    = 128,
        OUTBYTES      = 64,
        KEYBYTES      = 64,
        SALTBYTES     = 16,
        PERSONALBYTES = 16
    }

    struct State
    {
        ulong[8] h;
        ulong[2] t;
        ulong[2] f;
        ubyte[CONSTANT.BLOCKBYTES] buf;
        size_t   buflen;
        size_t   outlen;
        ubyte    lastNode;
    }

    State state;


    struct Param
    {
        align(1):

        ubyte       digestLength; /* 1 */
        ubyte       keyLength;    /* 2 */
        ubyte       fanout;       /* 3 */
        ubyte       depth;        /* 4 */
        uint        leafLength;   /* 8 */
        uint        nodeOffset;   /* 12 */
        uint        xofLength;    /* 16 */
        ubyte       nodeDepth;    /* 17 */
        ubyte       innerLength;  /* 18 */
        ubyte[14]   reserved;      /* 32 */
        ubyte[CONSTANT.SALTBYTES]     salt;     /* 48 */
        ubyte[CONSTANT.PERSONALBYTES] personal; /* 64 */
    }

    private Param param;

    private immutable ulong[8] IV =
    [
        0x6a09e667f3bcc908, 0xbb67ae8584caa73b,
        0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
        0x510e527fade682d1, 0x9b05688c2b3e6c1f,
        0x1f83d9abfb41bd6b, 0x5be0cd19137e2179
    ];


    private void setLastnode(State *S)
    {
        S.f[1] = ulong.max;
    }
    private int isLastblock(const State *S)
    {
        return S.f[0] != 0;
    }

    private void setLastblock(State *S)
    {
        if (S.lastNode) setLastnode(S);

        S.f[0] = ulong.max;
    }

    private void incrementCounter(State *S, ulong inc)
    {
        S.t[0] += inc;
        S.t[1] += (S.t[0] < inc);
    }


    private void compress(State *S, const ubyte[CONSTANT.BLOCKBYTES] block)
    {
        import inteli.emmintrin;

        __m128i[2] b, t;
        Row[4] rows;

        const(ulong)[16] m = [
            load64(block.ptr + 0 * ulong.sizeof),
            load64(block.ptr + 1 * ulong.sizeof), load64(block.ptr + 2 * ulong.sizeof),
            load64(block.ptr + 3 * ulong.sizeof), load64(block.ptr + 4 * ulong.sizeof),
            load64(block.ptr + 5 * ulong.sizeof), load64(block.ptr + 6 * ulong.sizeof),
            load64(block.ptr + 7 * ulong.sizeof), load64(block.ptr + 8 * ulong.sizeof),
            load64(block.ptr + 9 * ulong.sizeof), load64(block.ptr + 10 * ulong.sizeof),
            load64(block.ptr + 11 * ulong.sizeof), load64(block.ptr + 12 * ulong.sizeof),
            load64(block.ptr + 13 * ulong.sizeof), load64(block.ptr + 14 * ulong.sizeof),
            load64(block.ptr + 15 * ulong.sizeof)
        ];

        rows[0].l = LOADU(cast(__m128i*)(&S.h[0]));
        rows[0].h = LOADU(cast(__m128i*)(&S.h[2]));
        rows[1].l = LOADU(cast(__m128i*)(&S.h[4]));
        rows[1].h = LOADU(cast(__m128i*)(&S.h[6]));
        rows[2].l = LOADU(cast(__m128i*)(&IV[0]));
        rows[2].h = LOADU(cast(__m128i*)(&IV[2]));
        rows[3].l = _mm_xor_si128(LOADU(cast(__m128i*)(&IV[4])), LOADU(cast(__m128i*)(&S.t[0])));
        rows[3].h = _mm_xor_si128(LOADU(cast(__m128i*)(&IV[6])), LOADU(cast(__m128i*)(&S.f[0])));

        version (LDC)
        {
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
            mixin(tmplRound!10);
            mixin(tmplRound!11);
        }
        else
        {
            for (int i = 0; i < 12; i++)
            {
                round(m, i, rows, b, t);
            }
        }

        rows[0].l = _mm_xor_si128(rows[2].l, rows[0].l);
        rows[0].h = _mm_xor_si128(rows[2].h, rows[0].h);
        STOREU(cast(__m128i*)(&S.h[0]), _mm_xor_si128(LOADU(cast(__m128i*)(&S.h[0])), rows[0].l));
        STOREU(cast(__m128i*)(&S.h[2]), _mm_xor_si128(LOADU(cast(__m128i*)(&S.h[2])), rows[0].h));
        rows[1].l = _mm_xor_si128(rows[3].l, rows[1].l);
        rows[1].h = _mm_xor_si128(rows[3].h, rows[1].h);
        STOREU(cast(__m128i*)(&S.h[4]), _mm_xor_si128(LOADU(cast(__m128i*)(&S.h[4])), rows[1].l));
        STOREU(cast(__m128i*)(&S.h[6]), _mm_xor_si128(LOADU(cast(__m128i*)(&S.h[6])), rows[1].h));
    }


    /* init xors IV with input parameter block */
    int blake2bInitParam(State *S, const Param *P)
    {
        size_t i;
        /*blake2b_init0(S); */
        auto v = cast(const(ubyte)*)(IV);
        auto p = cast(const(ubyte)*)(P);
        auto h = cast(ubyte*)(S.h);
        /* IV XOR ParamBlock */
        memset (S, 0, state.sizeof);

        for (i = 0; i < CONSTANT.OUTBYTES; ++i) h[i] = v[i] ^ p[i];

        S.outlen = P.digestLength;
        return 0;
    }

    /* Some sort of default parameter block initialization, for sequential blake2b */
    int blake2bInit(State *S, size_t outlen)
    {
        Param P;

        assert(!(!outlen || outlen > CONSTANT.OUTBYTES), "Invalid outlen length");
        if (!outlen || outlen > CONSTANT.OUTBYTES) return -1;

        P.digestLength = cast(ubyte)outlen;
        P.keyLength    = 0;
        P.fanout       = 1;
        P.depth        = 1;
        store32(&P.leafLength, 0);
        store32(&P.nodeOffset, 0);
        store32(&P.xofLength, 0);
        P.nodeDepth    = 0;
        P.innerLength  = 0;
        memset(P.reserved.ptr, 0, P.reserved.sizeof);
        memset(P.salt.ptr,     0, P.salt.sizeof);
        memset(P.personal.ptr, 0, P.personal.sizeof);

        return blake2bInitParam(S, &P);
    }

    int blake2bInitKey(State *S, size_t outlen, const(void) *key, size_t keylen)
    {
        Param P;

        assert(!(!outlen || outlen > CONSTANT.OUTBYTES), "Invalid outlen length");
        if (!outlen || outlen > CONSTANT.OUTBYTES) return -1;
        assert(!(!keylen || keylen > CONSTANT.KEYBYTES), "Invalid keylen length");
        if (!keylen || keylen > CONSTANT.KEYBYTES) return -1;

        P.digestLength = cast(ubyte)outlen;
        P.keyLength    = cast(ubyte)keylen;
        P.fanout       = 1;
        P.depth        = 1;
        store32(&P.leafLength, 0);
        store32(&P.nodeOffset, 0);
        store32(&P.xofLength, 0);
        P.nodeDepth    = 0;
        P.innerLength  = 0;
        memset(P.reserved.ptr, 0, P.reserved.sizeof);
        memset(P.salt.ptr,     0, P.salt.sizeof);
        memset(P.personal.ptr, 0, P.personal.sizeof);

        if (blake2bInitParam(S, &P) < 0) return 0;

        ubyte[CONSTANT.BLOCKBYTES] block;
        memset(block.ptr, 0, CONSTANT.BLOCKBYTES);
        memcpy(block.ptr, key, keylen);
        blake2bUpdate(S, block.ptr, CONSTANT.BLOCKBYTES);
        secureZeroMemory(block.ptr, CONSTANT.BLOCKBYTES); /* Burn the key from stack */

        return 0;
    }

    int blake2bUpdate(State *S, const(void) *pin, size_t inlen)
    {
        auto bpin = cast(const(ubyte)*)pin;
        if (inlen > 0)
        {
            size_t left = S.buflen;
            size_t fill = CONSTANT.BLOCKBYTES - left;
            if (inlen > fill)
            {
                S.buflen = 0;
                memcpy(S.buf.ptr + left, bpin, fill); /* Fill buffer */
                incrementCounter(S, CONSTANT.BLOCKBYTES);
                compress(S, S.buf); /* Compress */
                bpin += fill;
                inlen -= fill;
                while(inlen > CONSTANT.BLOCKBYTES)
                {
                    incrementCounter(S, CONSTANT.BLOCKBYTES);
                    compress(S, bpin[0..CONSTANT.BLOCKBYTES]);
                    bpin += CONSTANT.BLOCKBYTES;
                    inlen -= CONSTANT.BLOCKBYTES;
                }
            }
            memcpy(S.buf.ptr + S.buflen, bpin, inlen);
            S.buflen += inlen;
        }
        return 0;
    }

    int blake2bFinal(State *S, void *pout, size_t outlen)
    {
        assert(!(pout == null || outlen < S.outlen), "Invalid pout or outlen length");
        if (pout == null || outlen < S.outlen) return -1;

        assert(!isLastblock(S), "Invalid block. It is the last");
        if (isLastblock(S)) return -1;

        incrementCounter(S, S.buflen);
        setLastblock(S);
        memset(S.buf.ptr + S.buflen, 0, CONSTANT.BLOCKBYTES - S.buflen); /* Padding */
        compress(S, S.buf);

        memcpy(pout, &S.h[0], S.outlen);
        return 0;
    }


    int blake2b(void *pout, size_t outlen, const(void) *pin, size_t inlen, const(void) *key, size_t keylen)
    {
        State S;

        /* Verify parameters */
        assert(!(null == pin && inlen > 0), "Invalid input");
        if (null == pin && inlen > 0) return -1;

        assert(!(null == pout), "Invalid output");
        if (null == pout) return -1;

        assert(!(null == key && keylen > 0), "Invalid key");
        if (null == key && keylen > 0) return -1;

        assert(!(!outlen || outlen > CONSTANT.OUTBYTES), "Invalid output length");
        if(!outlen || outlen > CONSTANT.OUTBYTES) return -1;

        assert(!(keylen > CONSTANT.KEYBYTES), "Invalid key length");
        if(keylen > CONSTANT.KEYBYTES) return -1;

        if (keylen)
        {
            if (blake2bInitKey(&S, outlen, key, keylen) < 0) return -1;
        }
        else
        {
            if (blake2bInit(&S, outlen) < 0) return -1;
        }

        blake2bUpdate(&S, pin, inlen);
        blake2bFinal(&S, pout, outlen);
        return 0;
    }

    int blake2b (ubyte* hash, int size, in ubyte[] input, in ubyte[] key = null)
    {
        return blake2b(hash, size, input.ptr, input.length, key.ptr, key.length);
    }
}

int blake2b (int size = B512)(ubyte[] hash, in ubyte[] input, in ubyte[] key = null)
{
    assert(hash.length >= size);
    return blake2b(hash.ptr, size, input.ptr, input.length, key.ptr, key.length);
}


unittest
{
    ubyte[64] hash;
    assert(blake2b!B512(hash[], cast(ubyte[])"Blake2b") == 0);

    ubyte[CONSTANT.KEYBYTES] key;
    foreach (i, ref x; key)
        x = cast(ubyte)i;

    ubyte[256] buf = 0;

    for (int i = 1; i <= 20; ++i)
    {
        ubyte[CONSTANT.OUTBYTES] test;
        State S;
        ubyte * p = buf.ptr;
        size_t mlen = i;

        assert(blake2bInitKey(&S, CONSTANT.OUTBYTES, &key, CONSTANT.KEYBYTES) == 0);

        assert(blake2bUpdate(&S, p, mlen) == 0);
        assert(blake2bFinal(&S, &test, CONSTANT.OUTBYTES) == 0);
    }

    for (int step = 1; step < CONSTANT.BLOCKBYTES; ++step)
    {
        for (int i = 1; i <= 20; ++i)
        {
            ubyte[CONSTANT.OUTBYTES] test;
            State S;
            ubyte * p = buf.ptr;
            size_t mlen = i;

            assert(blake2bInitKey(&S, CONSTANT.OUTBYTES, &key, CONSTANT.KEYBYTES) == 0);

            while (mlen >= step) {
                assert(blake2bUpdate(&S, p, step) == 0);
                mlen -= step;
                p += step;
            }
            assert(blake2bUpdate(&S, p, mlen) == 0);
            assert(blake2bFinal(&S, &test, CONSTANT.OUTBYTES) == 0);
        }
    }
}