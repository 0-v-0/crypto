module crypto.tea;

import std.bitmanip;

public import crypto.padding;

struct Tea
{
    static int encrypt(const ubyte[] input, const int[4] key, PaddingMode paddingMode, ref ubyte[] outBuf)
    {
        ubyte[256] padBuf = void;
        ubyte[] padded = padBuf[0 .. 0];
        if (Padding.padding(input, 8, paddingMode, padded) != 0)
            return -1;

        if (outBuf.length < padded.length)
            return -1;

        outBuf[0 .. padded.length] = padded[];

        int[4] m_key = key;
        int rounds = 32;

        for (size_t i = 0; i < outBuf.length; i += 8)
        {
            encryptBlock(outBuf, i, m_key, rounds);
        }
        return 0;
    }

    static int decrypt(const ubyte[] input, const int[4] key, PaddingMode paddingMode, ref ubyte[] outBuf)
    {
        if (input.length == 0 || input.length % 8 != 0)
            return -1;

        if (outBuf.length < input.length)
            return -1;

        outBuf[0 .. input.length] = input[];

        int[4] m_key = key;
        int rounds = 32;

        for (size_t i = 0; i < outBuf.length; i += 8)
        {
            decryptBlock(outBuf, i, m_key, rounds);
        }

        ubyte[256] unpadBuf = void;
        ubyte[] unpadded = unpadBuf[0 .. 0];
        if (Padding.unpadding(outBuf, 8, paddingMode, unpadded) != 0)
            return -1;

        if (outBuf.length < unpadded.length)
            return -1;

        outBuf[0 .. unpadded.length] = unpadded[];
        outBuf = outBuf[0 .. unpadded.length];
        return 0;
    }

private:

    static void encryptBlock(ubyte[] data, size_t offset, ref int[4] key, int rounds)
    {
        auto v0 = data.peek!(int, Endian.littleEndian)(offset);
        auto v1 = data.peek!(int, Endian.littleEndian)(offset + 4);

        enum int DELTA = cast(int) 0x9E3779B9;
        int sum;

        foreach (i; 0 .. rounds)
        {
            sum += DELTA;
            v0 += ((v1 << 4) + key[0]) ^ (v1 + sum) ^ ((v1 >> 5) + key[1]);
            v1 += ((v0 << 4) + key[2]) ^ (v0 + sum) ^ ((v0 >> 5) + key[3]);
        }

        data.write!(int, Endian.littleEndian)(v0, offset);
        data.write!(int, Endian.littleEndian)(v1, offset + 4);
    }

    static void decryptBlock(ubyte[] data, size_t offset, ref int[4] key, int rounds)
    {
        auto v0 = data.peek!(int, Endian.littleEndian)(offset);
        auto v1 = data.peek!(int, Endian.littleEndian)(offset + 4);

        enum int DELTA = cast(int) 0x9E3779B9;
        auto sum = cast(int)(cast(uint) DELTA * cast(uint) rounds);

        foreach (i; 0 .. rounds)
        {
            v1 -= ((v0 << 4) + key[2]) ^ (v0 + sum) ^ ((v0 >> 5) + key[3]);
            v0 -= ((v1 << 4) + key[0]) ^ (v1 + sum) ^ ((v1 >> 5) + key[1]);
            sum -= DELTA;
        }

        data.write!(int, Endian.littleEndian)(v0, offset);
        data.write!(int, Endian.littleEndian)(v1, offset + 4);
    }
}

unittest
{
    ubyte[14] data = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14];
    int[4] key = [1, 2, 3, 4];

    ubyte[32] encBuf;
    ubyte[] encrypted = encBuf[0 .. 0];
    assert(Tea.encrypt(data[], key, PaddingMode.PKCS5, encrypted) == 0);

    ubyte[32] decBuf;
    ubyte[] decrypted = decBuf[0 .. 0];
    assert(Tea.decrypt(encrypted, key, PaddingMode.PKCS5, decrypted) == 0);
    assert(data[] == decrypted[0 .. 14]);
}

struct Xtea
{
    static int encrypt(const ubyte[] input, const int[4] key, int rounds, PaddingMode paddingMode, ref ubyte[] outBuf)
    {
        ubyte[256] padBuf = void;
        ubyte[] padded = padBuf[0 .. 0];
        if (Padding.padding(input, 8, paddingMode, padded) != 0)
            return -1;

        if (outBuf.length < padded.length)
            return -1;

        outBuf[0 .. padded.length] = padded[];

        int[4] m_key = key;

        for (size_t i = 0; i < outBuf.length; i += 8)
        {
            encryptBlock(outBuf, i, m_key, rounds);
        }
        return 0;
    }

    static int decrypt(const ubyte[] input, const int[4] key, int rounds, PaddingMode paddingMode, ref ubyte[] outBuf)
    {
        if (input.length == 0 || input.length % 8 != 0)
            return -1;

        if (outBuf.length < input.length)
            return -1;

        outBuf[0 .. input.length] = input[];

        int[4] m_key = key;

        for (size_t i = 0; i < outBuf.length; i += 8)
        {
            decryptBlock(outBuf, i, m_key, rounds);
        }

        ubyte[256] unpadBuf = void;
        ubyte[] unpadded = unpadBuf[0 .. 0];
        if (Padding.unpadding(outBuf, 8, paddingMode, unpadded) != 0)
            return -1;

        if (outBuf.length < unpadded.length)
            return -1;

        outBuf[0 .. unpadded.length] = unpadded[];
        outBuf = outBuf[0 .. unpadded.length];
        return 0;
    }

private:

    static void encryptBlock(ubyte[] data, size_t offset, ref int[4] key, int rounds)
    {
        auto v0 = data.peek!(int, Endian.littleEndian)(offset);
        auto v1 = data.peek!(int, Endian.littleEndian)(offset + 4);

        enum DELTA = cast(int) 0x9E3779B9;
        int sum;

        foreach (i; 0 .. rounds)
        {
            v0 += ((v1 << 4 ^ v1 >>> 5) + v1) ^ (sum + key[sum & 3]);
            sum += DELTA;
            v1 += ((v0 << 4 ^ v0 >>> 5) + v0) ^ (sum + key[sum >>> 11 & 3]);
        }

        data.write!(int, Endian.littleEndian)(v0, offset);
        data.write!(int, Endian.littleEndian)(v1, offset + 4);
    }

    static void decryptBlock(ubyte[] data, size_t offset, ref int[4] key, int rounds)
    {
        auto v0 = data.peek!(int, Endian.littleEndian)(offset);
        auto v1 = data.peek!(int, Endian.littleEndian)(offset + 4);

        enum DELTA = cast(int) 0x9E3779B9;
        auto sum = cast(int)(cast(uint) DELTA * cast(uint) rounds);

        foreach (i; 0 .. rounds)
        {
            v1 -= ((v0 << 4 ^ cast(int)(cast(uint) v0 >> 5)) + v0) ^ (sum + key[cast(int)(cast(uint) sum >> 11) & 3]);
            sum -= DELTA;
            v0 -= ((v1 << 4 ^ cast(int)(cast(uint) v1 >> 5)) + v1) ^ (sum + key[sum & 3]);
        }

        data.write!(int, Endian.littleEndian)(v0, offset);
        data.write!(int, Endian.littleEndian)(v1, offset + 4);
    }
}

unittest
{
    ubyte[14] data = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14];
    int[4] key = [1, 2, 3, 4];
    enum rounds = 64;

    ubyte[32] encBuf;
    ubyte[] encrypted = encBuf[0 .. 0];
    assert(Xtea.encrypt(data[], key, rounds, PaddingMode.PKCS5, encrypted) == 0);

    ubyte[32] decBuf;
    ubyte[] decrypted = decBuf[0 .. 0];
    assert(Xtea.decrypt(encrypted, key, rounds, PaddingMode.PKCS5, decrypted) == 0);
    assert(data[] == decrypted[0 .. 14]);
}
