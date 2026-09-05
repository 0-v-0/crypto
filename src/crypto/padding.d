module crypto.padding;

import std.algorithm;
import std.bitmanip;

import crypto.random;

enum PaddingMode
{
    NoPadding,
    ANSIX923,
    ISO10126,
    PKCS5,
    PKCS7,
    Zeros,
    Customized
}

private enum PaddingStuff
{
    None, Zero, Random, Size, OriginalSize
}

struct Padding
{
    static int padding(const(ubyte[]) data, size_t blockSize, PaddingMode mode, ref ubyte[] outBuf)
    {
        if (outBuf.length < data.length + blockSize)
            return -1;

        final switch (mode)
        {
            case PaddingMode.NoPadding:
                if (data.length == 0 || data.length % blockSize != 0)
                    return -1;
                outBuf[0 .. data.length] = data[];
                outBuf = outBuf[0 .. data.length];
                return 0;

            case PaddingMode.PKCS5:
            case PaddingMode.PKCS7:
                return pkcsPadding(data, blockSize, outBuf);

            case PaddingMode.ANSIX923:
                return ansix923Padding(data, blockSize, outBuf);

            case PaddingMode.ISO10126:
                return iso10126Padding(data, blockSize, outBuf);

            case PaddingMode.Zeros:
                return zerosPadding(data, blockSize, outBuf);

            case PaddingMode.Customized:
                return customPadding(data, blockSize, outBuf);
        }
    }

    static int unpadding(const(ubyte[]) data, size_t blockSize, PaddingMode mode, ref ubyte[] outBuf)
    {
        if (data.length == 0 || data.length % blockSize != 0)
            return -1;

        final switch (mode)
        {
            case PaddingMode.NoPadding:
                outBuf[0 .. data.length] = data[];
                outBuf = outBuf[0 .. data.length];
                return 0;

            case PaddingMode.PKCS5:
            case PaddingMode.PKCS7:
                return pkcsUnpadding(data, blockSize, outBuf);

            case PaddingMode.ANSIX923:
                return ansix923Unpadding(data, blockSize, outBuf);

            case PaddingMode.ISO10126:
                return iso10126Unpadding(data, blockSize, outBuf);

            case PaddingMode.Zeros:
                return zerosUnpadding(data, blockSize, outBuf);

            case PaddingMode.Customized:
                return customUnpadding(data, blockSize, outBuf);
        }
    }

private:

    static int pkcsPadding(const(ubyte[]) data, size_t blockSize, ref ubyte[] outBuf)
    {
        if (blockSize == 0 || blockSize % 8 != 0)
            return -1;

        size_t paddingSize = blockSize - data.length % blockSize;
        if (outBuf.length < data.length + paddingSize)
            return -1;

        outBuf[0 .. data.length] = data[];
        foreach (i; data.length .. data.length + paddingSize)
            outBuf[i] = cast(ubyte)paddingSize;

        outBuf = outBuf[0 .. data.length + paddingSize];
        return 0;
    }

    static int pkcsUnpadding(const(ubyte[]) data, size_t blockSize, ref ubyte[] outBuf)
    {
        if (blockSize == 0 || blockSize % 8 != 0)
            return -1;

        size_t size = data[$ - 1];
        if (size == 0 || size > blockSize)
            return -1;

        if (data.length < size)
            return -1;

        foreach (i; data.length - size .. data.length - 1)
        {
            if (data[i] != size)
                return -1;
        }

        outBuf[0 .. data.length - size] = data[0 .. data.length - size];
        outBuf = outBuf[0 .. data.length - size];
        return 0;
    }

    static int ansix923Padding(const(ubyte[]) data, size_t blockSize, ref ubyte[] outBuf)
    {
        if (blockSize == 0 || blockSize % 8 != 0)
            return -1;

        size_t paddingSize = blockSize - data.length % blockSize;
        if (outBuf.length < data.length + paddingSize)
            return -1;

        outBuf[0 .. data.length] = data[];
        outBuf[data.length .. data.length + paddingSize - 1] = 0;
        outBuf[data.length + paddingSize - 1] = cast(ubyte)paddingSize;

        outBuf = outBuf[0 .. data.length + paddingSize];
        return 0;
    }

    static int ansix923Unpadding(const(ubyte[]) data, size_t blockSize, ref ubyte[] outBuf)
    {
        if (blockSize == 0 || blockSize % 8 != 0)
            return -1;

        size_t size = data[$ - 1];
        if (size == 0 || size > blockSize)
            return -1;

        if (data.length < size)
            return -1;

        foreach (i; data.length - size .. data.length - 1)
        {
            if (data[i] != 0)
                return -1;
        }

        outBuf[0 .. data.length - size] = data[0 .. data.length - size];
        outBuf = outBuf[0 .. data.length - size];
        return 0;
    }

    static int iso10126Padding(const(ubyte[]) data, size_t blockSize, ref ubyte[] outBuf)
    {
        if (blockSize == 0 || blockSize % 8 != 0)
            return -1;

        size_t paddingSize = blockSize - data.length % blockSize;
        if (outBuf.length < data.length + paddingSize)
            return -1;

        outBuf[0 .. data.length] = data[];
        foreach (i; data.length .. data.length + paddingSize - 1)
            outBuf[i] = rnd.next!ubyte;
        outBuf[data.length + paddingSize - 1] = cast(ubyte)paddingSize;

        outBuf = outBuf[0 .. data.length + paddingSize];
        return 0;
    }

    static int iso10126Unpadding(const(ubyte[]) data, size_t blockSize, ref ubyte[] outBuf)
    {
        if (blockSize == 0 || blockSize % 8 != 0)
            return -1;

        size_t size = data[$ - 1];
        if (size == 0 || size > blockSize)
            return -1;

        if (data.length < size)
            return -1;

        outBuf[0 .. data.length - size] = data[0 .. data.length - size];
        outBuf = outBuf[0 .. data.length - size];
        return 0;
    }

    static int zerosPadding(const(ubyte[]) data, size_t blockSize, ref ubyte[] outBuf)
    {
        if (blockSize == 0 || blockSize % 8 != 0)
            return -1;

        size_t paddingSize = blockSize - data.length % blockSize;
        if (outBuf.length < data.length + paddingSize)
            return -1;

        outBuf[0 .. data.length] = data[];
        outBuf[data.length .. data.length + paddingSize] = 0;

        outBuf = outBuf[0 .. data.length + paddingSize];
        return 0;
    }

    static int zerosUnpadding(const(ubyte[]) data, size_t blockSize, ref ubyte[] outBuf)
    {
        if (blockSize == 0 || blockSize % 8 != 0)
            return -1;

        if (data[$ - 1] != 0)
            return -1;

        int index = cast(int)data.length - 1;
        while (index >= 0 && data[index] == 0)
            index--;

        if (outBuf.length < index + 1)
            return -1;

        outBuf[0 .. index + 1] = data[0 .. index + 1];
        outBuf = outBuf[0 .. index + 1];
        return 0;
    }

    static int customPadding(const(ubyte[]) data, size_t blockSize, ref ubyte[] outBuf)
    {
        if (blockSize == 0 || blockSize % 8 != 0)
            return -1;

        size_t totalLen = data.length + 4;
        size_t paddingSize = (blockSize - totalLen % blockSize) % blockSize;
        if (paddingSize == 0 && totalLen % blockSize != 0)
            paddingSize = blockSize - totalLen % blockSize;

        size_t outLen = data.length + paddingSize + 4;
        if (outBuf.length < outLen)
            return -1;

        outBuf[0 .. data.length] = data[];
        outBuf[data.length .. data.length + paddingSize] = 0;

        int orgLen = cast(int)data.length;
        outBuf[data.length + paddingSize .. outLen].write!int(orgLen, 0);

        outBuf = outBuf[0 .. outLen];
        return 0;
    }

    static int customUnpadding(const(ubyte[]) data, size_t blockSize, ref ubyte[] outBuf)
    {
        if (blockSize == 0 || blockSize % 8 != 0)
            return -1;

        if (data.length < 4)
            return -1;

        int orgi_len = data.peek!int(data.length - 4);
        if (orgi_len < 0 || orgi_len > data.length - 4)
            return -1;

        foreach (i; orgi_len .. data.length - 4)
        {
            if (data[i] != 0)
                return -1;
        }

        if (outBuf.length < orgi_len)
            return -1;

        outBuf[0 .. orgi_len] = data[0 .. orgi_len];
        outBuf = outBuf[0 .. orgi_len];
        return 0;
    }
}

unittest
{
    ubyte[7] data = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07];
    ubyte[16] paddingBuf;
    ubyte[16] unpaddingBuf;
    ubyte[] paddinged = paddingBuf;
    ubyte[] unpaddinged = unpaddingBuf;

    assert(Padding.padding(data[], 8, PaddingMode.PKCS5, paddinged) == 0);
    assert(Padding.unpadding(paddinged, 8, PaddingMode.PKCS5, unpaddinged) == 0);
    assert(data[] == unpaddinged[0 .. 7]);
}
