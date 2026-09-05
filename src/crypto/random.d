module crypto.random;

import std.traits : isIntegral;

version (CRuntime_Bionic) version = SecureARC4Random;
version (OSX) version = SecureARC4Random;
version (OpenBSD) version = SecureARC4Random;
version (NetBSD) version = SecureARC4Random;

version (SecureARC4Random)
{
    private extern(C) uint arc4random() @nogc nothrow @safe;
    private extern(C) uint arc4random_uniform(uint upperBound) @nogc nothrow @safe;

    struct ARC4RandomGenerator
    {
        T next(T = uint)(T min = T.min, T max = T.max) if (isIntegral!T)
        {
            if (min == T.min && max == T.max)
                return cast(T) arc4random();
            return cast(T) (min + arc4random_uniform(1U + max - min));
        }
    }

    __gshared ARC4RandomGenerator rnd;
}
else version (Windows)
{
    struct CryptGenRandomGenerator
    {
        import core.sys.windows.wincrypt;

        private __gshared HCRYPTPROV hProvider;
        private uint[32] buffer;
        private uint pos = buffer.length;

        static int init()
        {
            if (!hProvider)
                if (!CryptAcquireContextW(&hProvider, null, null, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT | CRYPT_SILENT))
                    if (!CryptAcquireContextA(&hProvider, null, null, PROV_RSA_FULL, CRYPT_NEWKEYSET | CRYPT_SILENT))
                        return -1;
            return 0;
        }

        T next(T = uint)(T min = T.min, T max = T.max) if (isIntegral!T)
        {
            if (min == T.min && max == T.max)
                return cast(T) front();
            uint range = max - min;
            uint result;
            do {
                result = front();
            } while (result > uint.max - (uint.max % range) - 1);
            return cast(T) (min + result % range);
        }

        uint front() @nogc nothrow @trusted
        {
            if (pos >= buffer.length)
            {
                while (!CryptGenRandom(hProvider, buffer.sizeof, cast(ubyte*) &buffer))
                {
                }
                pos = 0;
            }
            return buffer[pos];
        }

        void popFront() @nogc nothrow @safe
        {
            pos++;
        }
    }

    static CryptGenRandomGenerator rnd;
}
else version (Posix)
{
    version (linux)
    {
        import core.sys.linux.dlfcn : dlsym, RTLD_DEFAULT;
        private enum maybeHasGetEntropy = true;
    }
    else version (FreeBSD)
    {
        import core.sys.freebsd.dlfcn : dlsym, RTLD_DEFAULT;
        private enum maybeHasGetEntropy = true;
    }
    else version (Solaris)
    {
        import core.sys.solaris.dlfcn : dlsym, RTLD_DEFAULT;
        private enum maybeHasGetEntropy = true;
    }
    else
    {
        private enum maybeHasGetEntropy = false;
    }

    struct PosixRandomGenerator
    {
        private uint[32] buffer;
        private uint pos = buffer.length;

        static if (maybeHasGetEntropy)
        {
            private alias GetEntropyFn = extern(C) int function(scope void*, size_t) @nogc nothrow @system;
            private __gshared GetEntropyFn getentropy;

            static int init()
            {
                getentropy = cast(GetEntropyFn) dlsym(RTLD_DEFAULT, "getentropy");
                return 0;
            }

            static assert(buffer.sizeof <= 256, "buffer must be no more than 256 bytes for use with getentropy");
        }
        else
        {
            static int init()
            {
                return 0;
            }
        }

        T next(T = uint)(T min = T.min, T max = T.max) if (isIntegral!T)
        {
            if (min == T.min && max == T.max)
                return cast(T) front();
            uint range = max - min;
            uint result;
            do {
                result = front();
            } while (result > uint.max - (uint.max % range) - 1);
            return cast(T) (min + result % range);
        }

        uint front() @trusted
        {
            if (pos >= buffer.length)
            {
                static if (maybeHasGetEntropy)
                {
                    if (getentropy is null || 0 != getentropy(buffer.ptr, buffer.sizeof))
                        fillBufferFromDevUrandom();
                }
                else
                {
                    fillBufferFromDevUrandom();
                }
                pos = 0;
            }
            return buffer[pos];
        }

        void popFront() @nogc nothrow @safe
        {
            pos++;
        }

        private void fillBufferFromDevUrandom()
        {
            import core.stdc.errno : errno, EAGAIN, EINTR;
            import core.sys.posix.fcntl : open, O_RDONLY;
            import core.sys.posix.unistd : close, read;

            int fd;
            while (-1 == (fd = open("/dev/urandom", O_RDONLY)))
            {
                if (errno != EAGAIN && errno != EINTR)
                    return;
            }
            scope(exit) close(fd);

            ubyte* ptr = cast(ubyte*) buffer.ptr;
            size_t remaining = buffer.sizeof;
            do {
                const nread = read(fd, ptr, remaining);
                if (nread >= 0)
                {
                    remaining -= nread;
                }
                else
                {
                    if (errno != EAGAIN && errno != EINTR)
                        return;
                }
            } while (remaining > 0);
        }
    }

    static PosixRandomGenerator rnd;
}
else
{
    struct InsecureRandomGenerator
    {
        private ulong state;

        static int init()
        {
            state = 0x853c49e6748fea9b;
            return 0;
        }

        uint nextUint() @nogc nothrow @safe
        {
            ulong x = state;
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            state = x;
            return cast(uint)((x * 0x2545f4914f6cdd1d) >> 32);
        }

        T next(T = uint)(T min = T.min, T max = T.max) if (isIntegral!T)
        {
            if (min == T.min && max == T.max)
                return cast(T) nextUint();
            return cast(T) (min + nextUint() % (1U + max - min));
        }
    }

    __gshared InsecureRandomGenerator rnd;
}
