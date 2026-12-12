// The hash types the app offers, and the ones Windows and .NET do not provide.
using System;
using System.Collections.Concurrent;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Threading.Tasks;

namespace FileHasher
{
    public sealed class Algorithm : Observable
    {
        bool shown;
        public string Name { get; private set; }
        public string Group { get; private set; }
        public string Description { get; private set; }
        public string Extension { get; private set; }
        public int HexLength { get; private set; }
        public bool Common { get; private set; }
        public Func<HashAlgorithm> Create { get; private set; }
        public bool Shown { get { return shown; } set { if (shown != value) { shown = value; Changed("Shown"); } } }

        Algorithm(string group, string name, string extension, int bits, bool common, string description, Func<HashAlgorithm> create)
        {
            Group = group;
            Name = name;
            Extension = extension;
            HexLength = bits / 4;
            Common = shown = common;
            Description = description;
            Create = create;
        }

        public static Algorithm[] All()
        {
            const string sums = "Checksums", legacy = "Legacy", sha2 = "SHA-2", sha3 = "SHA-3", blake = "BLAKE";
            return new[]
            {
                new Algorithm(sums, "CRC32", "sfv", 32, true, "Used by ZIP and SFV files. Finds accidental damage, not tampering.", () => new Crc32()),
                new Algorithm(sums, "Adler-32", "adler32", 32, false, "Used inside zlib. Finds accidental damage, not tampering.", () => new Adler32()),
                new Algorithm(sums, "XXH64", "xxh64", 64, false, "Very fast, with fewer chance matches than CRC32. Not for security.", () => new XxHash64()),
                new Algorithm(legacy, "MD5", "md5", 128, true, "Still common on download pages, but can be forged.", () => new MD5CryptoServiceProvider()),
                new Algorithm(legacy, "SHA-1", "sha1", 160, true, "Used by Git and older downloads, but can be forged.", () => new SHA1Cng()),
                new Algorithm(legacy, "RIPEMD-160", "rmd160", 160, false, "An older hash, used by Bitcoin addresses and PGP. Slow.", () => new RIPEMD160Managed()),
                new Algorithm(sha2, "SHA-224", "sha224", 224, false, "A shortened form of SHA-256.", () => new Sha224()),
                new Algorithm(sha2, "SHA-256", "sha256", 256, true, "The standard choice for checking downloads.", () => new SHA256Cng()),
                new Algorithm(sha2, "SHA-384", "sha384", 384, false, "A shortened form of SHA-512.", () => new SHA384Cng()),
                new Algorithm(sha2, "SHA-512", "sha512", 512, true, "The longest SHA-2 hash.", () => new SHA512Cng()),
                new Algorithm(sha2, "SHA-512/224", "sha512-224", 224, false, "SHA-512 cut to 224 bits. Rarely used.", () => new Sha512Short(224)),
                new Algorithm(sha2, "SHA-512/256", "sha512-256", 256, false, "SHA-512 cut to 256 bits. Not the same as SHA-256.", () => new Sha512Short(256)),
                new Algorithm(sha3, "SHA3-224", "sha3-224", 224, false, "The shortest SHA-3 hash.", () => new Sha3(224, 144, 0x06)),
                new Algorithm(sha3, "SHA3-256", "sha3-256", 256, false, "Newer standard, built differently from SHA-2.", () => Sha3Native.CreateBest("SHA3-256", 256, 136, 0x06)),
                new Algorithm(sha3, "SHA3-384", "sha3-384", 384, false, "Newer standard, built differently from SHA-2.", () => Sha3Native.CreateBest("SHA3-384", 384, 104, 0x06)),
                new Algorithm(sha3, "SHA3-512", "sha3-512", 512, false, "The longest SHA-3 hash, and the slowest.", () => Sha3Native.CreateBest("SHA3-512", 512, 72, 0x06)),
                new Algorithm(sha3, "SHAKE128", "shake128", 256, false, "SHA-3 with a result of any length. Shown here at 256 bits (64 characters).", () => Sha3Native.CreateBest("SHAKE128", 256, 168, 0x1F)),
                new Algorithm(sha3, "SHAKE256", "shake256", 512, false, "SHA-3 with a result of any length. Shown here at 512 bits (128 characters).", () => Sha3Native.CreateBest("SHAKE256", 512, 136, 0x1F)),
                new Algorithm(blake, "BLAKE2b-256", "blake2b-256", 256, false, "BLAKE2b with a 256-bit result.", () => new Blake2b(256)),
                new Algorithm(blake, "BLAKE2b-512", "b2", 512, false, "The same hash as the b2sum tool.", () => new Blake2b(512)),
                new Algorithm(blake, "BLAKE3", "b3", 256, false, "Modern and secure. Uses several processor cores on one file.", () => new Blake3()),
            };
        }
    }

    /// <summary>Standard CRC-32 (the one used by ZIP, 7-Zip, SFV), using the fast version inside Windows.</summary>
    public sealed class Crc32 : HashAlgorithm
    {
        [DllImport("ntdll.dll")]
        static extern uint RtlComputeCrc32(uint crc, ref byte data, int length);

        uint crc;

        public Crc32() { HashSizeValue = 32; }

        public override void Initialize() { crc = 0; }

        protected override void HashCore(byte[] data, int start, int count)
        {
            if (count > 0) crc = RtlComputeCrc32(crc, ref data[start], count);
        }

        protected override byte[] HashFinal() { return Bytes.BigEndian(crc, 4); }
    }

    public sealed unsafe class Adler32 : HashAlgorithm
    {
        uint a, b;

        public Adler32() { HashSizeValue = 32; Initialize(); }

        public override void Initialize() { a = 1; b = 0; }

        protected override void HashCore(byte[] data, int start, int count)
        {
            uint x = a, y = b;
            fixed (byte* origin = data)
            {
                byte* p = origin + start;
                while (count > 0)
                {
                    int n = Math.Min(count, 5552); // the most that cannot overflow before reducing
                    count -= n;
                    for (byte* end = p + n; p < end; p++) { x += *p; y += x; }
                    x %= 65521;
                    y %= 65521;
                }
            }
            a = x;
            b = y;
        }

        protected override byte[] HashFinal() { return Bytes.BigEndian(b << 16 | a, 4); }
    }

    static class Bytes
    {
        public static byte[] BigEndian(ulong value, int count)
        {
            var result = new byte[count];
            for (int i = count - 1; i >= 0; i--, value >>= 8) result[i] = (byte)value;
            return result;
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static uint Swap(uint x) { return (x >> 8 | x << 24) & 0xFF00FF00 | (x >> 24 | x << 8) & 0x00FF00FF; }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static ulong Swap(ulong x) { return (ulong)Swap((uint)x) << 32 | Swap((uint)(x >> 32)); }

        /// <summary>The first bytes of the words, each written big-endian.</summary>
        public static byte[] Join(uint[] words, int count)
        {
            var result = new byte[count];
            for (int i = 0; i < count; i++) result[i] = (byte)(words[i / 4] >> (24 - i % 4 * 8));
            return result;
        }

        public static byte[] Join(ulong[] words, int count)
        {
            var result = new byte[count];
            for (int i = 0; i < count; i++) result[i] = (byte)(words[i / 8] >> (56 - i % 8 * 8));
            return result;
        }
    }

    /// <summary>Cuts the input into fixed-size blocks for the algorithms below.</summary>
    public abstract unsafe class BlockHash : HashAlgorithm
    {
        readonly byte[] partial;
        readonly int size;
        readonly bool holdLast;
        int fill;

        /// <param name="holdLast">Keep the final full block for Finish, for algorithms that treat it specially.</param>
        protected BlockHash(int bits, int blockSize, bool holdLast)
        {
            HashSizeValue = bits;
            size = blockSize;
            partial = new byte[blockSize];
            this.holdLast = holdLast;
        }

        protected abstract void Process(byte* data, int blocks);

        /// <summary>tail holds the unprocessed bytes, followed by zeros up to the block size.</summary>
        protected abstract byte[] Finish(byte* tail, int length);

        public override void Initialize() { fill = 0; }

        protected override void HashCore(byte[] data, int start, int count)
        {
            if (count == 0) return;
            fixed (byte* origin = data, part = partial)
            {
                byte* p = origin + start;
                if (fill > 0)
                {
                    int take = Math.Min(size - fill, count);
                    Marshal.Copy((IntPtr)p, partial, fill, take);
                    fill += take;
                    p += take;
                    count -= take;
                    if (fill < size || (holdLast && count == 0)) return;
                    Process(part, 1);
                    fill = 0;
                }
                int blocks = count / size;
                if (holdLast && blocks > 0 && blocks * size == count) blocks--;
                if (blocks > 0) Process(p, blocks);
                fill = count - blocks * size;
                Marshal.Copy((IntPtr)(p + blocks * size), partial, 0, fill);
            }
        }

        protected override byte[] HashFinal()
        {
            Array.Clear(partial, fill, size - fill);
            fixed (byte* part = partial) return Finish(part, fill);
        }
    }

    public sealed unsafe class XxHash64 : BlockHash
    {
        const ulong P1 = 11400714785074694791, P2 = 14029467366897019727, P3 = 1609587929392839161,
                    P4 = 9650029242287828579, P5 = 2870177450012600261;
        ulong v1, v2, v3, v4, total;

        public XxHash64() : base(64, 32, false) { Initialize(); }

        public override void Initialize()
        {
            base.Initialize();
            total = 0;
            v1 = unchecked(P1 + P2);
            v2 = P2;
            v3 = 0;
            v4 = unchecked(0 - P1);
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        static ulong Rol(ulong x, int n) { return x << n | x >> (64 - n); }
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        static ulong Round(ulong v, ulong input) { return Rol(v + input * P2, 31) * P1; }
        static ulong Merge(ulong h, ulong v) { return (h ^ Round(0, v)) * P1 + P4; }

        protected override void Process(byte* data, int blocks)
        {
            ulong a = v1, b = v2, c = v3, d = v4;
            var p = (ulong*)data;
            for (int i = 0; i < blocks; i++, p += 4)
            {
                a = Round(a, p[0]);
                b = Round(b, p[1]);
                c = Round(c, p[2]);
                d = Round(d, p[3]);
            }
            v1 = a; v2 = b; v3 = c; v4 = d;
            total += (ulong)blocks * 32;
        }

        protected override byte[] Finish(byte* p, int length)
        {
            ulong h = total == 0 ? P5 : Merge(Merge(Merge(Merge(
                Rol(v1, 1) + Rol(v2, 7) + Rol(v3, 12) + Rol(v4, 18), v1), v2), v3), v4);
            h += total + (ulong)length;
            for (; length >= 8; length -= 8, p += 8) h = Rol(h ^ Round(0, *(ulong*)p), 27) * P1 + P4;
            for (; length >= 4; length -= 4, p += 4) h = Rol(h ^ *(uint*)p * P1, 23) * P2 + P3;
            for (; length > 0; length--, p++) h = Rol(h ^ *p * P5, 11) * P1;
            h = (h ^ h >> 33) * P2;
            h = (h ^ h >> 29) * P3;
            return Bytes.BigEndian(h ^ h >> 32, 8);
        }
    }

    /// <summary>SHA-3 and SHAKE from Windows, about 25% faster than the version below but only in recent releases.</summary>
    public sealed class Sha3Native : HashAlgorithm
    {
        [DllImport("bcrypt.dll", CharSet = CharSet.Unicode)]
        static extern int BCryptOpenAlgorithmProvider(out IntPtr provider, string name, string implementation, uint flags);
        [DllImport("bcrypt.dll")]
        static extern int BCryptCreateHash(IntPtr provider, out IntPtr hash, IntPtr memory, int memorySize, IntPtr secret, int secretSize, uint flags);
        [DllImport("bcrypt.dll")]
        static extern int BCryptHashData(IntPtr hash, ref byte data, int length, uint flags);
        [DllImport("bcrypt.dll")]
        static extern int BCryptFinishHash(IntPtr hash, byte[] result, int length, uint flags);
        [DllImport("bcrypt.dll")]
        static extern int BCryptDestroyHash(IntPtr hash);

        // Providers are shared and stay open for the life of the app; zero means not available.
        static readonly ConcurrentDictionary<string, IntPtr> Providers = new ConcurrentDictionary<string, IntPtr>();

        readonly IntPtr provider;
        IntPtr hash;

        static IntPtr Open(string name)
        {
            IntPtr provider;
            return BCryptOpenAlgorithmProvider(out provider, name, null, 0) == 0 ? provider : IntPtr.Zero;
        }

        /// <param name="rate">The block size in bytes.</param>
        /// <param name="suffix">The padding that tells SHA-3 and SHAKE apart.</param>
        public static HashAlgorithm CreateBest(string name, int bits, int rate, byte suffix)
        {
            var provider = Providers.GetOrAdd(name, Open);
            return provider == IntPtr.Zero ? (HashAlgorithm)new Sha3(bits, rate, suffix) : new Sha3Native(bits, provider);
        }

        Sha3Native(int bits, IntPtr provider)
        {
            HashSizeValue = bits;
            this.provider = provider;
            Initialize();
        }

        static void Check(int status)
        {
            if (status != 0) throw new CryptographicException(status);
        }

        public override void Initialize()
        {
            Destroy();
            Check(BCryptCreateHash(provider, out hash, IntPtr.Zero, 0, IntPtr.Zero, 0, 0));
        }

        protected override void HashCore(byte[] data, int start, int count)
        {
            if (count > 0) Check(BCryptHashData(hash, ref data[start], count, 0));
        }

        protected override byte[] HashFinal()
        {
            var result = new byte[HashSizeValue / 8];
            Check(BCryptFinishHash(hash, result, result.Length, 0));
            return result;
        }

        void Destroy()
        {
            if (hash != IntPtr.Zero) BCryptDestroyHash(hash);
            hash = IntPtr.Zero;
        }

        protected override void Dispose(bool disposing)
        {
            Destroy();
            base.Dispose(disposing);
        }
    }

    /// <summary>SHA-3 and SHAKE (FIPS 202), for types or Windows versions without them.</summary>
    public sealed unsafe class Sha3 : BlockHash
    {
        static readonly ulong[] RoundConstants =
        {
            0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000, 0x000000000000808B, 0x0000000080000001,
            0x8000000080008081, 0x8000000000008009, 0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
            0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003, 0x8000000000008002, 0x8000000000000080,
            0x000000000000800A, 0x800000008000000A, 0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008
        };
        readonly ulong[] state = new ulong[25];
        readonly int rate;
        readonly byte suffix;

        public Sha3(int bits, int rate, byte suffix) : base(bits, rate, false)
        {
            this.rate = rate;
            this.suffix = suffix;
        }

        public override void Initialize()
        {
            base.Initialize();
            Array.Clear(state, 0, 25);
        }

        protected override void Process(byte* data, int blocks)
        {
            fixed (ulong* s = state, rc = RoundConstants)
                for (int i = 0; i < blocks; i++, data += rate)
                {
                    for (int k = 0; k < rate / 8; k++) s[k] ^= ((ulong*)data)[k];
                    Permute(s, rc);
                }
        }

        protected override byte[] Finish(byte* tail, int length)
        {
            tail[length] ^= suffix;
            tail[rate - 1] ^= 0x80;
            Process(tail, 1);
            var result = new byte[HashSizeValue / 8];
            Buffer.BlockCopy(state, 0, result, 0, result.Length);
            return result;
        }

        // Unrolled, with everything in locals, for speed.
        static void Permute(ulong* s, ulong* rc)
        {
            ulong a0 = s[0], a1 = s[1], a2 = s[2], a3 = s[3], a4 = s[4], a5 = s[5], a6 = s[6], a7 = s[7], a8 = s[8], a9 = s[9],
                a10 = s[10], a11 = s[11], a12 = s[12], a13 = s[13], a14 = s[14], a15 = s[15], a16 = s[16], a17 = s[17],
                a18 = s[18], a19 = s[19], a20 = s[20], a21 = s[21], a22 = s[22], a23 = s[23], a24 = s[24];
            for (int round = 0; round < 24; round++)
            {
                ulong c0 = a0 ^ a5 ^ a10 ^ a15 ^ a20, c1 = a1 ^ a6 ^ a11 ^ a16 ^ a21, c2 = a2 ^ a7 ^ a12 ^ a17 ^ a22,
                    c3 = a3 ^ a8 ^ a13 ^ a18 ^ a23, c4 = a4 ^ a9 ^ a14 ^ a19 ^ a24;
                ulong d0 = c4 ^ (c1 << 1 | c1 >> 63), d1 = c0 ^ (c2 << 1 | c2 >> 63), d2 = c1 ^ (c3 << 1 | c3 >> 63),
                    d3 = c2 ^ (c4 << 1 | c4 >> 63), d4 = c3 ^ (c0 << 1 | c0 >> 63);
                a0 ^= d0; a5 ^= d0; a10 ^= d0; a15 ^= d0; a20 ^= d0;
                a1 ^= d1; a6 ^= d1; a11 ^= d1; a16 ^= d1; a21 ^= d1;
                a2 ^= d2; a7 ^= d2; a12 ^= d2; a17 ^= d2; a22 ^= d2;
                a3 ^= d3; a8 ^= d3; a13 ^= d3; a18 ^= d3; a23 ^= d3;
                a4 ^= d4; a9 ^= d4; a14 ^= d4; a19 ^= d4; a24 ^= d4;

                ulong b0 = a0, b1 = a6 << 44 | a6 >> 20, b2 = a12 << 43 | a12 >> 21, b3 = a18 << 21 | a18 >> 43, b4 = a24 << 14 | a24 >> 50;
                ulong b5 = a3 << 28 | a3 >> 36, b6 = a9 << 20 | a9 >> 44, b7 = a10 << 3 | a10 >> 61, b8 = a16 << 45 | a16 >> 19, b9 = a22 << 61 | a22 >> 3;
                ulong b10 = a1 << 1 | a1 >> 63, b11 = a7 << 6 | a7 >> 58, b12 = a13 << 25 | a13 >> 39, b13 = a19 << 8 | a19 >> 56, b14 = a20 << 18 | a20 >> 46;
                ulong b15 = a4 << 27 | a4 >> 37, b16 = a5 << 36 | a5 >> 28, b17 = a11 << 10 | a11 >> 54, b18 = a17 << 15 | a17 >> 49, b19 = a23 << 56 | a23 >> 8;
                ulong b20 = a2 << 62 | a2 >> 2, b21 = a8 << 55 | a8 >> 9, b22 = a14 << 39 | a14 >> 25, b23 = a15 << 41 | a15 >> 23, b24 = a21 << 2 | a21 >> 62;

                a0 = b0 ^ ~b1 & b2 ^ rc[round]; a1 = b1 ^ ~b2 & b3; a2 = b2 ^ ~b3 & b4; a3 = b3 ^ ~b4 & b0; a4 = b4 ^ ~b0 & b1;
                a5 = b5 ^ ~b6 & b7; a6 = b6 ^ ~b7 & b8; a7 = b7 ^ ~b8 & b9; a8 = b8 ^ ~b9 & b5; a9 = b9 ^ ~b5 & b6;
                a10 = b10 ^ ~b11 & b12; a11 = b11 ^ ~b12 & b13; a12 = b12 ^ ~b13 & b14; a13 = b13 ^ ~b14 & b10; a14 = b14 ^ ~b10 & b11;
                a15 = b15 ^ ~b16 & b17; a16 = b16 ^ ~b17 & b18; a17 = b17 ^ ~b18 & b19; a18 = b18 ^ ~b19 & b15; a19 = b19 ^ ~b15 & b16;
                a20 = b20 ^ ~b21 & b22; a21 = b21 ^ ~b22 & b23; a22 = b22 ^ ~b23 & b24; a23 = b23 ^ ~b24 & b20; a24 = b24 ^ ~b20 & b21;
            }
            s[0] = a0; s[1] = a1; s[2] = a2; s[3] = a3; s[4] = a4; s[5] = a5; s[6] = a6; s[7] = a7; s[8] = a8; s[9] = a9;
            s[10] = a10; s[11] = a11; s[12] = a12; s[13] = a13; s[14] = a14; s[15] = a15; s[16] = a16; s[17] = a17;
            s[18] = a18; s[19] = a19; s[20] = a20; s[21] = a21; s[22] = a22; s[23] = a23; s[24] = a24;
        }
    }

    /// <summary>BLAKE2b (RFC 7693), without a key.</summary>
    public sealed unsafe class Blake2b : BlockHash
    {
        static readonly ulong[] IV =
        {
            0x6A09E667F3BCC908, 0xBB67AE8584CAA73B, 0x3C6EF372FE94F82B, 0xA54FF53A5F1D36F1,
            0x510E527FADE682D1, 0x9B05688C2B3E6C1F, 0x1F83D9ABFB41BD6B, 0x5BE0CD19137E2179
        };
        static readonly byte[] Sigma =
        {
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
            14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3,
            11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4,
            7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8,
            9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13,
            2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9,
            12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11,
            13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10,
            6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5,
            10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0,
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
            14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3
        };
        readonly ulong[] h = new ulong[8];
        ulong total;

        public Blake2b(int bits) : base(bits, 128, true) { Initialize(); }

        public override void Initialize()
        {
            base.Initialize();
            total = 0;
            Array.Copy(IV, h, 8);
            h[0] ^= 0x01010000u ^ (uint)(HashSizeValue / 8);
        }

        protected override void Process(byte* data, int blocks)
        {
            for (int i = 0; i < blocks; i++, data += 128)
            {
                total += 128;
                Compress((ulong*)data, false);
            }
        }

        protected override byte[] Finish(byte* tail, int length)
        {
            total += (ulong)length;
            Compress((ulong*)tail, true);
            var result = new byte[HashSizeValue / 8];
            Buffer.BlockCopy(h, 0, result, 0, result.Length);
            return result;
        }

        void Compress(ulong* m, bool last)
        {
            ulong* v = stackalloc ulong[16];
            for (int i = 0; i < 8; i++) { v[i] = h[i]; v[i + 8] = IV[i]; }
            v[12] ^= total;
            if (last) v[14] = ~v[14];
            fixed (byte* sigma = Sigma)
                for (byte* s = sigma; s < sigma + 192; s += 16)
                {
                    Mix(v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
                    Mix(v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
                    Mix(v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
                    Mix(v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
                    Mix(v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
                    Mix(v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
                    Mix(v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
                    Mix(v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
                }
            for (int i = 0; i < 8; i++) h[i] ^= v[i] ^ v[i + 8];
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        static void Mix(ulong* v, int ia, int ib, int ic, int id, ulong x, ulong y)
        {
            ulong a = v[ia], b = v[ib], c = v[ic], d = v[id];
            a += b + x; d ^= a; d = d >> 32 | d << 32;
            c += d; b ^= c; b = b >> 24 | b << 40;
            a += b + y; d ^= a; d = d >> 16 | d << 48;
            c += d; b ^= c; b = b >> 63 | b << 1;
            v[ia] = a; v[ib] = b; v[ic] = c; v[id] = d;
        }
    }

    /// <summary>BLAKE3, 256-bit. The file is a tree of 1 KB chunks, so chunks are hashed on several cores.</summary>
    public sealed unsafe class Blake3 : BlockHash
    {
        const int ChunkSize = 1024, ChunksPerTask = 32;
        const uint ChunkStart = 1, ChunkEnd = 2, Parent = 4, Root = 8;

        static readonly uint[] IV =
        {
            0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19
        };
        static readonly byte[] Schedule = BuildSchedule();

        readonly uint[] stack = new uint[8 * 64]; // finished subtrees, largest first
        int depth;
        ulong chunks;

        public Blake3() : base(256, ChunkSize, true) { }

        static byte[] BuildSchedule()
        {
            byte[] permutation = { 2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8 };
            var all = new byte[7 * 16];
            for (int i = 0; i < 16; i++) all[i] = (byte)i;
            for (int i = 16; i < all.Length; i++) all[i] = all[i - 16 - i % 16 + permutation[i % 16]];
            return all;
        }

        public override void Initialize()
        {
            base.Initialize();
            depth = 0;
            chunks = 0;
        }

        protected override void Process(byte* data, int blocks)
        {
            var values = new uint[blocks * 8];
            var address = (IntPtr)data; // pinned by the caller until this returns
            ulong first = chunks;
            Action<int> run = task =>
            {
                fixed (uint* cv = values)
                    for (int i = task * ChunksPerTask; i < Math.Min(blocks, (task + 1) * ChunksPerTask); i++)
                        HashChunk((byte*)address + i * ChunkSize, ChunkSize, first + (ulong)i, 0, cv + i * 8);
            };
            int tasks = (blocks + ChunksPerTask - 1) / ChunksPerTask;
            if (tasks == 1) run(0);
            else Parallel.For(0, tasks, run);

            for (int i = 0; i < blocks; i++)
            {
                Array.Copy(values, i * 8, stack, depth++ * 8, 8);
                chunks++;
                // A chunk count ending in k zero bits has just completed k subtrees.
                for (ulong n = chunks; (n & 1) == 0; n >>= 1) MergeTop(0);
            }
        }

        protected override byte[] Finish(byte* tail, int length)
        {
            uint* cv = stackalloc uint[8];
            HashChunk(tail, length, chunks, depth == 0 ? Root : 0, cv);
            for (int i = 0; i < 8; i++) stack[depth * 8 + i] = cv[i];
            depth++;
            while (depth > 1) MergeTop(depth == 2 ? Root : 0);
            var result = new byte[32];
            Buffer.BlockCopy(stack, 0, result, 0, 32);
            return result;
        }

        void MergeTop(uint flags)
        {
            depth--;
            fixed (uint* s = stack, iv = IV)
            {
                uint* left = s + (depth - 1) * 8;
                uint* cv = stackalloc uint[8];
                for (int i = 0; i < 8; i++) cv[i] = iv[i];
                Compress(cv, left, 0, 64, Parent | flags);
                for (int i = 0; i < 8; i++) left[i] = cv[i];
            }
        }

        static void HashChunk(byte* data, int length, ulong counter, uint flags, uint* cv)
        {
            for (int i = 0; i < 8; i++) cv[i] = IV[i];
            uint start = ChunkStart;
            for (; length > 64; length -= 64, data += 64)
            {
                Compress(cv, (uint*)data, counter, 64, start);
                start = 0;
            }
            // The last block of a short chunk is zero-padded because the buffer is.
            Compress(cv, (uint*)data, counter, (uint)length, start | ChunkEnd | flags);
        }

        static void Compress(uint* cv, uint* m, ulong counter, uint length, uint flags)
        {
            uint v0 = cv[0], v1 = cv[1], v2 = cv[2], v3 = cv[3], v4 = cv[4], v5 = cv[5], v6 = cv[6], v7 = cv[7];
            uint v8 = 0x6A09E667, v9 = 0xBB67AE85, v10 = 0x3C6EF372, v11 = 0xA54FF53A;
            uint v12 = (uint)counter, v13 = (uint)(counter >> 32), v14 = length, v15 = flags;
            fixed (byte* schedule = Schedule)
                for (byte* s = schedule; s < schedule + 112; s += 16)
                {
                    v0 += v4 + m[s[0]]; v12 ^= v0; v12 = v12 >> 16 | v12 << 16; v8 += v12; v4 ^= v8; v4 = v4 >> 12 | v4 << 20;
                    v0 += v4 + m[s[1]]; v12 ^= v0; v12 = v12 >> 8 | v12 << 24; v8 += v12; v4 ^= v8; v4 = v4 >> 7 | v4 << 25;
                    v1 += v5 + m[s[2]]; v13 ^= v1; v13 = v13 >> 16 | v13 << 16; v9 += v13; v5 ^= v9; v5 = v5 >> 12 | v5 << 20;
                    v1 += v5 + m[s[3]]; v13 ^= v1; v13 = v13 >> 8 | v13 << 24; v9 += v13; v5 ^= v9; v5 = v5 >> 7 | v5 << 25;
                    v2 += v6 + m[s[4]]; v14 ^= v2; v14 = v14 >> 16 | v14 << 16; v10 += v14; v6 ^= v10; v6 = v6 >> 12 | v6 << 20;
                    v2 += v6 + m[s[5]]; v14 ^= v2; v14 = v14 >> 8 | v14 << 24; v10 += v14; v6 ^= v10; v6 = v6 >> 7 | v6 << 25;
                    v3 += v7 + m[s[6]]; v15 ^= v3; v15 = v15 >> 16 | v15 << 16; v11 += v15; v7 ^= v11; v7 = v7 >> 12 | v7 << 20;
                    v3 += v7 + m[s[7]]; v15 ^= v3; v15 = v15 >> 8 | v15 << 24; v11 += v15; v7 ^= v11; v7 = v7 >> 7 | v7 << 25;

                    v0 += v5 + m[s[8]]; v15 ^= v0; v15 = v15 >> 16 | v15 << 16; v10 += v15; v5 ^= v10; v5 = v5 >> 12 | v5 << 20;
                    v0 += v5 + m[s[9]]; v15 ^= v0; v15 = v15 >> 8 | v15 << 24; v10 += v15; v5 ^= v10; v5 = v5 >> 7 | v5 << 25;
                    v1 += v6 + m[s[10]]; v12 ^= v1; v12 = v12 >> 16 | v12 << 16; v11 += v12; v6 ^= v11; v6 = v6 >> 12 | v6 << 20;
                    v1 += v6 + m[s[11]]; v12 ^= v1; v12 = v12 >> 8 | v12 << 24; v11 += v12; v6 ^= v11; v6 = v6 >> 7 | v6 << 25;
                    v2 += v7 + m[s[12]]; v13 ^= v2; v13 = v13 >> 16 | v13 << 16; v8 += v13; v7 ^= v8; v7 = v7 >> 12 | v7 << 20;
                    v2 += v7 + m[s[13]]; v13 ^= v2; v13 = v13 >> 8 | v13 << 24; v8 += v13; v7 ^= v8; v7 = v7 >> 7 | v7 << 25;
                    v3 += v4 + m[s[14]]; v14 ^= v3; v14 = v14 >> 16 | v14 << 16; v9 += v14; v4 ^= v9; v4 = v4 >> 12 | v4 << 20;
                    v3 += v4 + m[s[15]]; v14 ^= v3; v14 = v14 >> 8 | v14 << 24; v9 += v14; v4 ^= v9; v4 = v4 >> 7 | v4 << 25;
                }
            cv[0] = v0 ^ v8; cv[1] = v1 ^ v9; cv[2] = v2 ^ v10; cv[3] = v3 ^ v11;
            cv[4] = v4 ^ v12; cv[5] = v5 ^ v13; cv[6] = v6 ^ v14; cv[7] = v7 ^ v15;
        }
    }
}
