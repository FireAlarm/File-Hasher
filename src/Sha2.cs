// The shortened SHA-2 types, which neither Windows nor .NET provides.
using System;
using System.Linq;
using System.Runtime.CompilerServices;

namespace FileHasher
{
    /// <summary>SHA-224: SHA-256 with other starting values, cut to 224 bits.</summary>
    public sealed unsafe class Sha224 : BlockHash
    {
        // The SHA-256 constants are the upper halves of the first 64 SHA-512 ones.
        static readonly uint[] K = Sha512Short.K.Take(64).Select(x => (uint)(x >> 32)).ToArray();
        static readonly uint[] Start =
        {
            0xC1059ED8, 0x367CD507, 0x3070DD17, 0xF70E5939, 0xFFC00B31, 0x68581511, 0x64F98FA7, 0xBEFA4FA4
        };
        readonly uint[] state = new uint[8];
        ulong total;

        public Sha224() : base(224, 64, false) { Initialize(); }

        public override void Initialize()
        {
            base.Initialize();
            total = 0;
            Array.Copy(Start, state, 8);
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        static uint Big0(uint x) { return (x >> 2 | x << 30) ^ (x >> 13 | x << 19) ^ (x >> 22 | x << 10); }
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        static uint Big1(uint x) { return (x >> 6 | x << 26) ^ (x >> 11 | x << 21) ^ (x >> 25 | x << 7); }
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        static uint Small0(uint x) { return (x >> 7 | x << 25) ^ (x >> 18 | x << 14) ^ x >> 3; }
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        static uint Small1(uint x) { return (x >> 17 | x << 15) ^ (x >> 19 | x << 13) ^ x >> 10; }

        protected override void Process(byte* data, int blocks)
        {
            uint* w = stackalloc uint[64];
            total += (ulong)blocks * 64;
            fixed (uint* s = state, k = K)
                for (; blocks > 0; blocks--, data += 64)
                {
                    for (int t = 0; t < 16; t++) w[t] = Bytes.Swap(((uint*)data)[t]);
                    for (int t = 16; t < 64; t++) w[t] = w[t - 16] + Small0(w[t - 15]) + w[t - 7] + Small1(w[t - 2]);
                    uint a = s[0], b = s[1], c = s[2], d = s[3], e = s[4], f = s[5], g = s[6], h = s[7];
                    for (int t = 0; t < 64; t += 8)
                    {
                        h += Big1(e) + (g ^ e & (f ^ g)) + k[t] + w[t]; d += h; h += Big0(a) + (a & b | c & (a | b));
                        g += Big1(d) + (f ^ d & (e ^ f)) + k[t + 1] + w[t + 1]; c += g; g += Big0(h) + (h & a | b & (h | a));
                        f += Big1(c) + (e ^ c & (d ^ e)) + k[t + 2] + w[t + 2]; b += f; f += Big0(g) + (g & h | a & (g | h));
                        e += Big1(b) + (d ^ b & (c ^ d)) + k[t + 3] + w[t + 3]; a += e; e += Big0(f) + (f & g | h & (f | g));
                        d += Big1(a) + (c ^ a & (b ^ c)) + k[t + 4] + w[t + 4]; h += d; d += Big0(e) + (e & f | g & (e | f));
                        c += Big1(h) + (b ^ h & (a ^ b)) + k[t + 5] + w[t + 5]; g += c; c += Big0(d) + (d & e | f & (d | e));
                        b += Big1(g) + (a ^ g & (h ^ a)) + k[t + 6] + w[t + 6]; f += b; b += Big0(c) + (c & d | e & (c | d));
                        a += Big1(f) + (h ^ f & (g ^ h)) + k[t + 7] + w[t + 7]; e += a; a += Big0(b) + (b & c | d & (b | c));
                    }
                    s[0] += a; s[1] += b; s[2] += c; s[3] += d; s[4] += e; s[5] += f; s[6] += g; s[7] += h;
                }
        }

        protected override byte[] Finish(byte* tail, int length)
        {
            ulong bytes = total + (ulong)length;
            tail[length] = 0x80;
            if (length >= 56)
            {
                // No room left for the length: it goes in a block of its own.
                Process(tail, 1);
                for (int i = 0; i < 8; i++) ((ulong*)tail)[i] = 0;
            }
            ((ulong*)tail)[7] = Bytes.Swap(bytes << 3);
            Process(tail, 1);
            return Bytes.Join(state, HashSizeValue / 8);
        }
    }

    /// <summary>SHA-512/224 and SHA-512/256: SHA-512 with other starting values, cut short.</summary>
    public sealed unsafe class Sha512Short : BlockHash
    {
        internal static readonly ulong[] K =
        {
            0x428A2F98D728AE22, 0x7137449123EF65CD, 0xB5C0FBCFEC4D3B2F, 0xE9B5DBA58189DBBC,
            0x3956C25BF348B538, 0x59F111F1B605D019, 0x923F82A4AF194F9B, 0xAB1C5ED5DA6D8118,
            0xD807AA98A3030242, 0x12835B0145706FBE, 0x243185BE4EE4B28C, 0x550C7DC3D5FFB4E2,
            0x72BE5D74F27B896F, 0x80DEB1FE3B1696B1, 0x9BDC06A725C71235, 0xC19BF174CF692694,
            0xE49B69C19EF14AD2, 0xEFBE4786384F25E3, 0x0FC19DC68B8CD5B5, 0x240CA1CC77AC9C65,
            0x2DE92C6F592B0275, 0x4A7484AA6EA6E483, 0x5CB0A9DCBD41FBD4, 0x76F988DA831153B5,
            0x983E5152EE66DFAB, 0xA831C66D2DB43210, 0xB00327C898FB213F, 0xBF597FC7BEEF0EE4,
            0xC6E00BF33DA88FC2, 0xD5A79147930AA725, 0x06CA6351E003826F, 0x142929670A0E6E70,
            0x27B70A8546D22FFC, 0x2E1B21385C26C926, 0x4D2C6DFC5AC42AED, 0x53380D139D95B3DF,
            0x650A73548BAF63DE, 0x766A0ABB3C77B2A8, 0x81C2C92E47EDAEE6, 0x92722C851482353B,
            0xA2BFE8A14CF10364, 0xA81A664BBC423001, 0xC24B8B70D0F89791, 0xC76C51A30654BE30,
            0xD192E819D6EF5218, 0xD69906245565A910, 0xF40E35855771202A, 0x106AA07032BBD1B8,
            0x19A4C116B8D2D0C8, 0x1E376C085141AB53, 0x2748774CDF8EEB99, 0x34B0BCB5E19B48A8,
            0x391C0CB3C5C95A63, 0x4ED8AA4AE3418ACB, 0x5B9CCA4F7763E373, 0x682E6FF3D6B2B8A3,
            0x748F82EE5DEFB2FC, 0x78A5636F43172F60, 0x84C87814A1F0AB72, 0x8CC702081A6439EC,
            0x90BEFFFA23631E28, 0xA4506CEBDE82BDE9, 0xBEF9A3F7B2C67915, 0xC67178F2E372532B,
            0xCA273ECEEA26619C, 0xD186B8C721C0C207, 0xEADA7DD6CDE0EB1E, 0xF57D4F7FEE6ED178,
            0x06F067AA72176FBA, 0x0A637DC5A2C898A6, 0x113F9804BEF90DAE, 0x1B710B35131C471B,
            0x28DB77F523047D84, 0x32CAAB7B40C72493, 0x3C9EBE0A15C9BEBC, 0x431D67C49C100D4C,
            0x4CC5D4BECB3E42B6, 0x597F299CFC657E2A, 0x5FCB6FAB3AD6FAEC, 0x6C44198C4A475817
        };
        static readonly ulong[] Start224 =
        {
            0x8C3D37C819544DA2, 0x73E1996689DCD4D6, 0x1DFAB7AE32FF9C82, 0x679DD514582F9FCF,
            0x0F6D2B697BD44DA8, 0x77E36F7304C48942, 0x3F9D85A86A1D36C8, 0x1112E6AD91D692A1
        };
        static readonly ulong[] Start256 =
        {
            0x22312194FC2BF72C, 0x9F555FA3C84C64C2, 0x2393B86B6F53B151, 0x963877195940EABD,
            0x96283EE2A88EFFE3, 0xBE5E1E2553863992, 0x2B0199FC2C85B8AA, 0x0EB72DDC81C52CA2
        };
        readonly ulong[] start;
        readonly ulong[] state = new ulong[8];
        ulong total;

        public Sha512Short(int bits) : base(bits, 128, false) { start = bits == 224 ? Start224 : Start256; Initialize(); }

        public override void Initialize()
        {
            base.Initialize();
            total = 0;
            Array.Copy(start, state, 8);
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        static ulong Big0(ulong x) { return (x >> 28 | x << 36) ^ (x >> 34 | x << 30) ^ (x >> 39 | x << 25); }
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        static ulong Big1(ulong x) { return (x >> 14 | x << 50) ^ (x >> 18 | x << 46) ^ (x >> 41 | x << 23); }
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        static ulong Small0(ulong x) { return (x >> 1 | x << 63) ^ (x >> 8 | x << 56) ^ x >> 7; }
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        static ulong Small1(ulong x) { return (x >> 19 | x << 45) ^ (x >> 61 | x << 3) ^ x >> 6; }

        protected override void Process(byte* data, int blocks)
        {
            ulong* w = stackalloc ulong[80];
            total += (ulong)blocks * 128;
            fixed (ulong* s = state, k = K)
                for (; blocks > 0; blocks--, data += 128)
                {
                    for (int t = 0; t < 16; t++) w[t] = Bytes.Swap(((ulong*)data)[t]);
                    for (int t = 16; t < 80; t++) w[t] = w[t - 16] + Small0(w[t - 15]) + w[t - 7] + Small1(w[t - 2]);
                    ulong a = s[0], b = s[1], c = s[2], d = s[3], e = s[4], f = s[5], g = s[6], h = s[7];
                    for (int t = 0; t < 80; t += 8)
                    {
                        h += Big1(e) + (g ^ e & (f ^ g)) + k[t] + w[t]; d += h; h += Big0(a) + (a & b | c & (a | b));
                        g += Big1(d) + (f ^ d & (e ^ f)) + k[t + 1] + w[t + 1]; c += g; g += Big0(h) + (h & a | b & (h | a));
                        f += Big1(c) + (e ^ c & (d ^ e)) + k[t + 2] + w[t + 2]; b += f; f += Big0(g) + (g & h | a & (g | h));
                        e += Big1(b) + (d ^ b & (c ^ d)) + k[t + 3] + w[t + 3]; a += e; e += Big0(f) + (f & g | h & (f | g));
                        d += Big1(a) + (c ^ a & (b ^ c)) + k[t + 4] + w[t + 4]; h += d; d += Big0(e) + (e & f | g & (e | f));
                        c += Big1(h) + (b ^ h & (a ^ b)) + k[t + 5] + w[t + 5]; g += c; c += Big0(d) + (d & e | f & (d | e));
                        b += Big1(g) + (a ^ g & (h ^ a)) + k[t + 6] + w[t + 6]; f += b; b += Big0(c) + (c & d | e & (c | d));
                        a += Big1(f) + (h ^ f & (g ^ h)) + k[t + 7] + w[t + 7]; e += a; a += Big0(b) + (b & c | d & (b | c));
                    }
                    s[0] += a; s[1] += b; s[2] += c; s[3] += d; s[4] += e; s[5] += f; s[6] += g; s[7] += h;
                }
        }

        protected override byte[] Finish(byte* tail, int length)
        {
            ulong bytes = total + (ulong)length;
            tail[length] = 0x80;
            if (length >= 112)
            {
                // No room left for the length: it goes in a block of its own.
                Process(tail, 1);
                for (int i = 0; i < 16; i++) ((ulong*)tail)[i] = 0;
            }
            ((ulong*)tail)[15] = Bytes.Swap(bytes << 3);
            ((ulong*)tail)[14] = Bytes.Swap(bytes >> 61);
            Process(tail, 1);
            return Bytes.Join(state, HashSizeValue / 8);
        }
    }
}
