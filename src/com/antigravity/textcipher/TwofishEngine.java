package com.antigravity.textcipher;

/**
 * 标准 Bruce Schneier Twofish 分组密码实现（支持 128/192/256-bit 密钥，128-bit 分组）及 CTR 模式。
 */
public final class TwofishEngine {
    private static final int GF256_FDBK_2 = 0x169 / 2;
    private static final int GF256_FDBK_4 = 0x169 / 4;
    private static final int RS_GF_FDBK = 0x14D;

    // 固定 8-bit 置换 q0, q1 的 4-bit S-box 表
    private static final byte[][] P = {
        { // q0: t0..t3
            (byte) 0x8, (byte) 0x1, (byte) 0x7, (byte) 0xD, (byte) 0x6, (byte) 0xF, (byte) 0x3, (byte) 0x2,
            (byte) 0x0, (byte) 0xB, (byte) 0x5, (byte) 0x9, (byte) 0xE, (byte) 0xC, (byte) 0xA, (byte) 0x4
        },
        {
            (byte) 0xE, (byte) 0xC, (byte) 0xB, (byte) 0x8, (byte) 0x1, (byte) 0x2, (byte) 0x3, (byte) 0x5,
            (byte) 0xF, (byte) 0x4, (byte) 0xA, (byte) 0x6, (byte) 0x7, (byte) 0x0, (byte) 0x9, (byte) 0xD
        },
        {
            (byte) 0xB, (byte) 0xA, (byte) 0x5, (byte) 0xE, (byte) 0x6, (byte) 0xD, (byte) 0x9, (byte) 0x0,
            (byte) 0xC, (byte) 0x8, (byte) 0xF, (byte) 0x3, (byte) 0x2, (byte) 0x4, (byte) 0x7, (byte) 0x1
        },
        {
            (byte) 0xD, (byte) 0x7, (byte) 0xF, (byte) 0x4, (byte) 0x1, (byte) 0x2, (byte) 0x6, (byte) 0xE,
            (byte) 0x9, (byte) 0xB, (byte) 0x3, (byte) 0x0, (byte) 0x8, (byte) 0x5, (byte) 0xC, (byte) 0xA
        }
    };
    private static final byte[][] Q1_T = {
        {
            (byte) 0x2, (byte) 0x8, (byte) 0xB, (byte) 0xD, (byte) 0xF, (byte) 0x7, (byte) 0x6, (byte) 0xE,
            (byte) 0x3, (byte) 0x1, (byte) 0x9, (byte) 0x4, (byte) 0x0, (byte) 0xA, (byte) 0xC, (byte) 0x5
        },
        {
            (byte) 0x1, (byte) 0xE, (byte) 0x2, (byte) 0xB, (byte) 0x4, (byte) 0xC, (byte) 0x3, (byte) 0x7,
            (byte) 0x6, (byte) 0xD, (byte) 0xA, (byte) 0x5, (byte) 0xF, (byte) 0x9, (byte) 0x0, (byte) 0x8
        },
        {
            (byte) 0x4, (byte) 0xC, (byte) 0x7, (byte) 0x5, (byte) 0x1, (byte) 0x6, (byte) 0x9, (byte) 0xA,
            (byte) 0x0, (byte) 0xE, (byte) 0xD, (byte) 0x8, (byte) 0x2, (byte) 0xB, (byte) 0x3, (byte) 0xF
        },
        {
            (byte) 0xB, (byte) 0x9, (byte) 0x5, (byte) 0x1, (byte) 0xC, (byte) 0x3, (byte) 0xD, (byte) 0xE,
            (byte) 0x6, (byte) 0x4, (byte) 0x7, (byte) 0xF, (byte) 0x2, (byte) 0x0, (byte) 0x8, (byte) 0xA
        }
    };

    private static final int[] Q0 = new int[256];
    private static final int[] Q1 = new int[256];
    private static final int[][] MDS = new int[4][256];

    static {
        for (int x = 0; x < 256; x++) {
            Q0[x] = computeQ(x, P);
            Q1[x] = computeQ(x, Q1_T);
        }
        int[] m1 = new int[2];
        int[] mX = new int[2];
        int[] mY = new int[2];
        for (int i = 0; i < 256; i++) {
            int j = Q0[i] & 0xFF;
            m1[0] = j;
            mX[0] = mxX(j) & 0xFF;
            mY[0] = mxY(j) & 0xFF;

            j = Q1[i] & 0xFF;
            m1[1] = j;
            mX[1] = mxX(j) & 0xFF;
            mY[1] = mxY(j) & 0xFF;

            MDS[0][i] = m1[1] | (mX[1] << 8) | (mY[1] << 16) | (mY[1] << 24);
            MDS[1][i] = mY[0] | (mY[0] << 8) | (mX[0] << 16) | (m1[0] << 24);
            MDS[2][i] = mX[1] | (mY[1] << 8) | (m1[1] << 16) | (mY[1] << 24);
            MDS[3][i] = mX[0] | (m1[0] << 8) | (mY[0] << 16) | (mX[0] << 24);
        }
    }

    private static int computeQ(int x, byte[][] t) {
        int a0 = (x >>> 4) & 0xF;
        int b0 = x & 0xF;
        int a1 = a0 ^ b0;
        int b1 = a0 ^ ((b0 >>> 1) | ((b0 << 3) & 0xF)) ^ ((8 * a0) & 0xF);
        int a2 = t[0][a1] & 0xF;
        int b2 = t[1][b1] & 0xF;
        int a3 = a2 ^ b2;
        int b3 = a2 ^ ((b2 >>> 1) | ((b2 << 3) & 0xF)) ^ ((8 * a2) & 0xF);
        int a4 = t[2][a3] & 0xF;
        int b4 = t[3][b3] & 0xF;
        return (b4 << 4) | a4;
    }

    private static int lfsr1(int x) {
        return (x >>> 1) ^ ((x & 1) != 0 ? GF256_FDBK_2 : 0);
    }

    private static int lfsr2(int x) {
        return (x >>> 2) ^ ((x & 2) != 0 ? GF256_FDBK_2 : 0) ^ ((x & 1) != 0 ? GF256_FDBK_4 : 0);
    }

    private static int mxX(int x) { return x ^ lfsr2(x); }
    private static int mxY(int x) { return x ^ lfsr1(x) ^ lfsr2(x); }

    private static int rsRem(int x) {
        int b = (x >>> 24) & 0xFF;
        int g2 = ((b << 1) ^ ((b & 0x80) != 0 ? RS_GF_FDBK : 0)) & 0xFF;
        int g3 = (b >>> 1) ^ ((b & 1) != 0 ? (RS_GF_FDBK >>> 1) : 0) ^ g2;
        return (x << 8) ^ (g3 << 24) ^ (g2 << 16) ^ (g3 << 8) ^ b;
    }

    private static int rsMdsEncode(int k0, int k1) {
        int r = k1;
        for (int i = 0; i < 4; i++) r = rsRem(r);
        r ^= k0;
        for (int i = 0; i < 4; i++) r = rsRem(r);
        return r;
    }

    private static int b0(int x) { return x & 0xFF; }
    private static int b1(int x) { return (x >>> 8) & 0xFF; }
    private static int b2(int x) { return (x >>> 16) & 0xFF; }
    private static int b3(int x) { return (x >>> 24) & 0xFF; }

    private static int le32(byte[] b, int off) {
        return (b[off] & 0xFF)
                | ((b[off + 1] & 0xFF) << 8)
                | ((b[off + 2] & 0xFF) << 16)
                | ((b[off + 3] & 0xFF) << 24);
    }

    private static void putLe32(byte[] b, int off, int v) {
        b[off] = (byte) v;
        b[off + 1] = (byte) (v >>> 8);
        b[off + 2] = (byte) (v >>> 16);
        b[off + 3] = (byte) (v >>> 24);
    }

    private final int[] subKeys = new int[40];
    private final int[] sBox = new int[1024];

    public TwofishEngine(byte[] key) {
        int k64Cnt = key.length / 8;
        if (k64Cnt < 2 || k64Cnt > 4 || key.length % 8 != 0) {
            throw new IllegalArgumentException("Twofish key length must be 16, 24, or 32 bytes");
        }
        int[] k32e = new int[4];
        int[] k32o = new int[4];
        int[] sBoxKeys = new int[4];
        for (int i = 0; i < k64Cnt; i++) {
            int p = i * 8;
            k32e[i] = le32(key, p);
            k32o[i] = le32(key, p + 4);
            sBoxKeys[k64Cnt - 1 - i] = rsMdsEncode(k32e[i], k32o[i]);
        }

        for (int i = 0; i < 40; i += 2) {
            int q = i * 0x01010101;
            int A = f32(q, k32e, k64Cnt);
            int B = f32(q + 0x01010101, k32o, k64Cnt);
            B = Integer.rotateLeft(B, 8);
            subKeys[i] = A + B;
            subKeys[i + 1] = Integer.rotateLeft(A + 2 * B, 9);
        }

        int k0 = sBoxKeys[0], k1 = sBoxKeys[1], k2 = sBoxKeys[2], k3 = sBoxKeys[3];
        for (int i = 0; i < 256; i++) {
            int y0 = i, y1 = i, y2 = i, y3 = i;
            if (k64Cnt == 4) {
                y0 = Q1[y0] ^ b0(k3);
                y1 = Q0[y1] ^ b1(k3);
                y2 = Q0[y2] ^ b2(k3);
                y3 = Q1[y3] ^ b3(k3);
            }
            if (k64Cnt >= 3) {
                y0 = Q1[y0] ^ b0(k2);
                y1 = Q1[y1] ^ b1(k2);
                y2 = Q0[y2] ^ b2(k2);
                y3 = Q0[y3] ^ b3(k2);
            }
            y0 = Q1[Q0[Q0[y0] ^ b0(k1)] ^ b0(k0)];
            y1 = Q0[Q0[Q1[y1] ^ b1(k1)] ^ b1(k0)];
            y2 = Q1[Q1[Q0[y2] ^ b2(k1)] ^ b2(k0)];
            y3 = Q0[Q1[Q1[y3] ^ b3(k1)] ^ b3(k0)];

            // MDS 表已经内置了一层 q1/q0，所以我们需要直接用纯 MDS 乘法：
            // 重新用纯 MDS 乘表填充，避免二次 Q 置换
            sBox[i]       = mdsMul(0, y0);
            sBox[256 + i] = mdsMul(1, y1);
            sBox[512 + i] = mdsMul(2, y2);
            sBox[768 + i] = mdsMul(3, y3);
        }
    }

    private static int mdsMul(int col, int y) {
        int m1 = y & 0xFF;
        int mX = mxX(m1) & 0xFF;
        int mY = mxY(m1) & 0xFF;
        switch (col) {
            case 0: return m1 | (mX << 8) | (mY << 16) | (mY << 24);
            case 1: return mY | (mY << 8) | (mX << 16) | (m1 << 24);
            case 2: return mX | (mY << 8) | (m1 << 16) | (mY << 24);
            default: return mX | (m1 << 8) | (mY << 16) | (mX << 24);
        }
    }

    private static int f32(int x, int[] k32, int k64Cnt) {
        int y0 = b0(x), y1 = b1(x), y2 = b2(x), y3 = b3(x);
        int k0 = k32[0], k1 = k32[1], k2 = k32[2], k3 = k32[3];
        if (k64Cnt == 4) {
            y0 = Q1[y0] ^ b0(k3);
            y1 = Q0[y1] ^ b1(k3);
            y2 = Q0[y2] ^ b2(k3);
            y3 = Q1[y3] ^ b3(k3);
        }
        if (k64Cnt >= 3) {
            y0 = Q1[y0] ^ b0(k2);
            y1 = Q1[y1] ^ b1(k2);
            y2 = Q0[y2] ^ b2(k2);
            y3 = Q0[y3] ^ b3(k2);
        }
        return MDS[0][Q0[Q0[y0] ^ b0(k1)] ^ b0(k0)]
             ^ MDS[1][Q0[Q1[y1] ^ b1(k1)] ^ b1(k0)]
             ^ MDS[2][Q1[Q0[y2] ^ b2(k1)] ^ b2(k0)]
             ^ MDS[3][Q1[Q1[y3] ^ b3(k1)] ^ b3(k0)];
    }

    private int fe32(int x) {
        return sBox[b0(x)]
             ^ sBox[256 + b1(x)]
             ^ sBox[512 + b2(x)]
             ^ sBox[768 + b3(x)];
    }

    public void encryptBlock(byte[] in, int inOff, byte[] out, int outOff) {
        int x0 = le32(in, inOff) ^ subKeys[0];
        int x1 = le32(in, inOff + 4) ^ subKeys[1];
        int x2 = le32(in, inOff + 8) ^ subKeys[2];
        int x3 = le32(in, inOff + 12) ^ subKeys[3];

        int k = 8;
        for (int r = 0; r < 16; r += 2) {
            int t0 = fe32(x0);
            int t1 = fe32(Integer.rotateLeft(x1, 8));
            x2 = Integer.rotateRight(x2 ^ (t0 + t1 + subKeys[k++]), 1);
            x3 = Integer.rotateLeft(x3, 1) ^ (t0 + 2 * t1 + subKeys[k++]);

            t0 = fe32(x2);
            t1 = fe32(Integer.rotateLeft(x3, 8));
            x0 = Integer.rotateRight(x0 ^ (t0 + t1 + subKeys[k++]), 1);
            x1 = Integer.rotateLeft(x1, 1) ^ (t0 + 2 * t1 + subKeys[k++]);
        }

        putLe32(out, outOff,      x2 ^ subKeys[4]);
        putLe32(out, outOff + 4,  x3 ^ subKeys[5]);
        putLe32(out, outOff + 8,  x0 ^ subKeys[6]);
        putLe32(out, outOff + 12, x1 ^ subKeys[7]);
    }

    public byte[] ctrProcess(byte[] iv12, byte[] input) {
        byte[] out = new byte[input.length];
        byte[] counterBlock = new byte[16];
        System.arraycopy(iv12, 0, counterBlock, 0, 12);
        byte[] keystream = new byte[16];
        int ctr = 1;
        for (int off = 0; off < input.length; off += 16) {
            counterBlock[12] = (byte) (ctr >>> 24);
            counterBlock[13] = (byte) (ctr >>> 16);
            counterBlock[14] = (byte) (ctr >>> 8);
            counterBlock[15] = (byte) ctr;
            ctr++;
            encryptBlock(counterBlock, 0, keystream, 0);
            int len = Math.min(16, input.length - off);
            for (int i = 0; i < len; i++) {
                out[off + i] = (byte) (input[off + i] ^ keystream[i]);
            }
        }
        return out;
    }
}
