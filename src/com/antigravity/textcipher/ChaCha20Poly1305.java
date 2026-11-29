package com.antigravity.textcipher;

import java.math.BigInteger;
import java.util.Arrays;

/**
 * 标准 RFC 8439 ChaCha20-Poly1305 AEAD 实现（无额外依赖，兼容 Android API 24+）。
 */
public final class ChaCha20Poly1305 {
    private static final BigInteger P1305 = BigInteger.ONE.shiftLeft(130).subtract(BigInteger.valueOf(5));
    private static final BigInteger MASK_128 = BigInteger.ONE.shiftLeft(128).subtract(BigInteger.ONE);

    private ChaCha20Poly1305() {}

    private static int rotl32(int v, int c) {
        return (v << c) | (v >>> (32 - c));
    }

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

    private static void putLe64(byte[] b, int off, long v) {
        for (int i = 0; i < 8; i++) {
            b[off + i] = (byte) (v >>> (i * 8));
        }
    }

    private static void quarterRound(int[] s, int a, int b, int c, int d) {
        s[a] += s[b]; s[d] = rotl32(s[d] ^ s[a], 16);
        s[c] += s[d]; s[b] = rotl32(s[b] ^ s[c], 12);
        s[a] += s[b]; s[d] = rotl32(s[d] ^ s[a], 8);
        s[c] += s[d]; s[b] = rotl32(s[b] ^ s[c], 7);
    }

    public static byte[] chacha20Block(byte[] key, int counter, byte[] nonce) {
        int[] state = new int[16];
        state[0] = 0x61707865;
        state[1] = 0x3320646e;
        state[2] = 0x79622d32;
        state[3] = 0x6b206574;
        for (int i = 0; i < 8; i++) {
            state[4 + i] = le32(key, i * 4);
        }
        state[12] = counter;
        state[13] = le32(nonce, 0);
        state[14] = le32(nonce, 4);
        state[15] = le32(nonce, 8);

        int[] working = state.clone();
        for (int i = 0; i < 10; i++) {
            quarterRound(working, 0, 4, 8, 12);
            quarterRound(working, 1, 5, 9, 13);
            quarterRound(working, 2, 6, 10, 14);
            quarterRound(working, 3, 7, 11, 15);
            quarterRound(working, 0, 5, 10, 15);
            quarterRound(working, 1, 6, 11, 12);
            quarterRound(working, 2, 7, 8, 13);
            quarterRound(working, 3, 4, 9, 14);
        }

        byte[] out = new byte[64];
        for (int i = 0; i < 16; i++) {
            putLe32(out, i * 4, working[i] + state[i]);
        }
        return out;
    }

    public static byte[] chacha20Xor(byte[] key, int initialCounter, byte[] nonce, byte[] input) {
        byte[] out = new byte[input.length];
        int counter = initialCounter;
        for (int off = 0; off < input.length; off += 64) {
            byte[] block = chacha20Block(key, counter++, nonce);
            int len = Math.min(64, input.length - off);
            for (int i = 0; i < len; i++) {
                out[off + i] = (byte) (input[off + i] ^ block[i]);
            }
        }
        return out;
    }

    private static BigInteger leToBigInt(byte[] buf, int off, int len) {
        byte[] be = new byte[len + 1];
        for (int i = 0; i < len; i++) {
            be[len - i] = buf[off + i];
        }
        return new BigInteger(be);
    }

    public static byte[] poly1305Mac(byte[] oneTimeKey32, byte[] msg) {
        byte[] rBytes = Arrays.copyOfRange(oneTimeKey32, 0, 16);
        // Clamp r per RFC 8439 Section 2.5
        rBytes[3] &= 15;
        rBytes[7] &= 15;
        rBytes[11] &= 15;
        rBytes[15] &= 15;
        rBytes[4] &= (byte) 252;
        rBytes[8] &= (byte) 252;
        rBytes[12] &= (byte) 252;

        BigInteger r = leToBigInt(rBytes, 0, 16);
        BigInteger s = leToBigInt(oneTimeKey32, 16, 16);
        BigInteger acc = BigInteger.ZERO;

        for (int off = 0; off < msg.length; off += 16) {
            int len = Math.min(16, msg.length - off);
            byte[] block = new byte[len + 1];
            System.arraycopy(msg, off, block, 0, len);
            block[len] = 1;
            BigInteger n = leToBigInt(block, 0, len + 1);
            acc = acc.add(n).multiply(r).mod(P1305);
        }

        acc = acc.add(s).and(MASK_128);
        byte[] be = acc.toByteArray();
        byte[] tag = new byte[16];
        for (int i = 0; i < 16; i++) {
            int beIdx = be.length - 1 - i;
            tag[i] = beIdx >= 0 ? be[beIdx] : 0;
        }
        return tag;
    }

    private static byte[] buildMacData(byte[] aad, byte[] ciphertext) {
        int aadLen = aad == null ? 0 : aad.length;
        int aadPad = (16 - (aadLen % 16)) % 16;
        int ctPad = (16 - (ciphertext.length % 16)) % 16;
        byte[] macData = new byte[aadLen + aadPad + ciphertext.length + ctPad + 16];
        int pos = 0;
        if (aadLen > 0) {
            System.arraycopy(aad, 0, macData, pos, aadLen);
            pos += aadLen;
        }
        pos += aadPad;
        System.arraycopy(ciphertext, 0, macData, pos, ciphertext.length);
        pos += ciphertext.length + ctPad;
        putLe64(macData, pos, aadLen);
        putLe64(macData, pos + 8, ciphertext.length);
        return macData;
    }

    public static byte[] seal(byte[] key32, byte[] nonce12, byte[] plaintext, byte[] aad) {
        byte[] otk = Arrays.copyOfRange(chacha20Block(key32, 0, nonce12), 0, 32);
        byte[] ct = chacha20Xor(key32, 1, nonce12, plaintext);
        byte[] tag = poly1305Mac(otk, buildMacData(aad, ct));
        byte[] out = new byte[ct.length + 16];
        System.arraycopy(ct, 0, out, 0, ct.length);
        System.arraycopy(tag, 0, out, ct.length, 16);
        return out;
    }

    public static byte[] open(byte[] key32, byte[] nonce12, byte[] cipherAndTag, byte[] aad) {
        if (cipherAndTag.length < 16) {
            throw new IllegalArgumentException("ChaCha20-Poly1305 认证失败：数据不完整");
        }
        int ctLen = cipherAndTag.length - 16;
        byte[] ct = Arrays.copyOfRange(cipherAndTag, 0, ctLen);
        byte[] givenTag = Arrays.copyOfRange(cipherAndTag, ctLen, cipherAndTag.length);
        byte[] otk = Arrays.copyOfRange(chacha20Block(key32, 0, nonce12), 0, 32);
        byte[] expectedTag = poly1305Mac(otk, buildMacData(aad, ct));
        int diff = 0;
        for (int i = 0; i < 16; i++) diff |= (givenTag[i] ^ expectedTag[i]);
        if (diff != 0) {
            throw new IllegalArgumentException("ChaCha20-Poly1305 认证失败：载体文本或附加口令不匹配，或密文已被篡改");
        }
        return chacha20Xor(key32, 1, nonce12, ct);
    }
}
