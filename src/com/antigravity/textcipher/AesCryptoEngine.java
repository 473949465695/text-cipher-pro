package com.antigravity.textcipher;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * 原生 AES-256-GCM 加密 + 任意文本伪装编码引擎。
 * 密钥派生采用 RFC 2898 PBKDF2-HMAC-SHA256（基于标准 HmacSHA256，兼容 Android 7.0+）。
 */
public final class AesCryptoEngine {
    public static final byte PROTOCOL_VERSION = 0x01;
    public static final int SALT_LEN = 12;
    public static final int IV_LEN = 12;
    public static final int GCM_TAG_BITS = 128;
    public static final int PBKDF2_ITERATIONS = 60000;
    public static final int AES_KEY_BYTES = 32; // AES-256

    private static final char[] ZW = {'\u200B', '\u200C', '\u200D', '\u2060'};
    private static final SecureRandom RANDOM = new SecureRandom();

    public static final class CryptoResult {
        public final String text;
        public final String mode;
        public final int visibleCount;
        public final int totalCodePoints;
        public final int byteLength;
        public final String ivHex;

        public CryptoResult(String text, String mode, int visibleCount, int totalCodePoints, int byteLength, String ivHex) {
            this.text = text;
            this.mode = mode;
            this.visibleCount = visibleCount;
            this.totalCodePoints = totalCodePoints;
            this.byteLength = byteLength;
            this.ivHex = ivHex;
        }
    }

    private AesCryptoEngine() {}

    /**
     * 标准 PBKDF2-HMAC-SHA256 实现（兼容 Android API 24+，且与 Web Crypto PBKDF2 SHA-256 比特一致）。
     */
    public static byte[] pbkdf2HmacSha256(byte[] password, byte[] salt, int iterations, int keyLen) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(password, "HmacSHA256"));
        int hLen = 32;
        int blocks = (keyLen + hLen - 1) / hLen;
        byte[] dk = new byte[blocks * hLen];
        byte[] intBlock = new byte[4];

        for (int i = 1; i <= blocks; i++) {
            intBlock[0] = (byte) (i >>> 24);
            intBlock[1] = (byte) (i >>> 16);
            intBlock[2] = (byte) (i >>> 8);
            intBlock[3] = (byte) i;

            mac.reset();
            mac.update(salt);
            mac.update(intBlock);
            byte[] u = mac.doFinal();
            byte[] t = u.clone();

            for (int c = 1; c < iterations; c++) {
                mac.reset();
                u = mac.doFinal(u);
                for (int j = 0; j < hLen; j++) {
                    t[j] ^= u[j];
                }
            }
            System.arraycopy(t, 0, dk, (i - 1) * hLen, hLen);
        }

        byte[] out = new byte[keyLen];
        System.arraycopy(dk, 0, out, 0, keyLen);
        return out;
    }

    private static byte[] deriveAesKey(String carrier, String password, byte[] salt) throws Exception {
        String material = "AES256GCM-TEXTCIPHER-V1\0" + carrier + "\0" + (password == null ? "" : password);
        return pbkdf2HmacSha256(material.getBytes(StandardCharsets.UTF_8), salt, PBKDF2_ITERATIONS, AES_KEY_BYTES);
    }

    public static CryptoResult encrypt(String plainText, String carrier, String password, String mode) throws Exception {
        if (plainText == null || plainText.isEmpty()) {
            throw new IllegalArgumentException("请输入需要加密的内容");
        }
        if (carrier == null || carrier.isEmpty()) {
            throw new IllegalArgumentException("请填写加密外观文本（载体）");
        }

        byte[] salt = new byte[SALT_LEN];
        byte[] iv = new byte[IV_LEN];
        RANDOM.nextBytes(salt);
        RANDOM.nextBytes(iv);

        byte[] keyBytes = deriveAesKey(carrier, password, salt);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(keyBytes, "AES"), new GCMParameterSpec(GCM_TAG_BITS, iv));
        byte[] cipherAndTag = cipher.doFinal(plainText.getBytes(StandardCharsets.UTF_8));

        ByteArrayOutputStream packetOut = new ByteArrayOutputStream(1 + SALT_LEN + IV_LEN + cipherAndTag.length);
        packetOut.write(PROTOCOL_VERSION);
        packetOut.write(salt);
        packetOut.write(iv);
        packetOut.write(cipherAndTag);
        byte[] packet = packetOut.toByteArray();

        String normalizedMode = "visible".equals(mode) ? "visible" : "stego";
        String encoded = "visible".equals(normalizedMode)
                ? encodeVisible(packet, carrier)
                : encodeStego(packet, carrier);

        return new CryptoResult(
                encoded,
                normalizedMode,
                countVisibleCodePoints(encoded),
                encoded.codePointCount(0, encoded.length()),
                packet.length,
                toHex(iv)
        );
    }

    public static CryptoResult decrypt(String cipherText, String carrier, String password) throws Exception {
        if (cipherText == null || cipherText.isEmpty()) {
            throw new IllegalArgumentException("请先粘贴需要解密的密文");
        }
        if (carrier == null || carrier.isEmpty()) {
            throw new IllegalArgumentException("请填写加密时使用的外观文本（载体）");
        }

        byte[] stegoPacket = extractStegoBytes(cipherText);
        String usedMode = stegoPacket != null ? "stego" : "visible";
        byte[] packet = stegoPacket != null ? stegoPacket : decodeVisible(cipherText, carrier);

        int minLen = 1 + SALT_LEN + IV_LEN + 16;
        if (packet.length < minLen) {
            throw new IllegalArgumentException("密文数据不完整，无法解密");
        }
        if (packet[0] != PROTOCOL_VERSION) {
            throw new IllegalArgumentException("不支持的密文协议版本或载体文本不匹配");
        }

        byte[] salt = new byte[SALT_LEN];
        byte[] iv = new byte[IV_LEN];
        byte[] cipherAndTag = new byte[packet.length - 1 - SALT_LEN - IV_LEN];
        System.arraycopy(packet, 1, salt, 0, SALT_LEN);
        System.arraycopy(packet, 1 + SALT_LEN, iv, 0, IV_LEN);
        System.arraycopy(packet, 1 + SALT_LEN + IV_LEN, cipherAndTag, 0, cipherAndTag.length);

        byte[] keyBytes = deriveAesKey(carrier, password, salt);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(keyBytes, "AES"), new GCMParameterSpec(GCM_TAG_BITS, iv));

        byte[] plainBytes;
        try {
            plainBytes = cipher.doFinal(cipherAndTag);
        } catch (Exception authFail) {
            throw new IllegalArgumentException("AES-GCM 认证失败：载体文本或附加口令不匹配，或密文已被篡改");
        }

        String plain = new String(plainBytes, StandardCharsets.UTF_8);
        return new CryptoResult(
                plain,
                usedMode,
                plain.codePointCount(0, plain.length()),
                plain.codePointCount(0, plain.length()),
                packet.length,
                toHex(iv)
        );
    }

    private static int zwIndex(int cp) {
        if (cp == ZW[0]) return 0;
        if (cp == ZW[1]) return 1;
        if (cp == ZW[2]) return 2;
        if (cp == ZW[3]) return 3;
        return -1;
    }

    private static List<String> toCodePointStrings(String s) {
        List<String> list = new ArrayList<>();
        for (int i = 0; i < s.length(); ) {
            int cp = s.codePointAt(i);
            list.add(new String(Character.toChars(cp)));
            i += Character.charCount(cp);
        }
        return list;
    }

    private static int countVisibleCodePoints(String s) {
        int count = 0;
        for (int i = 0; i < s.length(); ) {
            int cp = s.codePointAt(i);
            if (zwIndex(cp) < 0) count++;
            i += Character.charCount(cp);
        }
        return count;
    }

    private static String encodeStego(byte[] packet, String carrier) {
        List<String> units = new ArrayList<>();
        for (int i = 0; i < carrier.length(); ) {
            int cp = carrier.codePointAt(i);
            if (zwIndex(cp) < 0) {
                units.add(new String(Character.toChars(cp)));
            }
            i += Character.charCount(cp);
        }
        if (units.isEmpty()) {
            throw new IllegalArgumentException("载体文本至少需要包含 1 个可见字符");
        }

        int visibleCount = Math.max(packet.length + 1, units.size());
        StringBuilder sb = new StringBuilder(visibleCount + packet.length * 4);
        for (int i = 0; i < visibleCount; i++) {
            sb.append(units.get(i % units.size()));
            if (i < packet.length) {
                int b = packet[i] & 0xFF;
                sb.append(ZW[(b >>> 6) & 3]);
                sb.append(ZW[(b >>> 4) & 3]);
                sb.append(ZW[(b >>> 2) & 3]);
                sb.append(ZW[b & 3]);
            }
        }
        return sb.toString();
    }

    private static byte[] extractStegoBytes(String text) {
        ByteArrayOutputStream digits = new ByteArrayOutputStream();
        for (int i = 0; i < text.length(); ) {
            int cp = text.codePointAt(i);
            int idx = zwIndex(cp);
            if (idx >= 0) digits.write(idx);
            i += Character.charCount(cp);
        }
        byte[] d = digits.toByteArray();
        if (d.length == 0) return null;
        if (d.length % 4 != 0) {
            throw new IllegalArgumentException("检测到隐写字符，但数量不完整（可能被截断或被平台过滤）");
        }
        byte[] out = new byte[d.length / 4];
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) ((d[i * 4] << 6) | (d[i * 4 + 1] << 4) | (d[i * 4 + 2] << 2) | d[i * 4 + 3]);
        }
        return out;
    }

    private static List<String> uniqueVisibleSymbols(String carrier) {
        Set<String> set = new LinkedHashSet<>();
        for (int i = 0; i < carrier.length(); ) {
            int cp = carrier.codePointAt(i);
            if (!Character.isWhitespace(cp) && zwIndex(cp) < 0) {
                set.add(new String(Character.toChars(cp)));
            }
            i += Character.charCount(cp);
        }
        return new ArrayList<>(set);
    }

    private static String encodeVisible(byte[] packet, String carrier) {
        List<String> symbols = uniqueVisibleSymbols(carrier);
        if (symbols.isEmpty()) {
            throw new IllegalArgumentException("载体文本至少需要包含 1 个非空白可见字符");
        }

        if (symbols.size() == 1) {
            String ch = symbols.get(0);
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < packet.length; i++) {
                int b = packet[i] & 0xFF;
                int[] quads = {(b >>> 6) & 3, (b >>> 4) & 3, (b >>> 2) & 3, b & 3};
                for (int q : quads) {
                    if (sb.length() > 0) sb.append(' ');
                    for (int k = 0; k < q + 1; k++) sb.append(ch);
                }
            }
            return sb.toString();
        }

        // 前置 0x01 哨兵字节保留所有前导零
        byte[] prefixed = new byte[packet.length + 1];
        prefixed[0] = 0x01;
        System.arraycopy(packet, 0, prefixed, 1, packet.length);

        BigInteger num = new BigInteger(1, prefixed);
        BigInteger base = BigInteger.valueOf(symbols.size());
        List<String> chars = new ArrayList<>();
        while (num.signum() > 0) {
            BigInteger[] qr = num.divideAndRemainder(base);
            chars.add(symbols.get(qr[1].intValue()));
            num = qr[0];
        }
        StringBuilder sb = new StringBuilder();
        for (int i = chars.size() - 1; i >= 0; i--) {
            sb.append(chars.get(i));
        }
        return sb.toString();
    }

    private static byte[] decodeVisible(String text, String carrier) {
        List<String> symbols = uniqueVisibleSymbols(carrier);
        if (symbols.isEmpty()) {
            throw new IllegalArgumentException("载体文本不能为空");
        }
        String trimmed = text.trim();
        if (trimmed.isEmpty()) {
            throw new IllegalArgumentException("待解密文本不能为空");
        }

        if (symbols.size() == 1) {
            String ch = symbols.get(0);
            String[] groups = trimmed.split("\\s+");
            if (groups.length % 4 != 0) {
                throw new IllegalArgumentException("纯可见单字密文格式不正确");
            }
            byte[] out = new byte[groups.length / 4];
            for (int i = 0; i < out.length; i++) {
                int val = 0;
                for (int j = 0; j < 4; j++) {
                    List<String> units = toCodePointStrings(groups[i * 4 + j]);
                    if (units.size() < 1 || units.size() > 4) {
                        throw new IllegalArgumentException("单字密文分段长度异常");
                    }
                    for (String u : units) {
                        if (!ch.equals(u)) {
                            throw new IllegalArgumentException("密文包含与载体不符的字符");
                        }
                    }
                    val = (val << 2) | (units.size() - 1);
                }
                out[i] = (byte) val;
            }
            return out;
        }

        Map<String, Integer> symMap = new HashMap<>();
        for (int i = 0; i < symbols.size(); i++) symMap.put(symbols.get(i), i);
        BigInteger base = BigInteger.valueOf(symbols.size());
        BigInteger num = BigInteger.ZERO;

        for (int i = 0; i < trimmed.length(); ) {
            int cp = trimmed.codePointAt(i);
            i += Character.charCount(cp);
            if (Character.isWhitespace(cp)) continue;
            String s = new String(Character.toChars(cp));
            Integer d = symMap.get(s);
            if (d == null) {
                throw new IllegalArgumentException("密文包含载体文本以外的字符，请确认载体一致");
            }
            num = num.multiply(base).add(BigInteger.valueOf(d));
        }

        byte[] raw = num.toByteArray();
        int start = 0;
        while (start < raw.length && raw[start] == 0) start++;
        if (raw.length - start < 2 || raw[start] != 0x01) {
            throw new IllegalArgumentException("密文结构无效或载体文本不匹配");
        }
        byte[] out = new byte[raw.length - start - 1];
        System.arraycopy(raw, start + 1, out, 0, out.length);
        return out;
    }

    private static String toHex(byte[] bytes) {
        char[] hex = "0123456789abcdef".toCharArray();
        char[] out = new char[bytes.length * 2];
        for (int i = 0; i < bytes.length; i++) {
            int v = bytes[i] & 0xFF;
            out[i * 2] = hex[v >>> 4];
            out[i * 2 + 1] = hex[v & 0x0F];
        }
        return new String(out);
    }
}
