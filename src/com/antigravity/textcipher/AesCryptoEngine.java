package com.antigravity.textcipher;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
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
 * 多算法原生密码学与编码调度引擎：
 * - 对称加密（认证加密 AEAD / Encrypt-then-MAC）：
 *   0x01: AES-256-GCM (完全兼容 v1.0 / v1.1 密文)
 *   0x02: ChaCha20-Poly1305 (RFC 8439)
 *   0x03: Twofish-256-CTR + HMAC-SHA256
 *   0x04: 国密 SM4-128-CTR + HMAC-SHA256 (GB/T 32907-2016)
 * - 文本编码（支持标准输出与可选任意文本伪装叠加）：
 *   0x11: Base64
 *   0x12: URL 编码 (RFC 3986)
 *   0x13: Hex (十六进制)
 */
public final class AesCryptoEngine {
    public static final byte ALGO_AES_GCM = 0x01;
    public static final byte ALGO_CHACHA20 = 0x02;
    public static final byte ALGO_TWOFISH = 0x03;
    public static final byte ALGO_SM4 = 0x04;

    public static final byte ALGO_BASE64_WRAPPED = 0x11;
    public static final byte ALGO_URL_WRAPPED = 0x12;
    public static final byte ALGO_HEX_WRAPPED = 0x13;
    public static final byte ALGO_BIN_WRAPPED = 0x14;
    public static final byte ALGO_OCT_WRAPPED = 0x15;
    public static final byte ALGO_DEC_WRAPPED = 0x16;

    public static final int SALT_LEN = 12;
    public static final int IV_LEN = 12;
    public static final int TAG_LEN = 16;
    public static final int PBKDF2_ITERATIONS = 60000;

    private static final char[] ZW = {'\u200B', '\u200C', '\u200D', '\u2060'};
    private static final SecureRandom RANDOM = new SecureRandom();

    public static final class CryptoResult {
        public final String text;
        public final String algo;
        public final String mode;
        public final int visibleCount;
        public final int totalCodePoints;
        public final int byteLength;
        public final String ivHex;

        public CryptoResult(String text, String algo, String mode, int visibleCount, int totalCodePoints, int byteLength, String ivHex) {
            this.text = text;
            this.algo = algo;
            this.mode = mode;
            this.visibleCount = visibleCount;
            this.totalCodePoints = totalCodePoints;
            this.byteLength = byteLength;
            this.ivHex = ivHex;
        }
    }

    private AesCryptoEngine() {}

    public static boolean isEncodingAlgo(String algo) {
        return "base64".equals(algo) || "url".equals(algo) || "hex".equals(algo)
                || "bin".equals(algo) || "oct".equals(algo) || "dec".equals(algo);
    }

    /**
     * 标准 PBKDF2-HMAC-SHA256（兼容 Android API 24+）。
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
                for (int j = 0; j < hLen; j++) t[j] ^= u[j];
            }
            System.arraycopy(t, 0, dk, (i - 1) * hLen, hLen);
        }
        return Arrays.copyOf(dk, keyLen);
    }

    private static byte[] deriveKey(String algoDomain, String carrier, String password, byte[] salt, int keyLen) throws Exception {
        String material = algoDomain + "\0" + carrier + "\0" + (password == null ? "" : password);
        return pbkdf2HmacSha256(material.getBytes(StandardCharsets.UTF_8), salt, PBKDF2_ITERATIONS, keyLen);
    }

    private static byte[] hmacSha256Tag16(byte[] macKey, byte algoByte, byte[] salt, byte[] iv, byte[] ciphertext) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(macKey, "HmacSHA256"));
        mac.update(algoByte);
        mac.update(salt);
        mac.update(iv);
        mac.update(ciphertext);
        return Arrays.copyOf(mac.doFinal(), TAG_LEN);
    }

    private static boolean constantTimeEquals(byte[] a, byte[] b) {
        if (a.length != b.length) return false;
        int diff = 0;
        for (int i = 0; i < a.length; i++) diff |= (a[i] ^ b[i]);
        return diff == 0;
    }

    /* ==================== 统一入口：加密 / 编码 ==================== */
    public static CryptoResult encrypt(String plainText, String carrier, String password, String mode) throws Exception {
        return encryptWithAlgo("aes", plainText, carrier, password, mode, true);
    }

    public static CryptoResult encryptWithAlgo(
            String algo, String plainText, String carrier, String password, String encodeMode, boolean wrapCarrier
    ) throws Exception {
        if (plainText == null || plainText.isEmpty()) {
            throw new IllegalArgumentException("请输入需要加密的内容");
        }
        String normAlgo = (algo == null || algo.isEmpty()) ? "aes" : algo.toLowerCase();

        // 1. 文本编码族（Base64 / URL / 二进制 / 八进制 / 十进制 / 十六进制）
        if (isEncodingAlgo(normAlgo)) {
            String encodedStr;
            byte headerByte;
            byte[] utf8Plain = plainText.getBytes(StandardCharsets.UTF_8);
            if ("base64".equals(normAlgo)) {
                encodedStr = encodeBase64(utf8Plain);
                headerByte = ALGO_BASE64_WRAPPED;
            } else if ("url".equals(normAlgo)) {
                encodedStr = encodeUrl(plainText);
                headerByte = ALGO_URL_WRAPPED;
            } else if ("bin".equals(normAlgo)) {
                encodedStr = encodeBinary(utf8Plain);
                headerByte = ALGO_BIN_WRAPPED;
            } else if ("oct".equals(normAlgo)) {
                encodedStr = encodeOctal(utf8Plain);
                headerByte = ALGO_OCT_WRAPPED;
            } else if ("dec".equals(normAlgo)) {
                encodedStr = encodeDecimal(utf8Plain);
                headerByte = ALGO_DEC_WRAPPED;
            } else {
                encodedStr = toHex(utf8Plain);
                headerByte = ALGO_HEX_WRAPPED;
            }

            if (!wrapCarrier) {
                byte[] utf8 = encodedStr.getBytes(StandardCharsets.UTF_8);
                return new CryptoResult(
                        encodedStr, normAlgo, "direct",
                        encodedStr.codePointCount(0, encodedStr.length()),
                        encodedStr.codePointCount(0, encodedStr.length()),
                        utf8.length, ""
                );
            }

            if (carrier == null || carrier.isEmpty()) {
                throw new IllegalArgumentException("请填写加密外观文本（载体）");
            }
            byte[] payload = encodedStr.getBytes(StandardCharsets.UTF_8);
            byte[] packet = new byte[1 + payload.length];
            packet[0] = headerByte;
            System.arraycopy(payload, 0, packet, 1, payload.length);
            String normMode = "visible".equals(encodeMode) ? "visible" : "stego";
            String disguised = "visible".equals(normMode) ? encodeVisible(packet, carrier) : encodeStego(packet, carrier);
            return new CryptoResult(
                    disguised, normAlgo, normMode,
                    countVisibleCodePoints(disguised),
                    disguised.codePointCount(0, disguised.length()),
                    packet.length, ""
            );
        }

        // 2. 对称加密族（AES-256-GCM / ChaCha20-Poly1305 / Twofish-256 / 国密 SM4）
        if (carrier == null || carrier.isEmpty()) {
            throw new IllegalArgumentException("请填写加密外观文本（载体）");
        }

        byte[] plainBytes = plainText.getBytes(StandardCharsets.UTF_8);
        byte[] salt = new byte[SALT_LEN];
        byte[] iv = new byte[IV_LEN];
        RANDOM.nextBytes(salt);
        RANDOM.nextBytes(iv);

        byte algoByte;
        byte[] cipherAndTag;

        if ("aes".equals(normAlgo)) {
            algoByte = ALGO_AES_GCM;
            byte[] keyBytes = deriveKey("AES256GCM-TEXTCIPHER-V1", carrier, password, salt, 32);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(keyBytes, "AES"), new GCMParameterSpec(128, iv));
            cipherAndTag = cipher.doFinal(plainBytes);
        } else if ("chacha20".equals(normAlgo)) {
            algoByte = ALGO_CHACHA20;
            byte[] keyBytes = deriveKey("CHACHA20POLY1305-TEXTCIPHER-V1", carrier, password, salt, 32);
            byte[] aad = new byte[1 + SALT_LEN];
            aad[0] = algoByte;
            System.arraycopy(salt, 0, aad, 1, SALT_LEN);
            cipherAndTag = ChaCha20Poly1305.seal(keyBytes, iv, plainBytes, aad);
        } else if ("twofish".equals(normAlgo)) {
            algoByte = ALGO_TWOFISH;
            byte[] keyMat = deriveKey("TWOFISH256CTR-TEXTCIPHER-V1", carrier, password, salt, 64);
            byte[] encKey = Arrays.copyOfRange(keyMat, 0, 32);
            byte[] macKey = Arrays.copyOfRange(keyMat, 32, 64);
            byte[] ct = new TwofishEngine(encKey).ctrProcess(iv, plainBytes);
            byte[] tag = hmacSha256Tag16(macKey, algoByte, salt, iv, ct);
            cipherAndTag = new byte[ct.length + TAG_LEN];
            System.arraycopy(ct, 0, cipherAndTag, 0, ct.length);
            System.arraycopy(tag, 0, cipherAndTag, ct.length, TAG_LEN);
        } else if ("sm4".equals(normAlgo)) {
            algoByte = ALGO_SM4;
            byte[] keyMat = deriveKey("SM4128CTR-TEXTCIPHER-V1", carrier, password, salt, 48);
            byte[] encKey = Arrays.copyOfRange(keyMat, 0, 16);
            byte[] macKey = Arrays.copyOfRange(keyMat, 16, 48);
            byte[] ct = new Sm4Engine(encKey).ctrProcess(iv, plainBytes);
            byte[] tag = hmacSha256Tag16(macKey, algoByte, salt, iv, ct);
            cipherAndTag = new byte[ct.length + TAG_LEN];
            System.arraycopy(ct, 0, cipherAndTag, 0, ct.length);
            System.arraycopy(tag, 0, cipherAndTag, ct.length, TAG_LEN);
        } else {
            throw new IllegalArgumentException("不支持的加密算法: " + normAlgo);
        }

        ByteArrayOutputStream packetOut = new ByteArrayOutputStream(1 + SALT_LEN + IV_LEN + cipherAndTag.length);
        packetOut.write(algoByte);
        packetOut.write(salt);
        packetOut.write(iv);
        packetOut.write(cipherAndTag);
        byte[] packet = packetOut.toByteArray();

        String normMode = "visible".equals(encodeMode) ? "visible" : "stego";
        String encoded = "visible".equals(normMode) ? encodeVisible(packet, carrier) : encodeStego(packet, carrier);

        return new CryptoResult(
                encoded,
                normAlgo,
                normMode,
                countVisibleCodePoints(encoded),
                encoded.codePointCount(0, encoded.length()),
                packet.length,
                toHex(iv)
        );
    }

    /* ==================== 统一入口：解密 / 解码 ==================== */
    public static CryptoResult decrypt(String cipherText, String carrier, String password) throws Exception {
        return decryptWithAlgo("auto", cipherText, carrier, password, false);
    }

    public static CryptoResult decryptWithAlgo(
            String algo, String cipherText, String carrier, String password, boolean wrapCarrier
    ) throws Exception {
        if (cipherText == null || cipherText.isEmpty()) {
            throw new IllegalArgumentException("请先粘贴需要解密的密文");
        }
        String normAlgo = (algo == null || algo.isEmpty()) ? "auto" : algo.toLowerCase();

        // 若用户选择了文本编码（Base64 / URL / Hex）且未强制要求解包装，先检查是否含零宽包装
        if (isEncodingAlgo(normAlgo)) {
            byte[] stegoPacket = extractStegoBytes(cipherText);
            if (stegoPacket != null || wrapCarrier) {
                if (carrier == null || carrier.isEmpty()) {
                    throw new IllegalArgumentException("请填写加密时使用的外观文本（载体）");
                }
                String usedMode = stegoPacket != null ? "stego" : "visible";
                byte[] packet = stegoPacket != null ? stegoPacket : decodeVisible(cipherText, carrier);
                return decodeWrappedEncodingPacket(packet, normAlgo, usedMode);
            }
            return decodeDirectEncoding(normAlgo, cipherText);
        }

        // 对称加密解密：必须提供载体文本
        if (carrier == null || carrier.isEmpty()) {
            throw new IllegalArgumentException("请填写加密时使用的外观文本（载体）");
        }

        byte[] stegoPacket = extractStegoBytes(cipherText);
        String usedMode = stegoPacket != null ? "stego" : "visible";
        byte[] packet = stegoPacket != null ? stegoPacket : decodeVisible(cipherText, carrier);

        if (packet.length < 2) {
            throw new IllegalArgumentException("密文数据不完整，无法解密");
        }
        byte header = packet[0];

        // 如果密文其实是包装过的编码数据（0x11 ~ 0x16），也自动兼容还原！
        if (header == ALGO_BASE64_WRAPPED || header == ALGO_URL_WRAPPED || header == ALGO_HEX_WRAPPED
                || header == ALGO_BIN_WRAPPED || header == ALGO_OCT_WRAPPED || header == ALGO_DEC_WRAPPED) {
            return decodeWrappedEncodingPacket(packet, "auto", usedMode);
        }

        int minLen = 1 + SALT_LEN + IV_LEN + TAG_LEN;
        if (packet.length < minLen) {
            throw new IllegalArgumentException("密文数据不完整，无法解密");
        }

        byte[] salt = Arrays.copyOfRange(packet, 1, 1 + SALT_LEN);
        byte[] iv = Arrays.copyOfRange(packet, 1 + SALT_LEN, 1 + SALT_LEN + IV_LEN);
        byte[] cipherAndTag = Arrays.copyOfRange(packet, 1 + SALT_LEN + IV_LEN, packet.length);

        byte[] plainBytes;
        String detectedAlgo;

        if (header == ALGO_AES_GCM) {
            detectedAlgo = "aes";
            byte[] keyBytes = deriveKey("AES256GCM-TEXTCIPHER-V1", carrier, password, salt, 32);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(keyBytes, "AES"), new GCMParameterSpec(128, iv));
            try {
                plainBytes = cipher.doFinal(cipherAndTag);
            } catch (Exception e) {
                throw new IllegalArgumentException("AES-GCM 认证失败：载体文本或附加口令不匹配，或密文已被篡改");
            }
        } else if (header == ALGO_CHACHA20) {
            detectedAlgo = "chacha20";
            byte[] keyBytes = deriveKey("CHACHA20POLY1305-TEXTCIPHER-V1", carrier, password, salt, 32);
            byte[] aad = new byte[1 + SALT_LEN];
            aad[0] = header;
            System.arraycopy(salt, 0, aad, 1, SALT_LEN);
            plainBytes = ChaCha20Poly1305.open(keyBytes, iv, cipherAndTag, aad);
        } else if (header == ALGO_TWOFISH) {
            detectedAlgo = "twofish";
            byte[] keyMat = deriveKey("TWOFISH256CTR-TEXTCIPHER-V1", carrier, password, salt, 64);
            byte[] encKey = Arrays.copyOfRange(keyMat, 0, 32);
            byte[] macKey = Arrays.copyOfRange(keyMat, 32, 64);
            int ctLen = cipherAndTag.length - TAG_LEN;
            byte[] ct = Arrays.copyOfRange(cipherAndTag, 0, ctLen);
            byte[] givenTag = Arrays.copyOfRange(cipherAndTag, ctLen, cipherAndTag.length);
            byte[] expectedTag = hmacSha256Tag16(macKey, header, salt, iv, ct);
            if (!constantTimeEquals(givenTag, expectedTag)) {
                throw new IllegalArgumentException("Twofish 认证失败：载体文本或附加口令不匹配，或密文已被篡改");
            }
            plainBytes = new TwofishEngine(encKey).ctrProcess(iv, ct);
        } else if (header == ALGO_SM4) {
            detectedAlgo = "sm4";
            byte[] keyMat = deriveKey("SM4128CTR-TEXTCIPHER-V1", carrier, password, salt, 48);
            byte[] encKey = Arrays.copyOfRange(keyMat, 0, 16);
            byte[] macKey = Arrays.copyOfRange(keyMat, 16, 48);
            int ctLen = cipherAndTag.length - TAG_LEN;
            byte[] ct = Arrays.copyOfRange(cipherAndTag, 0, ctLen);
            byte[] givenTag = Arrays.copyOfRange(cipherAndTag, ctLen, cipherAndTag.length);
            byte[] expectedTag = hmacSha256Tag16(macKey, header, salt, iv, ct);
            if (!constantTimeEquals(givenTag, expectedTag)) {
                throw new IllegalArgumentException("国密 SM4 认证失败：载体文本或附加口令不匹配，或密文已被篡改");
            }
            plainBytes = new Sm4Engine(encKey).ctrProcess(iv, ct);
        } else {
            throw new IllegalArgumentException("不支持的密文协议版本或载体文本不匹配");
        }

        String plain = new String(plainBytes, StandardCharsets.UTF_8);
        return new CryptoResult(
                plain, detectedAlgo, usedMode,
                plain.codePointCount(0, plain.length()),
                plain.codePointCount(0, plain.length()),
                packet.length, toHex(iv)
        );
    }

    private static CryptoResult decodeWrappedEncodingPacket(byte[] packet, String requestedAlgo, String usedMode) {
        if (packet.length < 2) throw new IllegalArgumentException("编码数据不完整");
        byte h = packet[0];
        String detected;
        if (h == ALGO_BASE64_WRAPPED) detected = "base64";
        else if (h == ALGO_URL_WRAPPED) detected = "url";
        else if (h == ALGO_HEX_WRAPPED) detected = "hex";
        else if (h == ALGO_BIN_WRAPPED) detected = "bin";
        else if (h == ALGO_OCT_WRAPPED) detected = "oct";
        else if (h == ALGO_DEC_WRAPPED) detected = "dec";
        else throw new IllegalArgumentException("密文结构无效或算法不匹配");

        String inner = new String(packet, 1, packet.length - 1, StandardCharsets.UTF_8);
        CryptoResult res = decodeDirectEncoding(detected, inner);
        return new CryptoResult(res.text, detected, usedMode, res.visibleCount, res.totalCodePoints, packet.length, "");
    }

    private static CryptoResult decodeDirectEncoding(String algo, String input) {
        String plain;
        int byteLen;
        if ("base64".equals(algo)) {
            byte[] decoded = decodeBase64(input);
            plain = new String(decoded, StandardCharsets.UTF_8);
            byteLen = decoded.length;
        } else if ("url".equals(algo)) {
            plain = decodeUrl(input);
            byteLen = plain.getBytes(StandardCharsets.UTF_8).length;
        } else if ("bin".equals(algo)) {
            byte[] decoded = decodeBinary(input);
            plain = new String(decoded, StandardCharsets.UTF_8);
            byteLen = decoded.length;
        } else if ("oct".equals(algo)) {
            byte[] decoded = decodeOctal(input);
            plain = new String(decoded, StandardCharsets.UTF_8);
            byteLen = decoded.length;
        } else if ("dec".equals(algo)) {
            byte[] decoded = decodeDecimal(input);
            plain = new String(decoded, StandardCharsets.UTF_8);
            byteLen = decoded.length;
        } else if ("hex".equals(algo)) {
            byte[] decoded = fromHex(input);
            plain = new String(decoded, StandardCharsets.UTF_8);
            byteLen = decoded.length;
        } else {
            throw new IllegalArgumentException("不支持的编码方式: " + algo);
        }
        return new CryptoResult(
                plain, algo, "direct",
                plain.codePointCount(0, plain.length()),
                plain.codePointCount(0, plain.length()),
                byteLen, ""
        );
    }

    /* ==================== Base64 / URL / Hex 编解码 ==================== */
    private static final char[] B64_ENC = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".toCharArray();
    private static final int[] B64_DEC = new int[128];
    static {
        Arrays.fill(B64_DEC, -1);
        for (int i = 0; i < B64_ENC.length; i++) B64_DEC[B64_ENC[i]] = i;
        B64_DEC['-'] = 62; // 兼容 Base64URL
        B64_DEC['_'] = 63;
    }

    public static String encodeBase64(byte[] data) {
        StringBuilder sb = new StringBuilder(((data.length + 2) / 3) * 4);
        int i = 0;
        while (i < data.length) {
            int b0 = data[i++] & 0xFF;
            int has1 = i < data.length ? 1 : 0;
            int b1 = has1 == 1 ? (data[i++] & 0xFF) : 0;
            int has2 = i < data.length ? 1 : 0;
            int b2 = has2 == 1 ? (data[i++] & 0xFF) : 0;
            int triple = (b0 << 16) | (b1 << 8) | b2;
            sb.append(B64_ENC[(triple >>> 18) & 0x3F]);
            sb.append(B64_ENC[(triple >>> 12) & 0x3F]);
            sb.append(has1 == 1 ? B64_ENC[(triple >>> 6) & 0x3F] : '=');
            sb.append(has2 == 1 ? B64_ENC[triple & 0x3F] : '=');
        }
        return sb.toString();
    }

    public static byte[] decodeBase64(String input) {
        String clean = input.replaceAll("\\s+", "");
        if (clean.isEmpty()) throw new IllegalArgumentException("Base64 编码内容为空");
        int pad = 0;
        while (clean.endsWith("=")) {
            pad++;
            clean = clean.substring(0, clean.length() - 1);
        }
        if (pad > 2 || (clean.length() + pad) % 4 != 0 && (clean.length() % 4 == 1)) {
            throw new IllegalArgumentException("Base64 格式无效，请检查输入");
        }
        ByteArrayOutputStream out = new ByteArrayOutputStream((clean.length() * 3) / 4);
        int buf = 0, bits = 0;
        for (int i = 0; i < clean.length(); i++) {
            char c = clean.charAt(i);
            int v = c < 128 ? B64_DEC[c] : -1;
            if (v < 0) throw new IllegalArgumentException("Base64 包含非法字符: " + c);
            buf = (buf << 6) | v;
            bits += 6;
            if (bits >= 8) {
                bits -= 8;
                out.write((buf >>> bits) & 0xFF);
            }
        }
        return out.toByteArray();
    }

    public static String encodeUrl(String input) {
        byte[] bytes = input.getBytes(StandardCharsets.UTF_8);
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        char[] hex = "0123456789ABCDEF".toCharArray();
        for (byte raw : bytes) {
            int b = raw & 0xFF;
            if ((b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9')
                    || b == '-' || b == '_' || b == '.' || b == '~') {
                sb.append((char) b);
            } else {
                sb.append('%').append(hex[b >>> 4]).append(hex[b & 0x0F]);
            }
        }
        return sb.toString();
    }

    public static String decodeUrl(String input) {
        ByteArrayOutputStream out = new ByteArrayOutputStream(input.length());
        for (int i = 0; i < input.length(); i++) {
            char c = input.charAt(i);
            if (c == '+') {
                out.write(' ');
            } else if (c == '%') {
                if (i + 2 >= input.length()) throw new IllegalArgumentException("URL 编码不完整");
                int hi = hexDigit(input.charAt(i + 1));
                int lo = hexDigit(input.charAt(i + 2));
                if (hi < 0 || lo < 0) throw new IllegalArgumentException("URL 编码格式无效");
                out.write((hi << 4) | lo);
                i += 2;
            } else {
                byte[] utf = String.valueOf(c).getBytes(StandardCharsets.UTF_8);
                out.write(utf, 0, utf.length);
            }
        }
        return new String(out.toByteArray(), StandardCharsets.UTF_8);
    }

    private static int hexDigit(char c) {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    }

    public static byte[] fromHex(String input) {
        String trimmed = input.trim();
        if (trimmed.isEmpty()) throw new IllegalArgumentException("Hex 十六进制内容为空");
        // 同时兼容空格、冒号、逗号、0x 前缀
        String clean = trimmed.replaceAll("(?i)0x", "").replaceAll("[\\s,:;-]+", "");
        if (clean.isEmpty() || clean.length() % 2 != 0) {
            throw new IllegalArgumentException("Hex 十六进制字符串长度必须为偶数");
        }
        byte[] out = new byte[clean.length() / 2];
        for (int i = 0; i < out.length; i++) {
            int hi = hexDigit(clean.charAt(i * 2));
            int lo = hexDigit(clean.charAt(i * 2 + 1));
            if (hi < 0 || lo < 0) throw new IllegalArgumentException("Hex 包含非法字符");
            out[i] = (byte) ((hi << 4) | lo);
        }
        return out;
    }

    public static String encodeBinary(byte[] data) {
        StringBuilder sb = new StringBuilder(data.length * 9);
        for (int i = 0; i < data.length; i++) {
            if (i > 0) sb.append(' ');
            int b = data[i] & 0xFF;
            for (int bit = 7; bit >= 0; bit--) {
                sb.append(((b >>> bit) & 1) == 1 ? '1' : '0');
            }
        }
        return sb.toString();
    }

    public static byte[] decodeBinary(String input) {
        String trimmed = input.trim();
        if (trimmed.isEmpty()) throw new IllegalArgumentException("二进制编码内容为空");
        String[] parts = trimmed.split("[\\s,;]+");
        if (parts.length == 1) {
            String s = parts[0].replaceFirst("^(?i)0b", "");
            if (s.length() > 8) {
                if (s.length() % 8 != 0 || !s.matches("^[01]+$")) {
                    throw new IllegalArgumentException("连续二进制字符串必须仅含 0/1 且长度为 8 的倍数");
                }
                byte[] out = new byte[s.length() / 8];
                for (int i = 0; i < out.length; i++) {
                    out[i] = (byte) Integer.parseInt(s.substring(i * 8, i * 8 + 8), 2);
                }
                return out;
            }
        }
        byte[] out = new byte[parts.length];
        for (int i = 0; i < parts.length; i++) {
            String tok = parts[i].replaceFirst("^(?i)0b", "");
            if (tok.isEmpty() || tok.length() > 8 || !tok.matches("^[01]+$")) {
                throw new IllegalArgumentException("二进制格式无效（每段需为 1-8 位 0/1）");
            }
            out[i] = (byte) Integer.parseInt(tok, 2);
        }
        return out;
    }

    public static String encodeOctal(byte[] data) {
        StringBuilder sb = new StringBuilder(data.length * 4);
        for (int i = 0; i < data.length; i++) {
            if (i > 0) sb.append(' ');
            int b = data[i] & 0xFF;
            sb.append((char) ('0' + ((b >>> 6) & 7)));
            sb.append((char) ('0' + ((b >>> 3) & 7)));
            sb.append((char) ('0' + (b & 7)));
        }
        return sb.toString();
    }

    public static byte[] decodeOctal(String input) {
        String trimmed = input.trim();
        if (trimmed.isEmpty()) throw new IllegalArgumentException("八进制编码内容为空");
        String normalized = trimmed.replace('\\', ' ');
        String[] rawParts = normalized.trim().split("[\\s,;]+");
        if (rawParts.length == 1) {
            String s = rawParts[0].replaceFirst("^(?i)0o", "");
            if (s.length() > 3) {
                if (s.length() % 3 != 0 || !s.matches("^[0-7]+$")) {
                    throw new IllegalArgumentException("连续八进制字符串必须仅含 0-7 且长度为 3 的倍数");
                }
                byte[] out = new byte[s.length() / 3];
                for (int i = 0; i < out.length; i++) {
                    int val = Integer.parseInt(s.substring(i * 3, i * 3 + 3), 8);
                    if (val > 255) throw new IllegalArgumentException("八进制字节值超出范围（需在 000-377）");
                    out[i] = (byte) val;
                }
                return out;
            }
        }
        byte[] out = new byte[rawParts.length];
        for (int i = 0; i < rawParts.length; i++) {
            String tok = rawParts[i].replaceFirst("^(?i)0o", "");
            if (tok.isEmpty() || tok.length() > 3 || !tok.matches("^[0-7]+$")) {
                throw new IllegalArgumentException("八进制格式无效（每段需为 000-377）");
            }
            int val = Integer.parseInt(tok, 8);
            if (val > 255) throw new IllegalArgumentException("八进制字节值超出范围（需在 000-377）");
            out[i] = (byte) val;
        }
        return out;
    }

    public static String encodeDecimal(byte[] data) {
        StringBuilder sb = new StringBuilder(data.length * 4);
        for (int i = 0; i < data.length; i++) {
            if (i > 0) sb.append(' ');
            sb.append(data[i] & 0xFF);
        }
        return sb.toString();
    }

    public static byte[] decodeDecimal(String input) {
        String trimmed = input.trim();
        if (trimmed.isEmpty()) throw new IllegalArgumentException("十进制编码内容为空");
        String[] parts = trimmed.split("[\\s,;]+");
        byte[] out = new byte[parts.length];
        for (int i = 0; i < parts.length; i++) {
            String tok = parts[i];
            if (tok.isEmpty() || !tok.matches("^\\d{1,3}$")) {
                throw new IllegalArgumentException("十进制格式无效（需为空格或逗号分隔的 0-255 整数）");
            }
            int val = Integer.parseInt(tok, 10);
            if (val < 0 || val > 255) {
                throw new IllegalArgumentException("十进制字节值超出范围（需在 0-255）");
            }
            out[i] = (byte) val;
        }
        return out;
    }

    /* ==================== 任意文本伪装编码（隐写 & 纯可见进制） ==================== */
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
            if (zwIndex(cp) < 0) units.add(new String(Character.toChars(cp)));
            i += Character.charCount(cp);
        }
        if (units.isEmpty()) throw new IllegalArgumentException("载体文本至少需要包含 1 个可见字符");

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
        if (symbols.isEmpty()) throw new IllegalArgumentException("载体文本至少需要包含 1 个非空白可见字符");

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
        for (int i = chars.size() - 1; i >= 0; i--) sb.append(chars.get(i));
        return sb.toString();
    }

    private static byte[] decodeVisible(String text, String carrier) {
        List<String> symbols = uniqueVisibleSymbols(carrier);
        if (symbols.isEmpty()) throw new IllegalArgumentException("载体文本不能为空");
        String trimmed = text.trim();
        if (trimmed.isEmpty()) throw new IllegalArgumentException("待解密文本不能为空");

        if (symbols.size() == 1) {
            String ch = symbols.get(0);
            String[] groups = trimmed.split("\\s+");
            if (groups.length % 4 != 0) throw new IllegalArgumentException("纯可见单字密文格式不正确");
            byte[] out = new byte[groups.length / 4];
            for (int i = 0; i < out.length; i++) {
                int val = 0;
                for (int j = 0; j < 4; j++) {
                    List<String> units = toCodePointStrings(groups[i * 4 + j]);
                    if (units.size() < 1 || units.size() > 4) throw new IllegalArgumentException("单字密文分段长度异常");
                    for (String u : units) {
                        if (!ch.equals(u)) throw new IllegalArgumentException("密文包含与载体不符的字符");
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
            if (d == null) throw new IllegalArgumentException("密文包含载体文本以外的字符，请确认载体一致");
            num = num.multiply(base).add(BigInteger.valueOf(d));
        }

        byte[] raw = num.toByteArray();
        int start = 0;
        while (start < raw.length && raw[start] == 0) start++;
        if (raw.length - start < 2 || raw[start] != 0x01) {
            throw new IllegalArgumentException("密文结构无效或载体文本不匹配");
        }
        return Arrays.copyOfRange(raw, start + 1, raw.length);
    }

    public static String toHex(byte[] bytes) {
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
