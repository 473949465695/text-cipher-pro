package com.antigravity.textcipher;

import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.RandomAccessFile;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.concurrent.atomic.AtomicBoolean;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.json.JSONObject;

/**
 * 原生流式分块文件加密 / 解密引擎（支持 64KB 分块不爆内存、任意大小文件、
 * 四种认证对称加密算法自动识别、原始文件名加密隐藏，以及合法 JPEG 图片伪装/图种）。
 *
 * 格式 TCF1:
 *   [4B "TCF1"][1B algoId][12B salt][12B baseIv][4B chunkSize]
 *   [4B encMetaLen][encMetaBytes]
 *   循环分块 (chunkIndex = 1, 2, ...):
 *     [1B flags (0=继续, 1=最终块)][4B chunkCipherLen][chunkCipherAndTag]
 *
 * 图种封装格式:
 *   [合法 JPEG 封面字节 (FF D8 ... FF D9)] + [TCF1 数据流] + [8B tcfOffset][8B "TCF1TAIL"]
 */
public final class FileCryptoEngine {
    public static final byte[] MAGIC = new byte[]{'T', 'C', 'F', '1'};
    public static final byte[] TAIL_MAGIC = new byte[]{'T', 'C', 'F', '1', 'T', 'A', 'I', 'L'};
    public static final int DEFAULT_CHUNK_SIZE = 64 * 1024; // 64KB
    public static final int SALT_LEN = 12;
    public static final int IV_LEN = 12;
    public static final int TAG_LEN = 16;

    private static final SecureRandom RANDOM = new SecureRandom();

    public interface ProgressListener {
        void onProgress(int percent);
    }

    public static final class FileResult {
        public final File outputFile;
        public final String displayName;
        public final String originalName;
        public final String algo;
        public final boolean disguised;
        public final long outputSize;

        public FileResult(File outputFile, String displayName, String originalName, String algo, boolean disguised, long outputSize) {
            this.outputFile = outputFile;
            this.displayName = displayName;
            this.originalName = originalName;
            this.algo = algo;
            this.disguised = disguised;
            this.outputSize = outputSize;
        }
    }

    private FileCryptoEngine() {}

    private static byte algoNameToId(String algo) {
        String a = algo == null ? "aes" : algo.toLowerCase();
        if ("chacha20".equals(a)) return AesCryptoEngine.ALGO_CHACHA20;
        if ("twofish".equals(a)) return AesCryptoEngine.ALGO_TWOFISH;
        if ("sm4".equals(a)) return AesCryptoEngine.ALGO_SM4;
        return AesCryptoEngine.ALGO_AES_GCM;
    }

    private static String algoIdToName(byte id) {
        if (id == AesCryptoEngine.ALGO_AES_GCM) return "aes";
        if (id == AesCryptoEngine.ALGO_CHACHA20) return "chacha20";
        if (id == AesCryptoEngine.ALGO_TWOFISH) return "twofish";
        if (id == AesCryptoEngine.ALGO_SM4) return "sm4";
        throw new IllegalArgumentException("不支持的文件加密算法标识");
    }

    private static byte[] deriveChunkIv(byte[] baseIv, long chunkIndex) {
        byte[] iv = baseIv.clone();
        for (int i = 0; i < 8; i++) {
            iv[4 + i] ^= (byte) (chunkIndex >>> (56 - i * 8));
        }
        return iv;
    }

    private static byte[] buildChunkAad(byte algoId, byte flags, long chunkIndex) {
        byte[] aad = new byte[10];
        aad[0] = algoId;
        aad[1] = flags;
        for (int i = 0; i < 8; i++) {
            aad[2 + i] = (byte) (chunkIndex >>> (56 - i * 8));
        }
        return aad;
    }

    private static byte[] deriveKeyMaterial(byte algoId, String password, byte[] salt) throws Exception {
        String domain;
        int len;
        if (algoId == AesCryptoEngine.ALGO_AES_GCM) { domain = "TCF1-AES256GCM"; len = 32; }
        else if (algoId == AesCryptoEngine.ALGO_CHACHA20) { domain = "TCF1-CHACHA20"; len = 32; }
        else if (algoId == AesCryptoEngine.ALGO_TWOFISH) { domain = "TCF1-TWOFISH256"; len = 64; }
        else if (algoId == AesCryptoEngine.ALGO_SM4) { domain = "TCF1-SM4128"; len = 48; }
        else throw new IllegalArgumentException("不支持的文件加密算法");
        byte[] pwdBytes = (domain + "\0" + password).getBytes(StandardCharsets.UTF_8);
        return AesCryptoEngine.pbkdf2HmacSha256(pwdBytes, salt, AesCryptoEngine.PBKDF2_ITERATIONS, len);
    }

    private static byte[] hmacTag16(byte[] macKey, byte[] aad, byte[] iv, byte[] ct) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(macKey, "HmacSHA256"));
        mac.update(aad);
        mac.update(iv);
        mac.update(ct);
        return Arrays.copyOf(mac.doFinal(), TAG_LEN);
    }

    private static boolean ctEquals(byte[] a, byte[] b) {
        if (a.length != b.length) return false;
        int d = 0;
        for (int i = 0; i < a.length; i++) d |= (a[i] ^ b[i]);
        return d == 0;
    }

    private static byte[] sealChunk(byte algoId, byte[] keyMat, byte[] baseIv, long chunkIndex, byte flags, byte[] plain, int plainLen) throws Exception {
        byte[] data = (plainLen == plain.length) ? plain : Arrays.copyOf(plain, plainLen);
        byte[] iv = deriveChunkIv(baseIv, chunkIndex);
        byte[] aad = buildChunkAad(algoId, flags, chunkIndex);

        if (algoId == AesCryptoEngine.ALGO_AES_GCM) {
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(keyMat, "AES"), new GCMParameterSpec(128, iv));
            c.updateAAD(aad);
            return c.doFinal(data);
        } else if (algoId == AesCryptoEngine.ALGO_CHACHA20) {
            return ChaCha20Poly1305.seal(keyMat, iv, data, aad);
        } else if (algoId == AesCryptoEngine.ALGO_TWOFISH) {
            byte[] encKey = Arrays.copyOfRange(keyMat, 0, 32);
            byte[] macKey = Arrays.copyOfRange(keyMat, 32, 64);
            byte[] ct = new TwofishEngine(encKey).ctrProcess(iv, data);
            byte[] tag = hmacTag16(macKey, aad, iv, ct);
            byte[] out = new byte[ct.length + TAG_LEN];
            System.arraycopy(ct, 0, out, 0, ct.length);
            System.arraycopy(tag, 0, out, ct.length, TAG_LEN);
            return out;
        } else {
            byte[] encKey = Arrays.copyOfRange(keyMat, 0, 16);
            byte[] macKey = Arrays.copyOfRange(keyMat, 16, 48);
            byte[] ct = new Sm4Engine(encKey).ctrProcess(iv, data);
            byte[] tag = hmacTag16(macKey, aad, iv, ct);
            byte[] out = new byte[ct.length + TAG_LEN];
            System.arraycopy(ct, 0, out, 0, ct.length);
            System.arraycopy(tag, 0, out, ct.length, TAG_LEN);
            return out;
        }
    }

    private static byte[] openChunk(byte algoId, byte[] keyMat, byte[] baseIv, long chunkIndex, byte flags, byte[] cipherAndTag) throws Exception {
        byte[] iv = deriveChunkIv(baseIv, chunkIndex);
        byte[] aad = buildChunkAad(algoId, flags, chunkIndex);

        if (algoId == AesCryptoEngine.ALGO_AES_GCM) {
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(keyMat, "AES"), new GCMParameterSpec(128, iv));
            c.updateAAD(aad);
            try {
                return c.doFinal(cipherAndTag);
            } catch (Exception e) {
                throw new IllegalArgumentException("文件解密认证失败：密码错误或文件已被破坏");
            }
        } else if (algoId == AesCryptoEngine.ALGO_CHACHA20) {
            try {
                return ChaCha20Poly1305.open(keyMat, iv, cipherAndTag, aad);
            } catch (Exception e) {
                throw new IllegalArgumentException("文件解密认证失败：密码错误或文件已被破坏");
            }
        } else if (algoId == AesCryptoEngine.ALGO_TWOFISH) {
            if (cipherAndTag.length < TAG_LEN) throw new IllegalArgumentException("加密分块不完整");
            int ctLen = cipherAndTag.length - TAG_LEN;
            byte[] ct = Arrays.copyOfRange(cipherAndTag, 0, ctLen);
            byte[] tag = Arrays.copyOfRange(cipherAndTag, ctLen, cipherAndTag.length);
            byte[] encKey = Arrays.copyOfRange(keyMat, 0, 32);
            byte[] macKey = Arrays.copyOfRange(keyMat, 32, 64);
            if (!ctEquals(tag, hmacTag16(macKey, aad, iv, ct))) {
                throw new IllegalArgumentException("文件解密认证失败：密码错误或文件已被破坏");
            }
            return new TwofishEngine(encKey).ctrProcess(iv, ct);
        } else {
            if (cipherAndTag.length < TAG_LEN) throw new IllegalArgumentException("加密分块不完整");
            int ctLen = cipherAndTag.length - TAG_LEN;
            byte[] ct = Arrays.copyOfRange(cipherAndTag, 0, ctLen);
            byte[] tag = Arrays.copyOfRange(cipherAndTag, ctLen, cipherAndTag.length);
            byte[] encKey = Arrays.copyOfRange(keyMat, 0, 16);
            byte[] macKey = Arrays.copyOfRange(keyMat, 16, 48);
            if (!ctEquals(tag, hmacTag16(macKey, aad, iv, ct))) {
                throw new IllegalArgumentException("文件解密认证失败：密码错误或文件已被破坏");
            }
            return new Sm4Engine(encKey).ctrProcess(iv, ct);
        }
    }

    /**
     * 流式加密文件（可选把密文封装在 coverJpegBytes 后成为合法图片伪装/图种）。
     */
    public static FileResult encryptStream(
            InputStream srcIn,
            long srcTotalBytes,
            String originalFileName,
            String algo,
            String password,
            byte[] coverJpegBytes,
            File outputFile,
            String customDisplayName,
            AtomicBoolean cancelled,
            ProgressListener listener
    ) throws Exception {
        if (password == null || password.isEmpty()) {
            throw new IllegalArgumentException("请设置文件加密密码");
        }
        byte algoId = algoNameToId(algo);
        String normAlgo = algoIdToName(algoId);
        boolean disguised = (coverJpegBytes != null && coverJpegBytes.length > 4);

        byte[] salt = new byte[SALT_LEN];
        byte[] baseIv = new byte[IV_LEN];
        RANDOM.nextBytes(salt);
        RANDOM.nextBytes(baseIv);

        if (listener != null) listener.onProgress(2);
        byte[] keyMat = deriveKeyMaterial(algoId, password, salt);
        if (cancelled != null && cancelled.get()) throw new InterruptedException("CANCELLED");

        String origName = (originalFileName == null || originalFileName.trim().isEmpty()) ? "file.bin" : originalFileName.trim();
        JSONObject meta = new JSONObject();
        meta.put("name", origName);
        meta.put("size", srcTotalBytes);
        byte[] metaPlain = meta.toString().getBytes(StandardCharsets.UTF_8);
        byte[] metaEnc = sealChunk(algoId, keyMat, baseIv, 0L, (byte) 0x02, metaPlain, metaPlain.length);

        long tcfOffset = 0L;
        try (OutputStream rawOut = new FileOutputStream(outputFile);
             DataOutputStream dos = new DataOutputStream(rawOut)) {

            if (disguised) {
                dos.write(coverJpegBytes);
                tcfOffset = coverJpegBytes.length;
            }

            // 写 TCF1 文件头
            dos.write(MAGIC);
            dos.writeByte(algoId);
            dos.write(salt);
            dos.write(baseIv);
            dos.writeInt(DEFAULT_CHUNK_SIZE);
            dos.writeInt(metaEnc.length);
            dos.write(metaEnc);

            byte[] buf = new byte[DEFAULT_CHUNK_SIZE];
            byte[] nextBuf = new byte[DEFAULT_CHUNK_SIZE];
            int curRead = readFullChunk(srcIn, buf);
            long processed = 0;
            long chunkIdx = 1;
            int lastPct = 2;

            if (curRead <= 0) {
                // 空文件：写一个空的最终分块
                byte[] emptyEnc = sealChunk(algoId, keyMat, baseIv, 1L, (byte) 0x01, new byte[0], 0);
                dos.writeByte(0x01);
                dos.writeInt(emptyEnc.length);
                dos.write(emptyEnc);
            } else {
                while (curRead > 0) {
                    if (cancelled != null && cancelled.get()) throw new InterruptedException("CANCELLED");
                    int peekRead = readFullChunk(srcIn, nextBuf);
                    byte flags = (peekRead <= 0) ? (byte) 0x01 : (byte) 0x00;

                    byte[] encChunk = sealChunk(algoId, keyMat, baseIv, chunkIdx++, flags, buf, curRead);
                    dos.writeByte(flags);
                    dos.writeInt(encChunk.length);
                    dos.write(encChunk);

                    processed += curRead;
                    if (listener != null && srcTotalBytes > 0) {
                        int pct = Math.min(98, 5 + (int) ((processed * 93L) / srcTotalBytes));
                        if (pct != lastPct) {
                            lastPct = pct;
                            listener.onProgress(pct);
                        }
                    }

                    // 交换缓冲
                    byte[] tmp = buf;
                    buf = nextBuf;
                    nextBuf = tmp;
                    curRead = peekRead;
                }
            }

            if (disguised) {
                dos.writeLong(tcfOffset);
                dos.write(TAIL_MAGIC);
            }
            dos.flush();
        } catch (Exception e) {
            if (outputFile.exists()) outputFile.delete();
            throw e;
        }

        if (listener != null) listener.onProgress(100);

        String displayName;
        if (customDisplayName != null && !customDisplayName.trim().isEmpty()) {
            displayName = customDisplayName.trim();
            if (disguised && !displayName.toLowerCase().endsWith(".jpg") && !displayName.toLowerCase().endsWith(".jpeg")) {
                displayName += ".jpg";
            } else if (!disguised && !displayName.toLowerCase().endsWith(".tcenc")) {
                displayName += ".tcenc";
            }
        } else {
            if (disguised) {
                String base = origName.replaceAll("\\.[^.]+$", "");
                displayName = base + "_photo.jpg";
            } else {
                displayName = origName + ".tcenc";
            }
        }

        return new FileResult(outputFile, displayName, origName, normAlgo, disguised, outputFile.length());
    }

    /**
     * 从本地文件解密（自动识别普通 .tcenc 文件和图片伪装图种，自动识别四种加密算法并恢复原文件名）。
     */
    public static FileResult decryptFile(
            File srcFile,
            String password,
            File outputFile,
            AtomicBoolean cancelled,
            ProgressListener listener
    ) throws Exception {
        if (password == null || password.isEmpty()) {
            throw new IllegalArgumentException("请输入文件解密密码");
        }
        long fileLen = srcFile.length();
        if (fileLen < 40) {
            throw new IllegalArgumentException("不是有效的加密文件或文件已损坏");
        }

        long tcfOffset = -1L;
        boolean disguised = false;

        try (RandomAccessFile raf = new RandomAccessFile(srcFile, "r")) {
            byte[] head4 = new byte[4];
            raf.readFully(head4);
            if (Arrays.equals(head4, MAGIC)) {
                tcfOffset = 0L;
            } else if (fileLen >= 56) {
                raf.seek(fileLen - 16);
                long candidateOffset = raf.readLong();
                byte[] tail8 = new byte[8];
                raf.readFully(tail8);
                if (Arrays.equals(tail8, TAIL_MAGIC) && candidateOffset > 0 && candidateOffset < fileLen - 40) {
                    raf.seek(candidateOffset);
                    raf.readFully(head4);
                    if (Arrays.equals(head4, MAGIC)) {
                        tcfOffset = candidateOffset;
                        disguised = true;
                    }
                }
            }
        }

        if (tcfOffset < 0) {
            throw new IllegalArgumentException("未检测到加密文件标记（若为图片伪装文件，请确认发送时勾选了原图）");
        }

        long payloadTotal = (disguised ? (fileLen - 16) : fileLen) - tcfOffset;
        if (listener != null) listener.onProgress(2);

        try (FileInputStream fis = new FileInputStream(srcFile)) {
            if (tcfOffset > 0) {
                long skipped = 0;
                while (skipped < tcfOffset) {
                    long s = fis.skip(tcfOffset - skipped);
                    if (s <= 0) throw new IOException("Skip failed");
                    skipped += s;
                }
            }
            DataInputStream dis = new DataInputStream(fis);
            byte[] m4 = new byte[4];
            dis.readFully(m4);
            if (!Arrays.equals(m4, MAGIC)) throw new IllegalArgumentException("文件头校验失败");

            byte algoId = dis.readByte();
            String algoName = algoIdToName(algoId);
            byte[] salt = new byte[SALT_LEN];
            byte[] baseIv = new byte[IV_LEN];
            dis.readFully(salt);
            dis.readFully(baseIv);
            int chunkSize = dis.readInt();
            if (chunkSize <= 0 || chunkSize > 4 * 1024 * 1024) {
                throw new IllegalArgumentException("文件分块参数异常");
            }
            int metaLen = dis.readInt();
            if (metaLen < TAG_LEN || metaLen > 65536) {
                throw new IllegalArgumentException("文件元数据损坏");
            }
            byte[] encMeta = new byte[metaLen];
            dis.readFully(encMeta);

            byte[] keyMat = deriveKeyMaterial(algoId, password, salt);
            if (cancelled != null && cancelled.get()) throw new InterruptedException("CANCELLED");

            byte[] metaPlain = openChunk(algoId, keyMat, baseIv, 0L, (byte) 0x02, encMeta);
            JSONObject meta = new JSONObject(new String(metaPlain, StandardCharsets.UTF_8));
            String origName = meta.optString("name", "decrypted.bin");

            long consumed = 4 + 1 + SALT_LEN + IV_LEN + 4 + 4 + metaLen;
            long chunkIdx = 1;
            int lastPct = 5;
            boolean sawFinal = false;

            try (OutputStream out = new FileOutputStream(outputFile)) {
                while (!sawFinal) {
                    if (cancelled != null && cancelled.get()) throw new InterruptedException("CANCELLED");
                    int flagByte = dis.read();
                    if (flagByte < 0) {
                        throw new IllegalArgumentException("加密文件不完整（可能传输被截断）");
                    }
                    byte flags = (byte) flagByte;
                    int cLen = dis.readInt();
                    if (cLen < TAG_LEN || cLen > chunkSize + TAG_LEN + 64) {
                        throw new IllegalArgumentException("加密分块长度异常，文件可能已损坏");
                    }
                    byte[] cBuf = new byte[cLen];
                    dis.readFully(cBuf);
                    byte[] plain = openChunk(algoId, keyMat, baseIv, chunkIdx++, flags, cBuf);
                    if (plain.length > 0) out.write(plain);

                    consumed += 1 + 4 + cLen;
                    if (listener != null && payloadTotal > 0) {
                        int pct = Math.min(98, 5 + (int) ((consumed * 93L) / payloadTotal));
                        if (pct != lastPct) {
                            lastPct = pct;
                            listener.onProgress(pct);
                        }
                    }
                    if (flags == 0x01) sawFinal = true;
                }
                out.flush();
            }

            if (listener != null) listener.onProgress(100);
            return new FileResult(outputFile, origName, origName, algoName, disguised, outputFile.length());
        } catch (EOFException eof) {
            if (outputFile.exists()) outputFile.delete();
            throw new IllegalArgumentException("加密文件不完整或已被截断");
        } catch (Exception e) {
            if (outputFile.exists()) outputFile.delete();
            throw e;
        }
    }

    private static int readFullChunk(InputStream in, byte[] buf) throws IOException {
        int total = 0;
        while (total < buf.length) {
            int n = in.read(buf, total, buf.length - total);
            if (n < 0) break;
            total += n;
        }
        return total;
    }
}
