package com.th1056.claudeenvcheck.core;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;

/**
 * Minimal pure-Java ASN.1 DER parser for Google Android Key Attestation extension
 * (OID 1.3.6.1.4.1.11129.2.1.17). Supports Keymaster v1-v4 and KeyMint v1-v4.
 */
public final class KeyAttestationParser {

    public static final String ATTESTATION_OID = "1.3.6.1.4.1.11129.2.1.17";

    private KeyAttestationParser() {}

    public static final class ParsedAttestation {
        public int attestationVersion = -1;
        public int attestationSecurityLevel = -1;
        public int keymasterVersion = -1;
        public int keymasterSecurityLevel = -1;
        public boolean hasRootOfTrust = false;
        public Boolean deviceLocked = null;
        public int verifiedBootState = -1;
        public int verifiedBootKeyLength = 0;
        public int verifiedBootHashLength = 0;
        public int osVersion = -1;
        public int osPatchLevel = -1;
        public int vendorPatchLevel = -1;
        public int bootPatchLevel = -1;
        public boolean rootOfTrustFromTee = false;

        public String securityLevelName(int level) {
            switch (level) {
                case 0: return "Software (软件级)";
                case 1: return "TEE (可信执行环境)";
                case 2: return "StrongBox (独立安全芯片)";
                default: return "未知 (" + level + ")";
            }
        }

        public String verifiedBootStateName() {
            switch (verifiedBootState) {
                case 0: return "Verified (绿色 · 官方签名校验通过)";
                case 1: return "SelfSigned (黄色 · 自签名)";
                case 2: return "Unverified (橙色 · Bootloader 已解锁/未校验)";
                case 3: return "Failed (红色 · 校验失败)";
                default: return "未知 (" + verifiedBootState + ")";
            }
        }
    }

    private static final class DerNode {
        final int tagClass; // 0=universal, 1=app, 2=context, 3=private
        final boolean constructed;
        final int tagNumber;
        final byte[] data;
        final int contentOffset;
        final int contentLength;

        DerNode(int tagClass, boolean constructed, int tagNumber, byte[] data, int contentOffset, int contentLength) {
            this.tagClass = tagClass;
            this.constructed = constructed;
            this.tagNumber = tagNumber;
            this.data = data;
            this.contentOffset = contentOffset;
            this.contentLength = contentLength;
        }

        List<DerNode> children() {
            return parseSequenceChildren(data, contentOffset, contentOffset + contentLength);
        }

        int asInt() {
            if (contentLength <= 0 || contentLength > 8) return -1;
            byte[] slice = new byte[contentLength];
            System.arraycopy(data, contentOffset, slice, 0, contentLength);
            return new BigInteger(slice).intValue();
        }

        boolean asBoolean() {
            return contentLength >= 1 && data[contentOffset] != 0;
        }
    }

    /**
     * Parses raw bytes returned by X509Certificate.getExtensionValue(ATTESTATION_OID).
     * Automatically unwraps the outer DER OCTET STRING if present.
     */
    public static ParsedAttestation parseExtensionValue(byte[] extValue) {
        if (extValue == null || extValue.length < 4) {
            throw new IllegalArgumentException("扩展数据为空或长度不足");
        }
        DerNode outer = readNode(extValue, 0, extValue.length);
        DerNode keyDesc;
        // X509Certificate.getExtensionValue wraps the extension payload in an OCTET STRING (universal tag 4)
        if (outer.tagClass == 0 && !outer.constructed && outer.tagNumber == 4) {
            keyDesc = readNode(outer.data, outer.contentOffset, outer.contentOffset + outer.contentLength);
        } else {
            keyDesc = outer;
        }

        if (keyDesc.tagClass != 0 || !keyDesc.constructed || keyDesc.tagNumber != 16) {
            throw new IllegalArgumentException("KeyDescription 根节点不是 ASN.1 SEQUENCE");
        }

        List<DerNode> fields = keyDesc.children();
        if (fields.size() < 8) {
            throw new IllegalArgumentException("KeyDescription 字段数不足: " + fields.size());
        }

        ParsedAttestation out = new ParsedAttestation();
        out.attestationVersion = fields.get(0).asInt();
        out.attestationSecurityLevel = fields.get(1).asInt();
        out.keymasterVersion = fields.get(2).asInt();
        out.keymasterSecurityLevel = fields.get(3).asInt();

        // fields[6] = softwareEnforced AuthorizationList, fields[7] = teeEnforced AuthorizationList
        parseAuthorizationList(fields.get(6), out, false);
        parseAuthorizationList(fields.get(7), out, true);
        return out;
    }

    private static void parseAuthorizationList(DerNode listNode, ParsedAttestation out, boolean isTee) {
        if (listNode.tagClass != 0 || !listNode.constructed || listNode.tagNumber != 16) {
            return;
        }
        for (DerNode entry : listNode.children()) {
            if (entry.tagClass != 2 || !entry.constructed) continue;
            List<DerNode> inner = entry.children();
            if (inner.isEmpty()) continue;
            DerNode val = inner.get(0);

            switch (entry.tagNumber) {
                case 704: // RootOfTrust SEQUENCE
                    parseRootOfTrust(val, out, isTee);
                    break;
                case 705: // osVersion INTEGER
                    if (isTee || out.osVersion < 0) out.osVersion = val.asInt();
                    break;
                case 706: // osPatchLevel INTEGER (YYYYMM)
                    if (isTee || out.osPatchLevel < 0) out.osPatchLevel = val.asInt();
                    break;
                case 718: // vendorPatchLevel INTEGER (YYYYMMDD)
                    if (isTee || out.vendorPatchLevel < 0) out.vendorPatchLevel = val.asInt();
                    break;
                case 719: // bootPatchLevel INTEGER (YYYYMMDD)
                    if (isTee || out.bootPatchLevel < 0) out.bootPatchLevel = val.asInt();
                    break;
                default:
                    break;
            }
        }
    }

    private static void parseRootOfTrust(DerNode rotNode, ParsedAttestation out, boolean isTee) {
        if (rotNode.tagClass != 0 || !rotNode.constructed || rotNode.tagNumber != 16) return;
        List<DerNode> items = rotNode.children();
        if (items.size() < 3) return;
        // Prefer TEE-enforced RootOfTrust over softwareEnforced if both appear
        if (out.hasRootOfTrust && out.rootOfTrustFromTee && !isTee) return;

        out.hasRootOfTrust = true;
        out.rootOfTrustFromTee = isTee;
        out.verifiedBootKeyLength = items.get(0).contentLength;
        out.deviceLocked = items.get(1).asBoolean();
        out.verifiedBootState = items.get(2).asInt();
        if (items.size() >= 4) {
            out.verifiedBootHashLength = items.get(3).contentLength;
        }
    }

    private static List<DerNode> parseSequenceChildren(byte[] data, int start, int end) {
        List<DerNode> list = new ArrayList<>();
        int pos = start;
        while (pos < end) {
            DerNode node = readNode(data, pos, end);
            list.add(node);
            pos = node.contentOffset + node.contentLength;
        }
        return list;
    }

    private static DerNode readNode(byte[] data, int offset, int limit) {
        if (offset >= limit) {
            throw new IllegalArgumentException("ASN.1 解析越界: offset=" + offset);
        }
        int pos = offset;
        int first = data[pos++] & 0xFF;
        int tagClass = (first >> 6) & 0x03;
        boolean constructed = (first & 0x20) != 0;
        int tagNumber = first & 0x1F;

        if (tagNumber == 0x1F) {
            // High-tag-number form (base-128 VLQ)
            tagNumber = 0;
            int guard = 0;
            while (pos < limit) {
                int b = data[pos++] & 0xFF;
                tagNumber = (tagNumber << 7) | (b & 0x7F);
                if ((b & 0x80) == 0) break;
                if (++guard > 5) throw new IllegalArgumentException("ASN.1 高位标签超长");
            }
        }

        if (pos >= limit) {
            throw new IllegalArgumentException("ASN.1 缺少长度字节");
        }
        int lenByte = data[pos++] & 0xFF;
        int length;
        if ((lenByte & 0x80) == 0) {
            length = lenByte;
        } else {
            int numBytes = lenByte & 0x7F;
            if (numBytes == 0 || numBytes > 4 || pos + numBytes > limit) {
                throw new IllegalArgumentException("ASN.1 非法长度编码: " + numBytes);
            }
            length = 0;
            for (int i = 0; i < numBytes; i++) {
                length = (length << 8) | (data[pos++] & 0xFF);
            }
        }

        if (length < 0 || pos + length > limit) {
            throw new IllegalArgumentException("ASN.1 内容越界: len=" + length);
        }
        return new DerNode(tagClass, constructed, tagNumber, data, pos, length);
    }
}
