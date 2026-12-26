# SPDX-License-Identifier: LGPL-3.0-only
# SPDX-FileCopyrightText: Copyright (C) 2026 mplx <mplx@jennifer-lang.dev>
# pragma-jennifer-version: >=0.31.0

# jose - JWE content encryption (RFC 7518 5): AES-GCM through core
# crypto.encrypt, AES-CBC with HMAC-SHA2 (RFC 7518 5.2) as encrypt-then-MAC
# over core's "aes-cbc-pkcs7" and hash.hmac, the tag compared with hash.equal.
# Spliced into jose.j via include - not a standalone module.

/** The JWE content encryption algorithms (`enc`) the deck supports. */
export def const CONTENT_ALGS as list of string init [
    "A128GCM",
    "A192GCM",
    "A256GCM",
    "A128CBC-HS256",
    "A192CBC-HS384",
    "A256CBC-HS512"
];

# The ciphertext and tag of one content encryption.
def struct Sealed {
    ciphertext as bytes,
    tag as bytes
};

func requireEnc(enc as string) {
    if (not lists.contains(CONTENT_ALGS, $enc)) {
        failUnsupported("content encryption " + shown($enc) + " is not supported (" +
            strings.join(CONTENT_ALGS, ", ") + ")");
    }
}

func isGcm(enc as string) as bool {
    return strings.endsWith($enc, "GCM");
}

# encKeyLen is the CEK length of an enc: the AES key for GCM, MAC key and AES
# key together for CBC-HS.
func encKeyLen(enc as string) as int {
    match ($enc) {
        when "A128GCM" { return 16; }
        when "A192GCM" { return 24; }
        when "A256GCM", "A128CBC-HS256" { return 32; }
        when "A192CBC-HS384" { return 48; }
        else { return 64; }
    }
}

func encIvLen(enc as string) as int {
    if (isGcm($enc)) {
        return 12;
    }
    return 16;
}

func encTagLen(enc as string) as int {
    if (isGcm($enc)) {
        return 16;
    }
    return encKeyLen($enc) // 2;
}

func cbcHash(enc as string) as string {
    match ($enc) {
        when "A128CBC-HS256" { return "sha256"; }
        when "A192CBC-HS384" { return "sha384"; }
        else { return "sha512"; }
    }
}

# cbcTag is RFC 7518 5.2.2.1's T: the first half of HMAC(MAC_KEY, A || IV ||
# E || AL), AL the bit length of A as a 64-bit big-endian number.
func cbcTag(enc as string, macKey as bytes, iv as bytes, aad as bytes, ct as bytes) as bytes {
    def al as bytes init binary.fromUint("be", len($aad) * 8, 8);
    def m as bytes init hash.hmac(cbcHash($enc), binary.join([$aad, $iv, $ct, $al]), $macKey);
    return $m[0..len($macKey)];
}

# sealContent encrypts with a CEK and IV of the enc's lengths (the callers
# make them).
func sealContent(
    enc as string,
    cek as bytes,
    iv as bytes,
    aad as bytes,
    plaintext as bytes) as Sealed {
    if (isGcm($enc)) {
        def box as bytes init crypto.encrypt("aes-gcm", $plaintext, $cek, $iv, $aad);
        def cut as int init len($box) - 16;
        return Sealed{ciphertext: $box[0..$cut], tag: $box[$cut..]};
    }
    def half as int init len($cek) // 2;
    def ct as bytes init crypto.blockEncrypt("aes-cbc-pkcs7", $plaintext, $cek[$half..], $iv);
    return Sealed{ciphertext: $ct, tag: cbcTag($enc, $cek[0..$half], $iv, $aad, $ct)};
}

# openContent decrypts and authenticates. Every failure, a wrong IV or tag
# length included, is the one decryption failure. For CBC-HS the tag is
# checked in constant time before anything is decrypted, so a padding error
# can never be told from a changed byte (no padding oracle).
func openContent(
    enc as string,
    cek as bytes,
    iv as bytes,
    aad as bytes,
    ct as bytes,
    tag as bytes) as bytes {
    if (len($cek) != encKeyLen($enc) or len($iv) != encIvLen($enc) or len($tag) !=
        encTagLen($enc)) {
        failDecrypt();
    }
    def plain as bytes;
    if (isGcm($enc)) {
        try {
            $plain = crypto.decrypt("aes-gcm", binary.concat($ct, $tag), $cek, $iv, $aad);
        } catch (e) {
            rethrowLimit($e);
            failDecrypt();
        }
        return $plain;
    }
    def half as int init len($cek) // 2;
    if (not hash.equal(cbcTag($enc, $cek[0..$half], $iv, $aad, $ct), $tag)) {
        failDecrypt();
    }
    try {
        $plain = crypto.blockDecrypt("aes-cbc-pkcs7", $ct, $cek[$half..], $iv);
    } catch (e) {
        rethrowLimit($e);
        failDecrypt();
    }
    return $plain;
}
