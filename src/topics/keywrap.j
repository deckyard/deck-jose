# SPDX-License-Identifier: LGPL-3.0-only
# SPDX-FileCopyrightText: Copyright (C) 2026 mplx <mplx@jennifer-lang.dev>
# pragma-jennifer-version: >=0.31.0

# jose - the AES Key Wrap algorithm (RFC 3394), over core crypto's raw AES
# block ("aes-ecb-nopad", one 16-byte block per call). Core has no key wrap.
# Spliced into jose.j via include - not a standalone module.

# RFC 3394 2.2.3.1: the default initial value.
def const KW_IV_HEX as string init "a6a6a6a6a6a6a6a6";

func requireKek(kek as bytes) {
    def n as int init len($kek);
    if (not ($n == 16 or $n == 24 or $n == 32)) {
        failInput("an AES key-wrap key is 16, 24 or 32 bytes, got " + convert.toString($n));
    }
}

/**
 * Wrap a key with AES Key Wrap (RFC 3394), the `A128KW` / `A192KW` /
 * `A256KW` construction.
 *
 * @param kek {bytes} the key-encryption key, 16, 24 or 32 bytes
 * @param key {bytes} the key to wrap: at least 16 bytes, a multiple of 8
 * @return {bytes} the wrapped key, 8 bytes longer
 * @throws {JoseError} reason `"input"` for a key or KEK of the wrong length
 * @example
 *   def wrapped as bytes init jose.aesKeyWrap($kek, $cek);
 */
export func aesKeyWrap(kek as bytes, key as bytes) as bytes {
    requireKek($kek);
    if (len($key) < 16 or len($key) % 8 != 0) {
        failInput("AES key wrap takes a key of 16 or more bytes in steps of 8");
    }
    def n as int init len($key) // 8;
    def a as bytes init encoding.fromText("hex", KW_IV_HEX);
    def r as list of bytes init [];
    for (def i in 0..$n) {
        $r[] = $key[$i * 8..$i * 8 + 8];
    }
    for (def j in 0..6) {
        for (def i in 0..$n) {
            def b as bytes init crypto.blockEncrypt(
                "aes-ecb-nopad",
                binary.concat($a, $r[$i]),
                $kek,
                null);
            def t as int init $n * $j + $i + 1;
            $a = binary.bitXor($b[0..8], binary.fromUint("be", $t, 8));
            $r[$i] = $b[8..16];
        }
    }
    return binary.concat($a, binary.join($r));
}

/**
 * Unwrap a key wrapped with AES Key Wrap (RFC 3394), checking its integrity
 * value in constant time.
 *
 * @param kek {bytes} the key-encryption key, 16, 24 or 32 bytes
 * @param wrapped {bytes} the wrapped key
 * @return {bytes} the key
 * @throws {JoseError} reason `"invalid"` when the integrity check fails or
 *   the length is not a wrapped key's; `"input"` for a KEK of the wrong length
 */
export func aesKeyUnwrap(kek as bytes, wrapped as bytes) as bytes {
    requireKek($kek);
    def key as bytes init unwrapOrEmpty($kek, $wrapped, len($wrapped) - 8);
    if (len($key) == 0) {
        failDecrypt();
    }
    return $key;
}

# unwrapOrEmpty is RFC 3394 2.2.2: empty bytes for any failure, so a JWE
# decryption can go on with a random key instead of failing early. The
# wrapped key must be keyLen + 8 bytes, checked before any AES work: the
# unwrap is 6n block operations, so a token's oversized encrypted key would
# otherwise cost time in proportion to its size.
func unwrapOrEmpty(kek as bytes, wrapped as bytes, keyLen as int) as bytes {
    if (len($wrapped) != $keyLen + 8 or len($wrapped) < 24 or len($wrapped) % 8 != 0) {
        return noBytes();
    }
    def n as int init len($wrapped) // 8 - 1;
    def a as bytes init $wrapped[0..8];
    def r as list of bytes init [];
    for (def i in 0..$n) {
        $r[] = $wrapped[$i * 8 + 8..$i * 8 + 16];
    }
    for (def jj in 0..6) {
        def j as int init 5 - $jj;
        for (def ii in 0..$n) {
            def i as int init $n - 1 - $ii;
            def t as int init $n * $j + $i + 1;
            def x as bytes init binary.bitXor($a, binary.fromUint("be", $t, 8));
            def b as bytes init crypto.blockDecrypt(
                "aes-ecb-nopad",
                binary.concat($x, $r[$i]),
                $kek,
                null);
            $a = $b[0..8];
            $r[$i] = $b[8..16];
        }
    }
    if (not hash.equal($a, encoding.fromText("hex", KW_IV_HEX))) {
        return noBytes();
    }
    return binary.join($r);
}
