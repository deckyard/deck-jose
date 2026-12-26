# SPDX-License-Identifier: LGPL-3.0-only
# SPDX-FileCopyrightText: Copyright (C) 2026 mplx <mplx@jennifer-lang.dev>
# pragma-jennifer-version: >=0.31.0

# jose - white-box tests for the content topic. Spliced into jose_test.j via include.

# rfc7518B holds RFC 7518 Appendix B's vectors: enc, K, P, IV, A, E, T.
func rfc7518B() as list of list of string {
    return [
        [
            "A128CBC-HS256",
            RFC7518_B1_K,
            RFC7518_B1_P,
            RFC7518_B1_IV,
            RFC7518_B1_A,
            RFC7518_B1_E,
            RFC7518_B1_T
        ],
        [
            "A192CBC-HS384",
            RFC7518_B2_K,
            RFC7518_B2_P,
            RFC7518_B2_IV,
            RFC7518_B2_A,
            RFC7518_B2_E,
            RFC7518_B2_T
        ],
        [
            "A256CBC-HS512",
            RFC7518_B3_K,
            RFC7518_B3_P,
            RFC7518_B3_IV,
            RFC7518_B3_A,
            RFC7518_B3_E,
            RFC7518_B3_T
        ]
    ];
}

func testRfc7518AppendixBVectors() {
    for (def v in rfc7518B()) {
        def s as Sealed init sealContent($v[0], hexb($v[1]), hexb($v[3]), hexb($v[4]), hexb($v[2]));
        testing.assertEqual($s.ciphertext, hexb($v[5]));
        testing.assertEqual($s.tag, hexb($v[6]));
        testing.assertEqual(
            openContent($v[0], hexb($v[1]), hexb($v[3]), hexb($v[4]), hexb($v[5]), hexb($v[6])),
            hexb($v[2]));
    }
}

func testCbcHmacRefusesEveryChangedByte() {
    def v as list of string init rfc7518B()[0];
    def k as bytes init hexb($v[1]);
    def iv as bytes init hexb($v[3]);
    def a as bytes init hexb($v[4]);
    def e as bytes init hexb($v[5]);
    def t as bytes init hexb($v[6]);
    for (def i in 0..len($t)) {
        try {
            openContent($v[0], $k, $iv, $a, $e, flipped($t, $i));
            missed("tag byte {$i}");
        } catch (err) {
            wantDecryptFailed($err);
        }
    }
    for (def i in 0..len($iv)) {
        try {
            openContent($v[0], $k, flipped($iv, $i), $a, $e, $t);
            missed("iv byte {$i}");
        } catch (err) {
            wantDecryptFailed($err);
        }
    }
    for (def i in 0..len($e)) {
        try {
            openContent($v[0], $k, $iv, $a, flipped($e, $i), $t);
            missed("ciphertext byte {$i}");
        } catch (err) {
            wantDecryptFailed($err);
        }
    }
    for (def i in 0..len($a)) {
        try {
            openContent($v[0], $k, $iv, flipped($a, $i), $e, $t);
            missed("aad byte {$i}");
        } catch (err) {
            wantDecryptFailed($err);
        }
    }
    for (def i in 0..len($k)) {
        try {
            openContent($v[0], flipped($k, $i), $iv, $a, $e, $t);
            missed("key byte {$i}");
        } catch (err) {
            wantDecryptFailed($err);
        }
    }
}

# A ciphertext that authenticates but whose padding is wrong fails with the
# same error as a changed tag: the padding check never shows.
func testBadPaddingUnderAValidTagIsTheSameFailure() {
    def k as bytes init crypto.randBytes(32);
    def iv as bytes init crypto.randBytes(16);
    def ct as bytes init crypto.blockEncrypt("aes-cbc-nopad", binary.make(16, 17), $k[16..], $iv);
    def tag as bytes init cbcTag("A128CBC-HS256", $k[0..16], $iv, noBytes(), $ct);
    try {
        openContent("A128CBC-HS256", $k, $iv, noBytes(), $ct, $tag);
        missed("bad padding");
    } catch (e) {
        wantDecryptFailed($e);
    }
}

func testGcmRoundTripAndTamper() {
    for (def enc in ["A128GCM", "A192GCM", "A256GCM"]) {
        def k as bytes init crypto.randBytes(encKeyLen($enc));
        def iv as bytes init crypto.randBytes(12);
        def s as Sealed init sealContent($enc, $k, $iv, txt("aad"), txt("plain"));
        testing.assertEqual(len($s.tag), 16);
        testing.assertEqual(
            openContent($enc, $k, $iv, txt("aad"), $s.ciphertext, $s.tag),
            txt("plain"));
        for (def i in 0..16) {
            try {
                openContent($enc, $k, $iv, txt("aad"), $s.ciphertext, flipped($s.tag, $i));
                missed("tag byte {$i}");
            } catch (e) {
                wantDecryptFailed($e);
            }
        }
        try {
            openContent($enc, $k, $iv, txt("aae"), $s.ciphertext, $s.tag);
            missed("other aad");
        } catch (e) {
            wantDecryptFailed($e);
        }
    }
}

func testWrongLengthsAreTheDecryptionFailure() {
    def k as bytes init crypto.randBytes(32);
    def iv as bytes init crypto.randBytes(12);
    def s as Sealed init sealContent("A256GCM", $k, $iv, noBytes(), txt("x"));
    try {
        openContent("A256GCM", $k, $iv, noBytes(), $s.ciphertext, $s.tag[0..12]);
        missed("a short tag");
    } catch (e) {
        wantDecryptFailed($e);
    }
    try {
        openContent("A256GCM", $k, $iv[0..8], noBytes(), $s.ciphertext, $s.tag);
        missed("a short iv");
    } catch (e) {
        wantDecryptFailed($e);
    }
    try {
        openContent("A256GCM", $k[0..16], $iv, noBytes(), $s.ciphertext, $s.tag);
        missed("a short key");
    } catch (e) {
        wantDecryptFailed($e);
    }
}

func testContentAlgorithmTables() {
    for (def enc in CONTENT_ALGS) {
        requireEnc($enc);
    }
    testing.assertEqual(encKeyLen("A192CBC-HS384"), 48);
    testing.assertEqual(encTagLen("A256CBC-HS512"), 32);
    testing.assertEqual(encIvLen("A128CBC-HS256"), 16);
    try {
        requireEnc("A128CBC");
        missed("A128CBC");
    } catch (e) {
        wantJose($e, "unsupported");
    }
}
