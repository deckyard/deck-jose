# SPDX-License-Identifier: LGPL-3.0-only
# SPDX-FileCopyrightText: Copyright (C) 2026 mplx <mplx@jennifer-lang.dev>
# pragma-jennifer-version: >=0.31.0

# jose - white-box tests for the keywrap topic. Spliced into jose_test.j via include.

# RFC 3394 section 4: KEK, key data, ciphertext.
def const RFC3394 as list of list of string init [
    [
        "000102030405060708090A0B0C0D0E0F",
        "00112233445566778899AABBCCDDEEFF",
        "1FA68B0A8112B447AEF34BD8FB5A7B829D3E862371D2CFE5"
    ],
    [
        "000102030405060708090A0B0C0D0E0F1011121314151617",
        "00112233445566778899AABBCCDDEEFF",
        "96778B25AE6CA435F92B5B97C050AED2468AB8A17AD84E5D"
    ],
    [
        "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F",
        "00112233445566778899AABBCCDDEEFF",
        "64E8C3F9CE0F5BA263E9777905818A2A93C8191E7D6E8AE7"
    ],
    [
        "000102030405060708090A0B0C0D0E0F1011121314151617",
        "00112233445566778899AABBCCDDEEFF0001020304050607",
        "031D33264E15D33268F24EC260743EDCE1C6C7DDEE725A936BA814915C6762D2"
    ],
    [
        "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F",
        "00112233445566778899AABBCCDDEEFF0001020304050607",
        "A8F9BC1612C68B3FF6E6F4FBE30E71E4769C8B80A32CB8958CD5D17D6B254DA1"
    ],
    [
        "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F",
        "00112233445566778899AABBCCDDEEFF000102030405060708090A0B0C0D0E0F",
        "28C9F404C4B810F4CBCCB35CFB87F8263F5786E2D80ED326CBC7F0E71A99F43BFB988B9B7A02DD21"
    ]
];

func testRfc3394Vectors() {
    for (def v in RFC3394) {
        testing.assertEqual(aesKeyWrap(hexb($v[0]), hexb($v[1])), hexb($v[2]));
        testing.assertEqual(aesKeyUnwrap(hexb($v[0]), hexb($v[2])), hexb($v[1]));
    }
}

func testKeyUnwrapRefusesEveryChangedByte() {
    def v as list of string init RFC3394[5];
    def wrapped as bytes init hexb($v[2]);
    for (def i in 0..len($wrapped)) {
        try {
            aesKeyUnwrap(hexb($v[0]), flipped($wrapped, $i));
            missed("byte {$i}");
        } catch (e) {
            wantDecryptFailed($e);
        }
    }
    try {
        aesKeyUnwrap(hexb($v[1]), $wrapped);
        missed("another KEK");
    } catch (e) {
        wantDecryptFailed($e);
    }
}

func testKeyUnwrapRefusesBadLengths() {
    def kek as bytes init hexb(RFC3394[0][0]);
    for (def n in [0, 8, 16, 25, 31]) {
        try {
            aesKeyUnwrap($kek, binary.make($n));
            missed("length {$n}");
        } catch (e) {
            wantDecryptFailed($e);
        }
    }
}

func testKeyWrapChecksItsInputs() {
    try {
        aesKeyWrap(binary.make(15), binary.make(16));
        missed("a 15-byte KEK");
    } catch (e) {
        wantJose($e, "input");
    }
    try {
        aesKeyUnwrap(binary.make(20), binary.make(24));
        missed("a 20-byte KEK");
    } catch (e) {
        wantJose($e, "input");
    }
    for (def n in [0, 8, 20]) {
        try {
            aesKeyWrap(binary.make(16), binary.make($n));
            missed("a {$n}-byte key");
        } catch (e) {
            wantJose($e, "input");
        }
    }
}
