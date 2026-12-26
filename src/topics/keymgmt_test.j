# SPDX-License-Identifier: LGPL-3.0-only
# SPDX-FileCopyrightText: Copyright (C) 2026 mplx <mplx@jennifer-lang.dev>
# pragma-jennifer-version: >=0.31.0

# jose - white-box tests for the keymgmt topic. Spliced into jose_test.j via include.

func testRfc7518AppendixCConcatKdf() {
    def key as bytes init concatKdf(hexb(RFC7518_C_Z), "A128GCM", 128, txt("Alice"), txt("Bob"));
    testing.assertEqual(b64($key), RFC7518_C_KEY);
}

func testConcatKdfRunsSeveralRounds() {
    def z as bytes init hexb(RFC7518_C_Z);
    def long as bytes init concatKdf($z, "A256CBC-HS512", 512, noBytes(), noBytes());
    testing.assertEqual(len($long), 64);
    def first as bytes init hash.compute(
        "sha256",
        binary.join([
            binary.fromUint("be", 1, 4),
            $z,
            lengthPrefixed(txt("A256CBC-HS512")),
            lengthPrefixed(noBytes()),
            lengthPrefixed(noBytes()),
            binary.fromUint("be", 512, 4)
        ]));
    testing.assertEqual($long[0..32], $first);
}

func testRfc8037A6X25519Agreement() {
    def z as bytes init crypto.agree(
        "x25519",
        hexb(RFC8037_A6_EPH_PRIVATE),
        hexb(RFC8037_A6_BOB_PUBLIC));
    testing.assertEqual($z, hexb(RFC8037_A6_Z));
    def bob as string init jwkOkp("X25519", hexb(RFC8037_A6_BOB_PRIVATE));
    testing.assertEqual(
        b64(okpPublic(json.decode($bob), "X25519", "t")),
        b64(hexb(RFC8037_A6_BOB_PUBLIC)));
    # Encrypting with the RFC's ephemeral key gives its epk, and Bob decrypts.
    def p as JweParts init sealOne(
        "ECDH-ES+A128KW",
        "A128GCM",
        txt("x"),
        jwkPublicOf($bob),
        EncryptOptions{},
        hexb(RFC8037_A6_EPH_PRIVATE));
    def h as json.Value init json.decode(strOf(unb64($p.protected, "p")));
    testing.assertEqual(at($h, "/epk/x"), RFC8037_A6_EPH_X);
    testing.assertEqual(at($h, "/epk/crv"), "X25519");
    testing.assertEqual(
        strOf(decrypt("ECDH-ES+A128KW", "A128GCM", compactOf($p), $bob).plaintext),
        "x");
}

func testRfc7517AppendixCPbes2() {
    def salt as bytes init unb64(
        member(json.decode(peekHeader(RFC7517_C_TOKEN)), "p2s", "h"),
        "p2s");
    def kek as bytes init pbes2Key("PBES2-HS256+A128KW", txt(RFC7517_C_PASSWORD), $salt, 4096);
    testing.assertEqual($kek, hexb("6eaba95c815c6d75e9f274e9aa0e184b"));
    def d as Decrypted init decrypt(
        "PBES2-HS256+A128KW",
        "A128CBC-HS256",
        RFC7517_C_TOKEN,
        jwkOct(txt(RFC7517_C_PASSWORD)));
    testing.assertEqual(json.encode(json.decode(strOf($d.plaintext))), RFC7517_C_PLAINTEXT_JWK);
    testing.assertEqual(at(json.decode($d.header), "/cty"), "jwk+json");
}

# withHeader re-encodes a compact token's protected header with one member
# changed; the token then no longer authenticates, but the checks before the
# cryptography still see the member.
func withHeader(token as string, name as string, value as json.Value) as string {
    def parts as list of string init strings.split($token, ".");
    def h as json.Value init json.set(headerOf($parts[0], "h"), ptr($name), $value);
    $parts[0] = b64(txt(json.encode($h)));
    return strings.join($parts, ".");
}

func testP2cAboveTheCapIsALimitAndBelowTheFloorRefused() {
    def pw as string init jwkOct(txt("pw"));
    def token as string init encrypt("PBES2-HS256+A128KW", "A128GCM", txt("x"), $pw, fastOptions());
    try {
        decrypt(
            "PBES2-HS256+A128KW",
            "A128GCM",
            withHeader($token, "p2c", json.scalar(MAX_P2C + 1)),
            $pw);
        missed("p2c above the cap");
    } catch (e) {
        testing.assertEqual($e.kind, "limit");
    }
    try {
        decrypt(
            "PBES2-HS256+A128KW",
            "A128GCM",
            withHeader($token, "p2c", json.scalar(MIN_P2C - 1)),
            $pw);
        missed("p2c below the floor");
    } catch (e) {
        wantJose($e, "input");
    }
    try {
        decrypt(
            "PBES2-HS256+A128KW",
            "A128GCM",
            withHeader($token, "p2c", json.scalar("1000")),
            $pw);
        missed("p2c a string");
    } catch (e) {
        wantJose($e, "input");
    }
    try {
        decrypt(
            "PBES2-HS256+A128KW",
            "A128GCM",
            withHeader($token, "p2s", json.scalar("AAAA")),
            $pw);
        missed("a short p2s");
    } catch (e) {
        wantJose($e, "input");
    }
    # The caller lowers the cap below the token's count.
    def big as string init encrypt(
        "PBES2-HS256+A128KW",
        "A128GCM",
        txt("x"),
        $pw,
        p2cOptions(2000));
    def d as DecryptOptions init noDecrypt();
    $d.maxP2c = 1500;
    try {
        decrypt("PBES2-HS256+A128KW", "A128GCM", $big, $pw, $d);
        missed("p2c above a lowered cap");
    } catch (e) {
        testing.assertEqual($e.kind, "limit");
    }
    $d.maxP2c = 2000;
    testing.assertEqual(
        strOf(decrypt("PBES2-HS256+A128KW", "A128GCM", $big, $pw, $d).plaintext),
        "x");
    for (def bad in [-1, 999, 100000001]) {
        $d.maxP2c = $bad;
        try {
            decrypt("PBES2-HS256+A128KW", "A128GCM", $big, $pw, $d);
            missed("maxP2c {$bad}");
        } catch (e) {
            wantJose($e, "input");
        }
    }
}

func p2cOptions(p2c as int) as EncryptOptions {
    def o as EncryptOptions init EncryptOptions{};
    $o.p2c = $p2c;
    return $o;
}

func testEncryptRefusesAP2cOutsideTheRange() {
    for (def p2c in [1, 999, 100000001]) {
        try {
            encrypt("PBES2-HS256+A128KW", "A128GCM", txt("x"), jwkOct(txt("pw")), p2cOptions($p2c));
            missed("p2c {$p2c}");
        } catch (e) {
            wantJose($e, "input");
        }
    }
    def token as string init encrypt(
        "PBES2-HS512+A256KW",
        "A128GCM",
        txt("x"),
        jwkOct(txt("pw")),
        p2cOptions(MIN_P2C));
    testing.assertEqual(json.asInt(json.decode(peekHeader($token)), "/p2c"), MIN_P2C);
    testing.assertEqual(len(unb64(member(json.decode(peekHeader($token)), "p2s", "h"), "p2s")), 16);
}

func testDefaultP2c() {
    def token as string init encrypt("PBES2-HS256+A128KW", "A128GCM", txt("x"), jwkOct(txt("pw")));
    testing.assertEqual(json.asInt(json.decode(peekHeader($token)), "/p2c"), DEFAULT_P2C);
}

func testKeyLengthsAreChecked() {
    try {
        encrypt("A256KW", "A128GCM", txt("x"), jwkOct(binary.make(16)));
        missed("a 16-byte A256KW key");
    } catch (e) {
        wantJose($e, "input");
    }
    try {
        encrypt("dir", "A128CBC-HS256", txt("x"), jwkOct(binary.make(16)));
        missed("a 16-byte dir key for A128CBC-HS256");
    } catch (e) {
        wantJose($e, "input");
    }
    try {
        decrypt(
            "dir",
            "A128GCM",
            encrypt("dir", "A128GCM", txt("x"), jwkOct(binary.make(16))),
            jwkOct(binary.make(32)));
        missed("a 32-byte dir key for A128GCM");
    } catch (e) {
        wantJose($e, "input");
    }
    try {
        encrypt("RSA-OAEP", "A128GCM", txt("x"), jwkOct(binary.make(16)));
        missed("an oct key for RSA-OAEP");
    } catch (e) {
        wantJose($e, "input");
    }
    try {
        decrypt("RSA-OAEP", "A128GCM", RFC7516_A1_TOKEN, jwkPublicOf(RFC7516_A1_JWK));
        missed("a public key to decrypt");
    } catch (e) {
        wantJose($e, "input");
    }
}

func testDirectModesHaveNoEncryptedKey() {
    def k as string init jwkGenerate("A128GCM");
    def parts as list of string init strings.split(encrypt("dir", "A128GCM", txt("x"), $k), ".");
    testing.assertEqual($parts[1], "");
    $parts[1] = "AAAA";
    try {
        decrypt("dir", "A128GCM", strings.join($parts, "."), $k);
        missed("dir with an encrypted key");
    } catch (e) {
        wantJose($e, "input");
    }
}

func testEcdhEsRefusesNistCurvesX448AndBadEpks() {
    def ec as string init jwkGenerate("ES256");
    try {
        encrypt("ECDH-ES", "A128GCM", txt("x"), $ec);
        missed("a P-256 recipient");
    } catch (e) {
        wantHas($e, "unsupported", "M33.11");
    }
    try {
        encrypt("ECDH-ES+A256KW", "A128GCM", txt("x"), RFC8037_A7_X448_JWK);
        missed("an X448 recipient");
    } catch (e) {
        wantJose($e, "unsupported");
    }
    def x as list of string init keysFor("ECDH-ES", "A128GCM");
    def token as string init encrypt("ECDH-ES", "A128GCM", txt("x"), $x[1]);
    def p256 as json.Value init json.decode(jwkPublicOf($ec));
    try {
        decrypt("ECDH-ES", "A128GCM", withHeader($token, "epk", $p256), $x[0]);
        missed("a P-256 epk");
    } catch (e) {
        wantHas($e, "unsupported", "M33.11");
    }
    def x448 as json.Value init json.decode('{"kty":"OKP","crv":"X448","x":"AA"}');
    try {
        decrypt("ECDH-ES", "A128GCM", withHeader($token, "epk", $x448), $x[0]);
        missed("an X448 epk");
    } catch (e) {
        wantJose($e, "unsupported");
    }
    def short as json.Value init json.decode('{"kty":"OKP","crv":"X25519","x":"AAAA"}');
    try {
        decrypt("ECDH-ES", "A128GCM", withHeader($token, "epk", $short), $x[0]);
        missed("a short epk");
    } catch (e) {
        wantJose($e, "input");
    }
    try {
        decrypt("ECDH-ES", "A128GCM", withHeader($token, "epk", json.scalar("x")), $x[0]);
        missed("an epk that is no object");
    } catch (e) {
        wantJose($e, "input");
    }
    try {
        decrypt("ECDH-ES", "A128GCM", withHeader($token, "epk", json.map()), $x[0]);
        missed("an empty epk");
    } catch (e) {
        wantJose($e, "input");
    }
    try {
        decrypt("ECDH-ES", "A128GCM", $token, $ec);
        missed("decrypting with a P-256 key");
    } catch (e) {
        wantHas($e, "unsupported", "M33.11");
    }
}

func testLowOrderPointsAreRefusedOrFail() {
    def zero as string init jwkOkpPublic("X25519", binary.make(32));
    try {
        encrypt("ECDH-ES", "A128GCM", txt("x"), $zero);
        missed("a low-order recipient");
    } catch (e) {
        wantJose($e, "input");
    }
    def x as list of string init keysFor("ECDH-ES", "A128GCM");
    def token as string init encrypt("ECDH-ES", "A128GCM", txt("x"), $x[1]);
    def epk as json.Value init json.decode($zero);
    try {
        decrypt("ECDH-ES", "A128GCM", withHeader($token, "epk", $epk), $x[0]);
        missed("a low-order epk");
    } catch (e) {
        wantDecryptFailed($e);
    }
}

func testGcmKwHeaderMembers() {
    def k as string init jwkGenerate("A192GCMKW");
    def token as string init encrypt("A192GCMKW", "A128GCM", txt("x"), $k);
    def h as json.Value init json.decode(peekHeader($token));
    testing.assertEqual(len(unb64(at($h, "/iv"), "iv")), 12);
    testing.assertEqual(len(unb64(at($h, "/tag"), "tag")), 16);
    for (def name in ["iv", "tag"]) {
        def changed as bytes init flipped(unb64(at($h, "/" + $name), "m"), 0);
        try {
            decrypt(
                "A192GCMKW",
                "A128GCM",
                withHeader($token, $name, json.scalar(b64($changed))),
                $k);
            missed("changed " + $name);
        } catch (e) {
            wantDecryptFailed($e);
        }
        try {
            decrypt("A192GCMKW", "A128GCM", withHeader($token, $name, json.scalar("AAAA")), $k);
            missed("short " + $name);
        } catch (e) {
            wantDecryptFailed($e);
        }
    }
}

func testFitCekReplacesAWrongLengthKey() {
    testing.assertEqual(len(fitCek(noBytes(), "A256CBC-HS512")), 64);
    def k as bytes init crypto.randBytes(16);
    testing.assertEqual(fitCek($k, "A128GCM"), $k);
    testing.assertNotEqual(fitCek($k, "A256GCM"), $k);
}

func testKeyAlgorithmTables() {
    testing.assertEqual(kwLen("PBES2-HS384+A192KW"), 24);
    testing.assertEqual(kwLen("ECDH-ES+A256KW"), 32);
    testing.assertEqual(kwLen("A128GCMKW"), 16);
    testing.assertEqual(pbes2Hash("PBES2-HS512+A256KW"), "sha512");
    testing.assertTrue(isDirect("ECDH-ES"));
    testing.assertFalse(isDirect("ECDH-ES+A128KW"));
}

# elapsedMs is the time since t0, in milliseconds.
func elapsedMs(t0 as int) as int {
    return time.unixMilliseconds(time.now()) - $t0;
}

func testAnOversizedEncryptedKeyFailsFast() {
    # AES-KW unwrap is 6n block operations: an encrypted key is checked to be
    # the CEK's length + 8 before any of them, so 2 MiB costs no more than 24
    # bytes (before the check: several seconds).
    def huge as string init b64(crypto.randBytes(2097152));
    def pw as string init jwkOct(txt("pw"));
    def x as string init jwkGenerate("ECDH-ES+A128KW");
    def kw as string init jwkGenerate("A128KW");
    def cases as list of list of string init [
        ["A128KW", encrypt("A128KW", "A128GCM", txt("x"), $kw), $kw],
        [
            "PBES2-HS256+A128KW",
            encrypt("PBES2-HS256+A128KW", "A128GCM", txt("x"), $pw, fastOptions()),
            $pw
        ],
        ["ECDH-ES+A128KW", encrypt("ECDH-ES+A128KW", "A128GCM", txt("x"), jwkPublicOf($x)), $x]
    ];
    for (def c in $cases) {
        def parts as list of string init strings.split($c[1], ".");
        $parts[1] = $huge;
        def t0 as int init time.unixMilliseconds(time.now());
        try {
            decrypt($c[0], "A128GCM", strings.join($parts, "."), $c[2]);
            missed("an oversized encrypted key");
        } catch (e) {
            wantDecryptFailed($e);
        }
        testing.assertTrue(elapsedMs($t0) < 1000);
    }
    # The same holds for one wrapped key length off by a block.
    testing.assertEqual(len(unwrapOrEmpty(crypto.randBytes(16), crypto.randBytes(32), 16)), 0);
}

# pbes2General is a general JWE whose recipients all use PBES2 at p2c 1000
# with keys other than pw, then one with pw.
func pbes2General(others as int, pw as string) as string {
    def rs as list of Recipient init [];
    for (def i in 0..$others) {
        $rs[] = Recipient{alg: "PBES2-HS256+A128KW", jwk: jwkOct(txt("other{$i}")), kid: ""};
    }
    $rs[] = Recipient{alg: "PBES2-HS256+A128KW", jwk: $pw, kid: ""};
    return encryptJson("A128GCM", txt("x"), $rs, fastOptions());
}

func testPbes2WorkIsCappedPerToken() {
    # The p2c of every recipient tried counts against one cap: 64 recipients
    # at the per-recipient cap no longer cost 64 derivations.
    def pw as string init jwkOct(txt("pw"));
    def jwe as string init pbes2General(3, $pw);
    try {
        decryptJson("PBES2-HS256+A128KW", "A128GCM", $jwe, $pw, DecryptOptions{maxP2c: 2500});
        missed("the summed p2c above the cap");
    } catch (e) {
        testing.assertEqual($e.kind, "limit");
    }
    # Within the budget, the fourth recipient opens.
    testing.assertEqual(
        strOf(decryptJson(
            "PBES2-HS256+A128KW",
            "A128GCM",
            $jwe,
            $pw,
            DecryptOptions{maxP2c: 4000}).plaintext),
        "x");
    # A kid selecting one recipient spends only its count.
    def rs as list of Recipient init [
        Recipient{alg: "PBES2-HS256+A128KW", jwk: jwkOct(txt("a")), kid: "a"},
        Recipient{alg: "PBES2-HS256+A128KW", jwk: jwkOct(txt("b")), kid: "b"},
        Recipient{alg: "PBES2-HS256+A128KW", jwk: $pw, kid: "c"}
    ];
    def byKid as string init encryptJson("A128GCM", txt("y"), $rs, fastOptions());
    testing.assertEqual(
        strOf(decryptJson(
            "PBES2-HS256+A128KW",
            "A128GCM",
            $byKid,
            $pw,
            DecryptOptions{kid: "c", maxP2c: 1000}).plaintext),
        "y");
}

func testP2cPastInt64IsALimitOrBelowTheFloor() {
    def pw as string init jwkOct(txt("pw"));
    def token as string init encrypt("PBES2-HS256+A128KW", "A128GCM", txt("x"), $pw, fastOptions());
    try {
        decrypt(
            "PBES2-HS256+A128KW",
            "A128GCM",
            withHeader($token, "p2c", json.decode("99999999999999999999999999")),
            $pw);
        missed("p2c past int64");
    } catch (e) {
        testing.assertEqual($e.kind, "limit");
    }
    try {
        decrypt(
            "PBES2-HS256+A128KW",
            "A128GCM",
            withHeader($token, "p2c", json.decode("-99999999999999999999999999")),
            $pw);
        missed("p2c past int64, negative");
    } catch (e) {
        wantJose($e, "input");
    }
}

func testMaxP2cMaxIntIsTheHardMaximum() {
    testing.assertEqual(maxP2cOf(math.MAX_INT), PBKDF2_CEILING);
    testing.assertEqual(maxP2cOf(0), MAX_P2C);
    def pw as string init jwkOct(txt("pw"));
    def token as string init encrypt(
        "PBES2-HS256+A128KW",
        "A128GCM",
        txt("x"),
        $pw,
        p2cOptions(2000));
    testing.assertEqual(
        strOf(decrypt(
            "PBES2-HS256+A128KW",
            "A128GCM",
            $token,
            $pw,
            DecryptOptions{maxP2c: math.MAX_INT}).plaintext),
        "x");
    try {
        decrypt(
            "PBES2-HS256+A128KW",
            "A128GCM",
            withHeader($token, "p2c", json.scalar(PBKDF2_CEILING + 1)),
            $pw,
            DecryptOptions{maxP2c: math.MAX_INT});
        missed("p2c past the hard maximum");
    } catch (e) {
        testing.assertEqual($e.kind, "limit");
    }
}

func testDirectModesSayTheEncryptedKeyMustBeEmpty() {
    def k as string init jwkGenerate("A128GCM");
    def parts as list of string init strings.split(encrypt("dir", "A128GCM", txt("x"), $k), ".");
    $parts[1] = "AAAA";
    try {
        decrypt("dir", "A128GCM", strings.join($parts, "."), $k);
        missed("dir with an encrypted key");
    } catch (e) {
        wantHas($e, "input", "must have an empty encrypted key");
    }
}
