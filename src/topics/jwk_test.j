# SPDX-License-Identifier: LGPL-3.0-only
# SPDX-FileCopyrightText: Copyright (C) 2026 mplx <mplx@jennifer-lang.dev>
# pragma-jennifer-version: >=0.31.0

# jose - white-box tests for the jwk topic. Spliced into jose_test.j via include.

# keyMembers is a JWK's key members as one JSON object, in a fixed order.
func keyMembers(jwk as string) as string {
    def j as json.Value init json.decode($jwk);
    def out as json.Value init json.map();
    for (def k in ["kty", "crv", "n", "e", "x", "y", "d", "p", "q", "dp", "dq", "qi", "k"]) {
        if (json.has($j, "/" + $k)) {
            $out = json.set($out, "/" + $k, json.get($j, "/" + $k));
        }
    }
    return json.encode($out);
}

func testCookbookRsaPrivateKeyRoundTripsThroughPem() {
    def pem as bytes init keyBytes(CB_S3X4);
    testing.assertTrue(strings.startsWith(strOf($pem), "-----BEGIN RSA PRIVATE KEY-----"));
    testing.assertEqual(keyMembers(jwkFromPem($pem)), keyMembers(CB_S3X4));
}

func testCookbookRsaPublicKeyRoundTripsThroughPem() {
    def pem as bytes init keyBytes(CB_S3X3);
    testing.assertTrue(strings.startsWith(strOf($pem), "-----BEGIN PUBLIC KEY-----"));
    testing.assertEqual(keyMembers(jwkFromPem($pem)), keyMembers(CB_S3X3));
}

func testCookbookEcKeysRoundTripThroughPem() {
    def pem as bytes init keyBytes(CB_S3X2);
    testing.assertTrue(strings.startsWith(strOf($pem), "-----BEGIN EC PRIVATE KEY-----"));
    testing.assertEqual(keyMembers(jwkFromPem($pem)), keyMembers(CB_S3X2));
    testing.assertEqual(keyMembers(jwkFromPem(keyBytes(CB_S3X1))), keyMembers(CB_S3X1));
    testing.assertEqual(keyMembers(jwkPublicOf(CB_S3X2)), keyMembers(CB_S3X1));
}

func testCookbookSymmetricKeys() {
    testing.assertEqual(b64(keyBytes(CB_S3X5)), "hJtXIZ2uSN5kbQfbtTNWbpdmhkV8FJG-Onbc6mxCcYg");
    testing.assertEqual(len(keyBytes(CB_S3X6)), 32);
}

func testJwkFromPemReadsEveryKeyForm() {
    for (def algo in ["p256", "p384", "p521", "rsa2048"]) {
        def kp as crypto.Keypair init crypto.keypair($algo);
        def priv as string init jwkFromPem($kp.private);
        def pub as string init jwkFromPem(crypto.publicKey($algo, $kp.private));
        testing.assertEqual(keyMembers($pub), keyMembers(jwkPublicOf($priv)));
        # The private JWK is the same key: its PEM signs what the original verifies.
        def msg as bytes init txt("m");
        def name as string init "ecdsa-sha256";
        if ($algo == "rsa2048") {
            $name = "rsa-pss-sha256";
        }
        def sig as bytes init crypto.sign($name, $msg, keyBytes($priv));
        testing.assertTrue(crypto.verify($name, $msg, $sig, crypto.publicKey($algo, $kp.private)));
    }
    def ed as crypto.Keypair init crypto.keypair("ed25519");
    testing.assertEqual(
        keyMembers(jwkFromPem(crypto.privateKeyPem("ed25519", $ed.private))),
        keyMembers(jwkOkp("Ed25519", $ed.private)));
    testing.assertEqual(
        keyMembers(jwkFromPem(crypto.publicKeyPem("ed25519", $ed.public))),
        keyMembers(jwkOkpPublic("Ed25519", $ed.public)));
    def x as crypto.Keypair init crypto.keypair("x25519");
    testing.assertEqual(
        keyMembers(jwkFromPem(crypto.privateKeyPem("x25519", $x.private))),
        keyMembers(jwkOkp("X25519", $x.private)));
    testing.assertEqual(
        keyMembers(jwkFromPem(crypto.publicKeyPem("x25519", $x.public))),
        keyMembers(jwkOkpPublic("X25519", $x.public)));
}

func testJwkFromPemRefusesOtherInput() {
    try {
        jwkFromPem(txt("not a key"));
        missed("not PEM");
    } catch (e) {
        wantJose($e, "input");
    }
    try {
        jwkFromPem(txt("-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----\n"));
        missed("a certificate");
    } catch (e) {
        wantJose($e, "unsupported");
    }
    try {
        jwkFromPem(txt("-----BEGIN PUBLIC KEY-----\nMAA=\n-----END PUBLIC KEY-----\n"));
        missed("an empty sequence");
    } catch (e) {
        wantJose($e, "input");
    }
    def ed448 as asn1.Value init asn1.sequence([
        asn1.integer(0),
        asn1.sequence([asn1.oid("1.3.101.113")]),
        asn1.octetString(binary.make(59))
    ]);
    try {
        jwkFromPem(pemOf("PRIVATE KEY", asn1.encode($ed448)));
        missed("Ed448");
    } catch (e) {
        wantJose($e, "unsupported");
    }
}

func testRfc8037Ed25519Keys() {
    def raw as bytes init keyBytes(RFC8037_ED25519_JWK);
    testing.assertEqual(len($raw), 64);
    testing.assertEqual(keyMembers(jwkOkp("Ed25519", $raw)), keyMembers(RFC8037_ED25519_JWK));
    def pub as string init jwkPublicOf(RFC8037_ED25519_JWK);
    testing.assertEqual(
        $pub,
        '{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}');
    testing.assertEqual(b64(keyBytes($pub)), "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo");
}

func testOkpKeysWhoseHalvesDisagreeAreRefused() {
    def wrong as string init jwkSet(RFC8037_ED25519_JWK, "kid", "k");
    def j as json.Value init json.decode($wrong);
    $j = json.set($j, "/x", json.scalar(b64(binary.make(32, 9))));
    try {
        keyBytes(json.encode($j));
        missed("Ed25519 d and x apart");
    } catch (e) {
        wantJose($e, "input");
    }
    def x as crypto.Keypair init crypto.keypair("x25519");
    def xj as json.Value init json.decode(jwkOkp("X25519", $x.private));
    $xj = json.set($xj, "/x", json.scalar(b64(crypto.keypair("x25519").public)));
    try {
        keyBytes(json.encode($xj));
        missed("X25519 d and x apart");
    } catch (e) {
        wantJose($e, "input");
    }
    try {
        jwkOkp("Ed25519", binary.concat(crypto.keypair("ed25519").private[0..32], binary.make(32)));
        missed("jwkOkp with halves apart");
    } catch (e) {
        wantJose($e, "input");
    }
}

func testOkpBuildersCheckLengthsAndCurves() {
    try {
        jwkOkp("Ed25519", binary.make(32));
        missed("short Ed25519");
    } catch (e) {
        wantJose($e, "input");
    }
    try {
        jwkOkp("X25519", binary.make(64));
        missed("long X25519");
    } catch (e) {
        wantJose($e, "input");
    }
    try {
        jwkOkp("Ed448", binary.make(57));
        missed("Ed448");
    } catch (e) {
        wantJose($e, "unsupported");
    }
    try {
        jwkOkpPublic("X448", binary.make(56));
        missed("X448");
    } catch (e) {
        wantJose($e, "unsupported");
    }
    try {
        jwkOkpPublic("X25519", binary.make(31));
        missed("short public");
    } catch (e) {
        wantJose($e, "input");
    }
    try {
        keyBytes(RFC8037_A7_X448_JWK);
        missed("X448 JWK");
    } catch (e) {
        wantJose($e, "unsupported");
    }
}

func testEcPrivateKeyMustMatchItsPoint() {
    def j as json.Value init json.decode(CB_S3X2);
    $j = json.set($j, "/d", json.scalar(b64(padLeft(txt("other"), 66))));
    try {
        keyBytes(json.encode($j));
        missed("EC d apart from x, y");
    } catch (e) {
        wantJose($e, "input");
    }
    def short as json.Value init json.set(
        json.decode(CB_S3X2),
        "/d",
        json.scalar(b64(txt("short"))));
    try {
        keyBytes(json.encode($short));
        missed("short d");
    } catch (e) {
        wantJose($e, "input");
    }
    def off as json.Value init json.decode(CB_S3X1);
    $off = json.set($off, "/y", json.scalar(member($off, "x", "t")));
    try {
        keyBytes(json.encode($off));
        missed("a point off the curve");
    } catch (e) {
        wantJose($e, "input");
    }
}

func testRsaKeysBelow2048BitsAreRefused() {
    def j as json.Value init json.decode(CB_S3X3);
    $j = json.set($j, "/n", json.scalar(b64(binary.make(128, 255))));
    try {
        keyBytes(json.encode($j));
        missed("a 1024-bit key");
    } catch (e) {
        wantHas($e, "input", "2048");
    }
    def n as bytes init binary.concat(binary.make(1, 127), binary.make(255, 255));
    $j = json.set($j, "/n", json.scalar(b64($n)));
    try {
        keyBytes(json.encode($j));
        missed("a 2047-bit key");
    } catch (e) {
        wantHas($e, "input", "got 2047");
    }
}

func testRsaPrivateKeyNeedsEveryCrtMemberAndConsistency() {
    def j as json.Value init json.remove(json.decode(CB_S3X4), "/qi");
    try {
        keyBytes(json.encode($j));
        missed("no qi");
    } catch (e) {
        wantJose($e, "input");
    }
    def bad as json.Value init json.set(
        json.decode(CB_S3X4),
        "/dp",
        json.scalar(b64(txt("wrong"))));
    try {
        keyBytes(json.encode($bad));
        missed("a wrong dp");
    } catch (e) {
        wantJose($e, "input");
    }
}

func testParseJwkRefusesUnknownKeys() {
    try {
        keyBytes('{"kty":"XYZ"}');
        missed("kty XYZ");
    } catch (e) {
        wantJose($e, "unsupported");
    }
    try {
        keyBytes('{"k":"AA"}');
        missed("no kty");
    } catch (e) {
        wantJose($e, "input");
    }
    try {
        keyBytes(jwkSet(CB_S3X4, "oth", "x"));
        missed("oth via jwkSet");
    } catch (e) {
        wantJose($e, "input");
    }
    def oth as json.Value init json.set(json.decode(CB_S3X4), "/oth", json.list([]));
    try {
        keyBytes(json.encode($oth));
        missed("multi-prime");
    } catch (e) {
        wantJose($e, "unsupported");
    }
}

func testJwkOctAndPublicOf() {
    testing.assertEqual(jwkOct(txt("ab")), '{"kty":"oct","k":"YWI"}');
    try {
        jwkOct(noBytes());
        missed("empty oct");
    } catch (e) {
        wantJose($e, "input");
    }
    try {
        jwkPublicOf(jwkOct(txt("ab")));
        missed("public of oct");
    } catch (e) {
        wantJose($e, "input");
    }
    def pub as json.Value init json.decode(jwkPublicOf(CB_S3X4));
    testing.assertFalse(json.has($pub, "/d"));
    testing.assertFalse(json.has($pub, "/qi"));
    testing.assertEqual(json.asString($pub, "/kid"), "bilbo.baggins@hobbiton.example");
}

func testJwkSetSetsOnlyMetadata() {
    def j as string init jwkSet(jwkSet(jwkOct(txt("ab")), "kid", "1"), "kid", "2");
    testing.assertEqual($j, '{"kty":"oct","k":"YWI","kid":"2"}');
    for (def name in ["kty", "k", "d", "x", ""]) {
        try {
            jwkSet($j, $name, "v");
            missed("set " + $name);
        } catch (e) {
            wantJose($e, "input");
        }
    }
}

func testRequireUseChecksUseAndAlg() {
    def j as json.Value init json.decode(CB_S3X5);
    requireUse($j, "sig", "HS256");
    try {
        requireUse($j, "enc", "HS256");
        missed("use enc");
    } catch (e) {
        wantJose($e, "input");
    }
    try {
        requireUse($j, "sig", "HS512");
        missed("alg HS512");
    } catch (e) {
        wantJose($e, "input");
    }
}

func testJwkGenerateMakesKeysForEveryAlgorithm() {
    for (def alg in [
        "HS256",
        "HS384",
        "HS512",
        "A128KW",
        "A192GCMKW",
        "A256GCM",
        "A128CBC-HS256",
        "A192CBC-HS384",
        "A256CBC-HS512"
    ]) {
        testing.assertEqual(len(keyBytes(jwkGenerate($alg))), octSize($alg));
    }
    testing.assertEqual(octSize("A192CBC-HS384"), 48);
    for (def alg in ["RSA-OAEP", "PS256", "ES256", "ES384", "ES512", "EdDSA", "ECDH-ES+A128KW"]) {
        def j as json.Value init json.decode(jwkGenerate($alg));
        testing.assertTrue(json.has($j, "/d"));
    }
    testing.assertEqual(json.asString(json.decode(jwkGenerate("ES512")), "/crv"), "P-521");
    for (def alg in ["dir", "PBES2-HS256+A128KW"]) {
        try {
            jwkGenerate($alg);
            missed($alg);
        } catch (e) {
            wantJose($e, "input");
        }
    }
    try {
        jwkGenerate("RSA1_5");
        missed("RSA1_5");
    } catch (e) {
        wantJose($e, "unsupported");
    }
}

func testDerIntegersAreMinimal() {
    testing.assertEqual(asn1.encode(derInt(hexb("0080"))), hexb("02020080"));
    testing.assertEqual(asn1.encode(derInt(hexb("000001"))), hexb("020101"));
    testing.assertEqual(asn1.encode(derInt(noBytes())), hexb("020100"));
}

# rsaWithE is an RSA public JWK of a fresh 2048-bit key with e replaced.
func rsaWithE(e as bytes) as string {
    def j as json.Value init json.decode(jwkPublicOf(jwkGenerate("RS256")));
    return json.encode(json.set($j, "/e", json.scalar(b64($e))));
}

func testRsaExponentIsChecked() {
    def signer as string init jwkGenerate("RS256");
    def jws as string init sign("RS256", txt("x"), $signer);
    def bad as list of bytes init [
        hexb("00"),
        hexb("01"),
        hexb("02"),
        hexb("010000"),
        hexb("80000001"),
        hexb("0100000001"),
        crypto.randBytes(300)
    ];
    for (def e in $bad) {
        def k as string init rsaWithE($e);
        try {
            keyBytes($k);
            missed("keyBytes, e " + encoding.toText("hex", $e[0..math.min(len($e), 8)]));
        } catch (err) {
            wantJose($err, "input");
        }
        try {
            verify("RS256", $jws, $k);
            missed("verify, e");
        } catch (err) {
            wantJose($err, "input");
        }
        try {
            encrypt("RSA-OAEP-256", "A128GCM", txt("x"), $k);
            missed("encrypt, e");
        } catch (err) {
            wantJose($err, "input");
        }
    }
    # An even e is refused by the deck itself, naming the rule.
    try {
        keyBytes(rsaWithE(hexb("010000")));
        missed("an even e");
    } catch (err) {
        wantHas($err, "input", "odd");
    }
    # e = 3 and 65537 (also with a leading zero) are keys core takes.
    for (def e in [hexb("03"), hexb("010001"), hexb("00010001")]) {
        testing.assertTrue(len(keyBytes(rsaWithE($e))) > 0);
    }
}

# --- AKP keys (RFC 9964) --------------------------------------------------------

func testAkpKeysThroughPemAndBack() {
    for (def i in 0..3) {
        def kp as crypto.Keypair init crypto.keypair(AKP_CORE[$i]);
        def jwk as string init jwkAkp(AKP_ALGS[$i], $kp.private);
        testing.assertEqual(jwkFromPem(crypto.privateKeyPem(AKP_CORE[$i], $kp.private)), $jwk);
        testing.assertEqual(keyBytes($jwk), $kp.private);
        def public as string init jwkAkpPublic(AKP_ALGS[$i], $kp.public);
        testing.assertEqual(jwkFromPem(crypto.publicKeyPem(AKP_CORE[$i], $kp.public)), $public);
        testing.assertEqual(jwkPublicOf($jwk), $public);
        testing.assertEqual(keyBytes($public), $kp.public);
    }
}

# changed is a JWK with one member replaced, key members too; "" removes it.
func changed(jwk as string, name as string, value as string) as string {
    def j as json.Value init json.decode($jwk);
    if ($value == "") {
        return json.encode(json.remove($j, "/" + $name));
    }
    return json.encode(json.set($j, "/" + $name, $value));
}

func testAkpKeysAreChecked() {
    def key as string init jwkGenerate("ML-DSA-65");
    def other as string init b64(crypto.randBytes(32));
    for (def bad in [
        changed($key, "priv", $other),
        changed($key, "priv", "AAAA"),
        changed($key, "pub", "AAAA"),
        changed($key, "pub", ""),
        changed($key, "alg", ""),
        changed($key, "alg", "ML-DSA-44")
    ]) {
        try {
            keyBytes($bad);
            missed("a broken AKP key");
        } catch (e) {
            wantJose($e, "input");
        }
    }
    for (def name in ["alg", "pub", "priv"]) {
        try {
            jwkSet($key, $name, "x");
            missed("jwkSet " + $name);
        } catch (e) {
            wantJose($e, "input");
        }
    }
    for (def call in [
        func() {
            keyBytes(changed($key, "alg", "SLH-DSA-SHA2-128s"));
        },
        func() {
            jwkAkp("mldsa65", binary.make(32));
        },
        func() {
            jwkAkpPublic("ES256", binary.make(32));
        }
    ]) {
        try {
            $call();
            missed("an unknown AKP alg");
        } catch (e) {
            wantJose($e, "unsupported");
        }
    }
    for (def call in [
        func() {
            jwkAkp("ML-DSA-65", binary.make(31));
        },
        func() {
            jwkAkpPublic("ML-DSA-65", binary.make(1312));
        }
    ]) {
        try {
            $call();
            missed("an AKP key of the wrong length");
        } catch (e) {
            wantJose($e, "input");
        }
    }
}
