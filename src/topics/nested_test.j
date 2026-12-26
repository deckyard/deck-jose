# SPDX-License-Identifier: LGPL-3.0-only
# SPDX-FileCopyrightText: Copyright (C) 2026 mplx <mplx@jennifer-lang.dev>
# pragma-jennifer-version: >=0.31.0

# jose - white-box tests for the nested topic. Spliced into jose_test.j via include.

func testCookbookNestedJwt() {
    def doc as json.Value init cbDoc(CB_NESTING);
    def encKey as string init objAt($doc, "/encrypt/input/key");
    def inner as string init unnestJwt(
        "RSA-OAEP",
        "A128GCM",
        at($doc, "/encrypt/output/compact"),
        $encKey);
    testing.assertEqual($inner, at($doc, "/sign/output/compact"));
    # The inner JWT's signature, through the deck (its exp is in 2011, so
    # jwt.verify would refuse it for its age, not its signature).
    def v as Verified init verify("PS256", $inner, jwkPublicOf(objAt($doc, "/sign/input/key")));
    testing.assertEqual(strOf($v.payload), at($doc, "/sign/input/payload"));
    testing.assertEqual(json.asString(jwt.decode($inner), "/iss"), "hobbiton.example");
    def d as Decrypted init decryptJson(
        "RSA-OAEP",
        "A128GCM",
        objAt($doc, "/encrypt/output/json"),
        $encKey,
        noDecrypt());
    testing.assertEqual(strOf($d.plaintext), $inner);
}

func testNestedJwtRoundTripWithCoreJwt() {
    def signKey as string init jwkGenerate("EdDSA");
    def encKey as string init jwkGenerate("ECDH-ES+A256KW");
    def claims as json.Value init json.decode('{"sub":"ada","exp":9999999999}');
    def inner as string init jwt.sign("EdDSA", $claims, keyBytes($signKey));
    def outer as string init nestJwt("ECDH-ES+A256KW", "A256GCM", $inner, jwkPublicOf($encKey));
    testing.assertEqual(at(json.decode(peekHeader($outer)), "/cty"), "JWT");
    def back as string init unnestJwt("ECDH-ES+A256KW", "A256GCM", $outer, $encKey);
    def got as json.Value init jwt.verify("EdDSA", $back, keyBytes(jwkPublicOf($signKey)));
    testing.assertEqual(json.asString($got, "/sub"), "ada");
    # RSA and EC keys reach core jwt as PEM.
    for (def alg in ["RS256", "ES256"]) {
        def k as string init jwkGenerate($alg);
        def t as string init jwt.sign($alg, $claims, keyBytes($k));
        testing.assertEqual(
            json.asString(jwt.verify($alg, $t, keyBytes(jwkPublicOf($k))), "/sub"),
            "ada");
    }
}

func testNestedJwtChecksCtyAndContent() {
    def k as string init jwkGenerate("A128KW");
    try {
        nestJwt("A128KW", "A128GCM", "not a jwt", $k);
        missed("not a JWS");
    } catch (e) {
        wantJose($e, "input");
    }
    def o as EncryptOptions init EncryptOptions{};
    $o.cty = "json";
    try {
        nestJwt("A128KW", "A128GCM", "a.b.c", $k, $o);
        missed("cty json");
    } catch (e) {
        wantJose($e, "input");
    }
    $o.cty = "JWT";
    $o.kid = "n";
    def outer as string init nestJwt("A128KW", "A128GCM", "a.b.c", $k, $o);
    def d as DecryptOptions init noDecrypt();
    $d.kid = "n";
    testing.assertEqual(unnestJwt("A128KW", "A128GCM", $outer, $k, $d), "a.b.c");
    def plain as string init encrypt("A128KW", "A128GCM", txt("a.b.c"), $k);
    try {
        unnestJwt("A128KW", "A128GCM", $plain, $k);
        missed("no cty");
    } catch (e) {
        wantJose($e, "input");
    }
    def lower as EncryptOptions init EncryptOptions{};
    $lower.cty = "jwt";
    testing.assertEqual(
        unnestJwt("A128KW", "A128GCM", encrypt("A128KW", "A128GCM", txt("a.b.c"), $k, $lower), $k),
        "a.b.c");
    $lower.cty = "JWT";
    try {
        unnestJwt("A128KW", "A128GCM", encrypt("A128KW", "A128GCM", txt("a.b"), $k, $lower), $k);
        missed("content no JWS");
    } catch (e) {
        wantJose($e, "input");
    }
}

func testCtyNamesTheJwtMediaTypeInAnySpelling() {
    def k as string init jwkGenerate("A128KW");
    for (def cty in ["JWT", "jwt", "application/JWT", "application/jwt", "Application/Jwt"]) {
        def outer as string init encrypt(
            "A128KW",
            "A128GCM",
            txt("a.b.c"),
            $k,
            EncryptOptions{cty: $cty});
        testing.assertEqual(unnestJwt("A128KW", "A128GCM", $outer, $k), "a.b.c");
    }
    for (def cty in ["application/x/jwt", "text/jwt", "jwt/x", "JWTX", "application/"]) {
        def outer as string init encrypt(
            "A128KW",
            "A128GCM",
            txt("a.b.c"),
            $k,
            EncryptOptions{cty: $cty});
        try {
            unnestJwt("A128KW", "A128GCM", $outer, $k);
            missed("cty " + $cty);
        } catch (e) {
            wantJose($e, "input");
        }
    }
    testing.assertTrue(isJwtType("application/JWT"));
    def out as string init nestJwt(
        "A128KW",
        "A128GCM",
        "a.b.c",
        $k,
        EncryptOptions{cty: "application/jwt"});
    testing.assertEqual(at(json.decode(peekHeader($out)), "/cty"), "JWT");
}
