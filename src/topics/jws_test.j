# SPDX-License-Identifier: LGPL-3.0-only
# SPDX-FileCopyrightText: Copyright (C) 2026 mplx <mplx@jennifer-lang.dev>
# pragma-jennifer-version: >=0.31.0

# jose - white-box tests for the jws topic. Spliced into jose_test.j via include.

func noVerify() as VerifyOptions {
    def o as VerifyOptions;
    return $o;
}

func kidOptions(kid as string) as SignOptions {
    def o as SignOptions init SignOptions{};
    $o.kid = $kid;
    return $o;
}

func detachedPayload(payload as bytes) as VerifyOptions {
    def o as VerifyOptions init noVerify();
    $o.detached = true;
    $o.payload = $payload;
    return $o;
}

# verifyAll verifies a cookbook example in each serialisation it has.
func verifyAll(doc as json.Value, alg as string, jwk as string) {
    def want as bytes init txt(at($doc, "/input/payload"));
    if (json.has($doc, "/output/compact")) {
        testing.assertEqual(verify($alg, at($doc, "/output/compact"), $jwk).payload, $want);
    }
    testing.assertEqual(
        verifyJson($alg, objAt($doc, "/output/json"), $jwk, noVerify()).payload,
        $want);
    if (json.has($doc, "/output/json_flat")) {
        testing.assertEqual(
            verifyJson($alg, objAt($doc, "/output/json_flat"), $jwk, noVerify()).payload,
            $want);
    }
}

# --- the JOSE cookbook (RFC 7520 4) -----------------------------------------

func testCookbook41Rs256SignsAndVerifies() {
    def doc as json.Value init cbDoc(CB_S4X1);
    def key as string init objAt($doc, "/input/key");
    verifyAll($doc, "RS256", jwkPublicOf($key));
    def payload as bytes init txt(at($doc, "/input/payload"));
    testing.assertEqual(
        sign("RS256", $payload, $key, kidOptions(at($doc, "/input/key/kid"))),
        at($doc, "/output/compact"));
}

func testCookbook42To44() {
    def ps as json.Value init cbDoc(CB_S4X2);
    verifyAll($ps, "PS384", jwkPublicOf(objAt($ps, "/input/key")));
    def es as json.Value init cbDoc(CB_S4X3);
    verifyAll($es, "ES512", jwkPublicOf(objAt($es, "/input/key")));
    def hs as json.Value init cbDoc(CB_S4X4);
    def key as string init objAt($hs, "/input/key");
    verifyAll($hs, "HS256", $key);
    testing.assertEqual(
        sign("HS256", txt(at($hs, "/input/payload")), $key, kidOptions(at($hs, "/input/key/kid"))),
        at($hs, "/output/compact"));
}

func testCookbook45DetachedContent() {
    def doc as json.Value init cbDoc(CB_S4X5);
    def key as string init objAt($doc, "/input/key");
    def payload as bytes init txt(at($doc, "/input/payload"));
    def o as VerifyOptions init detachedPayload($payload);
    testing.assertEqual(verify("HS256", at($doc, "/output/compact"), $key, $o).payload, $payload);
    testing.assertEqual(
        verifyJson("HS256", objAt($doc, "/output/json"), $key, $o).payload,
        $payload);
    testing.assertEqual(
        verifyJson("HS256", objAt($doc, "/output/json_flat"), $key, $o).payload,
        $payload);
    def so as SignOptions init kidOptions(at($doc, "/input/key/kid"));
    $so.detached = true;
    testing.assertEqual(sign("HS256", $payload, $key, $so), at($doc, "/output/compact"));
    try {
        verify("HS256", at($doc, "/output/compact"), $key);
        missed("detached read as an empty payload");
    } catch (e) {
        wantVerifyFailed($e);
    }
    $o.payload = txt("another payload");
    try {
        verify("HS256", at($doc, "/output/compact"), $key, $o);
        missed("another detached payload");
    } catch (e) {
        wantVerifyFailed($e);
    }
}

func testCookbook46And47UnprotectedHeaders() {
    for (def text in [CB_S4X6, CB_S4X7]) {
        def doc as json.Value init cbDoc($text);
        verifyAll($doc, "HS256", objAt($doc, "/input/key"));
    }
    def v as Verified init verifyJson(
        "HS256",
        objAt(cbDoc(CB_S4X7), "/output/json_flat"),
        objAt(cbDoc(CB_S4X7), "/input/key"),
        noVerify());
    testing.assertEqual(at(json.decode($v.header), "/alg"), "HS256");
}

func testCookbook48MultipleSignatures() {
    def doc as json.Value init cbDoc(CB_S4X8);
    def jws as string init objAt($doc, "/output/json");
    def want as bytes init txt(at($doc, "/input/payload"));
    testing.assertEqual(
        verifyJson("RS256", $jws, jwkPublicOf(objAt($doc, "/input/key/0")), noVerify()).payload,
        $want);
    testing.assertEqual(
        verifyJson("ES512", $jws, jwkPublicOf(objAt($doc, "/input/key/1")), noVerify()).payload,
        $want);
    def v as Verified init verifyJson("HS256", $jws, objAt($doc, "/input/key/2"), noVerify());
    testing.assertEqual(at(json.decode($v.header), "/kid"), "018c0ae5-4d9b-471b-bfd6-eef314bc7037");
    try {
        verifyJson("PS256", $jws, jwkPublicOf(objAt($doc, "/input/key/0")), noVerify());
        missed("no PS256 signature");
    } catch (e) {
        wantJose($e, "input");
    }
    try {
        verifyJson("HS256", $jws, jwkGenerate("HS256"), noVerify());
        missed("another HMAC key");
    } catch (e) {
        wantVerifyFailed($e);
    }
}

# --- RFC 7797, RFC 8037 -----------------------------------------------------

func testRfc7797UnencodedPayload() {
    testing.assertEqual(verify("HS256", RFC7797_S4X1_COMPACT, RFC7797_JWK).payload, txt("$.02"));
    def o as VerifyOptions init detachedPayload(txt("$.02"));
    def v as Verified init verify("HS256", RFC7797_S4X2_COMPACT, RFC7797_JWK, $o);
    testing.assertEqual($v.payload, txt("$.02"));
    testing.assertEqual(
        verifyJson("HS256", RFC7797_S4X2_FLAT, RFC7797_JWK, noVerify()).payload,
        txt("$.02"));
    def so as SignOptions init SignOptions{};
    $so.unencoded = true;
    $so.detached = true;
    testing.assertEqual(sign("HS256", txt("$.02"), RFC7797_JWK, $so), RFC7797_S4X2_COMPACT);
    $so.detached = false;
    def flat as json.Value init json.decode(signFlat("HS256", txt("$.02"), RFC7797_JWK, $so));
    def want as json.Value init json.decode(RFC7797_S4X2_FLAT);
    for (def name in ["protected", "payload", "signature"]) {
        testing.assertEqual(at($flat, "/" + $name), at($want, "/" + $name));
    }
    # The payload has a ".", so compact serialisation cannot carry it attached.
    try {
        sign("HS256", txt("$.02"), RFC7797_JWK, $so);
        missed("an attached unencoded payload with a dot");
    } catch (e) {
        wantJose($e, "input");
    }
    testing.assertEqual(
        verify("HS256", sign("HS256", txt("no dots"), RFC7797_JWK, $so), RFC7797_JWK).payload,
        txt("no dots"));
}

func testCookbookUnencodedPayload() {
    def doc as json.Value init cbDoc(CB_B64_FALSE);
    def key as string init objAt($doc, "/input/key");
    verifyAll($doc, "HS256", $key);
    def so as SignOptions init SignOptions{};
    $so.unencoded = true;
    testing.assertEqual(
        sign("HS256", txt(at($doc, "/input/payload")), $key, $so),
        at($doc, "/output/compact"));
}

func testB64WithoutCritIsRefused() {
    def doc as json.Value init cbDoc(CB_B64_FALSE_NO_CRIT);
    try {
        verifyJson(
            "HS256",
            objAt($doc, "/output/json_flat"),
            objAt($doc, "/input/key"),
            noVerify());
        missed("b64 without crit");
    } catch (e) {
        wantHas($e, "input", "crit");
    }
}

func testRfc8037A4Ed25519() {
    testing.assertEqual(
        sign("EdDSA", txt("Example of Ed25519 signing"), RFC8037_ED25519_JWK),
        RFC8037_A4_JWS);
    def v as Verified init verify("EdDSA", RFC8037_A4_JWS, jwkPublicOf(RFC8037_ED25519_JWK));
    testing.assertEqual(strOf($v.payload), "Example of Ed25519 signing");
    def doc as json.Value init cbDoc(CB_X25519_JWS);
    verifyAll($doc, "EdDSA", jwkPublicOf(objAt($doc, "/input/key")));
}

# --- round trips ------------------------------------------------------------

func testEveryAlgorithmRoundTrips() {
    for (def alg in SIG_ALGS) {
        def key as string init jwkGenerate($alg);
        def pub as string init $key;
        if (not strings.startsWith($alg, "HS")) {
            $pub = jwkPublicOf($key);
        }
        def jws as string init sign($alg, txt("payload " + $alg), $key, kidOptions("k"));
        def v as Verified init verify($alg, $jws, $pub);
        testing.assertEqual(strOf($v.payload), "payload " + $alg);
        testing.assertEqual(at(json.decode($v.header), "/kid"), "k");
        testing.assertEqual(
            verifyJson(
                $alg,
                signFlat($alg, txt("flat"), $key, SignOptions{}),
                $pub,
                noVerify()).payload,
            txt("flat"));
    }
}

func testGeneralJsonWithSeveralSigners() {
    def ed as string init jwkGenerate("EdDSA");
    def es as string init jwkGenerate("ES384");
    def hs as string init jwkGenerate("HS512");
    def signers as list of Signer init [
        Signer{alg: "EdDSA", jwk: $ed, kid: "ed"},
        Signer{alg: "ES384", jwk: $es, kid: "es"},
        Signer{alg: "HS512", jwk: $hs, kid: ""}
    ];
    def o as SignOptions init SignOptions{};
    $o.typ = "example";
    def jws as string init signJson(txt("all"), $signers, $o);
    testing.assertEqual(json.length(json.decode($jws), "/signatures"), 3);
    testing.assertEqual(
        verifyJson("EdDSA", $jws, jwkPublicOf($ed), noVerify()).payload,
        txt("all"));
    def v as Verified init verifyJson("ES384", $jws, jwkPublicOf($es), noVerify());
    testing.assertEqual(at(json.decode($v.header), "/typ"), "example");
    testing.assertEqual(verifyJson("HS512", $jws, $hs, noVerify()).payload, txt("all"));
    def byKid as VerifyOptions init noVerify();
    $byKid.kid = "nobody";
    try {
        verifyJson("EdDSA", $jws, jwkPublicOf($ed), $byKid);
        missed("kid nobody");
    } catch (e) {
        wantJose($e, "input");
    }
    # Detached and unencoded in the general form.
    $o.detached = true;
    $o.unencoded = true;
    def d as string init signJson(txt("$.02"), $signers, $o);
    testing.assertFalse(json.has(json.decode($d), "/payload"));
    testing.assertEqual(
        verifyJson("HS512", $d, $hs, detachedPayload(txt("$.02"))).payload,
        txt("$.02"));
}

func testSignJsonChecksItsSigners() {
    def none as list of Signer init [];
    try {
        signJson(txt("x"), $none, SignOptions{});
        missed("no signers");
    } catch (e) {
        wantJose($e, "input");
    }
    def k as string init jwkGenerate("HS256");
    def many as list of Signer init [];
    for (def i in 0..MAX_ENTRIES + 1) {
        $many[] = Signer{alg: "HS256", jwk: $k, kid: ""};
    }
    try {
        signJson(txt("x"), $many, SignOptions{});
        missed("too many");
    } catch (e) {
        testing.assertEqual($e.kind, "limit");
    }
    try {
        signJson(txt("x"), [Signer{alg: "HS256", jwk: $k, kid: ""}], kidOptions("k"));
        missed("opts.kid");
    } catch (e) {
        wantJose($e, "input");
    }
}

# --- tampering and refusals -------------------------------------------------

func testChangedSignatureOrPayloadFails() {
    for (def alg in ["HS256", "ES256", "EdDSA", "PS256"]) {
        def key as string init jwkGenerate($alg);
        def pub as string init $key;
        if ($alg != "HS256") {
            $pub = jwkPublicOf($key);
        }
        def parts as list of string init strings.split(sign($alg, txt("payload"), $key), ".");
        def sig as bytes init unb64($parts[2], "s");
        for (def i in [0, len($sig) // 2, len($sig) - 1]) {
            try {
                verify($alg, $parts[0] + "." + $parts[1] + "." + b64(flipped($sig, $i)), $pub);
                missed($alg + " signature byte {$i}");
            } catch (e) {
                wantVerifyFailed($e);
            }
        }
        try {
            verify($alg, $parts[0] + "." + b64(txt("other")) + "." + $parts[2], $pub);
            missed($alg + " another payload");
        } catch (e) {
            wantVerifyFailed($e);
        }
        try {
            verify($alg, $parts[0] + "." + $parts[1] + "." + b64($sig[0..len($sig) - 1]), $pub);
            missed($alg + " a short signature");
        } catch (e) {
            wantVerifyFailed($e);
        }
    }
}

func testTheHeaderNeverChoosesTheSignatureAlgorithm() {
    def key as string init jwkGenerate("HS256");
    def jws as string init sign("HS256", txt("x"), $key);
    try {
        verify("HS512", $jws, $key);
        missed("HS512");
    } catch (e) {
        wantJose($e, "input");
    }
    # alg none in a header is refused even when the caller expects HS256.
    def unsecured as string init b64(txt('{"alg":"none"}')) + "." + b64(txt("x")) + ".";
    try {
        verify("HS256", $unsecured, $key);
        missed("a none header");
    } catch (e) {
        wantJose($e, "input");
    }
    for (def alg in ["none", "", "HS1", "ES256K", "Ed448"]) {
        try {
            verify($alg, $unsecured, $key);
            missed("verify " + $alg);
        } catch (e) {
            wantJose($e, "unsupported");
        }
        try {
            sign($alg, txt("x"), $key);
            missed("sign " + $alg);
        } catch (e) {
            wantJose($e, "unsupported");
        }
    }
    # An RSA public key handed over as an HMAC secret is no oct key.
    def rsa as string init jwkPublicOf(jwkGenerate("RS256"));
    try {
        verify("HS256", $jws, $rsa);
        missed("an RSA key for HS256");
    } catch (e) {
        wantJose($e, "input");
    }
}

func testSignatureKeysAreChecked() {
    try {
        sign("HS512", txt("x"), jwkOct(binary.make(32)));
        missed("a short HS512 key");
    } catch (e) {
        wantHas($e, "input", "64 bytes");
    }
    try {
        sign("ES384", txt("x"), jwkGenerate("ES256"));
        missed("a P-256 key for ES384");
    } catch (e) {
        wantJose($e, "input");
    }
    try {
        sign("EdDSA", txt("x"), jwkGenerate("ECDH-ES"));
        missed("an X25519 key for EdDSA");
    } catch (e) {
        wantJose($e, "input");
    }
    try {
        sign("RS256", txt("x"), jwkPublicOf(jwkGenerate("RS256")));
        missed("a public key to sign");
    } catch (e) {
        wantJose($e, "input");
    }
    try {
        sign("HS256", txt("x"), jwkSet(jwkGenerate("HS256"), "use", "enc"));
        missed("an encryption key");
    } catch (e) {
        wantJose($e, "input");
    }
}

func testCritOtherThanB64IsRefused() {
    def key as string init jwkGenerate("HS256");
    def h as string init b64(txt('{"alg":"HS256","crit":["exp"],"exp":1}'));
    def input as string init $h + "." + b64(txt("x"));
    def jws as string init $input + "." + b64(hash.hmac("sha256", txt($input), keyBytes($key)));
    try {
        verify("HS256", $jws, $key);
        missed("crit exp");
    } catch (e) {
        wantJose($e, "unsupported");
    }
    # b64 in an unprotected header is refused.
    def flat as json.Value init json.decode(signFlat("HS256", txt("x"), $key, SignOptions{}));
    $flat = json.set($flat, "/header", json.decode('{"b64":false}'));
    try {
        verifyJson("HS256", json.encode($flat), $key, noVerify());
        missed("b64 unprotected");
    } catch (e) {
        wantJose($e, "input");
    }
}

func testSignaturesMustAgreeOnB64() {
    def key as string init jwkGenerate("HS256");
    def plain as json.Value init json.decode(signJson(
        txt("x"),
        [Signer{alg: "HS256", jwk: $key, kid: ""}],
        SignOptions{}));
    def o as SignOptions init SignOptions{};
    $o.unencoded = true;
    def raw as json.Value init json.decode(signJson(
        txt("x"),
        [Signer{alg: "HS256", jwk: $key, kid: ""}],
        $o));
    def mixed as json.Value init json.append(
        $plain,
        "/signatures",
        json.get($raw, "/signatures/0"));
    try {
        verifyJson("HS256", json.encode($mixed), $key, noVerify());
        missed("mixed b64");
    } catch (e) {
        wantJose($e, "input");
    }
}

func testMalformedJwsInput() {
    def key as string init jwkGenerate("HS256");
    for (def bad in ["a.b", "a.b.c.d", "!.e30.AA"]) {
        try {
            verify("HS256", $bad, $key);
            missed($bad);
        } catch (e) {
            wantJose($e, "input");
        }
    }
    for (def bad in [
        '[]',
        '{}',
        '{"signatures":[],"payload":""}',
        '{"signatures":[1]}',
        '{"signatures":[{"signature":"AA"}],"signature":"AA"}'
    ]) {
        try {
            verifyJson("HS256", $bad, $key, noVerify());
            missed($bad);
        } catch (e) {
            wantJose($e, "input");
        }
    }
    def jws as string init sign("HS256", txt("x"), $key);
    try {
        verify("HS256", $jws, $key, detachedPayload(txt("x")));
        missed("an attached payload where a detached one was expected");
    } catch (e) {
        wantJose($e, "input");
    }
    def o as VerifyOptions init noVerify();
    $o.maxBytes = 10;
    try {
        verify("HS256", $jws, $key, $o);
        missed("maxBytes");
    } catch (e) {
        testing.assertEqual($e.kind, "limit");
    }
    def ue as SignOptions init SignOptions{};
    $ue.unencoded = true;
    try {
        signFlat("HS256", binary.make(1, 255), $key, $ue);
        missed("an unencoded payload that is not UTF-8");
    } catch (e) {
        wantJose($e, "input");
    }
}

func testEmptyPayloadIsNotDetached() {
    def key as string init jwkGenerate("HS256");
    def jws as string init sign("HS256", noBytes(), $key);
    testing.assertEqual(len(verify("HS256", $jws, $key).payload), 0);
}

func testB64MustBeListedInCrit() {
    def p as json.Value init json.decode('{"alg":"HS256","b64":false,"crit":["other"],"other":1}');
    try {
        encodedFlag($p, $p);
        missed("b64 not in crit");
    } catch (e) {
        wantHas($e, "input", "crit");
    }
    def s as json.Value init json.decode('{"alg":"HS256","b64":"no","crit":["b64"]}');
    try {
        encodedFlag($s, $s);
        missed("b64 a string");
    } catch (e) {
        wantJose($e, "input");
    }
    testing.assertTrue(encodedFlag(json.map(), json.map()));
    def t as json.Value init json.decode('{"b64":true,"crit":["b64"]}');
    testing.assertTrue(encodedFlag($t, $t));
}

func testDetachedJwsWithoutTheOptionIsTheVerificationFailure() {
    # An empty middle segment is also an empty payload, so a detached JWS
    # read without opts.detached is checked against "" and fails with the
    # one verification failure, not an input error.
    def key as string init jwkGenerate("HS256");
    def jws as string init sign("HS256", txt("detached"), $key, SignOptions{detached: true});
    try {
        verify("HS256", $jws, $key);
        missed("a detached JWS without opts.detached");
    } catch (e) {
        wantVerifyFailed($e);
    }
    try {
        verify("HS256", $jws, $key, VerifyOptions{payload: txt("detached")});
        missed("opts.payload without opts.detached");
    } catch (e) {
        wantJose($e, "input");
    }
    def v as Verified init verify(
        "HS256",
        $jws,
        $key,
        VerifyOptions{detached: true, payload: txt("detached")});
    testing.assertEqual(strOf($v.payload), "detached");
}

# --- RFC 9964 (ML-DSA) --------------------------------------------------------

func testRfc9964Vectors() {
    def jwks as list of string init [RFC9964_DSA44_JWK, RFC9964_DSA65_JWK, RFC9964_DSA87_JWK];
    def tokens as list of string init [RFC9964_DSA44_JWS, RFC9964_DSA65_JWS, RFC9964_DSA87_JWS];
    for (def i in 0..3) {
        def alg as string init AKP_ALGS[$i];
        def v as Verified init verify($alg, $tokens[$i], jwkPublicOf($jwks[$i]));
        testing.assertContains(textOf($v.payload, "the payload"), "dangerous business");
        testing.assertEqual(at(json.decode($v.header), "/alg"), $alg);
        # the seed is zero, and gives the published public key
        def own as json.Value init json.decode(jwkAkp($alg, binary.make(32)));
        testing.assertEqual(at($own, "/pub"), at(json.decode($jwks[$i]), "/pub"));
        testing.assertEqual(at($own, "/priv"), at(json.decode($jwks[$i]), "/priv"));
        # the payload's last character changed
        def parts as list of string init strings.split($tokens[$i], ".");
        $parts[1] = b64(txt("another payload"));
        try {
            verify($alg, strings.join($parts, "."), $jwks[$i]);
            missed("another payload");
        } catch (e) {
            wantVerifyFailed($e);
        }
    }
}

func testMldsaSignsAndVerifies() {
    for (def alg in AKP_ALGS) {
        def key as string init jwkSet(jwkGenerate($alg), "use", "sig");
        def jws as string init sign($alg, txt("hi"), $key);
        testing.assertEqual(verify($alg, $jws, jwkPublicOf($key)).payload, txt("hi"));
        try {
            verify($alg, $jws, jwkGenerate($alg));
            missed("another key");
        } catch (e) {
            wantVerifyFailed($e);
        }
    }
    def key as string init jwkGenerate("ML-DSA-65");
    def flat as string init signFlat("ML-DSA-65", txt("hi"), $key);
    testing.assertEqual(verifyJson("ML-DSA-65", $flat, $key, noVerify()).payload, txt("hi"));
    for (def other in [jwkGenerate("ML-DSA-44"), jwkGenerate("EdDSA"), jwkPublicOf($key)]) {
        try {
            sign("ML-DSA-65", txt("hi"), $other);
            missed("a key that does not fit");
        } catch (e) {
            wantJose($e, "input");
        }
    }
}
