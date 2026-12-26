# SPDX-License-Identifier: LGPL-3.0-only
# SPDX-FileCopyrightText: Copyright (C) 2026 mplx <mplx@jennifer-lang.dev>
# pragma-jennifer-version: >=0.31.0

# jose - white-box tests for the jwe topic. Spliced into jose_test.j via include.

func cbDoc(text as string) as json.Value {
    return json.decode($text);
}

func cbPlain(doc as json.Value) as bytes {
    return txt(at($doc, "/input/plaintext"));
}

func noDecrypt() as DecryptOptions {
    def o as DecryptOptions;
    return $o;
}

# decryptAll decrypts a cookbook example in each serialisation it has.
func decryptAll(doc as json.Value, alg as string, enc as string, jwk as string) {
    def want as bytes init cbPlain($doc);
    if (json.has($doc, "/output/compact")) {
        testing.assertEqual(
            decrypt($alg, $enc, at($doc, "/output/compact"), $jwk).plaintext,
            $want);
    }
    testing.assertEqual(
        decryptJson($alg, $enc, objAt($doc, "/output/json"), $jwk, noDecrypt()).plaintext,
        $want);
    testing.assertEqual(
        decryptJson($alg, $enc, objAt($doc, "/output/json_flat"), $jwk, noDecrypt()).plaintext,
        $want);
}

# --- RFC 7516 Appendix A ----------------------------------------------------

func testRfc7516A1RsaOaepA256Gcm() {
    def d as Decrypted init decrypt("RSA-OAEP", "A256GCM", RFC7516_A1_TOKEN, RFC7516_A1_JWK);
    testing.assertEqual(
        strOf($d.plaintext),
        "The true sign of intelligence is not knowledge but imagination.");
    testing.assertEqual($d.header, '{"alg":"RSA-OAEP","enc":"A256GCM"}');
}

func testRfc7516A2Rsa15IsRefused() {
    try {
        decrypt("RSA1_5", "A128CBC-HS256", RFC7516_A2_TOKEN, RFC7516_A1_JWK);
        missed("RSA1_5");
    } catch (e) {
        wantHas($e, "unsupported", "padding-oracle");
    }
    try {
        decrypt("RSA-OAEP", "A128CBC-HS256", RFC7516_A2_TOKEN, RFC7516_A1_JWK);
        missed("an RSA1_5 token under RSA-OAEP");
    } catch (e) {
        wantJose($e, "input");
    }
}

func testRfc7516A3A128KwA128CbcHs256() {
    def d as Decrypted init decrypt("A128KW", "A128CBC-HS256", RFC7516_A3_TOKEN, RFC7516_A3_JWK);
    testing.assertEqual(strOf($d.plaintext), "Live long and prosper.");
}

func testRfc7516A4GeneralJson() {
    def d as Decrypted init decryptJson(
        "A128KW",
        "A128CBC-HS256",
        RFC7516_A4_JSON,
        RFC7516_A3_JWK,
        noDecrypt());
    testing.assertEqual(strOf($d.plaintext), "Live long and prosper.");
    def h as json.Value init json.decode($d.header);
    testing.assertEqual(json.asString($h, "/kid"), "7");
    testing.assertEqual(json.asString($h, "/jku"), "https://server.example.com/keys.jwks");
    try {
        decryptJson("RSA1_5", "A128CBC-HS256", RFC7516_A4_JSON, RFC7516_A1_JWK, noDecrypt());
        missed("the RSA1_5 recipient");
    } catch (e) {
        wantJose($e, "unsupported");
    }
}

func testRfc7516A5FlattenedJson() {
    def d as Decrypted init decryptJson(
        "A128KW",
        "A128CBC-HS256",
        RFC7516_A5_JSON,
        RFC7516_A3_JWK,
        noDecrypt());
    testing.assertEqual(strOf($d.plaintext), "Live long and prosper.");
}

# --- the JOSE cookbook (RFC 7520 5) -----------------------------------------

func testCookbook51Rsa15IsRefused() {
    def doc as json.Value init cbDoc(CB_S5X1);
    try {
        decrypt("RSA1_5", "A128CBC-HS256", at($doc, "/output/compact"), objAt($doc, "/input/key"));
        missed("RSA1_5");
    } catch (e) {
        wantJose($e, "unsupported");
    }
}

func testCookbook52RsaOaepA256Gcm() {
    def doc as json.Value init cbDoc(CB_S5X2);
    decryptAll($doc, "RSA-OAEP", "A256GCM", objAt($doc, "/input/key"));
}

func testCookbook53Pbes2() {
    def doc as json.Value init cbDoc(CB_S5X3);
    def pwd as string init jwkOct(txt(at($doc, "/input/pwd")));
    decryptAll($doc, "PBES2-HS512+A256KW", "A128CBC-HS256", $pwd);
    # The key wrap is deterministic: the encrypted key from the salt, count and CEK.
    def kek as bytes init pbes2Key(
        "PBES2-HS512+A256KW",
        txt(at($doc, "/input/pwd")),
        unb64(at($doc, "/encrypting_key/salt"), "s"),
        8192);
    testing.assertEqual(
        b64(aesKeyWrap($kek, unb64(at($doc, "/generated/cek"), "c"))),
        at($doc, "/encrypting_key/encrypted_key"));
    reproduce($doc, unb64(at($doc, "/generated/cek"), "c"));
}

func testCookbook54And55NistEcdhIsRefusedNamingTheCoreGap() {
    for (def text in [CB_S5X4, CB_S5X5]) {
        def doc as json.Value init cbDoc($text);
        def alg as string init at($doc, "/input/alg");
        def enc as string init at($doc, "/input/enc");
        try {
            decrypt($alg, $enc, at($doc, "/output/compact"), objAt($doc, "/input/key"));
            missed($alg);
        } catch (e) {
            wantHas($e, "unsupported", "M33.11");
        }
        try {
            encrypt($alg, $enc, txt("x"), jwkPublicOf(objAt($doc, "/input/key")));
            missed($alg + " encrypt");
        } catch (e) {
            wantHas($e, "unsupported", "M33.11");
        }
    }
}

func testCookbook56DirA128Gcm() {
    def doc as json.Value init cbDoc(CB_S5X6);
    decryptAll($doc, "dir", "A128GCM", objAt($doc, "/input/key"));
    reproduce($doc, unb64(json.asString(json.decode(objAt($doc, "/input/key")), "/k"), "k"));
}

# reproduce checks the content encryption of a cookbook example from its CEK,
# IV and protected header: the ciphertext and tag are the cookbook's.
func reproduce(doc as json.Value, cek as bytes) {
    def aad as string init at($doc, "/encrypting_content/protected_b64u");
    if (json.has($doc, "/generated/aad_b64u")) {
        $aad = $aad + "." + at($doc, "/generated/aad_b64u");
    }
    def s as Sealed init sealContent(
        at($doc, "/input/enc"),
        $cek,
        unb64(at($doc, "/generated/iv"), "iv"),
        txt($aad),
        cbPlain($doc));
    testing.assertEqual(b64($s.ciphertext), at($doc, "/encrypting_content/ciphertext"));
    testing.assertEqual(b64($s.tag), at($doc, "/encrypting_content/tag"));
}

func testCookbook57A256GcmKw() {
    def doc as json.Value init cbDoc(CB_S5X7);
    decryptAll($doc, "A256GCMKW", "A128CBC-HS256", objAt($doc, "/input/key"));
    reproduce($doc, unb64(at($doc, "/generated/cek"), "cek"));
}

func testCookbook58A128KwA128Gcm() {
    def doc as json.Value init cbDoc(CB_S5X8);
    def key as string init objAt($doc, "/input/key");
    decryptAll($doc, "A128KW", "A128GCM", $key);
    def cek as bytes init unb64(at($doc, "/generated/cek"), "cek");
    testing.assertEqual(
        b64(aesKeyWrap(keyBytes($key), $cek)),
        at($doc, "/encrypting_key/encrypted_key"));
    reproduce($doc, $cek);
}

func testCookbook59CompressedContentIsRefused() {
    def doc as json.Value init cbDoc(CB_S5X9);
    try {
        decrypt("A128KW", "A128GCM", at($doc, "/output/compact"), objAt($doc, "/input/key"));
        missed("zip");
    } catch (e) {
        wantHas($e, "unsupported", "zip");
    }
}

func testCookbook510AdditionalAuthenticatedData() {
    def doc as json.Value init cbDoc(CB_S5X10);
    decryptAll($doc, "A128KW", "A128GCM", objAt($doc, "/input/key"));
    reproduce($doc, unb64(at($doc, "/generated/cek"), "cek"));
}

func testCookbook511And512UnprotectedHeaders() {
    for (def text in [CB_S5X11, CB_S5X12]) {
        def doc as json.Value init cbDoc($text);
        decryptAll($doc, "A128KW", "A128GCM", objAt($doc, "/input/key"));
    }
    def d as Decrypted init decryptJson(
        "A128KW",
        "A128GCM",
        objAt(cbDoc(CB_S5X12), "/output/json"),
        objAt(cbDoc(CB_S5X12), "/input/key"),
        noDecrypt());
    testing.assertEqual(json.asString(json.decode($d.header), "/enc"), "A128GCM");
}

func testCookbook513MultipleRecipients() {
    def doc as json.Value init cbDoc(CB_S5X13);
    def jwe as string init objAt($doc, "/output/json");
    def d as Decrypted init decryptJson(
        "A256GCMKW",
        "A128CBC-HS256",
        $jwe,
        objAt($doc, "/input/key/2"),
        noDecrypt());
    testing.assertEqual($d.plaintext, cbPlain($doc));
    try {
        decryptJson("RSA1_5", "A128CBC-HS256", $jwe, objAt($doc, "/input/key/0"), noDecrypt());
        missed("RSA1_5");
    } catch (e) {
        wantJose($e, "unsupported");
    }
    try {
        decryptJson(
            "ECDH-ES+A256KW",
            "A128CBC-HS256",
            $jwe,
            objAt($doc, "/input/key/1"),
            noDecrypt());
        missed("ECDH-ES on P-384");
    } catch (e) {
        wantHas($e, "unsupported", "M33.11");
    }
}

func testCookbookX25519EcdhEs() {
    def doc as json.Value init cbDoc(CB_X25519_ECDH);
    def d as Decrypted init decrypt(
        "ECDH-ES",
        "A128GCM",
        at($doc, "/output/compact"),
        objAt($doc, "/input/key"));
    testing.assertEqual($d.plaintext, cbPlain($doc));
}

# --- round trips ------------------------------------------------------------

# keysFor is a recipient's private key and the key to encrypt to.
func keysFor(alg as string, enc as string) as list of string {
    def key as string;
    if ($alg == "dir") {
        $key = jwkGenerate($enc);
    } elseif (strings.startsWith($alg, "PBES2-")) {
        $key = jwkOct(txt("correct horse battery staple"));
    } else {
        $key = jwkGenerate($alg);
    }
    if (ktyOf(json.decode($key)) == "oct") {
        return [$key, $key];
    }
    return [$key, jwkPublicOf($key)];
}

func fastOptions() as EncryptOptions {
    def o as EncryptOptions;
    $o.p2c = MIN_P2C;
    return $o;
}

func testEveryAlgorithmPairRoundTrips() {
    for (def alg in KEY_ALGS) {
        for (def enc in CONTENT_ALGS) {
            def k as list of string init keysFor($alg, $enc);
            def token as string init encrypt(
                $alg,
                $enc,
                txt("hello " + $alg),
                $k[1],
                fastOptions());
            def d as Decrypted init decrypt($alg, $enc, $token, $k[0]);
            testing.assertEqual(strOf($d.plaintext), "hello " + $alg);
            testing.assertEqual(member(json.decode($d.header), "enc", "h"), $enc);
        }
    }
}

func testFlattenedRoundTripWithAad() {
    def k as list of string init keysFor("ECDH-ES+A128KW", "A256GCM");
    def o as EncryptOptions init fastOptions();
    $o.aad = txt("context");
    $o.kid = "r1";
    $o.apu = txt("Alice");
    $o.apv = txt("Bob");
    def jwe as string init encryptFlat("ECDH-ES+A128KW", "A256GCM", txt("hi"), $k[1], $o);
    def doc as json.Value init json.decode($jwe);
    testing.assertEqual(at($doc, "/aad"), b64(txt("context")));
    def d as Decrypted init decryptJson("ECDH-ES+A128KW", "A256GCM", $jwe, $k[0], noDecrypt());
    testing.assertEqual(strOf($d.plaintext), "hi");
    def h as json.Value init json.decode($d.header);
    testing.assertEqual(at($h, "/apu"), "QWxpY2U");
    testing.assertEqual(at($h, "/kid"), "r1");
}

func testGeneralJsonWithSeveralRecipients() {
    def kw as list of string init keysFor("A128KW", "A256GCM");
    def rsa as list of string init keysFor("RSA-OAEP-256", "A256GCM");
    def ec as list of string init keysFor("ECDH-ES+A256KW", "A256GCM");
    def pw as list of string init keysFor("PBES2-HS256+A128KW", "A256GCM");
    def rs as list of Recipient init [
        Recipient{alg: "A128KW", jwk: $kw[1], kid: "kw"},
        Recipient{alg: "RSA-OAEP-256", jwk: $rsa[1], kid: "rsa"},
        Recipient{alg: "ECDH-ES+A256KW", jwk: $ec[1], kid: "ec"},
        Recipient{alg: "PBES2-HS256+A128KW", jwk: $pw[1], kid: ""}
    ];
    def o as EncryptOptions init fastOptions();
    $o.aad = txt("shared");
    $o.cty = "text/plain";
    def jwe as string init encryptJson("A256GCM", txt("to all"), $rs, $o);
    testing.assertEqual(json.length(json.decode($jwe), "/recipients"), 4);
    testing.assertEqual(
        strOf(decryptJson("A128KW", "A256GCM", $jwe, $kw[0], noDecrypt()).plaintext),
        "to all");
    testing.assertEqual(
        strOf(decryptJson("RSA-OAEP-256", "A256GCM", $jwe, $rsa[0], noDecrypt()).plaintext),
        "to all");
    def d as Decrypted init decryptJson("ECDH-ES+A256KW", "A256GCM", $jwe, $ec[0], noDecrypt());
    testing.assertEqual(at(json.decode($d.header), "/kid"), "ec");
    testing.assertEqual(at(json.decode($d.header), "/cty"), "text/plain");
    testing.assertEqual(
        strOf(decryptJson("PBES2-HS256+A128KW", "A256GCM", $jwe, $pw[0], noDecrypt()).plaintext),
        "to all");
    def byKid as DecryptOptions init noDecrypt();
    $byKid.kid = "rsa";
    try {
        decryptJson("A128KW", "A256GCM", $jwe, $kw[0], $byKid);
        missed("kid rsa under A128KW");
    } catch (e) {
        wantJose($e, "input");
    }
    # The right algorithm with another recipient's key: the one failure.
    try {
        decryptJson("A128KW", "A256GCM", $jwe, jwkGenerate("A128KW"), noDecrypt());
        missed("a stranger's key");
    } catch (e) {
        wantDecryptFailed($e);
    }
}

func testGeneralJsonWithOneDirectRecipient() {
    def k as string init jwkGenerate("A128CBC-HS256");
    def jwe as string init encryptJson(
        "A128CBC-HS256",
        txt("x"),
        [Recipient{alg: "dir", jwk: $k, kid: ""}],
        EncryptOptions{});
    testing.assertEqual(
        strOf(decryptJson("dir", "A128CBC-HS256", $jwe, $k, noDecrypt()).plaintext),
        "x");
}

func testEncryptJsonChecksItsRecipients() {
    def k as string init jwkGenerate("A128GCM");
    def two as list of Recipient init [
        Recipient{alg: "dir", jwk: $k, kid: ""},
        Recipient{alg: "dir", jwk: $k, kid: ""}
    ];
    try {
        encryptJson("A128GCM", txt("x"), $two, EncryptOptions{});
        missed("dir twice");
    } catch (e) {
        wantJose($e, "input");
    }
    def none as list of Recipient init [];
    try {
        encryptJson("A128GCM", txt("x"), $none, EncryptOptions{});
        missed("no recipients");
    } catch (e) {
        wantJose($e, "input");
    }
    def many as list of Recipient init [];
    for (def i in 0..MAX_ENTRIES + 1) {
        $many[] = Recipient{alg: "A128KW", jwk: jwkGenerate("A128KW"), kid: ""};
    }
    try {
        encryptJson("A128GCM", txt("x"), $many, EncryptOptions{});
        missed("too many");
    } catch (e) {
        testing.assertEqual($e.kind, "limit");
    }
    def o as EncryptOptions init EncryptOptions{};
    $o.kid = "k";
    try {
        encryptJson(
            "A128GCM",
            txt("x"),
            [Recipient{alg: "A128KW", jwk: jwkGenerate("A128KW"), kid: ""}],
            $o);
        missed("opts.kid");
    } catch (e) {
        wantJose($e, "input");
    }
}

# --- tampering --------------------------------------------------------------

# tamperCompact flips every byte of segment seg of a compact JWE in turn and
# checks each decryption is the one failure.
func tamperCompact(alg as string, enc as string, token as string, key as string, seg as int) {
    def parts as list of string init strings.split($token, ".");
    def raw as bytes init unb64($parts[$seg], "seg");
    for (def i in 0..len($raw)) {
        def changed as list of string init $parts;
        $changed[$seg] = b64(flipped($raw, $i));
        try {
            decrypt($alg, $enc, strings.join($changed, "."), $key);
            missed("segment {$seg} byte {$i}");
        } catch (e) {
            wantDecryptFailed($e);
        }
    }
}

func testEveryChangedByteIsTheSameFailure() {
    for (def pair in [
        ["A256KW", "A256CBC-HS512"],
        ["RSA-OAEP-256", "A128GCM"],
        ["A128GCMKW", "A192CBC-HS384"],
        ["ECDH-ES+A128KW", "A256GCM"],
        ["PBES2-HS256+A128KW", "A128CBC-HS256"]
    ]) {
        def k as list of string init keysFor($pair[0], $pair[1]);
        def token as string init encrypt(
            $pair[0],
            $pair[1],
            txt("tamper me"),
            $k[1],
            fastOptions());
        for (def seg in [1, 2, 3, 4]) {
            tamperCompact($pair[0], $pair[1], $token, $k[0], $seg);
        }
    }
    for (def pair in [["dir", "A128GCM"], ["ECDH-ES", "A128CBC-HS256"]]) {
        def k as list of string init keysFor($pair[0], $pair[1]);
        def token as string init encrypt($pair[0], $pair[1], txt("tamper me"), $k[1]);
        for (def seg in [2, 3, 4]) {
            tamperCompact($pair[0], $pair[1], $token, $k[0], $seg);
        }
    }
}

func testChangedAadAndProtectedHeaderAreTheSameFailure() {
    def k as string init jwkGenerate("A128KW");
    def o as EncryptOptions init EncryptOptions{};
    $o.aad = txt("bound context");
    $o.kid = "key-1";
    def doc as json.Value init json.decode(encryptFlat("A128KW", "A128GCM", txt("x"), $k, $o));
    def aad as bytes init unb64(at($doc, "/aad"), "aad");
    for (def i in 0..len($aad)) {
        def changed as json.Value init json.set($doc, "/aad", json.scalar(b64(flipped($aad, $i))));
        try {
            decryptJson("A128KW", "A128GCM", json.encode($changed), $k, noDecrypt());
            missed("aad byte {$i}");
        } catch (e) {
            wantDecryptFailed($e);
        }
    }
    # A protected header that still parses but says something else.
    def h as string init strOf(unb64(at($doc, "/protected"), "p"));
    def other as string init strings.replace($h, "key-1", "key-2");
    def swapped as json.Value init json.set($doc, "/protected", json.scalar(b64(txt($other))));
    try {
        decryptJson("A128KW", "A128GCM", json.encode($swapped), $k, noDecrypt());
        missed("a changed protected header");
    } catch (e) {
        wantDecryptFailed($e);
    }
    # Dropping the aad is a failure too.
    def dropped as json.Value init json.remove($doc, "/aad");
    try {
        decryptJson("A128KW", "A128GCM", json.encode($dropped), $k, noDecrypt());
        missed("no aad");
    } catch (e) {
        wantDecryptFailed($e);
    }
}

func testAWrongKeyIsTheSameFailure() {
    for (def alg in ["A128KW", "A256GCMKW", "RSA-OAEP", "ECDH-ES+A192KW", "ECDH-ES", "dir"]) {
        def k as list of string init keysFor($alg, "A256GCM");
        def other as list of string init keysFor($alg, "A256GCM");
        def token as string init encrypt($alg, "A256GCM", txt("x"), $k[1]);
        try {
            decrypt($alg, "A256GCM", $token, $other[0]);
            missed($alg + " with another key");
        } catch (e) {
            wantDecryptFailed($e);
        }
    }
    def token as string init encrypt(
        "PBES2-HS384+A192KW",
        "A256GCM",
        txt("x"),
        jwkOct(txt("right")),
        fastOptions());
    try {
        decrypt("PBES2-HS384+A192KW", "A256GCM", $token, jwkOct(txt("wrong")));
        missed("a wrong password");
    } catch (e) {
        wantDecryptFailed($e);
    }
}

# --- what the caller pinned -------------------------------------------------

func testTheHeaderNeverChoosesTheAlgorithm() {
    def k as string init jwkGenerate("A256KW");
    def token as string init encrypt("A256KW", "A256GCM", txt("x"), $k);
    try {
        decrypt("A256GCMKW", "A256GCM", $token, $k);
        missed("another alg");
    } catch (e) {
        wantHas($e, "input", "not the expected A256GCMKW");
    }
    try {
        decrypt("A256KW", "A128CBC-HS256", $token, $k);
        missed("another enc");
    } catch (e) {
        wantHas($e, "input", "not the expected A128CBC-HS256");
    }
    # A dir token read with the key as a key-wrap key (the reverse confusion).
    def dk as string init jwkGenerate("A256GCM");
    def dt as string init encrypt("dir", "A256GCM", txt("x"), $dk);
    try {
        decrypt("A256KW", "A256GCM", $dt, $dk);
        missed("dir as A256KW");
    } catch (e) {
        wantJose($e, "input");
    }
}

func testRefusedAlgorithms() {
    def k as string init jwkGenerate("A128KW");
    for (def alg in ["RSA1_5", "none", "", "A128KW2", "ECDH-SS"]) {
        try {
            encrypt($alg, "A128GCM", txt("x"), $k);
            missed("encrypt " + $alg);
        } catch (e) {
            wantJose($e, "unsupported");
        }
        try {
            decrypt($alg, "A128GCM", "a.b.c.d.e", $k);
            missed("decrypt " + $alg);
        } catch (e) {
            wantJose($e, "unsupported");
        }
    }
    try {
        encrypt("A128KW", "A128CBC", txt("x"), $k);
        missed("enc A128CBC");
    } catch (e) {
        wantJose($e, "unsupported");
    }
}

func testUnknownCritAndZipAreRefused() {
    def none as json.Value init json.map();
    def crit as json.Value init json.decode('{"alg":"A128KW","enc":"A128GCM","exp":1,"crit":["exp"]}');
    try {
        checkJweHeader("A128KW", "A128GCM", $crit, $crit, "");
        missed("crit exp");
    } catch (e) {
        wantJose($e, "unsupported");
    }
    def zip as json.Value init json.decode('{"alg":"A128KW","enc":"A128GCM","zip":"DEF"}');
    try {
        checkJweHeader("A128KW", "A128GCM", $zip, $zip, "");
        missed("zip");
    } catch (e) {
        wantJose($e, "unsupported");
    }
    checkJweHeader("A128KW", "A128GCM", $none, json.decode('{"alg":"A128KW","enc":"A128GCM"}'), "");
}

func testDecryptOptionsKidAndSize() {
    def k as string init jwkGenerate("A128KW");
    def o as EncryptOptions init EncryptOptions{};
    $o.kid = "one";
    def token as string init encrypt("A128KW", "A128GCM", txt("x"), $k, $o);
    def d as DecryptOptions init noDecrypt();
    $d.kid = "one";
    testing.assertEqual(strOf(decrypt("A128KW", "A128GCM", $token, $k, $d).plaintext), "x");
    $d.kid = "two";
    try {
        decrypt("A128KW", "A128GCM", $token, $k, $d);
        missed("kid two");
    } catch (e) {
        wantJose($e, "input");
    }
    $d.kid = "";
    $d.maxBytes = 20;
    try {
        decrypt("A128KW", "A128GCM", $token, $k, $d);
        missed("maxBytes");
    } catch (e) {
        testing.assertEqual($e.kind, "limit");
    }
}

func testMalformedJweInput() {
    def k as string init jwkGenerate("A128KW");
    def token as string init encrypt("A128KW", "A128GCM", txt("x"), $k);
    for (def bad in [
        "a.b.c.d",
        $token + ".x",
        "e30." + strings.split($token, ".")[1] + ".x=.y.z"
    ]) {
        try {
            decrypt("A128KW", "A128GCM", $bad, $k);
            missed($bad);
        } catch (e) {
            wantJose($e, "input");
        }
    }
    try {
        encrypt("A128KW", "A128GCM", txt("x"), $k, fastOptionsWithAad());
        missed("aad in compact");
    } catch (e) {
        wantJose($e, "input");
    }
    for (def jwe in [
        '[]',
        '{"iv":"AA","tag":"AA"}',
        '{"iv":"AA","tag":"AA","ciphertext":"","aad":""}',
        '{"iv":"AA","tag":"AA","ciphertext":"","recipients":[],"header":{}}',
        '{"iv":"AA","tag":"AA","ciphertext":"","recipients":[1]}'
    ]) {
        try {
            decryptJson("A128KW", "A128GCM", $jwe, $k, noDecrypt());
            missed($jwe);
        } catch (e) {
            wantJose($e, "input");
        }
    }
    try {
        decrypt("A128KW", "A128GCM", $token, jwkSet($k, "use", "sig"));
        missed("a signing key");
    } catch (e) {
        wantJose($e, "input");
    }
}

func fastOptionsWithAad() as EncryptOptions {
    def o as EncryptOptions init fastOptions();
    $o.aad = txt("a");
    return $o;
}

func testDuplicateHeaderMembersAcrossPartsAreRefused() {
    def doc as json.Value init cbDoc(CB_S5X11);
    def jwe as json.Value init json.get($doc, "/output/json_flat");
    $jwe = json.set($jwe, "/unprotected", json.decode('{"enc":"A128GCM","kid":"x"}'));
    try {
        decryptJson("A128KW", "A128GCM", json.encode($jwe), objAt($doc, "/input/key"), noDecrypt());
        missed("enc twice");
    } catch (e) {
        wantJose($e, "input");
    }
}

func testOptionsHaveDeclaredDefaults() {
    def e as EncryptOptions;
    testing.assertEqual($e.p2c, DEFAULT_P2C);
    testing.assertEqual(EncryptOptions{kid: "k"}.p2c, DEFAULT_P2C);
    def d as DecryptOptions;
    testing.assertEqual($d.maxP2c, MAX_P2C);
    testing.assertEqual($d.maxBytes, MAX_BYTES);
    testing.assertEqual(VerifyOptions{}.maxBytes, MAX_BYTES);
    # 0 still means the default for a cap.
    def k as string init jwkGenerate("A128KW");
    def token as string init encrypt("A128KW", "A128GCM", txt("x"), $k);
    testing.assertEqual(
        strOf(decrypt(
            "A128KW",
            "A128GCM",
            $token,
            $k,
            DecryptOptions{maxBytes: 0, maxP2c: 0}).plaintext),
        "x");
    # An omitted options argument is the struct made without fields.
    def pw as string init jwkOct(txt("pw"));
    def t2 as string init encrypt("PBES2-HS256+A128KW", "A128GCM", txt("x"), $pw);
    testing.assertEqual(json.asInt(json.decode(peekHeader($t2)), "/p2c"), DEFAULT_P2C);
}

func testNoCoreErrorKindEscapes() {
    # Representative malformed inputs reach the caller as a JoseError or a
    # "limit", never core's "json", "runtime", "crypto" or "convert".
    def pw as string init jwkOct(txt("pw"));
    def pb as string init encrypt("PBES2-HS256+A128KW", "A128GCM", txt("x"), $pw, fastOptions());
    def rsaE1 as string init json.encode(json.set(
        json.decode(jwkPublicOf(jwkGenerate("RSA-OAEP"))),
        "/e",
        json.scalar("AQ")));
    def inputs as list of string init [];
    try {
        encrypt("RSA-OAEP", "A128GCM", txt("x"), $rsaE1);
    } catch (e) {
        $inputs[] = $e.kind;
    }
    try {
        decrypt(
            "PBES2-HS256+A128KW",
            "A128GCM",
            withHeader($pb, "p2c", json.decode("1000.5")),
            $pw);
    } catch (e) {
        $inputs[] = $e.kind;
    }
    try {
        decrypt(
            "PBES2-HS256+A128KW",
            "A128GCM",
            withHeader($pb, "p2c", json.decode("123456789012345678901234567890")),
            $pw);
    } catch (e) {
        $inputs[] = $e.kind;
    }
    try {
        keyBytes('{"kty":"RSA","n":"' + b64(crypto.randBytes(256)) + '","e":"' +
            b64(crypto.randBytes(300)) + '"}');
    } catch (e) {
        $inputs[] = $e.kind;
    }
    try {
        jwkFromPem(txt("-----BEGIN PUBLIC KEY-----\nMAMCAQE=\n-----END PUBLIC KEY-----\n"));
    } catch (e) {
        $inputs[] = $e.kind;
    }
    testing.assertEqual(len($inputs), 5);
    for (def kind in $inputs) {
        testing.assertTrue($kind == "jose" or $kind == "limit");
    }
}
