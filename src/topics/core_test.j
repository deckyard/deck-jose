# SPDX-License-Identifier: LGPL-3.0-only
# SPDX-FileCopyrightText: Copyright (C) 2026 mplx <mplx@jennifer-lang.dev>
# pragma-jennifer-version: >=0.31.0

# jose - white-box tests for the core topic, and the helpers every topic's
# tests share. Spliced into jose_test.j via include.

include "fixtures/rfc_test.j";
include "fixtures/cookbook_test.j";

# --- shared helpers ---------------------------------------------------------

func hexb(s as string) as bytes {
    return encoding.fromText("hex", $s);
}

func txt(s as string) as bytes {
    return encoding.encode("utf-8", $s);
}

func strOf(b as bytes) as string {
    return encoding.decode("utf-8", $b);
}

# at reads a string of a cookbook document.
func at(doc as json.Value, p as string) as string {
    return json.asString($doc, $p);
}

# objAt is a sub-object of a cookbook document as JSON text.
func objAt(doc as json.Value, p as string) as string {
    return json.encode(json.get($doc, $p));
}

# missed marks a call that should have thrown; the catch's check then fails
# on the reason "missed".
func missed(what as string) {
    throw JoseError{kind: "jose", message: "not thrown: " + $what, reason: "missed"};
}

# wantJose checks a caught error is a JoseError with the reason; a failed
# decryption or verification carries one of the two fixed messages.
func wantJose(e as JoseError, reason as string) {
    testing.assertEqual($e.kind, "jose");
    testing.assertEqual($e.reason, $reason);
    if ($reason == "invalid") {
        testing.assertTrue($e.message == DECRYPT_FAILED or $e.message == VERIFY_FAILED);
    }
}

# wantDecryptFailed checks a caught error is the one decryption failure.
func wantDecryptFailed(e as JoseError) {
    testing.assertEqual($e.kind, "jose");
    testing.assertEqual($e.reason, "invalid");
    testing.assertEqual($e.message, DECRYPT_FAILED);
}

# wantVerifyFailed checks a caught error is the one verification failure.
func wantVerifyFailed(e as JoseError) {
    testing.assertEqual($e.kind, "jose");
    testing.assertEqual($e.reason, "invalid");
    testing.assertEqual($e.message, VERIFY_FAILED);
}

# wantHas checks a caught JoseError's reason and that its message has text.
func wantHas(e as JoseError, reason as string, text as string) {
    wantJose($e, $reason);
    testing.assertContains($e.message, $text);
}

# flipped is b with byte i's lowest bit flipped.
func flipped(b as bytes, i as int) as bytes {
    def out as bytes init $b;
    $out[$i] = $out[$i] ^ 1;
    return $out;
}

# --- core -------------------------------------------------------------------

func testBase64urlRoundTrips() {
    testing.assertEqual(b64(txt("hi?")), "aGk_");
    testing.assertEqual(unb64("aGk_", "x"), txt("hi?"));
    testing.assertEqual(unb64("", "x"), noBytes());
}

func testBase64urlRefusesOtherSpellings() {
    try {
        unb64("aGk=", "x");
        missed("call");
    } catch (e) {
        wantJose($e, "input");
    }
    try {
        unb64("QR", "x");
        missed("call");
    } catch (e) {
        wantJose($e, "input");
    }
    try {
        unb64("Q", "x");
        missed("call");
    } catch (e) {
        wantJose($e, "input");
    }
    try {
        unb64("a+k_", "x");
        missed("call");
    } catch (e) {
        wantJose($e, "input");
    }
}

func testShownKeepsOnlyShortNames() {
    testing.assertEqual(shown("A128KW"), "A128KW");
    testing.assertEqual(shown("PBES2-HS256+A128KW"), "PBES2-HS256+A128KW");
    testing.assertEqual(shown("a\nb"), "(other)");
    testing.assertEqual(shown(strings.replicate("A", 25)), "(other)");
    testing.assertEqual(shown(""), "(other)");
}

# A header with alg and enc, plus members of its own up to n in all.
func wideHeader(n as int, prefix as string) as string {
    def items as list of string init ['"alg":"A128KW"', '"enc":"A128GCM"'];
    for (def i in 2..$n) {
        $items[] = '"' + $prefix + convert.toString($i) + '":0';
    }
    return "\{" + strings.join($items, ",") + "\}";
}

func peekWide(n as int) as string {
    return peekHeader(b64(utf8(wideHeader($n, "k"))) + ".AAAA.AAAA.AAAA.AAAA");
}

func decryptWide(n as int) {
    decrypt(
        "A128KW",
        "A128GCM",
        b64(utf8(wideHeader($n, "k"))) + ".AAAA.AAAA.AAAA.AAAA",
        jwkGenerate("A128KW"));
}

func decryptJsonWide(members as int, own as int) {
    def rest as json.Value init json.map();
    for (def i in 0..$own) {
        $rest = json.set($rest, "/u" + convert.toString($i), 0);
    }
    def doc as json.Value init json.map({
        "protected": b64(utf8(wideHeader($members, "k"))),
        "iv": "AAAA",
        "ciphertext": "AAAA",
        "tag": "AAAA",
        "encrypted_key": "AAAA"
    });
    decryptJson(
        "A128KW",
        "A128GCM",
        json.encode(json.set($doc, "/header", $rest)),
        jwkGenerate("A128KW"));
}

func verifyWide(n as int) {
    verify(
        "HS256",
        b64(utf8(strings.replace(wideHeader($n, "k"), "A128KW", "HS256"))) + ".AAAA.AAAA",
        jwkGenerate("HS256"));
}

func testHeaderMembersAreCapped() {
    def most as int init MAX_HEADER_MEMBERS;
    testing.assertEqual(json.length(json.decode(peekWide($most))), $most);
    testing.assertThrowsArgs("peekWide", [$most + 1], "limit");
    testing.assertThrowsArgs("decryptWide", [$most], "jose");
    testing.assertThrowsArgs("decryptWide", [$most + 1], "limit");
    testing.assertThrowsArgs("verifyWide", [$most], "jose");
    testing.assertThrowsArgs("verifyWide", [$most + 1], "limit");
    # the parts of one header count together
    testing.assertThrowsArgs("decryptJsonWide", [$most - 5, 5], "jose");
    testing.assertThrowsArgs("decryptJsonWide", [$most - 5, 6], "limit");
}

func testMergeHeadersRefusesADuplicate() {
    def a as json.Value init json.decode('{"alg":"A128KW"}');
    def b as json.Value init json.decode('{"kid":"1"}');
    testing.assertEqual(json.encode(mergeHeaders([$a, $b])), '{"alg":"A128KW","kid":"1"}');
    try {
        mergeHeaders([$a, json.decode('{"alg":"dir"}')]);
        missed("call");
    } catch (e) {
        wantJose($e, "input");
    }
}

func testCritMustBeProtectedKnownAndPresent() {
    def none as json.Value init json.map();
    def p as json.Value init json.decode('{"b64":false,"crit":["b64"]}');
    checkCrit($p, $p, ["b64"]);
    checkCrit($none, $none, []);
    try {
        checkCrit($none, $p, ["b64"]);
        missed("call");
    } catch (e) {
        wantJose($e, "input");
    }
    try {
        checkCrit($p, $p, []);
        missed("call");
    } catch (e) {
        wantJose($e, "unsupported");
    }
    def absent as json.Value init json.decode('{"crit":["b64"]}');
    try {
        checkCrit($absent, $absent, ["b64"]);
        missed("call");
    } catch (e) {
        wantJose($e, "input");
    }
    def empty as json.Value init json.decode('{"crit":[]}');
    try {
        checkCrit($empty, $empty, ["b64"]);
        missed("call");
    } catch (e) {
        wantJose($e, "input");
    }
    def twice as json.Value init json.decode('{"b64":false,"crit":["b64","b64"]}');
    try {
        checkCrit($twice, $twice, ["b64"]);
        missed("call");
    } catch (e) {
        wantJose($e, "input");
    }
    def notList as json.Value init json.decode('{"crit":"b64","b64":false}');
    try {
        checkCrit($notList, $notList, ["b64"]);
        missed("call");
    } catch (e) {
        wantJose($e, "input");
    }
}

func testParseObjectRefusesOtherJson() {
    try {
        parseObject("[1]", "x");
        missed("call");
    } catch (e) {
        wantJose($e, "input");
    }
    try {
        parseObject('{', "x");
        missed("call");
    } catch (e) {
        wantJose($e, "input");
    }
    try {
        parseObject('{"a":1,"a":2}', "x");
        missed("call");
    } catch (e) {
        wantJose($e, "input");
    }
}

func testMemberChecksTypes() {
    def v as json.Value init json.decode('{"a":"x","b":1}');
    testing.assertEqual(member($v, "a", "v"), "x");
    testing.assertEqual(member($v, "c", "v"), "");
    try {
        member($v, "b", "v");
        missed("call");
    } catch (e) {
        wantJose($e, "input");
    }
    try {
        requiredMember($v, "c", "v");
        missed("call");
    } catch (e) {
        wantJose($e, "input");
    }
}

func testPeekHeaderReadsCompactTokens() {
    testing.assertEqual(peekHeader(RFC7516_A3_TOKEN), '{"alg":"A128KW","enc":"A128CBC-HS256"}');
    testing.assertEqual(peekHeader(RFC8037_A4_JWS), '{"alg":"EdDSA"}');
    try {
        peekHeader("a.b");
        missed("call");
    } catch (e) {
        wantJose($e, "input");
    }
    try {
        peekHeader("e30.e30.e30.e30");
        missed("call");
    } catch (e) {
        wantJose($e, "input");
    }
    try {
        peekHeader("WzFd.x.y");
        missed("call");
    } catch (e) {
        wantJose($e, "input");
    }
}

func testSizeCapIsALimit() {
    try {
        requireSize("12345", 4, "x");
        missed("call");
    } catch (e) {
        testing.assertEqual($e.kind, "limit");
    }
    requireSize("1234", 4, "x");
    try {
        requireSize("1", -1, "x");
        missed("call");
    } catch (e) {
        wantJose($e, "input");
    }
    testing.assertEqual(capBytes(0), MAX_BYTES);
}

func testPointerEscapesNames() {
    testing.assertEqual(ptr("a/b~c"), "/a~1b~0c");
}
