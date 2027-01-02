# SPDX-License-Identifier: LGPL-3.0-only
# SPDX-FileCopyrightText: Copyright (C) 2026 mplx <mplx@jennifer-lang.dev>
# pragma-jennifer-version: >=0.31.0

# jose - JSON Web Signature (RFC 7515) beyond core jwt: any payload, the
# flattened and general JSON serialisation with several signatures, detached
# payloads and unencoded payloads (RFC 7797). Spliced into jose.j via include -
# not a standalone module.

/** The JWS algorithms the deck supports. */
export def const SIG_ALGS as list of string init [
    "HS256",
    "HS384",
    "HS512",
    "RS256",
    "RS384",
    "RS512",
    "PS256",
    "PS384",
    "PS512",
    "ES256",
    "ES384",
    "ES512",
    "EdDSA",
    "ML-DSA-44",
    "ML-DSA-65",
    "ML-DSA-87"
];

/**
 * Settings for a signature: a literal names only the fields it changes;
 * every default is the zero value.
 *
 * @field kid {string} the `kid` header member ("" for none; in `signJson` each `Signer` has its own)
 * @field typ {string} the `typ` header member ("" for none)
 * @field cty {string} the `cty` header member ("" for none)
 * @field detached {bool} leave the payload out of the JWS (RFC 7515 Appendix F)
 * @field unencoded {bool} sign the payload as it is (`"b64": false`, listed in `crit`, RFC 7797)
 */
export def struct SignOptions {
    kid as string init "",
    typ as string init "",
    cty as string init "",
    detached as bool init false,
    unencoded as bool init false
};

/**
 * Settings for a verification: a literal names only the fields it changes.
 * `maxBytes` follows the deck rule for caps: 0 is the default,
 * `math.MAX_INT` no cap, a negative number is refused.
 *
 * @field kid {string} accept only a signature with this `kid` ("" for any)
 * @field payload {bytes} the payload of a detached JWS
 * @field detached {bool} the JWS is detached: its payload is `payload`
 * @field maxBytes {int} the largest JWS accepted, in bytes (default `MAX_BYTES`)
 */
export def struct VerifyOptions {
    kid as string init "",
    payload as bytes init NO_BYTES,
    detached as bool init false,
    maxBytes as int init MAX_BYTES
};

/**
 * One signer of a general JSON JWS.
 *
 * @field alg {string} its algorithm (`SIG_ALGS`)
 * @field jwk {string} its private key (`oct` for `HS*`)
 * @field kid {string} the `kid` of its unprotected header ("" for none)
 */
export def struct Signer {
    alg as string,
    jwk as string,
    kid as string
};

/**
 * A verified JWS.
 *
 * @field payload {bytes} the payload
 * @field header {string} the JOSE header of the signature that verified, as JSON
 */
export def struct Verified {
    payload as bytes,
    header as string
};

func requireSigAlg(alg as string) {
    if (lists.contains(SIG_ALGS, $alg)) {
        return;
    }
    if ($alg == "none" or $alg == "") {
        failUnsupported("alg \"none\" (an unsecured JWS) is refused");
    }
    failUnsupported("signature algorithm " + shown($alg) + " is not supported");
}

func shaOf(alg as string) as string {
    if (strings.endsWith($alg, "384")) {
        return "sha384";
    }
    if (strings.endsWith($alg, "512")) {
        return "sha512";
    }
    return "sha256";
}

func esCurve(alg as string) as string {
    match ($alg) {
        when "ES384" { return "P-384"; }
        when "ES512" { return "P-521"; }
        else { return "P-256"; }
    }
}

# hmacKey enforces RFC 7518 3.2: an HS* key is at least as long as the hash.
func hmacKey(j as json.Value, alg as string) as bytes {
    def k as bytes init octKey($j, $alg);
    def need as int init 32;
    if ($alg == "HS384") {
        $need = 48;
    } elseif ($alg == "HS512") {
        $need = 64;
    }
    if (len($k) < $need) {
        failInput($alg + " needs a key of at least " + convert.toString($need) +
            " bytes (RFC 7518 3.2)");
    }
    return $k;
}

func cryptoSigName(alg as string) as string {
    if (strings.startsWith($alg, "RS")) {
        return "rsa-pkcs1-" + shaOf($alg);
    }
    if (strings.startsWith($alg, "PS")) {
        return "rsa-pss-" + shaOf($alg);
    }
    if (strings.startsWith($alg, "ES")) {
        return "ecdsa-" + shaOf($alg);
    }
    if (lists.contains(AKP_ALGS, $alg)) {
        return AKP_CORE[lists.indexOf(AKP_ALGS, $alg)];
    }
    return "ed25519";
}

# signBytes signs a JWS signing input.
func signBytes(alg as string, input as bytes, j as json.Value) as bytes {
    requireUse($j, "sig", $alg);
    if (strings.startsWith($alg, "HS")) {
        return hash.hmac(shaOf($alg), $input, hmacKey($j, $alg));
    }
    def key as bytes;
    if (strings.startsWith($alg, "ES")) {
        $key = ecPrivatePem($j, esCurve($alg), $alg);
    } elseif ($alg == "EdDSA") {
        $key = okpPrivate($j, "Ed25519", $alg);
    } elseif (lists.contains(AKP_ALGS, $alg)) {
        $key = akpPrivate($j, $alg, $alg);
    } else {
        $key = rsaPrivatePem($j, $alg);
    }
    return crypto.sign(cryptoSigName($alg), $input, $key);
}

# checkBytes verifies a signature over a JWS signing input; HMAC tags compare
# in constant time.
func checkBytes(alg as string, input as bytes, sig as bytes, j as json.Value) as bool {
    requireUse($j, "sig", $alg);
    if (strings.startsWith($alg, "HS")) {
        return hash.equal(hash.hmac(shaOf($alg), $input, hmacKey($j, $alg)), $sig);
    }
    def key as bytes;
    if (strings.startsWith($alg, "ES")) {
        $key = ecPublicPem($j, esCurve($alg), $alg);
    } elseif ($alg == "EdDSA") {
        $key = okpPublic($j, "Ed25519", $alg);
    } elseif (lists.contains(AKP_ALGS, $alg)) {
        $key = akpPublic($j, $alg, $alg);
    } else {
        $key = rsaPublicPem($j, $alg);
    }
    return crypto.verify(cryptoSigName($alg), $input, $sig, $key);
}

# sigHeader is the protected header of one signature.
func sigHeader(alg as string, kid as string, opts as SignOptions) as json.Value {
    def h as json.Value init json.map();
    $h = setString($h, "alg", $alg);
    if ($kid != "") {
        $h = setString($h, "kid", $kid);
    }
    if ($opts.typ != "") {
        $h = setString($h, "typ", $opts.typ);
    }
    if ($opts.cty != "") {
        $h = setString($h, "cty", $opts.cty);
    }
    if ($opts.unencoded) {
        $h = json.set($h, "/b64", json.scalar(false));
        $h = json.set($h, "/crit", json.list(["b64"]));
    }
    return $h;
}

# signingInput is RFC 7515 5.1 step 5, or RFC 7797 3 for an unencoded payload.
func signingInput(protected as string, payload as bytes, encoded as bool) as bytes {
    if ($encoded) {
        return utf8($protected + "." + b64($payload));
    }
    return binary.concat(utf8($protected + "."), $payload);
}

# payloadText is the payload as the JWS carries it.
func payloadText(payload as bytes, encoded as bool) as string {
    if ($encoded) {
        return b64($payload);
    }
    return textOf($payload, "an unencoded payload");
}

# signOne signs for one signer and returns the protected header text and the
# signature.
func signOne(
    alg as string,
    payload as bytes,
    jwk as string,
    kid as string,
    opts as SignOptions) as list of string {
    requireSigAlg($alg);
    def j as json.Value init parseJwk($jwk);
    def protected as string init b64(utf8(json.encode(sigHeader($alg, $kid, $opts))));
    def sig as bytes init signBytes(
        $alg,
        signingInput($protected, $payload, not $opts.unencoded),
        $j);
    return [$protected, b64($sig)];
}

/**
 * Sign a payload into a compact JWS. For JWTs, core `jwt.sign` does the same
 * with the claims checks; this signs any bytes. A detached payload leaves
 * the middle segment empty; an unencoded payload (RFC 7797) must be UTF-8
 * and, unless detached, free of `.`.
 *
 * @param alg {string} the algorithm (`SIG_ALGS`)
 * @param payload {bytes} the payload
 * @param jwk {string} the private key (`oct` for `HS*`)
 * @param opts? {SignOptions} the settings; left out, the defaults
 * @return {string} the three-segment token
 * @throws {JoseError} reason `"unsupported"` for `none` or another algorithm,
 *   `"input"` for a key that does not fit it or an unencoded payload compact
 *   serialisation cannot carry
 * @example
 *   def jws as string init jose.sign("EdDSA", encoding.encode("utf-8", "hi"), $key);
 */
export func sign(alg as string, payload as bytes, jwk as string, opts? as SignOptions) as string {
    def parts as list of string init signOne($alg, $payload, $jwk, $opts.kid, $opts);
    if ($opts.detached) {
        return $parts[0] + ".." + $parts[1];
    }
    def text as string init payloadText($payload, not $opts.unencoded);
    if (strings.contains($text, ".")) {
        failInput("an unencoded payload with a \".\" needs a detached or JSON JWS");
    }
    return $parts[0] + "." + $text + "." + $parts[1];
}

/**
 * Sign into a flattened JSON JWS (RFC 7515 7.2.2), every header member
 * protected.
 *
 * @param alg {string} the algorithm (`SIG_ALGS`)
 * @param payload {bytes} the payload
 * @param jwk {string} the private key
 * @param opts? {SignOptions} the settings; left out, the defaults
 * @return {string} the JWS as JSON
 * @throws {JoseError} as `sign`
 */
export func signFlat(
    alg as string,
    payload as bytes,
    jwk as string,
    opts? as SignOptions) as string {
    def parts as list of string init signOne($alg, $payload, $jwk, $opts.kid, $opts);
    def out as json.Value init json.map();
    if (not $opts.detached) {
        $out = setString($out, "payload", payloadText($payload, not $opts.unencoded));
    }
    $out = setString($out, "protected", $parts[0]);
    $out = setString($out, "signature", $parts[1]);
    return json.encode($out);
}

/**
 * Sign into a general JSON JWS (RFC 7515 7.2.1) with one signature per
 * signer. Each signature's protected header holds its `alg` (and `typ`,
 * `cty`, `b64`, `crit` from the settings); its unprotected header holds the
 * signer's `kid`.
 *
 * @param payload {bytes} the payload
 * @param signers {list of Signer} 1 to `MAX_ENTRIES` signers
 * @param opts? {SignOptions} the settings; `kid` must be "" (it is per signer)
 * @return {string} the JWS as JSON
 * @throws {JoseError} as `sign`, and reason `"input"` for no signers; kind
 *   `"limit"` past `MAX_ENTRIES`
 */
export func signJson(payload as bytes, signers as list of Signer, opts? as SignOptions) as string {
    if (len($signers) == 0) {
        failInput("signJson needs at least one signer");
    }
    if (len($signers) > MAX_ENTRIES) {
        failLimit("more than " + convert.toString(MAX_ENTRIES) + " signers");
    }
    if ($opts.kid != "") {
        failInput("signJson takes each kid in its Signer");
    }
    def sigs as list of json.Value init [];
    for (def s in $signers) {
        def parts as list of string init signOne($s.alg, $payload, $s.jwk, "", $opts);
        def e as json.Value init json.map();
        $e = setString($e, "protected", $parts[0]);
        if ($s.kid != "") {
            def hdr as json.Value init json.map();
            $e = json.set($e, "/header", setString($hdr, "kid", $s.kid));
        }
        $e = setString($e, "signature", $parts[1]);
        $sigs[] = $e;
    }
    def out as json.Value init json.map();
    if (not $opts.detached) {
        $out = setString($out, "payload", payloadText($payload, not $opts.unencoded));
    }
    $out = json.set($out, "/signatures", json.list($sigs));
    return json.encode($out);
}

# --- verification -----------------------------------------------------------

# encodedFlag reads and checks b64 (RFC 7797 3 and 6): a boolean, in the
# protected header and listed in crit; absent means true.
func encodedFlag(protected as json.Value, h as json.Value) as bool {
    if (not json.has($h, "/b64")) {
        return true;
    }
    if (not json.has($protected, "/b64") or json.typeOf($h, "/b64") != "bool") {
        failInput("\"b64\" must be a boolean in the protected header");
    }
    if (not json.has($protected, "/crit")) {
        failInput("\"b64\" must be listed in \"crit\" (RFC 7797 6)");
    }
    def listed as bool init false;
    if (json.typeOf($protected, "/crit") == "list") {
        for (def i in 0..json.length($protected, "/crit")) {
            if (json.typeOf($protected, "/crit/{$i}") == "string" and
                json.asString($protected, "/crit/{$i}") == "b64") {
                $listed = true;
            }
        }
    }
    if (not $listed) {
        failInput("\"b64\" must be listed in \"crit\" (RFC 7797 6)");
    }
    return json.asBool($h, "/b64");
}

func checkJwsHeader(alg as string, protected as json.Value, h as json.Value, kid as string) {
    def got as string init member($h, "alg", "the header");
    if ($got != $alg) {
        failInput("the signature's alg is " + shown($got) + ", not the expected " + $alg);
    }
    checkCrit($protected, $h, ["b64"]);
    if ($kid != "" and member($h, "kid", "the header") != $kid) {
        failInput("the signature's kid is not the expected one");
    }
}

/**
 * Verify a compact JWS and return its payload. `alg` is the one the caller
 * accepts; a header naming another is refused. A `crit` other than `b64` is
 * refused. A detached JWS takes its payload from `opts`, with
 * `opts.detached` set. An empty middle segment is also an empty payload, so
 * a detached JWS verified without `opts.detached` is checked against the
 * empty payload and fails with the one verification failure.
 *
 * @param alg {string} the algorithm the caller accepts
 * @param jws {string} the three-segment token
 * @param jwk {string} the public key (`oct` for `HS*`)
 * @param opts? {VerifyOptions} the settings; left out, the defaults
 * @return {Verified} the payload and the header
 * @throws {JoseError} reason `"invalid"` for a signature that does not
 *   verify (one message); `"input"` for a malformed token, another alg, a
 *   bad key, a payload in the JWS with `opts.detached`, or an empty one
 *   with `opts.payload` but no `opts.detached`; `"unsupported"` for `none`, an unknown
 *   `crit` or algorithm; kind `"limit"` past `maxBytes` or
 *   `MAX_HEADER_MEMBERS`
 * @example
 *   def v as jose.Verified init jose.verify("EdDSA", $jws, $publicJwk);
 */
export func verify(
    alg as string,
    jws as string,
    jwk as string,
    opts? as VerifyOptions) as Verified {
    requireSigAlg($alg);
    def j as json.Value init parseJwk($jwk);
    requireSize($jws, $opts.maxBytes, "the JWS");
    def parts as list of string init strings.split($jws, ".");
    if (len($parts) != 3) {
        failInput("a compact JWS has three segments");
    }
    def protected as json.Value init headerOf($parts[0], "the protected header");
    checkJwsHeader($alg, $protected, $protected, $opts.kid);
    def encoded as bool init encodedFlag($protected, $protected);
    def payload as bytes init payloadOf($parts[1], true, $encoded, $opts);
    def sig as bytes init unb64($parts[2], "the signature");
    if (not checkBytes($alg, signingInput($parts[0], $payload, $encoded), $sig, $j)) {
        failVerify();
    }
    return Verified{payload: $payload, header: json.encode($protected)};
}

# payloadOf reads the payload a JWS carries, or the detached one.
func payloadOf(text as string, present as bool, encoded as bool, opts as VerifyOptions) as bytes {
    if ($opts.detached) {
        if ($present and $text != "") {
            failInput("the JWS carries a payload, but a detached one was expected");
        }
        return $opts.payload;
    }
    if (not $present or ($text == "" and len($opts.payload) > 0)) {
        failInput("the JWS is detached: set opts.detached and opts.payload");
    }
    if ($encoded) {
        return unb64($text, "the payload");
    }
    return utf8($text);
}

/**
 * Verify a JSON JWS, general or flattened (RFC 7515 7.2). The signatures
 * whose header names `alg` (and `opts.kid`, when set) are checked with the
 * key; the first that verifies wins. Every signature must agree on `b64`.
 *
 * @param alg {string} the algorithm the caller accepts
 * @param jws {string} the JWS as JSON
 * @param jwk {string} the public key
 * @param opts? {VerifyOptions} the settings; left out, the defaults
 * @return {Verified} the payload and the verified signature's header
 * @throws {JoseError} as `verify`, reason `"input"` for a JWS without a
 *   payload member and without `opts.detached`, and reason `"input"` when no
 *   signature uses `alg`; kind `"limit"` past `MAX_ENTRIES` signatures
 */
export func verifyJson(
    alg as string,
    jws as string,
    jwk as string,
    opts? as VerifyOptions) as Verified {
    requireSigAlg($alg);
    def j as json.Value init parseJwk($jwk);
    requireSize($jws, $opts.maxBytes, "the JWS");
    def doc as json.Value init parseObject($jws, "the JWS");
    def entries as list of json.Value init jwsEntries($doc);
    def present as bool init json.has($doc, "/payload");
    def text as string init member($doc, "payload", "the JWS");
    # RFC 7797 3: b64 is the same for every signature; read it from each.
    def flags as list of bool init [];
    def protectedTexts as list of string init [];
    def headers as list of json.Value init [];
    def protecteds as list of json.Value init [];
    for (def e in $entries) {
        def pt as string init member($e, "protected", "the signature");
        def p as json.Value init headerOf($pt, "the protected header");
        def h as json.Value init mergeHeaders([$p, optionalObject($e, "header", "the signature")]);
        $flags[] = encodedFlag($p, $h);
        $protectedTexts[] = $pt;
        $protecteds[] = $p;
        $headers[] = $h;
    }
    for (def f in $flags) {
        if ($f != $flags[0]) {
            failInput("the signatures disagree on \"b64\"");
        }
    }
    def payload as bytes init payloadOf($text, $present, $flags[0], $opts);
    def tried as int init 0;
    for (def i in 0..len($entries)) {
        def h as json.Value init $headers[$i];
        if (member($h, "alg", "the header") == $alg and
            ($opts.kid == "" or member($h, "kid", "the header") == $opts.kid)) {
            $tried = $tried + 1;
            checkJwsHeader($alg, $protecteds[$i], $h, $opts.kid);
            def sig as bytes init unb64(
                requiredMember($entries[$i], "signature", "the signature"),
                "the signature");
            if (checkBytes(
                $alg,
                signingInput($protectedTexts[$i], $payload, $flags[0]),
                $sig,
                $j)) {
                return Verified{payload: $payload, header: json.encode($h)};
            }
        }
    }
    if ($tried == 0) {
        failInput("no signature of the JWS uses " + $alg + " (with the expected kid)");
    }
    failVerify();
}

# jwsEntries is the signatures of a general JWS, or the flattened JWS itself
# as its one signature.
func jwsEntries(doc as json.Value) as list of json.Value {
    if (not json.has($doc, "/signatures")) {
        if (not json.has($doc, "/signature")) {
            failInput("the JWS has no signature");
        }
        return [$doc];
    }
    if (json.has($doc, "/signature") or json.has($doc, "/protected") or json.has($doc, "/header")) {
        failInput("a JWS is either general (signatures) or flattened (protected, header, signature)");
    }
    if (json.typeOf($doc, "/signatures") != "list" or json.length($doc, "/signatures") == 0) {
        failInput("the JWS's signatures must be a non-empty list");
    }
    def n as int init json.length($doc, "/signatures");
    if ($n > MAX_ENTRIES) {
        failLimit("more than " + convert.toString(MAX_ENTRIES) + " signatures");
    }
    def out as list of json.Value init [];
    for (def i in 0..$n) {
        if (json.typeOf($doc, "/signatures/{$i}") != "map") {
            failInput("a JWS signature is not a JSON object");
        }
        $out[] = json.get($doc, "/signatures/{$i}");
    }
    return $out;
}
