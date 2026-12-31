# SPDX-License-Identifier: LGPL-3.0-only
# SPDX-FileCopyrightText: Copyright (C) 2026 mplx <mplx@jennifer-lang.dev>
# pragma-jennifer-version: >=0.31.0

# jose - JSON Web Encryption (RFC 7516): compact, flattened and general JSON
# serialisation. Spliced into jose.j via include - not a standalone module.

/**
 * Settings for an encryption: a literal names only the fields it changes
 * (`jose.EncryptOptions{kid: "k1"}`); the rest keep their defaults.
 *
 * @field kid {string} the `kid` header member ("" for none; in `encryptJson` each `Recipient` has its own)
 * @field typ {string} the `typ` header member ("" for none)
 * @field cty {string} the `cty` header member ("" for none)
 * @field p2c {int} the PBES2 iteration count, `MIN_P2C` to 10^8 (default `DEFAULT_P2C`)
 * @field apu {bytes} the ECDH-ES PartyUInfo (`apu`), empty for none
 * @field apv {bytes} the ECDH-ES PartyVInfo (`apv`), empty for none
 * @field aad {bytes} additional authenticated data, JSON serialisation only (empty for none)
 */
export def struct EncryptOptions {
    kid as string init "",
    typ as string init "",
    cty as string init "",
    p2c as int init DEFAULT_P2C,
    apu as bytes init NO_BYTES,
    apv as bytes init NO_BYTES,
    aad as bytes init NO_BYTES
};

/**
 * Settings for a decryption: a literal names only the fields it changes.
 * The caps follow the deck rule: 0 is the default, `math.MAX_INT` the most
 * the deck allows (no cap for `maxBytes`; 10^8, the hard maximum, for
 * `maxP2c`), a negative number is refused.
 *
 * @field kid {string} accept only a token (or JSON recipient) with this `kid` ("" for any)
 * @field maxP2c {int} the highest PBES2 work accepted: the `p2c` of one recipient and the sum over
 *   the recipients a JSON JWE has tried, `MIN_P2C` to 10^8 (default `MAX_P2C`)
 * @field maxBytes {int} the largest token accepted, in bytes (default `MAX_BYTES`)
 */
export def struct DecryptOptions {
    kid as string init "",
    maxP2c as int init MAX_P2C,
    maxBytes as int init MAX_BYTES
};

/**
 * One recipient of a general JSON JWE.
 *
 * @field alg {string} its key management algorithm
 * @field jwk {string} its key (public, for the asymmetric algorithms)
 * @field kid {string} the `kid` of its per-recipient header ("" for none)
 */
export def struct Recipient {
    alg as string,
    jwk as string,
    kid as string
};

/**
 * A decrypted JWE.
 *
 * @field plaintext {bytes} the content
 * @field header {string} the JOSE header as JSON: the protected, shared and per-recipient members together
 */
export def struct Decrypted {
    plaintext as bytes,
    header as string
};

# The parts of a JWE with one recipient, base64url-ready.
def struct JweParts {
    protected as string,
    encryptedKey as bytes,
    iv as bytes,
    ciphertext as bytes,
    tag as bytes,
    aad as string
};

# aadText is RFC 7516 5.1 step 14: the protected header's base64url, then
# "." and the aad's when there is one.
func aadText(protected as string, aad as string) as string {
    if ($aad == "") {
        return $protected;
    }
    return $protected + "." + $aad;
}

# encryptionKey reads and checks the key for one recipient. A dir key may
# name its content algorithm as its alg (RFC 7520 5.6 does).
func encryptionKey(alg as string, enc as string, jwk as string) as json.Value {
    requireKeyAlg($alg);
    def j as json.Value init parseJwk($jwk);
    if ($alg == "dir" and member($j, "alg", "the JWK") == $enc) {
        requireUse($j, "enc", $enc);
    } else {
        requireUse($j, "enc", $alg);
    }
    return $j;
}

# sealOne is compact and flattened encryption: every header member in the
# protected header.
func sealOne(
    alg as string,
    enc as string,
    plaintext as bytes,
    jwk as string,
    opts as EncryptOptions,
    eph as bytes) as JweParts {
    requireEnc($enc);
    def j as json.Value init encryptionKey($alg, $enc, $jwk);
    def w as Wrapped init wrapKey($alg, $enc, $j, crypto.randBytes(encKeyLen($enc)), $opts, $eph);
    def h as json.Value init json.map();
    $h = setString($h, "alg", $alg);
    $h = setString($h, "enc", $enc);
    $h = addOptional($h, $opts);
    $h = mergeHeaders([$h, $w.params]);
    def protected as string init b64(utf8(json.encode($h)));
    def aad as string init "";
    if (len($opts.aad) > 0) {
        $aad = b64($opts.aad);
    }
    def iv as bytes init crypto.randBytes(encIvLen($enc));
    def s as Sealed init sealContent(
        $enc,
        $w.cek,
        $iv,
        utf8(aadText($protected, $aad)),
        $plaintext);
    return JweParts{
        protected: $protected,
        encryptedKey: $w.encryptedKey,
        iv: $iv,
        ciphertext: $s.ciphertext,
        tag: $s.tag,
        aad: $aad
    };
}

func addOptional(h as json.Value, opts as EncryptOptions) as json.Value {
    def out as json.Value init $h;
    if ($opts.kid != "") {
        $out = setString($out, "kid", $opts.kid);
    }
    if ($opts.typ != "") {
        $out = setString($out, "typ", $opts.typ);
    }
    if ($opts.cty != "") {
        $out = setString($out, "cty", $opts.cty);
    }
    return $out;
}

/**
 * Encrypt into a compact JWE (RFC 7516 7.1). Compact serialisation has no
 * `aad`: a non-empty `opts.aad` is refused.
 *
 * @param alg {string} the key management algorithm (`KEY_ALGS`)
 * @param enc {string} the content encryption algorithm (`CONTENT_ALGS`)
 * @param plaintext {bytes} the content
 * @param jwk {string} the recipient's key: public for `RSA-OAEP*` and `ECDH-ES*`, `oct` otherwise
 * @param opts? {EncryptOptions} the settings; left out, the defaults
 * @return {string} the five-segment token
 * @throws {JoseError} reason `"unsupported"` for a refused algorithm,
 *   `"input"` for a key that does not fit it, an `aad`, or a `p2c` outside
 *   `MIN_P2C` to 10^8
 * @example
 *   def kek as string init jose.jwkGenerate("A256KW");
 *   def token as string init jose.encrypt("A256KW", "A256GCM", encoding.encode("utf-8", "hi"), $kek);
 */
export func encrypt(
    alg as string,
    enc as string,
    plaintext as bytes,
    jwk as string,
    opts? as EncryptOptions) as string {
    if (len($opts.aad) > 0) {
        failInput("aad needs the JSON serialisation (encryptFlat, encryptJson)");
    }
    def p as JweParts init sealOne($alg, $enc, $plaintext, $jwk, $opts, noBytes());
    return compactOf($p);
}

func compactOf(p as JweParts) as string {
    return strings.join(
        [
            $p.protected,
            b64($p.encryptedKey),
            b64($p.iv),
            b64($p.ciphertext),
            b64($p.tag)
        ],
        ".");
}

/**
 * Encrypt into a flattened JSON JWE (RFC 7516 7.2.2): one recipient, every
 * header member protected, `aad` allowed.
 *
 * @param alg {string} the key management algorithm (`KEY_ALGS`)
 * @param enc {string} the content encryption algorithm (`CONTENT_ALGS`)
 * @param plaintext {bytes} the content
 * @param jwk {string} the recipient's key
 * @param opts? {EncryptOptions} the settings; left out, the defaults
 * @return {string} the JWE as JSON
 * @throws {JoseError} as `encrypt`
 */
export func encryptFlat(
    alg as string,
    enc as string,
    plaintext as bytes,
    jwk as string,
    opts? as EncryptOptions) as string {
    return flatOf(sealOne($alg, $enc, $plaintext, $jwk, $opts, noBytes()));
}

func flatOf(p as JweParts) as string {
    def out as json.Value init json.map();
    $out = setString($out, "protected", $p.protected);
    if (len($p.encryptedKey) > 0) {
        $out = setString($out, "encrypted_key", b64($p.encryptedKey));
    }
    $out = addContent($out, $p);
    return json.encode($out);
}

func addContent(out as json.Value, p as JweParts) as json.Value {
    def o as json.Value init $out;
    if ($p.aad != "") {
        $o = setString($o, "aad", $p.aad);
    }
    $o = setString($o, "iv", b64($p.iv));
    $o = setString($o, "ciphertext", b64($p.ciphertext));
    $o = setString($o, "tag", b64($p.tag));
    return $o;
}

/**
 * Encrypt into a general JSON JWE (RFC 7516 7.2.1) for one or more
 * recipients, each with its own algorithm and key. The protected header holds
 * `enc`, `typ` and `cty`; each recipient's header holds its `alg`, `kid` and
 * key management members. `dir` and `ECDH-ES` (direct) serve one recipient
 * only.
 *
 * @param enc {string} the content encryption algorithm (`CONTENT_ALGS`)
 * @param plaintext {bytes} the content
 * @param recipients {list of Recipient} 1 to `MAX_ENTRIES` recipients
 * @param opts? {EncryptOptions} the settings; `kid` must be "" (it is per recipient)
 * @return {string} the JWE as JSON
 * @throws {JoseError} as `encrypt`, and reason `"input"` for no
 *   recipients or a direct mode among several; kind `"limit"` past `MAX_ENTRIES`
 */
export func encryptJson(
    enc as string,
    plaintext as bytes,
    recipients as list of Recipient,
    opts? as EncryptOptions) as string {
    requireEnc($enc);
    if (len($recipients) == 0) {
        failInput("encryptJson needs at least one recipient");
    }
    if (len($recipients) > MAX_ENTRIES) {
        failLimit("more than " + convert.toString(MAX_ENTRIES) + " recipients");
    }
    if ($opts.kid != "") {
        failInput("encryptJson takes each kid in its Recipient");
    }
    def h as json.Value init json.map();
    $h = setString($h, "enc", $enc);
    $h = addOptional($h, $opts);
    def protected as string init b64(utf8(json.encode($h)));
    def cek as bytes init crypto.randBytes(encKeyLen($enc));
    def entries as list of json.Value init [];
    for (def r in $recipients) {
        if (isDirect($r.alg) and len($recipients) > 1) {
            failInput($r.alg + " serves one recipient only");
        }
        def w as Wrapped init wrapKey(
            $r.alg,
            $enc,
            encryptionKey($r.alg, $enc, $r.jwk),
            $cek,
            $opts,
            noBytes());
        $cek = $w.cek;
        def rh as json.Value init json.map();
        $rh = setString($rh, "alg", $r.alg);
        if ($r.kid != "") {
            $rh = setString($rh, "kid", $r.kid);
        }
        $rh = mergeHeaders([$rh, $w.params]);
        def e as json.Value init json.map();
        $e = json.set($e, "/header", $rh);
        if (len($w.encryptedKey) > 0) {
            $e = setString($e, "encrypted_key", b64($w.encryptedKey));
        }
        $entries[] = $e;
    }
    def aad as string init "";
    if (len($opts.aad) > 0) {
        $aad = b64($opts.aad);
    }
    def iv as bytes init crypto.randBytes(encIvLen($enc));
    def s as Sealed init sealContent($enc, $cek, $iv, utf8(aadText($protected, $aad)), $plaintext);
    def out as json.Value init json.map();
    $out = setString($out, "protected", $protected);
    $out = json.set($out, "/recipients", json.list($entries));
    def p as JweParts init JweParts{
        protected: $protected,
        encryptedKey: noBytes(),
        iv: $iv,
        ciphertext: $s.ciphertext,
        tag: $s.tag,
        aad: $aad
    };
    return json.encode(addContent($out, $p));
}

# --- decryption -------------------------------------------------------------

# decryptionKey checks the pinned algorithms and reads the key.
func decryptionKey(alg as string, enc as string, jwk as string) as json.Value {
    requireEnc($enc);
    return encryptionKey($alg, $enc, $jwk);
}

# checkJweHeader enforces what the caller pinned and what the deck refuses:
# the header's alg and enc must be the caller's, zip and unknown crit are
# refused, and a kid the caller asked for must match.
func checkJweHeader(
    alg as string,
    enc as string,
    protected as json.Value,
    h as json.Value,
    kid as string) {
    def got as string init member($h, "alg", "the header");
    if ($got != $alg) {
        failInput("the token's alg is " + shown($got) + ", not the expected " + $alg);
    }
    def gotEnc as string init member($h, "enc", "the header");
    if ($gotEnc != $enc) {
        failInput("the token's enc is " + shown($gotEnc) + ", not the expected " + $enc);
    }
    if (json.has($h, "/zip")) {
        failUnsupported("compressed content (\"zip\") is refused");
    }
    checkCrit($protected, $h, []);
    if ($kid != "" and member($h, "kid", "the header") != $kid) {
        failInput("the token's kid is not the expected one");
    }
}

# openOne decrypts for one recipient whose header parts are already read.
func openOne(
    alg as string,
    enc as string,
    j as json.Value,
    protectedText as string,
    parts as list of json.Value,
    ekText as string,
    content as JweText,
    opts as DecryptOptions) as Decrypted {
    def h as json.Value init mergeHeaders($parts);
    checkJweHeader($alg, $enc, $parts[0], $h, $opts.kid);
    def ek as bytes init unb64($ekText, "the encrypted key");
    def iv as bytes init unb64($content.iv, "the iv");
    def ct as bytes init unb64($content.ciphertext, "the ciphertext");
    def tag as bytes init unb64($content.tag, "the tag");
    def cek as bytes init unwrapKey($alg, $enc, $j, $h, $ek, $opts);
    def aad as bytes init utf8(aadText($protectedText, $content.aad));
    return Decrypted{
        plaintext: openContent($enc, $cek, $iv, $aad, $ct, $tag),
        header: json.encode($h)
    };
}

# The content members of a JWE as they are written in it.
def struct JweText {
    iv as string,
    ciphertext as string,
    tag as string,
    aad as string
};

/**
 * Decrypt a compact JWE. `alg` and `enc` are the ones the caller accepts; a
 * token whose header names others is refused, so the header never chooses
 * the algorithm.
 *
 * @param alg {string} the key management algorithm the caller accepts
 * @param enc {string} the content encryption algorithm the caller accepts
 * @param token {string} the five-segment token
 * @param jwk {string} the recipient's key: private for `RSA-OAEP*` and `ECDH-ES*`, `oct` otherwise
 * @param opts? {DecryptOptions} a `kid` to require, the `p2c` and size caps; left out, the defaults
 * @return {Decrypted} the plaintext and the header
 * @throws {JoseError} reason `"invalid"` for every failure to decrypt (one
 *   message, whatever the cause); `"input"` for a malformed token, another
 *   alg or enc, a bad key, a `p2c` below `MIN_P2C`; `"unsupported"` for
 *   `zip`, an unknown `crit` or a refused algorithm; kind `"limit"` for a
 *   token past `maxBytes`, a header past `MAX_HEADER_MEMBERS` or a `p2c` past
 *   `maxP2c`
 * @example
 *   def d as jose.Decrypted init jose.decrypt("A256KW", "A256GCM", $token, $kek);
 */
export func decrypt(
    alg as string,
    enc as string,
    token as string,
    jwk as string,
    opts? as DecryptOptions) as Decrypted {
    def j as json.Value init decryptionKey($alg, $enc, $jwk);
    requireSize($token, $opts.maxBytes, "the token");
    def parts as list of string init strings.split($token, ".");
    if (len($parts) != 5) {
        failInput("a compact JWE has five segments");
    }
    def protected as json.Value init headerOf($parts[0], "the protected header");
    def content as JweText init JweText{
        iv: $parts[2],
        ciphertext: $parts[3],
        tag: $parts[4],
        aad: ""
    };
    return openOne($alg, $enc, $j, $parts[0], [$protected], $parts[1], $content, $opts);
}

/**
 * Decrypt a JSON JWE, general or flattened (RFC 7516 7.2). Of a general JWE's
 * recipients, those whose header names `alg` (and `opts.kid`, when set) are
 * tried with the key; the first that decrypts wins.
 *
 * @param alg {string} the key management algorithm the caller accepts
 * @param enc {string} the content encryption algorithm the caller accepts
 * @param jwe {string} the JWE as JSON
 * @param jwk {string} the recipient's key
 * @param opts? {DecryptOptions} the settings; left out, the defaults
 * @return {Decrypted} the plaintext and the recipient's whole header
 * @throws {JoseError} as `decrypt`, and reason `"input"` when no recipient
 *   uses `alg`; kind `"limit"` past `MAX_ENTRIES` recipients
 */
export func decryptJson(
    alg as string,
    enc as string,
    jwe as string,
    jwk as string,
    opts? as DecryptOptions) as Decrypted {
    def j as json.Value init decryptionKey($alg, $enc, $jwk);
    requireSize($jwe, $opts.maxBytes, "the JWE");
    def doc as json.Value init parseObject($jwe, "the JWE");
    def protectedText as string init member($doc, "protected", "the JWE");
    def protected as json.Value init headerOf($protectedText, "the protected header");
    def shared as json.Value init optionalObject($doc, "unprotected", "the JWE");
    if (json.has($doc, "/aad") and member($doc, "aad", "the JWE") == "") {
        failInput("the JWE's aad is empty");
    }
    def content as JweText init JweText{
        iv: requiredMember($doc, "iv", "the JWE"),
        ciphertext: member($doc, "ciphertext", "the JWE"),
        tag: requiredMember($doc, "tag", "the JWE"),
        aad: member($doc, "aad", "the JWE")
    };
    if (not json.has($doc, "/ciphertext")) {
        failInput("the JWE has no \"ciphertext\"");
    }
    def entries as list of json.Value init jweEntries($doc);
    def tried as int init 0;
    # PBES2 work is paid per recipient tried: the token's p2c values together
    # stay within the one cap, so 64 recipients cost no more than one.
    def pbes2 as bool init strings.startsWith($alg, "PBES2-");
    def budget as int init 0;
    if ($pbes2) {
        $budget = maxP2cOf($opts.maxP2c);
    }
    def spent as int init 0;
    for (def e in $entries) {
        def rh as json.Value init optionalObject($e, "header", "the recipient");
        def parts as list of json.Value init [$protected, $shared, $rh];
        def h as json.Value init mergeHeaders($parts);
        if (member($h, "alg", "the header") == $alg and
            ($opts.kid == "" or member($h, "kid", "the header") == $opts.kid)) {
            $tried = $tried + 1;
            if ($pbes2) {
                $spent = spendP2c($spent, $h, $budget);
            }
            def got as list of Decrypted init attemptOne(
                $alg,
                $enc,
                $j,
                $protectedText,
                $parts,
                member($e, "encrypted_key", "the recipient"),
                $content,
                $opts);
            if (len($got) == 1) {
                return $got[0];
            }
        }
    }
    if ($tried == 0) {
        failInput("no recipient of the JWE uses " + $alg + " (with the expected kid)");
    }
    failDecrypt();
}

# spendP2c adds a PBES2 recipient's p2c to what the token has spent and
# refuses it (kind "limit", before its derivation) past the budget.
func spendP2c(spent as int, h as json.Value, budget as int) as int {
    def total as int init $spent + p2cOf($h, $budget);
    if ($total > $budget) {
        failLimit("the p2c of the recipients tried add up to more than the cap of " +
            convert.toString($budget));
    }
    return $total;
}

# attemptOne is openOne for one of several recipients: a failed decryption
# is an empty list, so the next recipient is tried; any other error passes on.
func attemptOne(
    alg as string,
    enc as string,
    j as json.Value,
    protectedText as string,
    parts as list of json.Value,
    ekText as string,
    content as JweText,
    opts as DecryptOptions) as list of Decrypted {
    try {
        return [openOne($alg, $enc, $j, $protectedText, $parts, $ekText, $content, $opts)];
    } catch (err) {
        if ($err.kind != "jose") {
            throw $err;
        }
        if ($err.reason != "invalid") {
            throw $err;
        }
    }
    return [];
}

# jweEntries is the recipients of a general JWE, or the flattened JWE itself
# as its one recipient.
func jweEntries(doc as json.Value) as list of json.Value {
    if (not json.has($doc, "/recipients")) {
        return [$doc];
    }
    if (json.has($doc, "/encrypted_key") or json.has($doc, "/header")) {
        failInput("a JWE is either general (recipients) or flattened (header, encrypted_key)");
    }
    if (json.typeOf($doc, "/recipients") != "list" or json.length($doc, "/recipients") == 0) {
        failInput("the JWE's recipients must be a non-empty list");
    }
    def n as int init json.length($doc, "/recipients");
    if ($n > MAX_ENTRIES) {
        failLimit("more than " + convert.toString(MAX_ENTRIES) + " recipients");
    }
    def out as list of json.Value init [];
    for (def i in 0..$n) {
        if (json.typeOf($doc, "/recipients/{$i}") != "map") {
            failInput("a JWE recipient is not a JSON object");
        }
        $out[] = json.get($doc, "/recipients/{$i}");
    }
    return $out;
}
