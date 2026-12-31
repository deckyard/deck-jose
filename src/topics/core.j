# SPDX-License-Identifier: LGPL-3.0-only
# SPDX-FileCopyrightText: Copyright (C) 2026 mplx <mplx@jennifer-lang.dev>
# pragma-jennifer-version: >=0.31.0

# jose - the error struct, the caps, base64url and JSON header helpers.
# Spliced into jose.j via include - not a standalone module.

/**
 * Every error the deck throws itself, except a reached cap, which is the
 * generic kind `"limit"`. Branch on `reason`, never on the message.
 *
 * @field kind {string} always `"jose"`
 * @field message {string} what went wrong, starting `jose: `
 * @field reason {string} `"input"`: a malformed or refused token, header,
 *   key or option; `"unsupported"`: an algorithm or feature the deck
 *   refuses or lacks; `"invalid"`: decryption or signature verification
 *   failed, with one message for every cause
 */
export def struct JoseError {
    kind as string,
    message as string,
    reason as string
};

/** The lowest PBES2 iteration count (`p2c`) accepted, RFC 7518 4.8.1.2's floor. */
export def const MIN_P2C as int init 1000;

/** The highest `p2c` a decryption accepts unless `DecryptOptions.maxP2c` says otherwise. */
export def const MAX_P2C as int init 1000000;

/** The `p2c` PBES2 encryption uses when `EncryptOptions.p2c` is 0. */
export def const DEFAULT_P2C as int init 600000;

/** The largest token, in bytes, read unless an options struct's `maxBytes` says otherwise: 16 MiB. */
export def const MAX_BYTES as int init 16777216;

/** The most recipients or signatures one JSON serialisation may carry. */
export def const MAX_ENTRIES as int init 64;

/** The most members one JOSE header may have, protected and unprotected together. */
export def const MAX_HEADER_MEMBERS as int init 256;

# PBKDF2_CEILING is core crypto's PBKDF2 work cap for a single-block key; a
# caller's maxP2c above it could never be honoured.
def const PBKDF2_CEILING as int init 100000000;

# The one message of every failed decryption and of every failed verification:
# neither says which check failed.
def const DECRYPT_FAILED as string init "jose: decryption failed";
def const VERIFY_FAILED as string init "jose: signature verification failed";

# The empty bytes, as an options field's default.
def const NO_BYTES as bytes init binary.make(0);

def const NAME_CHARS as string init "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+-_";

# --- errors -----------------------------------------------------------------

func fail(reason as string, message as string) {
    throw JoseError{kind: "jose", message: "jose: " + $message, reason: $reason};
}

func failInput(message as string) {
    fail("input", $message);
}

func failUnsupported(message as string) {
    fail("unsupported", $message);
}

func failDecrypt() {
    throw JoseError{kind: "jose", message: DECRYPT_FAILED, reason: "invalid"};
}

func failVerify() {
    throw JoseError{kind: "jose", message: VERIFY_FAILED, reason: "invalid"};
}

func failLimit(message as string) {
    throw Error{kind: "limit", message: "jose: " + $message};
}

# rethrowLimit passes a caught generic cap on unchanged; anything else is the
# caller's to map.
func rethrowLimit(e as Error) {
    if ($e.kind == "limit") {
        throw $e;
    }
}

# shown is a name taken from a token or key as an error message may repeat it:
# whole when it is a short algorithm-like name, else "(other)". Headers are
# unverified, so a value of any length or content must not reach a log.
func shown(s as string) as string {
    if (len($s) == 0 or len($s) > 24) {
        return "(other)";
    }
    for (def i in 0..len($s)) {
        if (not strings.contains(NAME_CHARS, $s[$i..$i + 1])) {
            return "(other)";
        }
    }
    return $s;
}

# --- bytes and text ---------------------------------------------------------

func utf8(s as string) as bytes {
    return encoding.encode("utf-8", $s);
}

func noBytes() as bytes {
    def none as bytes;
    return $none;
}

# b64 is unpadded base64url, as every JOSE member is written.
func b64(b as bytes) as string {
    return strings.replace(encoding.toText("base64-url", $b), "=", "");
}

# unb64 decodes canonical unpadded base64url; anything else is an input error
# naming what was read. A second spelling of one value is refused, as core
# jwt does, so a token has one accepted form.
func unb64(s as string, what as string) as bytes {
    def padded as string init $s;
    def r as int init len($s) % 4;
    if ($r == 1) {
        failInput($what + " is not base64url");
    }
    if ($r == 2) {
        $padded = $s + "==";
    } elseif ($r == 3) {
        $padded = $s + "=";
    }
    def out as bytes;
    try {
        $out = encoding.fromText("base64-url", $padded);
    } catch (e) {
        rethrowLimit($e);
        failInput($what + " is not canonical base64url");
    }
    if (b64($out) != $s) {
        failInput($what + " is not canonical base64url");
    }
    return $out;
}

# textOf decodes UTF-8 bytes read from a token.
func textOf(b as bytes, what as string) as string {
    def s as string;
    try {
        $s = encoding.decode("utf-8", $b);
    } catch (e) {
        rethrowLimit($e);
        failInput($what + " is not UTF-8");
    }
    return $s;
}

# requireSize refuses input text past the cap the caller chose (0: MAX_BYTES).
func requireSize(s as string, maxBytes as int, what as string) {
    def cap as int init capBytes($maxBytes);
    if (encoding.lenBytes($s) > $cap) {
        failLimit($what + " is larger than " + convert.toString($cap) + " bytes");
    }
}

func capBytes(maxBytes as int) as int {
    if ($maxBytes < 0) {
        failInput("maxBytes must not be negative");
    }
    if ($maxBytes == 0) {
        return MAX_BYTES;
    }
    return $maxBytes;
}

# --- JSON -------------------------------------------------------------------

# ptr is the JSON Pointer of a top-level member (RFC 6901 escapes).
func ptr(name as string) as string {
    return "/" + strings.replace(strings.replace($name, "~", "~0"), "/", "~1");
}

# parseObject reads JSON text that must be an object. A decode cap ("limit")
# passes on; every other failure is an input error.
func parseObject(text as string, what as string) as json.Value {
    def v as json.Value;
    try {
        $v = json.decode($text);
    } catch (e) {
        rethrowLimit($e);
        failInput($what + " is not JSON");
    }
    if (json.typeOf($v) != "map") {
        failInput($what + " is not a JSON object");
    }
    return $v;
}

# parseHeader is parseObject for a header, within MAX_HEADER_MEMBERS.
func parseHeader(text as string, what as string) as json.Value {
    def h as json.Value init parseObject($text, $what);
    requireMembers(json.length($h));
    return $h;
}

func requireMembers(n as int) {
    if ($n > MAX_HEADER_MEMBERS) {
        failLimit("a header has more than " + convert.toString(MAX_HEADER_MEMBERS) + " members");
    }
}

# headerOf decodes a base64url protected header; "" is an empty header.
func headerOf(segment as string, what as string) as json.Value {
    if ($segment == "") {
        return json.map();
    }
    return parseHeader(textOf(unb64($segment, $what), $what), $what);
}

# member reads an optional string member: "" when absent, an input error when
# present with another type.
func member(v as json.Value, name as string, what as string) as string {
    def p as string init ptr($name);
    if (not json.has($v, $p)) {
        return "";
    }
    if (json.typeOf($v, $p) != "string") {
        failInput($what + " member \"" + shown($name) + "\" is not a string");
    }
    return json.asString($v, $p);
}

# requiredMember is member for a member that must be there and non-empty.
func requiredMember(v as json.Value, name as string, what as string) as string {
    def s as string init member($v, $name, $what);
    if ($s == "") {
        failInput($what + " has no \"" + shown($name) + "\"");
    }
    return $s;
}

# bytesMember reads a required base64url member.
func bytesMember(v as json.Value, name as string, what as string) as bytes {
    return unb64(requiredMember($v, $name, $what), $what + " \"" + $name + "\"");
}

# optionalObject reads a member that must be an object when present; an empty
# map when absent.
func optionalObject(v as json.Value, name as string, what as string) as json.Value {
    def p as string init ptr($name);
    if (not json.has($v, $p)) {
        return json.map();
    }
    if (json.typeOf($v, $p) != "map") {
        failInput($what + " \"" + $name + "\" is not a JSON object");
    }
    return json.get($v, $p);
}

# mergeHeaders joins header parts into one JOSE header. RFC 7515 7.2.1 and
# RFC 7516 7.2.1 require the parts to be disjoint: a name in two of them is
# refused, so no part can override another.
func mergeHeaders(parts as list of json.Value) as json.Value {
    def out as map of string to json.Value init {};
    def members as int init 0;
    for (def part in $parts) {
        $members = $members + json.length($part);
        requireMembers($members);
        for (def k in json.keys($part)) {
            if (maps.has($out, $k)) {
                failInput("header member \"" + shown($k) + "\" is given twice");
            }
            $out[$k] = json.get($part, ptr($k));
        }
    }
    return json.map($out);
}

# checkCrit enforces RFC 7515 4.1.11: "crit" is integrity protected, a
# non-empty list of distinct names, each understood and present in the header.
func checkCrit(protected as json.Value, merged as json.Value, understood as list of string) {
    if (not json.has($merged, "/crit")) {
        return;
    }
    if (not json.has($protected, "/crit")) {
        failInput("\"crit\" must be in the protected header");
    }
    if (json.typeOf($merged, "/crit") != "list" or json.length($merged, "/crit") == 0) {
        failInput("\"crit\" must be a non-empty list of names");
    }
    def seen as list of string init [];
    for (def i in 0..json.length($merged, "/crit")) {
        if (json.typeOf($merged, "/crit/{$i}") != "string") {
            failInput("\"crit\" must be a non-empty list of names");
        }
        def name as string init json.asString($merged, "/crit/{$i}");
        if (lists.contains($seen, $name)) {
            failInput("\"crit\" names \"" + shown($name) + "\" twice");
        }
        $seen[] = $name;
        if (not lists.contains($understood, $name)) {
            failUnsupported("critical header extension \"" + shown($name) + "\" is not supported");
        }
        if (not json.has($merged, ptr($name))) {
            failInput("\"crit\" names \"" + shown($name) + "\", which the header lacks");
        }
    }
}

# setString adds a string member to a header being built.
func setString(h as json.Value, name as string, value as string) as json.Value {
    return json.set($h, ptr($name), json.scalar($value));
}

/**
 * Read the protected header of a compact JWE or JWS without verifying
 * anything, to pick a key by `kid` before decrypting or verifying. Never act
 * on its content otherwise.
 *
 * @param token {string} a compact JWE (five segments) or JWS (three)
 * @return {string} the protected header JSON as the token carries it
 * @throws {JoseError} reason `"input"` when the token is not compact
 *   serialisation or its header is not a base64url JSON object; kind
 *   `"limit"` past `MAX_BYTES` or `MAX_HEADER_MEMBERS`
 * @example
 *   def h as json.Value init json.decode(jose.peekHeader($token));
 */
export func peekHeader(token as string) as string {
    requireSize($token, 0, "the token");
    def parts as list of string init strings.split($token, ".");
    if (len($parts) != 3 and len($parts) != 5) {
        failInput("the token is not compact serialisation (3 or 5 segments)");
    }
    def text as string init textOf(
        unb64($parts[0], "the protected header"),
        "the protected header");
    parseHeader($text, "the protected header");
    return $text;
}
