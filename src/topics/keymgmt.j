# SPDX-License-Identifier: LGPL-3.0-only
# SPDX-FileCopyrightText: Copyright (C) 2026 mplx <mplx@jennifer-lang.dev>
# pragma-jennifer-version: >=0.31.0

# jose - JWE key management (RFC 7518 4, RFC 8037 3.2): how the content key
# reaches the recipient. Spliced into jose.j via include - not a standalone
# module.

/** The JWE key management algorithms (`alg`) the deck supports. */
export def const KEY_ALGS as list of string init [
    "RSA-OAEP",
    "RSA-OAEP-256",
    "dir",
    "A128KW",
    "A192KW",
    "A256KW",
    "A128GCMKW",
    "A192GCMKW",
    "A256GCMKW",
    "PBES2-HS256+A128KW",
    "PBES2-HS384+A192KW",
    "PBES2-HS512+A256KW",
    "ECDH-ES",
    "ECDH-ES+A128KW",
    "ECDH-ES+A192KW",
    "ECDH-ES+A256KW"
];

def const M3311 as string init "ECDH-ES on NIST curves needs crypto.agree on P-256 / P-384 / P-521, which core lacks (jennifer roadmap M33.11); X25519 keys work";

# What the sender's key management produced: the CEK (chosen by the caller,
# or agreed for the direct modes), the encrypted key (empty for the direct
# modes) and the header members the recipient needs (epk, p2s, iv, ...).
def struct Wrapped {
    cek as bytes,
    encryptedKey as bytes,
    params as json.Value
};

func requireKeyAlg(alg as string) {
    if (lists.contains(KEY_ALGS, $alg)) {
        return;
    }
    if ($alg == "RSA1_5") {
        failUnsupported("RSA1_5 is refused: RSAES-PKCS1-v1_5 key encryption is open to padding-oracle attacks (RFC 8725 3.2); use RSA-OAEP-256");
    }
    if ($alg == "none" or $alg == "") {
        failUnsupported("a JWE has no alg \"none\"");
    }
    failUnsupported("key management " + shown($alg) + " is not supported");
}

# isDirect is true for the modes whose CEK is the key itself or agreed.
func isDirect(alg as string) as bool {
    return $alg == "dir" or $alg == "ECDH-ES";
}

# kwLen is the AES key-wrap key length of an A*KW, A*GCMKW, PBES2 or
# ECDH-ES+A*KW algorithm.
func kwLen(alg as string) as int {
    if (strings.contains($alg, "A128")) {
        return 16;
    }
    if (strings.contains($alg, "A192")) {
        return 24;
    }
    return 32;
}

func oaepName(alg as string) as string {
    if ($alg == "RSA-OAEP-256") {
        return "rsa-oaep-sha256";
    }
    return "rsa-oaep-sha1";
}

func kekOf(j as json.Value, alg as string) as bytes {
    def kek as bytes init octKey($j, $alg);
    if (len($kek) != kwLen($alg)) {
        failInput($alg + " needs a " + convert.toString(kwLen($alg)) + "-byte key, got " +
            convert.toString(len($kek)));
    }
    return $kek;
}

# fitCek keeps an unwrapped CEK of the right length; anything else (a failed
# unwrap is empty) becomes a random key, so decryption goes on and fails at
# the tag like every other wrong input (RFC 7516 11.5, no early exit).
func fitCek(cek as bytes, enc as string) as bytes {
    if (len($cek) == encKeyLen($enc)) {
        return $cek;
    }
    return crypto.randBytes(encKeyLen($enc));
}

# --- PBES2 ------------------------------------------------------------------

func pbes2Hash(alg as string) as string {
    if (strings.contains($alg, "HS384")) {
        return "sha384";
    }
    if (strings.contains($alg, "HS512")) {
        return "sha512";
    }
    return "sha256";
}

# pbes2Key is RFC 7518 4.8.1.1: PBKDF2 over the password, the salt
# UTF8(alg) || 0x00 || p2s.
func pbes2Key(alg as string, password as bytes, p2s as bytes, p2c as int) as bytes {
    def salt as bytes init binary.join([utf8($alg), binary.make(1), $p2s]);
    return crypto.deriveKey(
        "pbkdf2-" + pbes2Hash($alg),
        $password,
        $salt,
        kwLen($alg),
        crypto.KdfParams{iterations: $p2c});
}

# maxP2cOf is the decryption's p2c cap: the option, or MAX_P2C for 0.
# math.MAX_INT is the most the deck allows, PBKDF2_CEILING: a cap on work
# an attacker chooses is never lifted.
func maxP2cOf(maxP2c as int) as int {
    if ($maxP2c == 0) {
        return MAX_P2C;
    }
    if ($maxP2c == math.MAX_INT) {
        return PBKDF2_CEILING;
    }
    if ($maxP2c < MIN_P2C or $maxP2c > PBKDF2_CEILING) {
        failInput("maxP2c must be 0, math.MAX_INT or " + convert.toString(MIN_P2C) + ".." +
            convert.toString(PBKDF2_CEILING));
    }
    return $maxP2c;
}

# p2cOf reads a PBES2 header's p2c and checks it against the cap (kind
# "limit", before any derivation) and the floor. A count past int64 is above
# any cap, or below the floor when negative.
func p2cOf(h as json.Value, cap as int) as int {
    if (json.typeOf($h, "/p2c") != "int") {
        failInput("PBES2 needs an integer \"p2c\" header member");
    }
    def p2c as int init 0;
    def fits as bool init true;
    try {
        $p2c = json.asInt($h, "/p2c");
    } catch (e) {
        $fits = false;
    }
    if (not $fits) {
        if (strings.startsWith(json.encode(json.get($h, "/p2c")), "-")) {
            failInput("p2c is below the floor of " + convert.toString(MIN_P2C));
        }
        failLimit("p2c is above the cap of " + convert.toString($cap));
    }
    if ($p2c > $cap) {
        failLimit("p2c " + convert.toString($p2c) + " is above the cap of " +
            convert.toString($cap));
    }
    if ($p2c < MIN_P2C) {
        failInput("p2c " + convert.toString($p2c) + " is below the floor of " +
            convert.toString(MIN_P2C));
    }
    return $p2c;
}

# --- ECDH-ES ----------------------------------------------------------------

func lengthPrefixed(b as bytes) as bytes {
    return binary.concat(binary.fromUint("be", len($b), 4), $b);
}

# concatKdf is the NIST SP 800-56A Concat KDF over SHA-256 as RFC 7518 4.6.2
# uses it: OtherInfo is AlgorithmID || PartyUInfo || PartyVInfo ||
# SuppPubInfo, the first three length-prefixed.
func concatKdf(z as bytes, algId as string, bits as int, apu as bytes, apv as bytes) as bytes {
    def other as bytes init binary.join([
        lengthPrefixed(utf8($algId)),
        lengthPrefixed($apu),
        lengthPrefixed($apv),
        binary.fromUint("be", $bits, 4)
    ]);
    def want as int init $bits // 8;
    def rounds as int init ($want + 31) // 32;
    def out as list of bytes init [];
    for (def i in 1..$rounds + 1) {
        $out[] = hash.compute("sha256", binary.join([binary.fromUint("be", $i, 4), $z, $other]));
    }
    return binary.join($out)[0..$want];
}

# ecdhRecipient is the recipient's X25519 public key; EC keys wait for core.
func ecdhRecipient(j as json.Value, alg as string) as bytes {
    if (ktyOf($j) == "EC") {
        failUnsupported(M3311);
    }
    return okpPublic($j, "X25519", $alg);
}

# epkOf reads the ephemeral public key from the header.
func epkOf(h as json.Value) as bytes {
    def epk as json.Value init optionalObject($h, "epk", "the header");
    if (not json.has($h, "/epk")) {
        failInput("ECDH-ES needs an \"epk\" header member");
    }
    def kty as string init member($epk, "kty", "the epk");
    if ($kty == "EC") {
        failUnsupported(M3311);
    }
    if ($kty != "OKP" or member($epk, "crv", "the epk") != "X25519") {
        if (member($epk, "crv", "the epk") == "X448") {
            failUnsupported("X448 keys are not supported (core crypto has no X448)");
        }
        failInput("the epk must be an OKP X25519 key");
    }
    def x as bytes init bytesMember($epk, "x", "the epk");
    if (len($x) != 32) {
        failInput("the epk's x must be 32 bytes");
    }
    return $x;
}

func optionalBytes(h as json.Value, name as string) as bytes {
    if (not json.has($h, ptr($name))) {
        return noBytes();
    }
    return unb64(member($h, $name, "the header"), "the header \"" + $name + "\"");
}

# --- the sender's side ------------------------------------------------------

# wrapKey runs key management for one recipient. eph, when not empty, is the
# ephemeral X25519 private key to use (the vector tests); otherwise one is
# made.
func wrapKey(
    alg as string,
    enc as string,
    j as json.Value,
    cek as bytes,
    opts as EncryptOptions,
    eph as bytes) as Wrapped {
    def params as json.Value init json.map();
    if ($alg == "RSA-OAEP" or $alg == "RSA-OAEP-256") {
        def ek as bytes init crypto.wrap(oaepName($alg), $cek, rsaPublicPem($j, $alg));
        return Wrapped{cek: $cek, encryptedKey: $ek, params: $params};
    }
    if ($alg == "dir") {
        def k as bytes init octKey($j, $alg);
        if (len($k) != encKeyLen($enc)) {
            failInput("dir with " + $enc + " needs a " + convert.toString(encKeyLen($enc)) +
                "-byte key, got " + convert.toString(len($k)));
        }
        return Wrapped{cek: $k, encryptedKey: noBytes(), params: $params};
    }
    if (strings.endsWith($alg, "GCMKW")) {
        def iv as bytes init crypto.randBytes(12);
        def box as bytes init crypto.encrypt("aes-gcm", $cek, kekOf($j, $alg), $iv, noBytes());
        def cut as int init len($box) - 16;
        $params = setString($params, "iv", b64($iv));
        $params = setString($params, "tag", b64($box[$cut..]));
        return Wrapped{cek: $cek, encryptedKey: $box[0..$cut], params: $params};
    }
    if (strings.startsWith($alg, "PBES2-")) {
        def password as bytes init octKey($j, $alg);
        def p2c as int init $opts.p2c;
        if ($p2c == 0) {
            $p2c = DEFAULT_P2C;
        }
        if ($p2c < MIN_P2C or $p2c > PBKDF2_CEILING) {
            failInput("p2c must be " + convert.toString(MIN_P2C) + ".." +
                convert.toString(PBKDF2_CEILING) +
                ", got " + convert.toString($p2c));
        }
        def p2s as bytes init crypto.randBytes(16);
        $params = setString($params, "p2s", b64($p2s));
        $params = json.set($params, "/p2c", json.scalar($p2c));
        def ek as bytes init aesKeyWrap(pbes2Key($alg, $password, $p2s, $p2c), $cek);
        return Wrapped{cek: $cek, encryptedKey: $ek, params: $params};
    }
    if (strings.startsWith($alg, "ECDH-ES")) {
        def peer as bytes init ecdhRecipient($j, $alg);
        def priv as bytes init $eph;
        if (len($priv) == 0) {
            $priv = crypto.keypair("x25519").private;
        }
        def z as bytes;
        try {
            $z = crypto.agree("x25519", $priv, $peer);
        } catch (e) {
            rethrowLimit($e);
            failInput("the recipient's X25519 key is a low-order point");
        }
        def epk as json.Value init okpJwk("X25519", crypto.publicKey("x25519", $priv), noBytes());
        $params = json.set($params, "/epk", $epk);
        if (len($opts.apu) > 0) {
            $params = setString($params, "apu", b64($opts.apu));
        }
        if (len($opts.apv) > 0) {
            $params = setString($params, "apv", b64($opts.apv));
        }
        if ($alg == "ECDH-ES") {
            def agreed as bytes init concatKdf($z, $enc, encKeyLen($enc) * 8, $opts.apu, $opts.apv);
            return Wrapped{cek: $agreed, encryptedKey: noBytes(), params: $params};
        }
        def kek as bytes init concatKdf($z, $alg, kwLen($alg) * 8, $opts.apu, $opts.apv);
        return Wrapped{cek: $cek, encryptedKey: aesKeyWrap($kek, $cek), params: $params};
    }
    # A*KW
    return Wrapped{cek: $cek, encryptedKey: aesKeyWrap(kekOf($j, $alg), $cek), params: $params};
}

# --- the recipient's side ---------------------------------------------------

# unwrapKey recovers the CEK for one recipient. Problems with the key, the
# header or the options are input errors; a failure of the cryptography
# itself (an unwrap that does not open, a CEK of the wrong length) never
# throws here: it returns a random CEK, and the content decryption then fails
# with the one decryption error.
func unwrapKey(
    alg as string,
    enc as string,
    j as json.Value,
    h as json.Value,
    ek as bytes,
    opts as DecryptOptions) as bytes {
    if (isDirect($alg) and len($ek) != 0) {
        failInput($alg + " must have an empty encrypted key");
    }
    if ($alg == "RSA-OAEP" or $alg == "RSA-OAEP-256") {
        def pem as bytes init rsaPrivatePem($j, $alg);
        def cek as bytes;
        try {
            $cek = crypto.unwrap(oaepName($alg), $ek, $pem);
        } catch (e) {
            rethrowLimit($e);
        }
        return fitCek($cek, $enc);
    }
    if ($alg == "dir") {
        def k as bytes init octKey($j, $alg);
        if (len($k) != encKeyLen($enc)) {
            failInput("dir with " + $enc + " needs a " + convert.toString(encKeyLen($enc)) +
                "-byte key, got " + convert.toString(len($k)));
        }
        return $k;
    }
    if (strings.endsWith($alg, "GCMKW")) {
        def kek as bytes init kekOf($j, $alg);
        def iv as bytes init bytesMember($h, "iv", "the header");
        def tag as bytes init bytesMember($h, "tag", "the header");
        def cek as bytes;
        if (len($iv) == 12 and len($tag) == 16) {
            try {
                $cek = crypto.decrypt("aes-gcm", binary.concat($ek, $tag), $kek, $iv, noBytes());
            } catch (e) {
                rethrowLimit($e);
            }
        }
        return fitCek($cek, $enc);
    }
    if (strings.startsWith($alg, "PBES2-")) {
        def password as bytes init octKey($j, $alg);
        def p2s as bytes init bytesMember($h, "p2s", "the header");
        if (len($p2s) < 8) {
            failInput("p2s must be at least 8 bytes (RFC 7518 4.8.1.1)");
        }
        def p2c as int init p2cOf($h, maxP2cOf($opts.maxP2c));
        # An encrypted key of the wrong length cannot unwrap: skip the
        # derivation (the length is in the token for anyone to see).
        if (len($ek) != encKeyLen($enc) + 8) {
            return fitCek(noBytes(), $enc);
        }
        return fitCek(
            unwrapOrEmpty(pbes2Key($alg, $password, $p2s, $p2c), $ek, encKeyLen($enc)),
            $enc);
    }
    if (strings.startsWith($alg, "ECDH-ES")) {
        def priv as bytes init okpPrivateFor($j, $alg);
        def peer as bytes init epkOf($h);
        def apu as bytes init optionalBytes($h, "apu");
        def apv as bytes init optionalBytes($h, "apv");
        def z as bytes;
        try {
            $z = crypto.agree("x25519", $priv, $peer);
        } catch (e) {
            rethrowLimit($e);
        }
        if (len($z) == 0) {
            return fitCek($z, $enc);
        }
        if ($alg == "ECDH-ES") {
            return concatKdf($z, $enc, encKeyLen($enc) * 8, $apu, $apv);
        }
        def kek as bytes init concatKdf($z, $alg, kwLen($alg) * 8, $apu, $apv);
        return fitCek(unwrapOrEmpty($kek, $ek, encKeyLen($enc)), $enc);
    }
    return fitCek(unwrapOrEmpty(kekOf($j, $alg), $ek, encKeyLen($enc)), $enc);
}

# okpPrivateFor is the recipient's X25519 private key; EC keys wait for core.
func okpPrivateFor(j as json.Value, alg as string) as bytes {
    if (ktyOf($j) == "EC") {
        failUnsupported(M3311);
    }
    return okpPrivate($j, "X25519", $alg);
}
