# SPDX-License-Identifier: LGPL-3.0-only
# SPDX-FileCopyrightText: Copyright (C) 2026 mplx <mplx@jennifer-lang.dev>
# pragma-jennifer-version: >=0.31.0

# jose - JSON Web Keys (RFC 7517, RFC 7518 6, RFC 8037, RFC 9964): building them from
# keys and PEM, and turning them into the key bytes core crypto takes.
# Spliced into jose.j via include - not a standalone module.

def const RSA_OID as string init "1.2.840.113549.1.1.1";
def const EC_OID as string init "1.2.840.10045.2.1";
def const ED25519_OID as string init "1.3.101.112";
def const X25519_OID as string init "1.3.101.110";

# ML-DSA keys (RFC 9964, kty "AKP"): the JOSE alg names the parameter set.
# Core's name, the public key's size and the PEM algorithm (RFC 9881).
def const AKP_ALGS as list of string init ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"];
def const AKP_CORE as list of string init ["mldsa44", "mldsa65", "mldsa87"];
def const AKP_PUB_BYTES as list of int init [1312, 1952, 2592];
def const AKP_OIDS as list of string init [
    "2.16.840.1.101.3.4.3.17",
    "2.16.840.1.101.3.4.3.18",
    "2.16.840.1.101.3.4.3.19"
];

# RFC 7518 3.3 and 4.2: an RSA key for JOSE is at least 2048 bits.
def const MIN_RSA_BITS as int init 2048;

# The members that carry key material or its type: jwkSet never touches them.
def const KEY_MEMBERS as list of string init [
    "kty",
    "crv",
    "x",
    "y",
    "n",
    "e",
    "d",
    "p",
    "q",
    "dp",
    "dq",
    "qi",
    "oth",
    "k",
    "pub",
    "priv"
];

# The private members of RSA, EC, OKP and AKP keys.
def const PRIVATE_MEMBERS as list of string init ["d", "p", "q", "dp", "dq", "qi", "oth", "priv"];

def const RSA_CRT_MEMBERS as list of string init ["d", "p", "q", "dp", "dq", "qi"];

# A PEM block: its label and the DER inside.
def struct PemBlock {
    label as string,
    der as bytes
};

# --- reading JWKs -----------------------------------------------------------

# parseJwk reads a JWK and checks its kty is one the deck knows.
func parseJwk(jwk as string) as json.Value {
    requireSize($jwk, 0, "the JWK");
    def j as json.Value init parseObject($jwk, "the JWK");
    def kty as string init requiredMember($j, "kty", "the JWK");
    if (not lists.contains(["RSA", "EC", "OKP", "AKP", "oct"], $kty)) {
        failUnsupported("JWK kty \"" + shown($kty) + "\" is not supported");
    }
    if (json.has($j, "/oth")) {
        failUnsupported("multi-prime RSA keys (\"oth\") are not supported");
    }
    return $j;
}

func ktyOf(j as json.Value) as string {
    return json.asString($j, "/kty");
}

func requireKty(j as json.Value, want as string, alg as string) {
    if (ktyOf($j) != $want) {
        failInput($alg + " needs a JWK of kty \"" + $want + "\", got \"" + ktyOf($j) + "\"");
    }
}

# requireUse refuses a key published for another use or algorithm (RFC 7517
# 4.2 and 4.4, RFC 8725 3.1): "use" must be the operation's when present,
# "alg" the pinned algorithm when present.
func requireUse(j as json.Value, keyUse as string, alg as string) {
    def u as string init member($j, "use", "the JWK");
    if ($u != "" and $u != $keyUse) {
        failInput("the JWK is for use \"" + shown($u) + "\", not \"" + $keyUse + "\"");
    }
    def a as string init member($j, "alg", "the JWK");
    if ($a != "" and $a != $alg) {
        failInput("the JWK is for " + shown($a) + ", not " + $alg);
    }
}

func isPrivateJwk(j as json.Value) as bool {
    if (ktyOf($j) == "AKP") {
        return json.has($j, "/priv");
    }
    return json.has($j, "/d");
}

# octKey is the k of an oct JWK.
func octKey(j as json.Value, alg as string) as bytes {
    requireKty($j, "oct", $alg);
    return bytesMember($j, "k", "the JWK");
}

func curveSize(crv as string) as int {
    match ($crv) {
        when "P-256" { return 32; }
        when "P-384" { return 48; }
        when "P-521" { return 66; }
        else { return 0; }
    }
}

func curveOid(crv as string) as string {
    match ($crv) {
        when "P-256" { return "1.2.840.10045.3.1.7"; }
        when "P-384" { return "1.3.132.0.34"; }
        when "P-521" { return "1.3.132.0.35"; }
        else { return ""; }
    }
}

func oidCurve(oid as string) as string {
    match ($oid) {
        when "1.2.840.10045.3.1.7" { return "P-256"; }
        when "1.3.132.0.34" { return "P-384"; }
        when "1.3.132.0.35" { return "P-521"; }
        else { return ""; }
    }
}

# --- big integers and PEM ---------------------------------------------------

func stripZeros(b as bytes) as bytes {
    def i as int init 0;
    while ($i < len($b) - 1 and $b[$i] == 0) {
        $i = $i + 1;
    }
    return $b[$i..];
}

# derInt is a non-negative DER INTEGER from big-endian bytes: core asn1 builds
# integers from an int only, so the content octets are retagged.
func derInt(b as bytes) as asn1.Value {
    def c as bytes init stripZeros($b);
    if (len($c) == 0) {
        $c = binary.make(1);
    }
    if ($c[0] >= 128) {
        $c = binary.concat(binary.make(1), $c);
    }
    return asn1.retag("universal", 2, asn1.octetString($c));
}

# intAt reads a non-negative INTEGER as minimal big-endian bytes.
func intAt(v as asn1.Value, p as string) as bytes {
    if (asn1.typeOf($v, $p) != "integer") {
        failInput("the PEM key does not parse");
    }
    return stripZeros(asn1.asBytes($v, $p));
}

func padLeft(b as bytes, size as int) as bytes {
    if (len($b) >= $size) {
        return $b;
    }
    return binary.concat(binary.make($size - len($b)), $b);
}

func pemOf(label as string, der as bytes) as bytes {
    def t as string init encoding.toText("base64", $der);
    def lines as list of string init ["-----BEGIN " + $label + "-----"];
    def i as int init 0;
    while ($i < len($t)) {
        def e as int init math.min($i + 64, len($t));
        $lines[] = $t[$i..$e];
        $i = $e;
    }
    $lines[] = "-----END " + $label + "-----";
    return utf8(strings.join($lines, "\n") + "\n");
}

# pemBlock reads the one PEM block of a key file.
func pemBlock(pem as bytes) as PemBlock {
    def text as string init textOf($pem, "the PEM key");
    def m as regex.Match init regex.find(
        '-----BEGIN ([A-Z0-9 ]+)-----([A-Za-z0-9+/=\s]+)-----END ([A-Z0-9 ]+)-----',
        $text);
    if ($m.start < 0 or $m.groups[0] != $m.groups[2]) {
        failInput("the key is not PEM");
    }
    def der as bytes;
    try {
        $der = encoding.fromText("base64", regex.replace('\s+', $m.groups[1], ""));
    } catch (e) {
        rethrowLimit($e);
        failInput("the PEM key is not base64");
    }
    return PemBlock{label: $m.groups[0], der: $der};
}

func decodeDer(der as bytes) as asn1.Value {
    def v as asn1.Value;
    try {
        $v = asn1.decode($der);
    } catch (e) {
        rethrowLimit($e);
        failInput("the PEM key does not parse");
    }
    return $v;
}

# keyFailure maps an error of a core key function: a key core finds bad
# (kind "crypto") is the caller's input; a cap passes on; anything else (the
# function missing on jennifer-tiny) is unsupported, with core's message.
func keyFailure(e as Error, malformed as string) {
    rethrowLimit($e);
    if ($e.kind == "crypto") {
        failInput($malformed);
    }
    failUnsupported(strings.trimPrefix($e.message, "jose: "));
}

# --- JWK to key bytes ---------------------------------------------------------

# rsaPublicPem is a PKIX PEM of an RSA JWK's public half, at least 2048
# bits. Core builds it from the JWK and checks the key, so a key core
# refuses is an input error here, not a failure of a later call.
func rsaPublicPem(j as json.Value, alg as string) as bytes {
    requireKty($j, "RSA", $alg);
    def n as bytes init stripZeros(bytesMember($j, "n", "the JWK"));
    requireRsaSize($n, $alg);
    def pub as json.Value init rsaJwk($n, rsaExponent($j));
    def pem as bytes;
    try {
        $pem = crypto.jwkToPem(json.encode($pub));
    } catch (e) {
        keyFailure($e, "the RSA JWK is not a valid key");
    }
    return $pem;
}

# rsaExponent is an RSA JWK's public exponent e, minimal big-endian. It must
# be odd and 3 to 2^31 - 1, the range core and the RSA standards accept: e = 1
# encrypts nothing, an even e has no private key, and a huge one only costs.
func rsaExponent(j as json.Value) as bytes {
    def e as bytes init stripZeros(bytesMember($j, "e", "the JWK"));
    if (len($e) > 4 or (len($e) == 4 and $e[0] >= 128)) {
        failInput("the RSA JWK's e is above 2^31 - 1");
    }
    def v as int init binary.readUint("be", binary.concat(binary.make(4 - len($e)), $e), 0, 4);
    if ($v < 3 or $v % 2 == 0) {
        failInput("the RSA JWK's e must be odd and at least 3");
    }
    return $e;
}

# requireRsaSize counts the bits of a modulus without leading zero bytes.
func requireRsaSize(n as bytes, alg as string) {
    def bits as int init len($n) * 8;
    def top as int init 128;
    while ($bits > 0 and $top > $n[0]) {
        $top = $top // 2;
        $bits = $bits - 1;
    }
    if ($bits < MIN_RSA_BITS) {
        failInput($alg + " needs an RSA key of at least 2048 bits, got " +
            convert.toString($bits));
    }
}

# rsaPrivatePem is the PKCS#1 PEM of an RSA private JWK. Core crypto checks
# the key's consistency when it parses it; jwkPublic does that here, so a
# broken key is refused now rather than failing every decryption later.
func rsaPrivatePem(j as json.Value, alg as string) as bytes {
    requireKty($j, "RSA", $alg);
    if (not isPrivateJwk($j)) {
        failInput($alg + " needs a private JWK (with \"d\") here");
    }
    def n as bytes init stripZeros(bytesMember($j, "n", "the JWK"));
    requireRsaSize($n, $alg);
    def items as list of asn1.Value init [asn1.integer(0), derInt($n), derInt(rsaExponent($j))];
    for (def name in RSA_CRT_MEMBERS) {
        if (not json.has($j, ptr($name))) {
            failInput("an RSA private JWK needs d, p, q, dp, dq and qi");
        }
        $items[] = derInt(bytesMember($j, $name, "the JWK"));
    }
    def pem as bytes init pemOf("RSA PRIVATE KEY", asn1.encode(asn1.sequence($items)));
    def pub as json.Value;
    try {
        $pub = json.decode(crypto.jwkPublic($pem));
    } catch (e) {
        keyFailure($e, "the RSA private JWK is not a valid key");
    }
    if (json.asString($pub, "/n") != b64($n)) {
        failInput("the RSA private JWK is not a valid key");
    }
    return $pem;
}

# ecCurve is the curve of an EC JWK, which must be the one the algorithm
# needs when need is not "".
func ecCurve(j as json.Value, need as string, alg as string) as string {
    requireKty($j, "EC", $alg);
    def crv as string init requiredMember($j, "crv", "the JWK");
    if (curveSize($crv) == 0) {
        failUnsupported("EC curve \"" + shown($crv) + "\" is not supported");
    }
    if ($need != "" and $crv != $need) {
        failInput($alg + " needs a key on " + $need + ", got " + $crv);
    }
    return $crv;
}

# ecPublicPem is the PKIX PEM of an EC JWK's public point; core's jwkToPem
# checks the point is on the curve.
func ecPublicPem(j as json.Value, need as string, alg as string) as bytes {
    def crv as string init ecCurve($j, $need, $alg);
    def size as int init curveSize($crv);
    def x as bytes init bytesMember($j, "x", "the JWK");
    def y as bytes init bytesMember($j, "y", "the JWK");
    if (len($x) != $size or len($y) != $size) {
        failInput("the EC JWK's x and y must be " + convert.toString($size) + " bytes on " + $crv);
    }
    def pub as json.Value init json.map();
    $pub = setString($pub, "kty", "EC");
    $pub = setString($pub, "crv", $crv);
    $pub = setString($pub, "x", b64($x));
    $pub = setString($pub, "y", b64($y));
    def pem as bytes;
    try {
        $pem = crypto.jwkToPem(json.encode($pub));
    } catch (e) {
        keyFailure($e, "the EC JWK is not a point on " + $crv);
    }
    return $pem;
}

# ecPrivatePem is the SEC1 PEM of an EC private JWK, checked against its x
# and y.
func ecPrivatePem(j as json.Value, need as string, alg as string) as bytes {
    def crv as string init ecCurve($j, $need, $alg);
    if (not isPrivateJwk($j)) {
        failInput($alg + " needs a private JWK (with \"d\") here");
    }
    def size as int init curveSize($crv);
    def d as bytes init bytesMember($j, "d", "the JWK");
    if (len($d) != $size) {
        failInput("the EC JWK's d must be " + convert.toString($size) + " bytes on " + $crv);
    }
    def sec1 as asn1.Value init asn1.sequence([
        asn1.integer(1),
        asn1.octetString($d),
        asn1.tagged("context", 0, asn1.oid(curveOid($crv)))
    ]);
    def pem as bytes init pemOf("EC PRIVATE KEY", asn1.encode($sec1));
    def pub as json.Value;
    try {
        $pub = json.decode(crypto.jwkPublic($pem));
    } catch (e) {
        keyFailure($e, "the EC private JWK is not a valid key");
    }
    if (json.asString($pub, "/x") != member($j, "x", "the JWK") or
        json.asString($pub, "/y") != member($j, "y", "the JWK")) {
        failInput("the EC private JWK's d does not match its x and y");
    }
    return $pem;
}

# okpCurve is the curve of an OKP JWK, which must be want.
func okpCurve(j as json.Value, want as string, alg as string) {
    requireKty($j, "OKP", $alg);
    def crv as string init requiredMember($j, "crv", "the JWK");
    if ($crv == "Ed448" or $crv == "X448") {
        failUnsupported($crv + " keys are not supported (core crypto has no " + $crv + ")");
    }
    if ($crv != $want) {
        failInput($alg + " needs an OKP key on " + $want + ", got \"" + shown($crv) + "\"");
    }
}

# okpPublic is the raw 32-byte public key of an Ed25519 or X25519 JWK.
func okpPublic(j as json.Value, want as string, alg as string) as bytes {
    okpCurve($j, $want, $alg);
    def x as bytes init bytesMember($j, "x", "the JWK");
    if (len($x) != 32) {
        failInput("the " + $want + " JWK's x must be 32 bytes");
    }
    return $x;
}

# okpPrivate is the raw private key core crypto takes: Ed25519 d || x (64
# bytes), X25519 d (32 bytes). Both are checked against x.
func okpPrivate(j as json.Value, want as string, alg as string) as bytes {
    def x as bytes init okpPublic($j, $want, $alg);
    if (not isPrivateJwk($j)) {
        failInput($alg + " needs a private JWK (with \"d\") here");
    }
    def d as bytes init bytesMember($j, "d", "the JWK");
    if (len($d) != 32) {
        failInput("the " + $want + " JWK's d must be 32 bytes");
    }
    def raw as bytes init $d;
    def algo as string init "x25519";
    if ($want == "Ed25519") {
        $raw = binary.concat($d, $x);
        $algo = "ed25519";
    }
    def pub as bytes;
    try {
        $pub = crypto.publicKey($algo, $raw);
    } catch (e) {
        keyFailure($e, "the " + $want + " JWK's d does not match its x");
    }
    if (not hash.equal($pub, $x)) {
        failInput("the " + $want + " JWK's d does not match its x");
    }
    return $raw;
}

# akpIndex is the place of an AKP JWK's alg in AKP_ALGS. RFC 9964 3 requires
# the alg, and it must be want when that is not "".
func akpIndex(j as json.Value, want as string, alg as string) as int {
    requireKty($j, "AKP", $alg);
    def a as string init requiredMember($j, "alg", "the AKP JWK");
    def i as int init lists.indexOf(AKP_ALGS, $a);
    if ($i < 0) {
        failUnsupported("AKP algorithm \"" + shown($a) + "\" is not supported");
    }
    if ($want != "" and $a != $want) {
        failInput("the JWK is for " + $a + ", not " + $want);
    }
    return $i;
}

# akpPublic is the raw public key of an AKP JWK.
func akpPublic(j as json.Value, want as string, alg as string) as bytes {
    def i as int init akpIndex($j, $want, $alg);
    def pub as bytes init bytesMember($j, "pub", "the JWK");
    if (len($pub) != AKP_PUB_BYTES[$i]) {
        failInput("an " + AKP_ALGS[$i] + " JWK's pub must be " +
            convert.toString(AKP_PUB_BYTES[$i]) + " bytes");
    }
    return $pub;
}

# akpPrivate is the 32-byte seed core crypto takes, checked against pub
# (RFC 9964 7.4).
func akpPrivate(j as json.Value, want as string, alg as string) as bytes {
    def pub as bytes init akpPublic($j, $want, $alg);
    if (not isPrivateJwk($j)) {
        failInput($alg + " needs a private JWK (with \"priv\") here");
    }
    def seed as bytes init bytesMember($j, "priv", "the JWK");
    if (len($seed) != 32) {
        failInput("an AKP JWK's priv must be 32 bytes");
    }
    if (akpPublicOf(akpIndex($j, $want, $alg), $seed) != $pub) {
        failInput("the AKP JWK's priv does not match its pub");
    }
    return $seed;
}

# akpPublicOf is the public key of a seed.
func akpPublicOf(i as int, seed as bytes) as bytes {
    def pub as bytes;
    try {
        $pub = crypto.publicKey(AKP_CORE[$i], $seed);
    } catch (e) {
        keyFailure($e, "the " + AKP_ALGS[$i] + " seed is not a valid key");
    }
    return $pub;
}

# --- key bytes to JWKs --------------------------------------------------------

func rsaJwk(n as bytes, e as bytes) as json.Value {
    def j as json.Value init json.map();
    $j = setString($j, "kty", "RSA");
    $j = setString($j, "n", b64(stripZeros($n)));
    $j = setString($j, "e", b64(stripZeros($e)));
    return $j;
}

# rsaFromPkcs1 reads an RSAPrivateKey (RFC 8017 A.1.2).
func rsaFromPkcs1(der as asn1.Value) as json.Value {
    if (asn1.typeOf($der) != "sequence" or asn1.length($der) != 9 or asn1.asBytes($der, "/0") !=
        binary.make(1)) {
        failInput("the PEM key is not a two-prime RSA private key");
    }
    def j as json.Value init rsaJwk(intAt($der, "/1"), intAt($der, "/2"));
    for (def i in 0..len(RSA_CRT_MEMBERS)) {
        $j = setString($j, RSA_CRT_MEMBERS[$i], b64(intAt($der, "/{$i + 3}")));
    }
    return $j;
}

# corePublicJwk is core's public JWK of a private PEM, its failures mapped by
# keyFailure.
func corePublicJwk(pem as bytes) as json.Value {
    def v as json.Value;
    try {
        $v = json.decode(crypto.jwkPublic($pem));
    } catch (e) {
        keyFailure($e, "the PEM key does not parse");
    }
    return $v;
}

# coreRawKey is core's raw Ed25519, X25519 or ML-DSA key of a PEM (private or public),
# its failures mapped by keyFailure.
func coreRawKey(algo as string, pem as bytes, private as bool) as bytes {
    def raw as bytes;
    try {
        if ($private) {
            $raw = crypto.privateKeyFromPem($algo, $pem);
        } else {
            $raw = crypto.publicKeyFromPem($algo, $pem);
        }
    } catch (e) {
        keyFailure($e, "the PEM key does not parse");
    }
    return $raw;
}

# ecFromSec1 reads an ECPrivateKey (RFC 5915); the public point comes from
# core's jwkPublic over the same PEM.
func ecFromSec1(der as asn1.Value, crv as string, pem as bytes) as json.Value {
    def curve as string init $crv;
    for (def i in 0..asn1.length($der)) {
        if (asn1.tagClass($der, "/{$i}") == "context" and asn1.tagNumber($der, "/{$i}") == 0) {
            $curve = oidCurve(asn1.asOid($der, "/{$i}/0"));
        }
    }
    if (curveSize($curve) == 0) {
        failUnsupported("the PEM key's EC curve is not supported");
    }
    def pub as json.Value init corePublicJwk($pem);
    def j as json.Value init json.map();
    $j = setString($j, "kty", "EC");
    $j = setString($j, "crv", $curve);
    $j = setString($j, "x", json.asString($pub, "/x"));
    $j = setString($j, "y", json.asString($pub, "/y"));
    $j = setString($j, "d", b64(padLeft(stripZeros(asn1.asBytes($der, "/1")), curveSize($curve))));
    return $j;
}

func okpJwk(crv as string, x as bytes, d as bytes) as json.Value {
    def j as json.Value init json.map();
    $j = setString($j, "kty", "OKP");
    $j = setString($j, "crv", $crv);
    $j = setString($j, "x", b64($x));
    if (len($d) > 0) {
        $j = setString($j, "d", b64($d));
    }
    return $j;
}

# akpJwk is the AKP JWK of raw keys; an empty seed leaves priv out.
func akpJwk(i as int, pub as bytes, seed as bytes) as json.Value {
    def j as json.Value init json.map();
    $j = setString($j, "kty", "AKP");
    $j = setString($j, "alg", AKP_ALGS[$i]);
    $j = setString($j, "pub", b64($pub));
    if (len($seed) > 0) {
        $j = setString($j, "priv", b64($seed));
    }
    return $j;
}

func jwkFromPrivateInfo(der as asn1.Value, pem as bytes) as json.Value {
    def oid as string init asn1.asOid($der, "/1/0");
    if ($oid == RSA_OID) {
        return rsaFromPkcs1(decodeDer(asn1.asBytes($der, "/2")));
    }
    if ($oid == EC_OID) {
        return ecFromSec1(
            decodeDer(asn1.asBytes($der, "/2")),
            oidCurve(asn1.asOid($der, "/1/1")),
            $pem);
    }
    if ($oid == ED25519_OID) {
        def raw as bytes init coreRawKey("ed25519", $pem, true);
        return okpJwk("Ed25519", $raw[32..], $raw[0..32]);
    }
    if ($oid == X25519_OID) {
        def d as bytes init coreRawKey("x25519", $pem, true);
        return okpJwk("X25519", crypto.publicKey("x25519", $d), $d);
    }
    def i as int init lists.indexOf(AKP_OIDS, $oid);
    if ($i >= 0) {
        def seed as bytes init coreRawKey(AKP_CORE[$i], $pem, true);
        return akpJwk($i, akpPublicOf($i, $seed), $seed);
    }
    failUnsupported("the PEM key's algorithm is not supported");
}

func jwkFromPublicInfo(der as asn1.Value, pem as bytes) as json.Value {
    def oid as string init asn1.asOid($der, "/0/0");
    if ($oid == ED25519_OID) {
        return okpJwk("Ed25519", coreRawKey("ed25519", $pem, false), noBytes());
    }
    if ($oid == X25519_OID) {
        return okpJwk("X25519", coreRawKey("x25519", $pem, false), noBytes());
    }
    def i as int init lists.indexOf(AKP_OIDS, $oid);
    if ($i >= 0) {
        return akpJwk($i, coreRawKey(AKP_CORE[$i], $pem, false), noBytes());
    }
    def bits as bytes init asn1.asBytes($der, "/1");
    if (len($bits) < 2 or $bits[0] != 0) {
        failInput("the PEM key does not parse");
    }
    def key as bytes init $bits[1..];
    if ($oid == RSA_OID) {
        def pub as asn1.Value init decodeDer($key);
        return rsaJwk(intAt($pub, "/0"), intAt($pub, "/1"));
    }
    if ($oid == EC_OID) {
        def crv as string init oidCurve(asn1.asOid($der, "/0/1"));
        def size as int init curveSize($crv);
        if ($size == 0) {
            failUnsupported("the PEM key's EC curve is not supported");
        }
        if (len($key) != 1 + 2 * $size or $key[0] != 4) {
            failInput("the PEM key's EC point is not uncompressed");
        }
        def j as json.Value init json.map();
        $j = setString($j, "kty", "EC");
        $j = setString($j, "crv", $crv);
        $j = setString($j, "x", b64($key[1..1 + $size]));
        $j = setString($j, "y", b64($key[1 + $size..]));
        return $j;
    }
    failUnsupported("the PEM key's algorithm is not supported");
}

/**
 * The JWK of a PEM key: an RSA, EC (P-256, P-384, P-521), Ed25519, X25519 or
 * ML-DSA key, private (PKCS#1 `RSA PRIVATE KEY`, SEC1 `EC PRIVATE KEY`, PKCS#8
 * `PRIVATE KEY`) or public (PKIX `PUBLIC KEY`, PKCS#1 `RSA PUBLIC KEY`). A
 * private key gives a private JWK (`d`, for RSA the CRT members too, for ML-DSA
 * `priv`); core's
 * `crypto.jwkPublic` gives only the public half.
 *
 * @param pem {bytes} the PEM text, as `crypto.keypair` returns RSA and EC keys
 * @return {string} the JWK JSON
 * @throws {JoseError} reason `"input"` for a PEM that does not parse,
 *   `"unsupported"` for another algorithm or curve
 * @example
 *   def jwk as string init jose.jwkFromPem(crypto.keypair("p256").private);
 */
export func jwkFromPem(pem as bytes) as string {
    def block as PemBlock init pemBlock($pem);
    def der as asn1.Value init decodeDer($block.der);
    def j as json.Value;
    try {
        match ($block.label) {
            when "RSA PRIVATE KEY" { $j = rsaFromPkcs1($der); }
            when "EC PRIVATE KEY" { $j = ecFromSec1($der, "", $pem); }
            when "PRIVATE KEY" { $j = jwkFromPrivateInfo($der, $pem); }
            when "PUBLIC KEY" { $j = jwkFromPublicInfo($der, $pem); }
            when "RSA PUBLIC KEY" { $j = rsaJwk(intAt($der, "/0"), intAt($der, "/1")); }
            else { failUnsupported("PEM blocks of this label are not supported"); }
        }
    } catch (e) {
        # The deck's own errors and a cap pass on; a core error from reading a
        # malformed structure (a wrong ASN.1 type at a position) is the PEM's.
        if ($e.kind == "jose" or $e.kind == "limit") {
            throw $e;
        }
        failInput("the PEM key does not parse");
    }
    return json.encode($j);
}

/**
 * The `oct` JWK of a symmetric key: an HMAC secret, an AES key, a `dir`
 * content key, or the UTF-8 bytes of a PBES2 password.
 *
 * @param secret {bytes} the key, at least one byte
 * @return {string} `{"kty":"oct","k":...}`
 * @throws {JoseError} reason `"input"` for an empty key
 * @example
 *   def kek as string init jose.jwkOct(crypto.randBytes(16));
 */
export func jwkOct(secret as bytes) as string {
    if (len($secret) == 0) {
        failInput("an oct key needs at least one byte");
    }
    def j as json.Value init json.map();
    $j = setString($j, "kty", "oct");
    $j = setString($j, "k", b64($secret));
    return json.encode($j);
}

/**
 * The private OKP JWK (RFC 8037) of a raw Ed25519 or X25519 private key, as
 * `crypto.keypair("ed25519")` / `("x25519")` return it.
 *
 * @param crv {string} `"Ed25519"` or `"X25519"`
 * @param privateKey {bytes} 64 bytes (Ed25519: seed and public half) or 32 bytes (X25519)
 * @return {string} `{"kty":"OKP","crv":...,"x":...,"d":...}`
 * @throws {JoseError} reason `"input"` for a key of the wrong length or one
 *   whose halves do not match, `"unsupported"` for another curve
 */
export func jwkOkp(crv as string, privateKey as bytes) as string {
    if ($crv == "Ed25519") {
        if (len($privateKey) != 64) {
            failInput("an Ed25519 private key is 64 bytes");
        }
        def j as json.Value init okpJwk("Ed25519", $privateKey[32..], $privateKey[0..32]);
        okpPrivate($j, "Ed25519", "jwkOkp");
        return json.encode($j);
    }
    if ($crv == "X25519") {
        if (len($privateKey) != 32) {
            failInput("an X25519 private key is 32 bytes");
        }
        return json.encode(okpJwk("X25519", crypto.publicKey("x25519", $privateKey), $privateKey));
    }
    failUnsupported("OKP curve \"" + shown($crv) + "\" is not supported (Ed25519, X25519)");
}

/**
 * The public OKP JWK of a raw 32-byte Ed25519 or X25519 public key.
 *
 * @param crv {string} `"Ed25519"` or `"X25519"`
 * @param publicKey {bytes} the 32-byte public key
 * @return {string} `{"kty":"OKP","crv":...,"x":...}`
 * @throws {JoseError} reason `"input"` for a key of the wrong length,
 *   `"unsupported"` for another curve
 */
export func jwkOkpPublic(crv as string, publicKey as bytes) as string {
    if ($crv != "Ed25519" and $crv != "X25519") {
        failUnsupported("OKP curve \"" + shown($crv) + "\" is not supported (Ed25519, X25519)");
    }
    if (len($publicKey) != 32) {
        failInput("an " + $crv + " public key is 32 bytes");
    }
    return json.encode(okpJwk($crv, $publicKey, noBytes()));
}

/**
 * The private AKP JWK (RFC 9964) of a raw ML-DSA private key, the seed
 * `crypto.keypair("mldsa65")` returns. Its `alg` is part of the key.
 *
 * @param alg {string} `"ML-DSA-44"`, `"ML-DSA-65"` or `"ML-DSA-87"`
 * @param seed {bytes} the 32-byte private key
 * @return {string} `{"kty":"AKP","alg":...,"pub":...,"priv":...}`
 * @throws {JoseError} reason `"input"` for a key of the wrong length,
 *   `"unsupported"` for another algorithm
 */
export func jwkAkp(alg as string, seed as bytes) as string {
    def i as int init akpNamed($alg);
    if (len($seed) != 32) {
        failInput("an " + $alg + " private key is 32 bytes (the seed)");
    }
    return json.encode(akpJwk($i, akpPublicOf($i, $seed), $seed));
}

/**
 * The public AKP JWK (RFC 9964) of a raw ML-DSA public key.
 *
 * @param alg {string} `"ML-DSA-44"`, `"ML-DSA-65"` or `"ML-DSA-87"`
 * @param publicKey {bytes} the 1312, 1952 or 2592-byte public key
 * @return {string} `{"kty":"AKP","alg":...,"pub":...}`
 * @throws {JoseError} reason `"input"` for a key of the wrong length,
 *   `"unsupported"` for another algorithm
 */
export func jwkAkpPublic(alg as string, publicKey as bytes) as string {
    def i as int init akpNamed($alg);
    if (len($publicKey) != AKP_PUB_BYTES[$i]) {
        failInput("an " + $alg + " public key is " + convert.toString(AKP_PUB_BYTES[$i]) +
            " bytes");
    }
    return json.encode(akpJwk($i, $publicKey, noBytes()));
}

func akpNamed(alg as string) as int {
    def i as int init lists.indexOf(AKP_ALGS, $alg);
    if ($i < 0) {
        failUnsupported("AKP algorithm \"" + shown($alg) + "\" is not supported");
    }
    return $i;
}

/**
 * The public half of a JWK: every member but the private ones (`d`, `p`,
 * `q`, `dp`, `dq`, `qi`, `priv`). A public JWK comes back unchanged.
 *
 * @param jwk {string} an RSA, EC, OKP or AKP JWK
 * @return {string} the public JWK
 * @throws {JoseError} reason `"input"` for an `oct` key, which has no public half
 */
export func jwkPublicOf(jwk as string) as string {
    def j as json.Value init parseJwk($jwk);
    if (ktyOf($j) == "oct") {
        failInput("an oct key has no public half");
    }
    def out as json.Value init json.map();
    for (def k in json.keys($j)) {
        if (not lists.contains(PRIVATE_MEMBERS, $k)) {
            $out = json.set($out, ptr($k), json.get($j, ptr($k)));
        }
    }
    return json.encode($out);
}

/**
 * A JWK with one string member set or replaced: `kid`, `use`, `alg` or any
 * other member that is not key material. The `alg` of an AKP key is.
 *
 * @param jwk {string} the JWK
 * @param name {string} the member, never `kty` or a key member (`n`, `e`, `d`, `x`, `y`, `k`, ...)
 * @param value {string} its value
 * @return {string} the JWK with the member set
 * @throws {JoseError} reason `"input"` for a key member or an empty name
 * @example
 *   def jwk as string init jose.jwkSet(jose.jwkOct($key), "kid", "2026-12");
 */
export func jwkSet(jwk as string, name as string, value as string) as string {
    def j as json.Value init parseJwk($jwk);
    if ($name == "" or lists.contains(KEY_MEMBERS, $name) or
        ($name == "alg" and ktyOf($j) == "AKP")) {
        failInput("jwkSet does not change key members");
    }
    return json.encode(setString($j, $name, $value));
}

/**
 * The key bytes core `crypto` and `jwt` take for a JWK: an `oct` key's
 * bytes, a PEM for RSA (PKCS#1 private, PKIX public) and EC (SEC1 private,
 * PKIX public) keys, the raw key for OKP keys (Ed25519 private 64 bytes,
 * X25519 private 32, public 32) and AKP keys (the 32-byte seed, or the public
 * key). So `jwt.verify("RS256", $token,
 * jose.keyBytes($jwk))` verifies with a JWK.
 *
 * @param jwk {string} the JWK
 * @return {bytes} the key in core's form
 * @throws {JoseError} reason `"input"` for a malformed key, `"unsupported"`
 *   for another kty or curve
 */
export func keyBytes(jwk as string) as bytes {
    def j as json.Value init parseJwk($jwk);
    def kty as string init ktyOf($j);
    if ($kty == "oct") {
        return octKey($j, "keyBytes");
    }
    if ($kty == "RSA") {
        if (isPrivateJwk($j)) {
            return rsaPrivatePem($j, "keyBytes");
        }
        return rsaPublicPem($j, "keyBytes");
    }
    if ($kty == "EC") {
        if (isPrivateJwk($j)) {
            return ecPrivatePem($j, "", "keyBytes");
        }
        return ecPublicPem($j, "", "keyBytes");
    }
    if ($kty == "AKP") {
        if (isPrivateJwk($j)) {
            return akpPrivate($j, "", "keyBytes");
        }
        return akpPublic($j, "", "keyBytes");
    }
    def crv as string init requiredMember($j, "crv", "the JWK");
    if ($crv != "Ed25519") {
        $crv = "X25519";
    }
    if (isPrivateJwk($j)) {
        return okpPrivate($j, $crv, "keyBytes");
    }
    return okpPublic($j, $crv, "keyBytes");
}

/**
 * A fresh private JWK for an algorithm: an `oct` key of the right length
 * for `HS*`, `A*KW`, `A*GCMKW` and, by content algorithm name, `dir`
 * (`"A256GCM"`, `"A128CBC-HS256"`, ...); RSA 3072 for `RSA-OAEP*`, `RS*`,
 * `PS*`; the curve's EC key for `ES*`; Ed25519 for `EdDSA`; X25519 for
 * `ECDH-ES*`; the parameter set's key for `ML-DSA-*`. The JWK carries no
 * `use` or `kid`, and an `alg` only for `ML-DSA-*`; add them with `jwkSet`.
 *
 * @param alg {string} a JWS, JWE key management or JWE content algorithm
 * @return {string} the private JWK
 * @throws {JoseError} reason `"input"` for `dir` and `PBES2-*` (a password
 *   is not generated), `"unsupported"` for an unknown name
 * @example
 *   def key as string init jose.jwkGenerate("A256KW");
 */
export func jwkGenerate(alg as string) as string {
    def size as int init octSize($alg);
    if ($size > 0) {
        return jwkOct(crypto.randBytes($size));
    }
    if ($alg == "dir") {
        failInput("dir takes the content algorithm's name: jwkGenerate(\"A256GCM\")");
    }
    if (strings.startsWith($alg, "PBES2-")) {
        failInput("a PBES2 key is a password: jwkOct with its UTF-8 bytes");
    }
    if (lists.contains(["RSA-OAEP", "RSA-OAEP-256"], $alg) or
        lists.contains(["RS256", "RS384", "RS512", "PS256", "PS384", "PS512"], $alg)) {
        return jwkFromPem(crypto.keypair("rsa3072").private);
    }
    match ($alg) {
        when "ES256" { return jwkFromPem(crypto.keypair("p256").private); }
        when "ES384" { return jwkFromPem(crypto.keypair("p384").private); }
        when "ES512" { return jwkFromPem(crypto.keypair("p521").private); }
        when "EdDSA" { return jwkOkp("Ed25519", crypto.keypair("ed25519").private); }
        when "ML-DSA-44", "ML-DSA-65", "ML-DSA-87" { return jwkAkp($alg, crypto.randBytes(32)); }
        when "ECDH-ES", "ECDH-ES+A128KW", "ECDH-ES+A192KW", "ECDH-ES+A256KW" {
            return jwkOkp("X25519", crypto.keypair("x25519").private);
        }
        else { failUnsupported("no key to generate for algorithm " + shown($alg)); }
    }
}

# octSize is the key length of the oct-key algorithms, 0 for the others.
func octSize(alg as string) as int {
    match ($alg) {
        when "HS256", "A256KW", "A256GCMKW", "A256GCM", "A128CBC-HS256" { return 32; }
        when "HS384", "A192CBC-HS384" { return 48; }
        when "HS512", "A256CBC-HS512" { return 64; }
        when "A128KW", "A128GCMKW", "A128GCM" { return 16; }
        when "A192KW", "A192GCMKW", "A192GCM" { return 24; }
        else { return 0; }
    }
}
