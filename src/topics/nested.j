# SPDX-License-Identifier: LGPL-3.0-only
# SPDX-FileCopyrightText: Copyright (C) 2026 mplx <mplx@jennifer-lang.dev>
# pragma-jennifer-version: >=0.31.0

# jose - nested JWTs (RFC 7519 5.2, 11.2): a JWT signed with core jwt, then
# encrypted as the content of a JWE whose cty is "JWT".
# Spliced into jose.j via include - not a standalone module.

# requireJws refuses content that is not a compact JWS.
func requireJws(token as string, what as string) {
    if (len(strings.split($token, ".")) != 3) {
        failInput($what + " is not a compact JWS (three segments)");
    }
}

/**
 * Encrypt a signed JWT (from `jwt.sign`) into a compact JWE with `cty`
 * `"JWT"`: sign then encrypt. `opts.cty` must be "" or `"JWT"`.
 *
 * @param alg {string} the key management algorithm (`KEY_ALGS`)
 * @param enc {string} the content encryption algorithm (`CONTENT_ALGS`)
 * @param token {string} the signed JWT
 * @param jwk {string} the recipient's key
 * @param opts? {EncryptOptions} the settings; left out, the defaults
 * @return {string} the JWE
 * @throws {JoseError} as `encrypt`, and reason `"input"` when `token` is not
 *   a compact JWS or `opts.cty` is another type
 * @example
 *   def inner as string init jwt.sign("EdDSA", $claims, jose.keyBytes($signKey));
 *   def outer as string init jose.nestJwt("ECDH-ES+A256KW", "A256GCM", $inner, $theirKey);
 */
export func nestJwt(
    alg as string,
    enc as string,
    token as string,
    jwk as string,
    opts? as EncryptOptions) as string {
    requireJws($token, "the token to nest");
    if ($opts.cty != "" and not isJwtType($opts.cty)) {
        failInput("a nested JWT's cty is \"JWT\"");
    }
    def o as EncryptOptions init $opts;
    $o.cty = "JWT";
    return encrypt($alg, $enc, utf8($token), $jwk, $o);
}

# isJwtType reports whether a cty names the JWT media type. RFC 7515 4.1.10:
# the "application/" prefix may be left out (a value with no other "/"), and
# media type names compare without case (RFC 2045 5.1).
func isJwtType(cty as string) as bool {
    def t as string init strings.lower($cty);
    return $t == "jwt" or $t == "application/jwt";
}

/**
 * Decrypt a nested JWT and return the signed JWT inside, for `jwt.verify`.
 * The JWE's `cty` must name the JWT media type: `JWT` or
 * `application/jwt`, compared without case (RFC 7515 4.1.10). Nothing about
 * the inner JWT is verified here.
 *
 * @param alg {string} the key management algorithm the caller accepts
 * @param enc {string} the content encryption algorithm the caller accepts
 * @param token {string} the JWE
 * @param jwk {string} the recipient's key
 * @param opts? {DecryptOptions} the settings; left out, the defaults
 * @return {string} the inner signed JWT, still to verify
 * @throws {JoseError} as `decrypt`, and reason `"input"` for another `cty` or content that is no JWS
 * @example
 *   def inner as string init jose.unnestJwt("ECDH-ES+A256KW", "A256GCM", $outer, $myKey);
 *   def claims as json.Value init jwt.verify("EdDSA", $inner, jose.keyBytes($theirSignKey));
 */
export func unnestJwt(
    alg as string,
    enc as string,
    token as string,
    jwk as string,
    opts? as DecryptOptions) as string {
    def d as Decrypted init decrypt($alg, $enc, $token, $jwk, $opts);
    def h as json.Value init json.decode($d.header);
    if (not isJwtType(member($h, "cty", "the header"))) {
        failInput("the JWE's cty is not \"JWT\": it holds no nested JWT");
    }
    def inner as string init textOf($d.plaintext, "the nested JWT");
    requireJws($inner, "the nested JWT");
    return $inner;
}
