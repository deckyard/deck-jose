# SPDX-License-Identifier: LGPL-3.0-only
# SPDX-FileCopyrightText: Copyright (C) 2026 mplx <mplx@jennifer-lang.dev>
# pragma-jennifer-version: >=0.31.0

/**
 * The JOSE parts core `jwt` leaves out: JSON Web Encryption (RFC 7516) in
 * compact and JSON serialisation, JWS (RFC 7515) of any payload in JSON
 * serialisation with several signatures, detached and unencoded (RFC 7797)
 * payloads, JSON Web Keys beyond `crypto.jwkPublic` (private, symmetric,
 * OKP), and nested JWTs on top of core `jwt`.
 *
 * Keys are JWKs (JSON text) throughout. Every decryption and verification
 * takes the algorithm the caller accepts; a token whose header names another
 * is refused, so the header never chooses. Every failure to decrypt is one
 * `JoseError` with reason `"invalid"` and one message, whatever failed.
 * `RSA1_5`, `zip`, unknown `crit` entries and `alg: none` are refused;
 * ECDH-ES works on X25519 only until core agrees on the NIST curves.
 *
 * | topic | covers |
 * | --- | --- |
 * | `core` | `JoseError`, the caps, base64url, headers, `peekHeader` |
 * | `jwk` | building JWKs, `keyBytes` |
 * | `keywrap` | AES Key Wrap (RFC 3394) |
 * | `content` | `A*GCM`, `A*CBC-HS*` content encryption |
 * | `jwe` | JWE serialisations, encrypting and decrypting |
 * | `keymgmt` | the key management algorithms |
 * | `jws` | JWS signing and verifying |
 * | `nested` | nested JWTs |
 *
 * @module jose
 * @see https://www.rfc-editor.org/rfc/rfc7516
 * @example
 *   def key as string init jose.jwkGenerate("A256KW");
 *   def msg as bytes init encoding.encode("utf-8", "hi");
 *   def token as string init jose.encrypt("A256KW", "A256GCM", $msg, $key);
 *   def back as jose.Decrypted init jose.decrypt("A256KW", "A256GCM", $token, $key);
 */
use asn1;
use binary;
use convert;
use crypto;
use encoding;
use hash;
use json;
use lists;
use maps;
use math;
use regex;
use strings;

include "topics/core.j";
include "topics/jwk.j";
include "topics/keywrap.j";
include "topics/content.j";
include "topics/jwe.j";
include "topics/keymgmt.j";
include "topics/jws.j";
include "topics/nested.j";
