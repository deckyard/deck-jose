#!/usr/bin/env -S jennifer run
# SPDX-License-Identifier: LGPL-3.0-only
# SPDX-FileCopyrightText: Copyright (C) 2026 mplx <mplx@jennifer-lang.dev>
# pragma-jennifer-version: >=0.31.0

/**
 * Sign and verify JWSs: jennifer run examples/sign.j
 *
 * A compact JWS of any payload, a general JSON JWS with two signatures, and
 * a detached, unencoded JWS (RFC 7797).
 */
use io;
use encoding;

import "../src/jose.j" as jose;

def ed as string init jose.jwkGenerate("EdDSA");
def jws as string init jose.sign("EdDSA", encoding.encode("utf-8", "release 1.4.2"), $ed);
def v as jose.Verified init jose.verify("EdDSA", $jws, jose.jwkPublicOf($ed));
io.printf("compact: %s\n", encoding.decode("utf-8", $v.payload));

# Two signers over one payload; each verifier checks the one it trusts.
def es as string init jose.jwkGenerate("ES256");
def signers as list of jose.Signer init [
    jose.Signer{alg: "EdDSA", jwk: $ed, kid: "release-key"},
    jose.Signer{alg: "ES256", jwk: $es, kid: "ci-key"}
];
def general as string init jose.signJson(encoding.encode("utf-8", "release 1.4.2"), $signers);
def g as jose.Verified init jose.verifyJson("ES256", $general, jose.jwkPublicOf($es));
io.printf("general: %s\n", $g.header);

# Detached and unencoded: the payload travels separately, signed as it is.
def hs as string init jose.jwkGenerate("HS256");
def body as bytes init encoding.encode("utf-8", '{"amount":"$.02"}');
def detached as string init jose.sign(
    "HS256",
    $body,
    $hs,
    jose.SignOptions{detached: true, unencoded: true});
def vo as jose.VerifyOptions init jose.VerifyOptions{detached: true, payload: $body};
io.printf(
    "detached: %s, %d bytes verified\n",
    $detached,
    len(jose.verify("HS256", $detached, $hs, $vo).payload));
