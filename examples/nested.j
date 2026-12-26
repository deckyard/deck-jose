#!/usr/bin/env -S jennifer run
# SPDX-License-Identifier: LGPL-3.0-only
# SPDX-FileCopyrightText: Copyright (C) 2026 mplx <mplx@jennifer-lang.dev>
# pragma-jennifer-version: >=0.31.0

/**
 * A nested JWT, signed with core jwt and then encrypted:
 * jennifer run examples/nested.j
 */
use io;
use json;

import "jwt.j" as jwt;
import "../src/jose.j" as jose;

def issuerKey as string init jose.jwkGenerate("EdDSA");
def audienceKey as string init jose.jwkGenerate("ECDH-ES+A256KW");

def claims as json.Value init json.decode('{"sub":"ada","aud":"billing","exp":4102444800}');
def inner as string init jwt.sign("EdDSA", $claims, jose.keyBytes($issuerKey));
def outer as string init jose.nestJwt(
    "ECDH-ES+A256KW",
    "A256GCM",
    $inner,
    jose.jwkPublicOf($audienceKey));

def back as string init jose.unnestJwt("ECDH-ES+A256KW", "A256GCM", $outer, $audienceKey);
def p as jwt.Policy init jwt.Policy{aud: "billing", requireExp: true};
def got as json.Value init jwt.verify(
    "EdDSA",
    $back,
    jose.keyBytes(jose.jwkPublicOf($issuerKey)),
    $p);
io.printf("sub: %s\n", json.asString($got, "/sub"));
