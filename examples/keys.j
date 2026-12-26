#!/usr/bin/env -S jennifer run
# SPDX-License-Identifier: LGPL-3.0-only
# SPDX-FileCopyrightText: Copyright (C) 2026 mplx <mplx@jennifer-lang.dev>
# pragma-jennifer-version: >=0.31.0

/**
 * Build JWKs from keys and back: jennifer run examples/keys.j
 */
use io;
use crypto;
use encoding;
use json;

import "../src/jose.j" as jose;

# An EC key from crypto.keypair, as a private JWK with a kid.
def kp as crypto.Keypair init crypto.keypair("p256");
def jwk as string init jose.jwkSet(jose.jwkFromPem($kp.private), "kid", "2026-12");
io.printf("private members: %s\n", json.encode(json.keys(json.decode($jwk))));
io.printf("public: %s\n", jose.jwkPublicOf($jwk));

# Raw OKP keys and symmetric keys.
def ed as crypto.Keypair init crypto.keypair("ed25519");
io.printf("Ed25519: %s\n", jose.jwkOkpPublic("Ed25519", $ed.public));
io.printf("oct: %s\n", jose.jwkOct(encoding.encode("utf-8", "0123456789abcdef")));

# And back to the bytes core crypto takes.
def pem as bytes init jose.keyBytes($jwk);
def sig as bytes init crypto.sign("ecdsa-sha256", encoding.encode("utf-8", "m"), $pem);
io.printf(
    "verifies: %t\n",
    crypto.verify(
        "ecdsa-sha256",
        encoding.encode("utf-8", "m"),
        $sig,
        jose.keyBytes(jose.jwkPublicOf($jwk))));
