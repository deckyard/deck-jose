#!/usr/bin/env -S jennifer run
# SPDX-License-Identifier: LGPL-3.0-only
# SPDX-FileCopyrightText: Copyright (C) 2026 mplx <mplx@jennifer-lang.dev>
# pragma-jennifer-version: >=0.31.0

/**
 * Encrypt and decrypt JWEs: jennifer run examples/encrypt.j
 *
 * A compact JWE to an X25519 key (ECDH-ES+A256KW), a flattened JSON JWE with
 * additional authenticated data under a password (PBES2), and a general JSON
 * JWE for two recipients.
 */
use io;
use encoding;

import "../src/jose.j" as jose;

# Compact, to the holder of an X25519 key.
def bob as string init jose.jwkGenerate("ECDH-ES+A256KW");
def token as string init jose.encrypt(
    "ECDH-ES+A256KW",
    "A256GCM",
    encoding.encode("utf-8", "for Bob"),
    jose.jwkPublicOf($bob));
def d as jose.Decrypted init jose.decrypt("ECDH-ES+A256KW", "A256GCM", $token, $bob);
io.printf("compact: %s\n", encoding.decode("utf-8", $d.plaintext));

# Flattened JSON under a password, with data bound to the ciphertext.
def password as string init jose.jwkOct(encoding.encode("utf-8", "correct horse battery staple"));
def o as jose.EncryptOptions init jose.EncryptOptions{
    aad: encoding.encode("utf-8", "order 42"),
    p2c: 310000
};
def flat as string init jose.encryptFlat(
    "PBES2-HS512+A256KW",
    "A256CBC-HS512",
    encoding.encode("utf-8", "shipped"),
    $password,
    $o);
def f as jose.Decrypted init jose.decryptJson(
    "PBES2-HS512+A256KW",
    "A256CBC-HS512",
    $flat,
    $password);
io.printf("flattened: %s\n", encoding.decode("utf-8", $f.plaintext));

# General JSON for two recipients with different algorithms.
def kek as string init jose.jwkGenerate("A256KW");
def rsa as string init jose.jwkGenerate("RSA-OAEP-256");
def recipients as list of jose.Recipient init [
    jose.Recipient{alg: "A256KW", jwk: $kek, kid: "kek-1"},
    jose.Recipient{alg: "RSA-OAEP-256", jwk: jose.jwkPublicOf($rsa), kid: "rsa-1"}
];
def general as string init jose.encryptJson(
    "A256GCM",
    encoding.encode("utf-8", "for both"),
    $recipients);
def r as jose.Decrypted init jose.decryptJson("RSA-OAEP-256", "A256GCM", $general, $rsa);
io.printf("general: %s, header %s\n", encoding.decode("utf-8", $r.plaintext), $r.header);

# A tampered token fails with one error that does not say what changed.
try {
    jose.decrypt("ECDH-ES+A256KW", "A256GCM", $token + "A", $bob);
} catch (e) {
    io.printf("tampered: %s\n", $e.message);
}
