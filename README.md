<!-- SPDX-License-Identifier: LGPL-3.0-only -->
<!-- SPDX-FileCopyrightText: Copyright (C) 2026 mplx <mplx@jennifer-lang.dev> -->

# @deckyard/jose

[![test](https://github.com/deckyard/deck-jose/actions/workflows/test.yml/badge.svg)](https://github.com/deckyard/deck-jose/actions/workflows/test.yml)
[![Documentation](https://img.shields.io/badge/docs-github%20pages-blue)](https://deckyard.github.io/deck-jose/)
[![release](https://img.shields.io/github/v/release/deckyard/deck-jose)](https://github.com/deckyard/deck-jose/releases/latest)

The JOSE parts core `jwt` leaves out, for [Jennifer](https://jennifer-lang.dev/)
programs: JWE (RFC 7516) in compact and JSON serialisation, JWS (RFC 7515)
of any payload in JSON serialisation with several signatures, detached and
unencoded (RFC 7797) payloads, JWKs beyond `crypto.jwkPublic`, and nested
JWTs on top of core `jwt`.

**[Documentation](https://deckyard.github.io/deck-jose/)**

## Install

```sh
jvc add @deckyard/jose
```

This vendors the deck to `vendor/deckyard/jose/`. Without `jvc`, unpack the
`src/` subtree of a release archive (`deckyard-jose-<version>.tar.gz`) there.

## Usage

```jennifer
import "@deckyard/jose/" as jose;

def bob as string init jose.jwkGenerate("ECDH-ES+A256KW");
def token as string init jose.encrypt(
    "ECDH-ES+A256KW", "A256GCM", encoding.encode("utf-8", "for Bob"), jose.jwkPublicOf($bob));
def d as jose.Decrypted init jose.decrypt("ECDH-ES+A256KW", "A256GCM", $token, $bob);
```

| | Supported | Refused |
|---|---|---|
| JWE `alg` | `RSA-OAEP`, `RSA-OAEP-256`, `dir`, `A128KW` `A192KW` `A256KW`, `A128GCMKW` `A192GCMKW` `A256GCMKW`, `PBES2-HS256+A128KW` `PBES2-HS384+A192KW` `PBES2-HS512+A256KW`, `ECDH-ES` and `ECDH-ES+A*KW` on X25519 | `RSA1_5`; ECDH-ES on NIST curves (core gap, jennifer M33.11); X448 |
| JWE `enc` | `A128GCM` `A192GCM` `A256GCM`, `A128CBC-HS256` `A192CBC-HS384` `A256CBC-HS512` | `zip`, any `crit` |
| JWS `alg` | `HS*`, `RS*`, `PS*`, `ES256` `ES384` `ES512`, `EdDSA` (Ed25519) | `none`, Ed448, `crit` other than `b64` |

Every decryption and verification names the algorithm it accepts; the
header never chooses. Every failure to decrypt is one error with one
message.

## Requirements

Jennifer 0.31.0 or newer (optional options arguments and struct field
defaults), no capability. RSA, EC and PEM keys need the
default `jennifer` binary; the deck does not claim `jennifer-tiny`.

## Development

```sh
tools/check-all.sh                   # the full gate, as CI runs it
jennifer test src/jose_test.j        # the test overlay (RFC vectors in src/topics/fixtures/)
tools/check-docs.sh                  # docs against the code
tools/pack.sh dist                   # build the release archive
```

## Licence

LGPL-3.0-only, see [LICENSE](LICENSE). Copyright (C) 2026 mplx &lt;mplx@jennifer-lang.dev&gt;.
The test vectors are taken from the RFCs named in `src/topics/fixtures/`
and from the JOSE cookbook repository (public domain).

`tools/check-headers.sh` checks every source file's SPDX header against
`deck.toml`.
