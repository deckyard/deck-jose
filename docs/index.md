<!-- SPDX-License-Identifier: LGPL-3.0-only -->
<!-- SPDX-FileCopyrightText: Copyright (C) 2026 mplx <mplx@jennifer-lang.dev> -->

# @deckyard/jose

The JOSE parts core [`jwt`](https://docs.jennifer-lang.dev/modules/jwt.html)
leaves out:

- **JWE** (RFC 7516): compact, flattened and general JSON serialisation;
  key management `RSA-OAEP`, `RSA-OAEP-256`, `dir`, `A*KW`, `A*GCMKW`,
  `PBES2-*`, `ECDH-ES` and `ECDH-ES+A*KW` on X25519; content encryption
  `A*GCM` and `A*CBC-HS*`.
- **JWS** (RFC 7515) of any payload: flattened and general JSON
  serialisation with several signatures, detached payloads, unencoded
  payloads (RFC 7797).
- **JWK** (RFC 7517, RFC 8037): private, public, `oct` and OKP keys from PEM
  or raw keys, and back to the bytes core `crypto` and `jwt` take.
- **Nested JWTs**: a JWT signed with core `jwt`, then encrypted.

## Conventions

```jennifer
import "@deckyard/jose/" as jose;

def key as string init jose.jwkGenerate("A256KW");
def token as string init jose.encrypt("A256KW", "A256GCM", encoding.encode("utf-8", "hi"), $key);
def d as jose.Decrypted init jose.decrypt("A256KW", "A256GCM", $token, $key);
```

The trailing slash resolves to the entry module. Keys are JWKs, JSON text.
Every decryption and verification takes the algorithm the caller accepts:
the token's header never chooses it. Settings are an optional last argument,
an options struct whose literal names only the fields it changes.

The deck is pure computation over core `crypto`, `hash`, `asn1` and `json`:
no capability. It needs Jennifer 0.31.0 or newer and the default `jennifer`
binary for RSA, EC and PEM keys (`jennifer-tiny` has no RSA or ECDSA).

## Guides

| Page | What it covers |
|---|---|
| [Encryption (JWE)](encryption.md) | algorithms, serialisations, recipients, PBES2 and ECDH-ES settings |
| [Signatures (JWS)](signatures.md) | algorithms, JSON serialisation, several signatures, detached and unencoded payloads |
| [Keys (JWK)](keys.md) | building JWKs, `keyBytes`, generating keys |
| [Nested JWTs](nested.md) | sign with core `jwt`, then encrypt |
| [Errors](errors.md) | `JoseError`, reasons, caps |
