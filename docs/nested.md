<!-- SPDX-License-Identifier: LGPL-3.0-only -->
<!-- SPDX-FileCopyrightText: Copyright (C) 2026 mplx <mplx@jennifer-lang.dev> -->

# Nested JWTs

A nested JWT (RFC 7519 5.2) is a signed JWT encrypted as the content of a
JWE whose `cty` is `"JWT"`: the issuer signs, then encrypts to the audience.
Core `jwt` signs and verifies; the deck encrypts and decrypts around it.

```jennifer
import "jwt.j" as jwt;

def inner as string init jwt.sign("EdDSA", $claims, jose.keyBytes($issuerKey));
def outer as string init jose.nestJwt("ECDH-ES+A256KW", "A256GCM", $inner, $audiencePublic);
```

The audience decrypts, then verifies the inner JWT with core `jwt`, which
checks `exp` and `nbf` (and, with a `Policy`, `iss` and `aud`):

```jennifer
def back as string init jose.unnestJwt("ECDH-ES+A256KW", "A256GCM", $outer, $audienceKey);
def claims as json.Value init jwt.verify("EdDSA", $back, jose.keyBytes($issuerPublic));
```

| Function | Checks |
|---|---|
| `nestJwt` | the token is a compact JWS (three segments); `cty` is set to `"JWT"` (an `opts.cty` naming another type is refused) |
| `unnestJwt` | the JWE decrypts under the given `alg` and `enc`; its `cty` is `JWT` or `application/jwt`, in any case (RFC 7515 4.1.10); the content is a compact JWS |

`unnestJwt` does not verify the inner JWT: its result is for `jwt.verify`,
with the issuer's key and the algorithm the caller accepts.

`jose.keyBytes` turns a JWK into what `jwt` takes: an `oct` key's secret, a
PEM for RSA and EC keys, the raw key for Ed25519.
