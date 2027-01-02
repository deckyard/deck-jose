# Keys (JWK)

Every key the deck takes is a JWK (RFC 7517), JSON text. Core
`crypto.jwkPublic` gives the public JWK of an RSA or EC PEM and
`crypto.jwkToPem` the reverse; the deck adds private keys, symmetric keys,
OKP keys (RFC 8037), ML-DSA keys (`AKP`, RFC 9964) and the way back for all of them.

## Building JWKs

| From | Call | Result |
|---|---|---|
| an RSA or EC PEM (`crypto.keypair("rsa2048")`, `("p256")`) | `jose.jwkFromPem($kp.private)` | private JWK: `n e d p q dp dq qi`, or `crv x y d` |
| a public PEM (PKIX, or PKCS#1 `RSA PUBLIC KEY`) | `jose.jwkFromPem($pem)` | public JWK |
| an Ed25519 / X25519 PEM (`crypto.privateKeyPem`) | `jose.jwkFromPem($pem)` | OKP JWK |
| raw Ed25519 / X25519 keys (`crypto.keypair("ed25519")`) | `jose.jwkOkp("Ed25519", $kp.private)` | private OKP JWK |
| a raw public key | `jose.jwkOkpPublic("X25519", $kp.public)` | public OKP JWK |
| an ML-DSA PEM | `jose.jwkFromPem($pem)` | AKP JWK |
| raw ML-DSA keys (`crypto.keypair("mldsa65")`) | `jose.jwkAkp("ML-DSA-65", $kp.private)`, `jose.jwkAkpPublic("ML-DSA-65", $kp.public)` | AKP JWK: `alg pub`, private with `priv` |
| a secret, AES key or password | `jose.jwkOct($bytes)` | `{"kty":"oct","k":...}` |
| nothing | `jose.jwkGenerate("ES256")` | a fresh private key for the algorithm |

```jennifer
def kp as crypto.Keypair init crypto.keypair("p256");
def jwk as string init jose.jwkSet(jose.jwkFromPem($kp.private), "kid", "2026-12");
def published as string init jose.jwkPublicOf($jwk);
```

`jwkPublicOf` drops `d p q dp dq qi priv` and keeps the rest (`kid`, `use`,
`alg`); an `oct` key has no public half. `jwkSet` sets a string member that
is not key material; `kty`, `n`, `e`, `d`, `x`, `y`, `k` and the other key
members cannot be changed with it, nor the `alg` of an AKP key, which names
its parameter set.

`jwkGenerate` takes a JWS name (`HS256`, `RS256`, `ES384`, `ML-DSA-65`, ...), a
JWE key management name (`A256KW`, `RSA-OAEP-256`, `ECDH-ES+A128KW`, ...) or,
for `dir`, a content algorithm (`A256GCM`). RSA keys are 3072 bits; ECDH-ES
keys X25519. It refuses `dir` and `PBES2-*` (a password is chosen, not
generated). The JWK has no `kid` or `use`, and an `alg` only for ML-DSA.

## Back to key bytes

`jose.keyBytes(jwk)` gives the form core `crypto` and `jwt` take:

| JWK | `keyBytes` |
|---|---|
| `oct` | `k`'s bytes |
| RSA private / public | PKCS#1 `RSA PRIVATE KEY` PEM / PKIX `PUBLIC KEY` PEM |
| EC private / public | SEC1 `EC PRIVATE KEY` PEM / PKIX `PUBLIC KEY` PEM |
| Ed25519 private / public | 64 raw bytes (`d \|\| x`) / 32 raw bytes |
| X25519 private / public | 32 raw bytes |
| AKP private / public | the 32-byte seed / 1312, 1952 or 2592 raw bytes |

```jennifer
def claims as json.Value init jwt.verify("ES256", $token, jose.keyBytes($publicJwk));
```

## What is checked

| Check | Refused as |
|---|---|
| a private RSA JWK without every CRT member, or whose members do not form one key | `"input"` |
| an RSA modulus under 2048 bits (RFC 7518 3.3, 4.2) | `"input"` |
| an EC `d` that is not the curve's size or does not match `x` and `y`; a point off the curve | `"input"` |
| an Ed25519 or X25519 `d` that does not match `x` | `"input"` |
| an AKP key without `alg`, with a `pub` or `priv` of the wrong size, or a `priv` that does not match `pub` | `"input"` |
| a JWK whose `use` or `alg` is for another operation or algorithm | `"input"` |
| `kty` other than `RSA`, `EC`, `OKP`, `AKP`, `oct`; an AKP `alg` other than ML-DSA; multi-prime RSA (`oth`); Ed448, X448, other curves | `"unsupported"` |

`key_ops` is not read.
