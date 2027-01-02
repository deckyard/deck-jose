# jose cheatsheet

Every export of `@deckyard/jose`. Guides are listed in
[the introduction](index.md).

```jennifer
import "@deckyard/jose/" as jose;
```

Keys are JWKs, JSON text (`string`). Every decryption and verification names
the algorithm it accepts. Errors are `JoseError` (kind `"jose"`, branch on
`reason`), except a reached cap (kind `"limit"`).

## Constants

| Constant | Value | Meaning |
|---|---|---|
| `MIN_P2C` | `1000` | lowest PBES2 iteration count, on encryption and decryption |
| `MAX_P2C` | `1000000` | highest `p2c` a decryption accepts by default |
| `DEFAULT_P2C` | `600000` | `p2c` of a PBES2 encryption unless `EncryptOptions.p2c` says otherwise |
| `MAX_BYTES` | `16777216` | largest token or JWK read by default (16 MiB) |
| `MAX_ENTRIES` | `64` | most recipients or signatures in one JSON serialisation |
| `MAX_HEADER_MEMBERS` | `256` | most members in one JOSE header, protected and unprotected together |
| `KEY_ALGS` | `["RSA-OAEP", ...]` | the JWE `alg` values supported |
| `CONTENT_ALGS` | `["A128GCM", ...]` | the JWE `enc` values supported |
| `SIG_ALGS` | `["HS256", ...]` | the JWS `alg` values supported |

## Encryption (JWE)

| Function | Returns | Does |
|---|---|---|
| `jose.encrypt(alg, enc, plaintext, jwk, opts?)` | `string` | compact JWE to `jwk`; `EncryptOptions` (no `aad` in compact) |
| `jose.encryptFlat(alg, enc, plaintext, jwk, opts?)` | `string` | flattened JSON JWE, `aad` allowed |
| `jose.encryptJson(enc, plaintext, recipients, opts?)` | `string` | general JSON JWE for a `list of Recipient` |
| `jose.decrypt(alg, enc, token, jwk, opts?)` | `Decrypted` | decrypt a compact JWE; header `alg` and `enc` must be the ones given; `DecryptOptions` (kid, `p2c` cap, size cap) |
| `jose.decryptJson(alg, enc, jwe, jwk, opts?)` | `Decrypted` | decrypt a general or flattened JSON JWE: the recipients using `alg` (and `opts.kid`) are tried, their `p2c` summed against one cap |
| `jose.peekHeader(token)` | `string` | the unverified protected header of a compact JWE or JWS |

## Signatures (JWS)

| Function | Returns | Does |
|---|---|---|
| `jose.sign(alg, payload, jwk, opts?)` | `string` | compact JWS of any bytes; `SignOptions` (kid, typ, cty, detached, unencoded) |
| `jose.signFlat(alg, payload, jwk, opts?)` | `string` | flattened JSON JWS |
| `jose.signJson(payload, signers, opts?)` | `string` | general JSON JWS, one signature per `Signer` |
| `jose.verify(alg, jws, jwk, opts?)` | `Verified` | verify a compact JWS; header `alg` must be `alg`; `VerifyOptions` (kid, detached payload, size cap) |
| `jose.verifyJson(alg, jws, jwk, opts?)` | `Verified` | verify a general or flattened JSON JWS: the signatures using `alg` (and `opts.kid`) are tried |

## Nested JWTs

| Function | Returns | Does |
|---|---|---|
| `jose.nestJwt(alg, enc, token, jwk, opts?)` | `string` | encrypt a signed JWT into a compact JWE with `cty` `"JWT"` |
| `jose.unnestJwt(alg, enc, token, jwk, opts?)` | `string` | decrypt, require `cty` `JWT` or `application/jwt` (any case), return the inner JWT for `jwt.verify` |

## Keys (JWK)

| Function | Returns | Does |
|---|---|---|
| `jose.jwkFromPem(pem)` | `string` | JWK of an RSA, EC, Ed25519, X25519 or ML-DSA PEM key, private or public |
| `jose.jwkOct(secret)` | `string` | `oct` JWK of a symmetric key or password |
| `jose.jwkOkp(crv, privateKey)` | `string` | private OKP JWK of a raw `"Ed25519"` (64 bytes) or `"X25519"` (32 bytes) key |
| `jose.jwkOkpPublic(crv, publicKey)` | `string` | public OKP JWK of a raw 32-byte key |
| `jose.jwkAkp(alg, seed)` | `string` | private AKP JWK of a raw ML-DSA private key (`"ML-DSA-65"`, 32 bytes) |
| `jose.jwkAkpPublic(alg, publicKey)` | `string` | public AKP JWK of a raw ML-DSA public key |
| `jose.jwkPublicOf(jwk)` | `string` | the JWK without its private members |
| `jose.jwkSet(jwk, name, value)` | `string` | set a string member that is not key material (`kid`, `use`, `alg`) |
| `jose.jwkGenerate(alg)` | `string` | a fresh private JWK for a JWS, JWE or (for `dir`) `enc` algorithm |
| `jose.keyBytes(jwk)` | `bytes` | the key as core `crypto` and `jwt` take it: secret, PEM or raw |

## AES Key Wrap (RFC 3394)

| Function | Returns | Does |
|---|---|---|
| `jose.aesKeyWrap(kek, key)` | `bytes` | wrap a key of 16 or more bytes (a multiple of 8) |
| `jose.aesKeyUnwrap(kek, wrapped)` | `bytes` | unwrap; a failed integrity check is reason `"invalid"` |

## Structs

Every options argument is optional. An options literal names only the
fields it changes (`jose.EncryptOptions{kid: "k1"}`); the others keep the
defaults shown. Caps follow one rule: 0 is the default, `math.MAX_INT` the
most the deck allows (no cap for `maxBytes`, 10^8 for `maxP2c`), a negative
number is refused.

### `EncryptOptions`

| Field | Meaning |
|---|---|
| `kid as string` | the `kid` header member, `""` for none (per `Recipient` in `encryptJson`) |
| `typ as string` | the `typ` header member |
| `cty as string` | the `cty` header member |
| `p2c as int init DEFAULT_P2C` | PBES2 iteration count, `MIN_P2C` to 10^8 (0 also means `DEFAULT_P2C`) |
| `apu as bytes` | ECDH-ES PartyUInfo |
| `apv as bytes` | ECDH-ES PartyVInfo |
| `aad as bytes` | additional authenticated data, JSON serialisation only |

### `DecryptOptions`

| Field | Meaning |
|---|---|
| `kid as string` | require this `kid`, `""` for any |
| `maxP2c as int init MAX_P2C` | highest PBES2 work accepted, `MIN_P2C` to 10^8: one recipient's `p2c`, and the sum over the recipients a JSON JWE has tried |
| `maxBytes as int init MAX_BYTES` | largest token accepted |

### `Recipient`

| Field | Meaning |
|---|---|
| `alg as string` | its key management algorithm |
| `jwk as string` | its key |
| `kid as string` | its per-recipient `kid`, `""` for none |

### `Decrypted`

| Field | Meaning |
|---|---|
| `plaintext as bytes` | the content |
| `header as string` | the whole JOSE header as JSON (protected, shared and per-recipient members) |

### `SignOptions`

| Field | Meaning |
|---|---|
| `kid as string` | the `kid` header member, `""` for none (per `Signer` in `signJson`) |
| `typ as string` | the `typ` header member |
| `cty as string` | the `cty` header member |
| `detached as bool` | leave the payload out |
| `unencoded as bool` | sign the payload as it is: `"b64": false` with `"crit": ["b64"]` |

### `VerifyOptions`

| Field | Meaning |
|---|---|
| `kid as string` | require this `kid`, `""` for any |
| `payload as bytes` | the payload of a detached JWS |
| `detached as bool` | the JWS is detached; its payload is `payload` |
| `maxBytes as int init MAX_BYTES` | largest JWS accepted |

### `Signer`

| Field | Meaning |
|---|---|
| `alg as string` | its algorithm |
| `jwk as string` | its private key |
| `kid as string` | its unprotected `kid`, `""` for none |

### `Verified`

| Field | Meaning |
|---|---|
| `payload as bytes` | the payload |
| `header as string` | the JOSE header of the signature that verified, as JSON |

### `JoseError`

| Field | Meaning |
|---|---|
| `kind as string` | always `"jose"` |
| `message as string` | starts `jose: ` |
| `reason as string` | `"input"`, `"unsupported"` or `"invalid"` |
