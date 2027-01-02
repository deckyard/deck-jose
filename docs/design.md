# Design

## Scope

Core `jwt` signs and verifies compact JWTs (JWS with a JSON claims set) and
reads public JWKs and JWK sets. The deck adds the rest of JOSE that programs
meet in practice:

| Area | In the deck |
|---|---|
| JWE (RFC 7516) | compact, flattened and general JSON serialisation, several recipients, `aad` |
| Key management (RFC 7518 4, RFC 8037) | `RSA-OAEP`, `RSA-OAEP-256`, `dir`, `A*KW`, `A*GCMKW`, `PBES2-*`, `ECDH-ES`, `ECDH-ES+A*KW` on X25519 |
| Content encryption (RFC 7518 5) | `A*GCM`, `A*CBC-HS*` |
| JWS (RFC 7515, RFC 7797) | any payload, flattened and general JSON serialisation, several signatures, detached and unencoded payloads |
| JWK (RFC 7517, RFC 8037) | private, public, `oct` and OKP keys from PEM and raw keys, and back to core's key bytes |
| Nested JWT (RFC 7519 5.2) | encrypt a JWT signed by core `jwt`; decrypt it for `jwt.verify` |

Left out: JWT claim checks (core `jwt.verify` does them), JWK thumbprints
(core `jwt`, M33.13), JWK sets and key selection beyond `kid`, `x5c` / `x5u`
/ `jku` certificate handling (the deck reads no URL and builds no chain),
and every algorithm in the refused table below.

## Decisions

- **A deck, not core.** JWE is a large surface with a history of traps
  (RSA1_5 padding oracles, invalid-curve ECDH, attacker-chosen PBES2
  counts). In a deck, a fix ships without an interpreter release, and core
  `jwt` stays small.
- **Keys are JWKs.** JOSE's own key format carries `kty`, `use`, `alg` and
  `kid`, which the checks need. `keyBytes` and `jwkFromPem` convert to and
  from core's forms (PEM for RSA and EC, raw bytes for OKP and `oct`).
- **The caller pins the algorithm.** Every decryption takes `alg` and `enc`,
  every verification `alg`; a header naming another is refused. The header
  never chooses, as in core `jwt.verify`. In JSON serialisations, the pinned
  `alg` selects which recipients or signatures are tried.
- **One function per operation, options as an optional last argument.**
  `encrypt(alg, enc, plaintext, jwk, opts?)` and its kin take an options
  struct whose fields declare their defaults (Jennifer 0.31.0, M32.12 and
  M32.13), so a call names only what it changes
  (`jose.DecryptOptions{kid: "k1"}`) and there is no `xWith` twin. Caps keep
  the deck rule: 0 is the default, `math.MAX_INT` the most the deck allows,
  a negative number is refused. For `maxBytes` that is no cap; for `maxP2c`
  it is the hard maximum, 10^8, because a cap on work the token chooses must
  never be lifted.
- **What core lacks is built in `.j` only when it is small and testable.**
  AES Key Wrap (RFC 3394) runs over core's single-block `"aes-ecb-nopad"`;
  the Concat KDF over `hash.compute("sha256")`; DER for private RSA and EC
  keys over `asn1`. Each has its RFC's vectors. ECDH on NIST curves, X448
  and Ed448 would need new curve arithmetic, so they are refused instead.
- **Header layout.** Compact and flattened JWE put every member in the
  protected header. A general JWE protects `enc`, `typ`, `cty`; each
  recipient's `alg`, `kid` and key management members (`epk`, `p2s`, ...)
  sit in its unprotected header, as RFC 7520 5.13 does. A general JWS
  protects each signature's `alg` and puts the signer's `kid` in its
  unprotected header.
- **A `dir` key may name its `enc` as `alg`.** RFC 7520 5.6's key does
  (`"alg": "A128GCM"`); `"alg": "dir"` is accepted too.

## Errors

One exported struct, `JoseError{kind: "jose", message, reason}`, for every
error the deck throws itself. `reason` is `"input"`, `"unsupported"` or
`"invalid"`; a reached cap is a plain `Error` of the generic kind `"limit"`,
and core's caps (`json`, `asn1`) pass on unchanged. No other core kind
(`json`, `runtime`, `crypto`, `convert`) leaves a public function: core key
errors (kind `"crypto"`, a key core finds malformed) become `"input"`, a
`p2c` past int64 is `"limit"` (or `"input"` when negative), and a core
function missing on `jennifer-tiny` becomes `"unsupported"` with core's
message. RSA keys are checked before core sees them (`e` odd, 3 to 2^31 - 1)
and public ones are built by core's `crypto.jwkToPem`, so a key core would
refuse is refused when it is read, not by a later `wrap` or `verify`.

## Security considerations

### Refused algorithms

| Refused | Why |
|---|---|
| `RSA1_5` | RSAES-PKCS1-v1_5 key encryption leaks through padding errors and timing (Bleichenbacher); RFC 8725 3.2 advises against it. RFC 7516 A.2 and RFC 7520 5.1 are tested as refused |
| `none` (JWS), any `alg` absent | an unsecured JWS verifies anything |
| `zip` | decompressing before the content is trusted is a size bomb, and compression of attacker-influenced plaintext leaks through length |
| unknown `crit` | RFC 7515 4.1.11: a critical extension the deck does not implement must not be ignored. JWS understands `b64` only, JWE nothing |
| ECDH-ES on `P-256`, `P-384`, `P-521` | core `crypto.agree` is X25519 only (M33.11). Doing the curve arithmetic in `.j` would invite the invalid-curve attacks this needs care against |
| X448, Ed448 | not in core |
| RSA keys under 2048 bits | RFC 7518 3.3 and 4.2 |
| HMAC keys shorter than the hash | RFC 7518 3.2, as core `jwt` |

### No oracle

Every failure of a decryption's cryptography is one `JoseError` with
reason `"invalid"` and the message `jose: decryption failed`: a key unwrap
that does not open, a CEK of the wrong length, a changed IV, ciphertext,
tag, AAD or protected header, a bad padding, a wrong tag or IV length.

- Key unwrap failures (RSA-OAEP, AES-KW, AES-GCM-KW, PBES2, ECDH-ES on a
  low-order `epk`) do not throw: the deck goes on with a random CEK and
  fails at the tag, as RFC 7516 11.5 advises, so the error and the work
  done do not tell a failed unwrap from a changed ciphertext.
- `A*CBC-HS*` checks the HMAC tag with `hash.equal` (constant time) before
  it decrypts, so a padding check never runs on unauthenticated data.
- AES-KW's integrity value is compared with `hash.equal`.
- Signature verification fails with one message, `jose: signature
  verification failed`; HMAC tags are compared with `hash.equal`.

Checks on what a token shows anyone (its shape, base64url, its header's
`alg`, `enc`, `crit`, `zip`, `p2c`, `epk`) and on the caller's own key and
options have messages of their own: they reveal nothing the token does not.

### Caps

| Cap | Default | Set by | On reaching it |
|---|---|---|---|
| token, JWS or JWK size | `MAX_BYTES` (16 MiB) | `maxBytes` | kind `"limit"` |
| PBES2 `p2c` on decryption, per token | `MAX_P2C` (1000000) | `DecryptOptions.maxP2c`, up to 10^8 (`math.MAX_INT`: 10^8) | kind `"limit"`, before the derivation that would pass it |
| AES-KW encrypted key length | the CEK's length + 8 | | the decryption failure, before any AES or PBKDF2 work |
| PBES2 `p2c` floor | `MIN_P2C` (1000), RFC 7518 4.8.1.2 | | reason `"input"`, on both sides |
| PBES2 `p2s` | at least 8 bytes, RFC 7518 4.8.1.1 | | reason `"input"` |
| recipients, signatures | `MAX_ENTRIES` (64) | | kind `"limit"` |
| members of one JOSE header, its parts together | `MAX_HEADER_MEMBERS` (256) | | kind `"limit"`, before any key is used |

`p2c` is the token's to choose, and each decryption pays for it: the cap
keeps a token from pinning a core. The cap is a budget per token, not per
recipient: `decryptJson` adds up the `p2c` of every PBES2 recipient it
tries and stops with `"limit"` before the derivation that would pass the
cap, so 64 recipients at the cap cost what one does (before: 64 times; a
token of 64 PBES2-HS512 recipients at 10^6 took 37 s, now 0.5 s). An
`opts.kid` that selects one recipient spends only its count. PBES2
encryption defaults to `p2c` 600000 and a 16-byte random `p2s`.

The AES Key Wrap unwrap is six AES blocks per 8 bytes of input, so an
`encrypted_key` of the token's choosing would cost time in proportion to
its size (8 MiB took 20 s). Every unwrap (`A*KW`, PBES2, `ECDH-ES+A*KW`)
first requires the encrypted key to be exactly the `enc` key's length plus
8 bytes; any other length goes straight to the random CEK and the one
decryption failure, with no AES or PBKDF2 work (8 MiB: 0.1 s). The length
is in the token for anyone to see, so skipping the work tells nothing.

### Other checks

- Canonical base64url only: a value has one accepted spelling, as in core
  `jwt`.
- Header members in two places (protected, shared, per recipient) are
  refused (RFC 7516 7.2.1, RFC 7515 7.2.1).
- A JWK's `use` and `alg`, when present, must fit the operation.
- Private keys are checked against their public halves: RSA through core's
  key validation, EC `d` against `x` and `y`, OKP `d` against `x`.
- `b64` must be protected, boolean and listed in `crit`, and the same in
  every signature.
- A compact JWS with an empty payload segment is an empty payload: verified
  without `opts.detached`, a detached JWS fails with the one verification
  failure (`"invalid"`), not an input error, since the two cannot be told
  apart from the token.
- A nested JWT's `cty` is `JWT` or `application/jwt` in any case (RFC 7515
  4.1.10: the `application/` prefix may be left out when no other `/` is in
  the value).

## Testing and validation

The vectors are constants in `src/topics/fixtures/`, so the overlay runs
from a copy of `src/` alone.

| Source | Covered |
|---|---|
| RFC 3394 4.1 to 4.6 | wrap and unwrap, every changed byte refused |
| RFC 7516 A.1, A.3, A.4, A.5 | decrypted; A.2 (RSA1_5) refused |
| RFC 7517 C | PBES2-HS256+A128KW: the derived key and the decrypted JWK |
| RFC 7518 B.1 to B.3 | `A*CBC-HS*` ciphertext and tag reproduced and decrypted |
| RFC 7518 C | the Concat KDF's derived key |
| RFC 7520 3 | the JWKs, through PEM and back |
| RFC 7520 4.1 to 4.8 | every JWS verified in every serialisation; 4.1, 4.4, 4.5 signed byte for byte |
| RFC 7520 5.2, 5.3, 5.6 to 5.8, 5.10 to 5.13 | decrypted in every serialisation; 5.3, 5.6, 5.7, 5.8, 5.10 content (and 5.3, 5.8 key wrap) reproduced |
| RFC 7520 5.1, 5.4, 5.5, 5.9 | refused: RSA1_5, ECDH-ES on P-384 and P-256 (naming M33.11), `zip` |
| RFC 7520 6 | the nested JWT decrypted, its inner JWS verified |
| RFC 7797 4.1, 4.2 and the cookbook's `b64` examples | verified and signed; `b64` without `crit` refused |
| RFC 8037 A.1, A.2, A.4 to A.6 | Ed25519 key, signature and verification; X25519 agreement and the A.6 `epk` (A.3, the thumbprint, is core's: M33.13) |
| RFC 9964 A.1 | the three ML-DSA keys from their seeds; each JWS verified |

Beyond the vectors: a round trip for every `alg` and `enc` pair (96) and
every JWS algorithm; every byte of the encrypted key, IV, ciphertext, tag
and AAD flipped, and a changed protected header, each the one failure;
wrong keys; the pinned algorithm against another header; `p2c` above the
cap, below the floor, past int64, against a lowered cap and summed over a
general JWE's recipients; an oversized encrypted key failing fast (a time
bound); RSA exponents core refuses; the refused algorithms; malformed
tokens and keys, none of which lets a core error kind out.

Mutation spot checks, each run against the suite: dropping the CBC tag
check, the AES-KW integrity check, the `alg` or `enc` pin, the `p2c` cap or
floor, the `zip` refusal, the `crit` check, the `b64`-in-`crit` check, the
OKP key match, the canonical base64url check, making HMAC verify always
true, dropping the AES-KW length check, the per-token `p2c` sum (or doubling
its budget), the int64 `p2c` handling or its sign test, the RSA `e` checks
(odd, at most 2^31 - 1), the `application/jwt` spelling or the
`math.MAX_INT` reading of `maxP2c`, each fails tests. Three changes pass them, by design: replacing
`hash.equal` with `==` (timing is not observable in a test), dropping the
random CEK after a failed RSA unwrap (the error is the same either way; it
guards timing), and dropping the tag and IV length check (core's GCM and the
HMAC comparison refuse those already; the check is defence in depth).

Not covered: interoperability is checked against the RFC vectors, not by
round trips with other JOSE libraries at test time.

## Known limitations and open questions

- ECDH-ES on NIST curves waits for core `crypto.agree` on P-256 / P-384 /
  P-521 (M33.11); RFC 7520 5.4, 5.5 and the ECDH-ES recipient of 5.13 are
  refused until then.
- `jennifer-tiny` has no RSA, ECDSA, ML-DSA or PEM; the suite fails there for those
  (22 tests), so the deck does not claim it. HMAC, EdDSA, AES-KW, AES-GCM-KW,
  PBES2, `dir` and ECDH-ES with raw OKP and `oct` JWKs work there.
- `verifyJson` returns at the first signature that verifies under the
  pinned `alg`; checking every signature is one call per signer.
- `key_ops` is not read.

## Dependencies on the interpreter

| Core feature | Use |
|---|---|
| floor 0.31.0 | optional options arguments (`opts?`, M32.13) and struct field defaults (M32.12). 0.31.0 is not tagged yet: CI runs on the `jennifer:dev` image until it is, and the deck is published only after the 0.31.0 tag |
| `crypto.encrypt` / `decrypt` `"aes-gcm"` | A*GCM, A*GCMKW |
| `crypto.blockEncrypt` / `blockDecrypt` `"aes-ecb-nopad"`, `"aes-cbc-pkcs7"` | AES-KW, A*CBC-HS* |
| `crypto.wrap` / `unwrap` `"rsa-oaep-sha1"`, `"rsa-oaep-sha256"` | RSA-OAEP, RSA-OAEP-256 |
| `crypto.deriveKey` `"pbkdf2-sha*"` | PBES2 |
| `crypto.agree` `"x25519"` | ECDH-ES |
| `crypto.sign` / `verify` | RS*, PS*, ES* (`R \|\| S`), EdDSA, ML-DSA-* |
| `crypto.jwkPublic`, `jwkToPem`, PEM functions | JWK conversion, key validation; public RSA and EC keys are built by `jwkToPem` |
| `hash.hmac`, `hash.equal`, `hash.compute` | CBC-HS tags, HS*, Concat KDF |
| `asn1` (`retag` for big INTEGERs) | private RSA and EC keys as DER |

Core gaps met, each worked around or refused:

| Gap | Effect here | For a roadmap entry |
|---|---|---|
| no AES Key Wrap | RFC 3394 in `.j` over `"aes-ecb-nopad"` | `crypto.wrap("aes-kw", ...)` |
| `crypto.agree` X25519 only | ECDH-ES on NIST curves refused | M33.11 |
| no X448 / Ed448 | refused | X448 / Ed448 in `crypto` |
| `crypto.jwkPublic` / `jwkToPem` read AKP keys only from 0.32.0 on | AKP JWKs built in `.j` from the raw keys | |
| `asn1.integer` takes an `int` only | `retag` of an `OCTET STRING` | `asn1.integer` from bytes |
| `crypto.jwkPublic` / `jwkToPem` public keys only | private JWKs built in `.j` | private JWK import and export in `crypto` |
| no Concat KDF | in `.j` over `hash.compute` | |
