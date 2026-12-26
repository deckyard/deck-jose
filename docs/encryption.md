<!-- SPDX-License-Identifier: LGPL-3.0-only -->
<!-- SPDX-FileCopyrightText: Copyright (C) 2026 mplx <mplx@jennifer-lang.dev> -->

# Encryption (JWE)

A JWE carries a content key (CEK) for each recipient, wrapped by the key
management algorithm (`alg`), and the content encrypted under that CEK by
the content encryption algorithm (`enc`).

## Algorithms

| `alg` | Recipient key (encrypt / decrypt) | Header members | Core primitive |
|---|---|---|---|
| `RSA-OAEP`, `RSA-OAEP-256` | RSA public / private, 2048 bits or more | | `crypto.wrap` `"rsa-oaep-sha1"` / `"rsa-oaep-sha256"` |
| `dir` | `oct`, the CEK itself | | |
| `A128KW`, `A192KW`, `A256KW` | `oct`, 16 / 24 / 32 bytes | | AES Key Wrap in `.j` over `"aes-ecb-nopad"` |
| `A128GCMKW`, `A192GCMKW`, `A256GCMKW` | `oct`, 16 / 24 / 32 bytes | `iv`, `tag` | `crypto.encrypt` `"aes-gcm"` |
| `PBES2-HS256+A128KW`, `PBES2-HS384+A192KW`, `PBES2-HS512+A256KW` | `oct`, the password's bytes | `p2s`, `p2c` | `crypto.deriveKey` `"pbkdf2-sha*"`, then AES Key Wrap |
| `ECDH-ES` | OKP X25519 public / private | `epk`, `apu`, `apv` | `crypto.agree` `"x25519"`, Concat KDF over SHA-256 |
| `ECDH-ES+A128KW`, `+A192KW`, `+A256KW` | OKP X25519 public / private | `epk`, `apu`, `apv` | as `ECDH-ES`, then AES Key Wrap |

| `enc` | CEK | IV | Tag | Core primitive |
|---|---|---|---|---|
| `A128GCM`, `A192GCM`, `A256GCM` | 16 / 24 / 32 bytes | 12 | 16 | `crypto.encrypt` `"aes-gcm"` |
| `A128CBC-HS256`, `A192CBC-HS384`, `A256CBC-HS512` | 32 / 48 / 64 bytes | 16 | 16 / 24 / 32 | `"aes-cbc-pkcs7"` and `hash.hmac`, tag checked with `hash.equal` before decrypting |

| Refused | Reason |
|---|---|
| `RSA1_5` | PKCS#1 v1.5 key encryption is open to padding-oracle attacks (RFC 8725 3.2) |
| `ECDH-ES*` on `P-256`, `P-384`, `P-521` | core `crypto.agree` does X25519 only (jennifer roadmap M33.11) |
| X448 keys | core has no X448 |
| `zip` | compressed content: decompression before authentication is a size and oracle risk |
| `crit` | no JWE extension is understood, so any `crit` is refused |
| `none` | a JWE always encrypts |

`jose.jwkGenerate(alg)` makes a fitting key: `jwkGenerate("A256KW")`, and for
`dir` the `enc` name, `jwkGenerate("A256GCM")`. A PBES2 key is a password:
`jose.jwkOct(encoding.encode("utf-8", $password))`.

## Compact serialisation

```jennifer
def bob as string init jose.jwkGenerate("ECDH-ES+A256KW");
def token as string init jose.encrypt("ECDH-ES+A256KW", "A256GCM", $plaintext, jose.jwkPublicOf($bob));

def d as jose.Decrypted init jose.decrypt("ECDH-ES+A256KW", "A256GCM", $token, $bob);
```

`decrypt` refuses a token whose header names another `alg` or `enc` than the
two it is given. To pick a key first, read the header without trusting it:

```jennifer
def kid as string init json.asString(json.decode(jose.peekHeader($token)), "/kid");
```

`Decrypted.header` is the whole JOSE header as JSON, for `cty`, `kid` and the
rest.

## Settings

Every function takes its options struct as an optional last argument. A
literal names only the fields it changes; the rest keep their defaults.

```jennifer
def o as jose.EncryptOptions init jose.EncryptOptions{kid: "2026-12", cty: "application/json"};
def token as string init jose.encrypt("A256KW", "A256GCM", $plaintext, $key, $o);

def d as jose.DecryptOptions init jose.DecryptOptions{kid: "2026-12"};
def back as jose.Decrypted init jose.decrypt("A256KW", "A256GCM", $token, $key, $d);
```

| Setting | Effect |
|---|---|
| `EncryptOptions.p2c` | PBES2 iterations, `MIN_P2C` (1000) to 10^8; default `DEFAULT_P2C` (600000). `p2s` is 16 random bytes |
| `EncryptOptions.apu`, `apv` | ECDH-ES party information, written as `apu` / `apv` and fed to the KDF |
| `DecryptOptions.maxP2c` | the PBES2 work accepted per token, default `MAX_P2C` (1000000): one recipient's `p2c`, and the sum of the `p2c` of the recipients `decryptJson` tries. Above is kind `"limit"`, checked before the derivation that would pass it. `math.MAX_INT` is the hard maximum, 10^8 |
| `DecryptOptions.maxBytes` | the largest token, default `MAX_BYTES` (16 MiB); `math.MAX_INT` for no cap |
| `DecryptOptions.kid` | the token (or JSON recipient) must carry this `kid` |

For a cap, 0 is the default too, and a negative number is refused. A PBES2
count below `MIN_P2C` is refused on both sides. Pick `p2c` for the slowest
machine that decrypts, and lower `maxP2c` where tokens come from anyone: the
count is the token's to choose, and each decryption costs it. A general JWE
with many PBES2 recipients costs no more than one at the cap, and an
`opts.kid` that selects one recipient spends only its count.

## JSON serialisation

Flattened, for one recipient; `aad` binds extra data to the ciphertext:

```jennifer
def o as jose.EncryptOptions init jose.EncryptOptions{aad: encoding.encode("utf-8", "order 42")};
def jwe as string init jose.encryptFlat("A128KW", "A128GCM", $plaintext, $kek, $o);

def d as jose.Decrypted init jose.decryptJson("A128KW", "A128GCM", $jwe, $kek);
```

General, for several recipients with their own algorithms. The protected
header holds `enc` (and `typ`, `cty`); each recipient's header its `alg`,
`kid` and key management members:

```jennifer
def recipients as list of jose.Recipient init [
    jose.Recipient{alg: "A256KW", jwk: $kek, kid: "kek-1"},
    jose.Recipient{alg: "RSA-OAEP-256", jwk: $rsaPublic, kid: "rsa-1"}
];
def jwe as string init jose.encryptJson("A256GCM", $plaintext, $recipients);
```

`dir` and `ECDH-ES` (direct) serve one recipient only. `decryptJson` reads
both forms: of a general JWE it tries the recipients whose header names the
given `alg` (and `kid`, when set), and the first that decrypts wins. Header
members given in two places (protected, `unprotected`, per recipient) are
refused.
