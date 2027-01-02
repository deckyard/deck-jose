# Signatures (JWS)

Core `jwt` signs and verifies compact JWTs, with their claim checks. The deck
signs any payload, and adds the JSON serialisations, several signatures,
detached payloads and unencoded payloads (RFC 7797).

## Algorithms

| `alg` | Key (sign / verify) | Core primitive |
|---|---|---|
| `HS256`, `HS384`, `HS512` | `oct`, at least 32 / 48 / 64 bytes (RFC 7518 3.2) | `hash.hmac`, compared with `hash.equal` |
| `RS256`, `RS384`, `RS512` | RSA private / public, 2048 bits or more | `crypto.sign` `"rsa-pkcs1-sha*"` |
| `PS256`, `PS384`, `PS512` | RSA private / public, 2048 bits or more | `crypto.sign` `"rsa-pss-sha*"` |
| `ES256`, `ES384`, `ES512` | EC on `P-256` / `P-384` / `P-521`, the curve bound to the alg | `crypto.sign` `"ecdsa-sha*"` (`R \|\| S`) |
| `EdDSA` | OKP Ed25519 | `crypto.sign` `"ed25519"` |
| `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` | AKP (RFC 9964), the parameter set bound to the alg | `crypto.sign` `"mldsa*"` (pure, empty context) |

For new designs prefer `ML-DSA-65`, which is quantum-resistant; its
signatures are 3309 bytes, so a compact JWS is about 4.5 KB. Core `jwt` signs
and verifies `ML-DSA-*` from Jennifer 0.32.0 on. Where the other side lacks
it, use `ES384`: NIST disallows Ed25519 and P-256 after 2027.

`none` is refused, and so is a header naming another algorithm than the one
the caller verifies with. `Ed448` keys are refused (core has no Ed448). A JWK
with a `use` other than `"sig"` or an `alg` other than the caller's is
refused.

## Compact serialisation

```jennifer
def key as string init jose.jwkGenerate("ML-DSA-65");
def jws as string init jose.sign("ML-DSA-65", $payload, $key);

def v as jose.Verified init jose.verify("ML-DSA-65", $jws, jose.jwkPublicOf($key));
```

`Verified.payload` is the payload's bytes, `Verified.header` the header as
JSON. `SignOptions` sets `kid`, `typ` and `cty`:

```jennifer
def jws as string init jose.sign("ES256", $payload, $key, jose.SignOptions{kid: "release-key"});
```

## JSON serialisation and several signatures

`signFlat` writes one signature; `signJson` one per signer. Each signature's
protected header holds its `alg` (and `typ`, `cty`, `b64`, `crit`); its
unprotected header the signer's `kid`.

```jennifer
def signers as list of jose.Signer init [
    jose.Signer{alg: "EdDSA", jwk: $releaseKey, kid: "release"},
    jose.Signer{alg: "ES256", jwk: $ciKey, kid: "ci"}
];
def jws as string init jose.signJson($payload, $signers);

def v as jose.Verified init jose.verifyJson("ES256", $jws, $ciPublic);
```

`verifyJson` reads both forms. It checks the signatures whose header names
the given `alg` (and `kid`, when set) and returns at the first that
verifies; a JWS with none for that `alg` is an input error, one where none
verifies the verification failure. A verifier that must see every signature
valid calls it once per signer.

## Detached payloads

The payload travels separately (RFC 7515 Appendix F): compact has an empty
middle segment, JSON no `payload` member.

```jennifer
def jws as string init jose.sign("HS256", $body, $key, jose.SignOptions{detached: true});

def vo as jose.VerifyOptions init jose.VerifyOptions{detached: true, payload: $body};
def v as jose.Verified init jose.verify("HS256", $jws, $key, $vo);
```

Without `detached`, an empty middle segment is an empty payload: a detached
JWS verified without the option is checked against the empty payload and
fails with the one verification failure (reason `"invalid"`), as any other
signature that does not cover it. Only `opts.payload` given without
`opts.detached`, or a payload in the JWS with it, is an input error.

## Unencoded payloads (RFC 7797)

With `SignOptions.unencoded`, the header carries `"b64": false` and
`"crit": ["b64"]`, and the signature covers the payload's bytes as they are,
not their base64url. The payload must be UTF-8. Compact serialisation can
carry it only detached, or when it has no `.`; JSON carries it as a string.

On verification, `b64` must be a boolean in the protected header and listed
in `crit`, and every signature of a JSON JWS must agree on it. `b64` is the
only `crit` name the deck understands: any other is refused.
