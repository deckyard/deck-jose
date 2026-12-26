<!-- SPDX-License-Identifier: LGPL-3.0-only -->
<!-- SPDX-FileCopyrightText: Copyright (C) 2026 mplx <mplx@jennifer-lang.dev> -->

# Errors

Every error the deck throws itself is a `JoseError`:

| Field | Value |
|---|---|
| `kind` | `"jose"` |
| `message` | starts `jose: `; for people, never for code |
| `reason` | what to branch on (below) |

| `reason` | Raised for |
|---|---|
| `"invalid"` | a decryption or a signature verification that failed. One message per operation, `jose: decryption failed` or `jose: signature verification failed`, whatever failed: a changed byte, a wrong key, a failed key unwrap, a bad padding, a wrong tag or IV length |
| `"input"` | malformed or refused input: a token that does not parse, a header naming another `alg` or `enc` than the caller's, a key of the wrong type, size, `use` or `alg`, a `p2c` below `MIN_P2C`, a missing `crit` for `b64`, a bad option |
| `"unsupported"` | an algorithm or feature the deck refuses or lacks: `RSA1_5`, `none`, `zip`, an unknown `crit` name, ECDH-ES on NIST curves, Ed448 / X448 keys, an unknown name |

A reached cap is the generic kind `"limit"` (a plain `Error`): a token past
`MAX_BYTES` (or `maxBytes`), a `p2c` past `MAX_P2C` (or `maxP2c`), the `p2c`
of the recipients a JSON JWE has tried adding up past that cap, more than
`MAX_ENTRIES` recipients or signatures, and the caps of core `json` and
`asn1` while reading a token or key.

```jennifer
use io;

try {
    def d as jose.Decrypted init jose.decrypt("A256KW", "A256GCM", $token, $key);
} catch (e) {
    if ($e.kind == "limit") {
        io.printf("too large: %s\n", $e.message);
    } elseif ($e.kind == "jose") {
        io.printf("%s: %s\n", $e.reason, $e.message);
    } else {
        throw $e;
    }
}
```

Read `reason` only after `kind` is `"jose"`: a `"limit"` error has no
`reason` field. A helper that takes a caught deck error declares it as
`jose.JoseError`, not `Error`.

Only `"invalid"` hides its cause. The `"input"` and `"unsupported"` checks
look at what the token shows anyone (its header, its shape) and at the
caller's own key and options, so naming them gives an attacker nothing.
