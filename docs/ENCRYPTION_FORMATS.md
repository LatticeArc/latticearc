# LatticeArc Encryption Formats

**Status**: Implemented (0.20)
**Modules**: `latticearc::primitives::aead::stream`,
`latticearc::primitives::aead::key_wrap`, `latticearc::hybrid::kem_hybrid`,
`latticearc::hybrid::encrypt_hybrid`, `latticearc::hybrid::sig_hybrid`

## Overview

This document specifies six formats that applications store:

1. the [streaming AEAD](#1-streaming-aead), for data of any length;
2. the [committing key wrap](#2-committing-key-wrap), for one symmetric key;
3. the [hybrid KEM](#3-hybrid-kem), which gives a recipient a 64-byte shared
   secret;
4. the [hybrid ciphertext](#4-hybrid-ciphertext), data encrypted to a recipient;
5. the [hybrid signature](#5-hybrid-signature), in its three modes;
6. the [hybrid signing key seed](#6-hybrid-signing-key-seed), 32 bytes from which
   both signing keys are rebuilt.

It is normative and self-contained: with this text and the standard primitives
below, a program that does not use LatticeArc can read the data. How long the
crate itself keeps reading each version is stated in
[WIRE_FORMAT.md](WIRE_FORMAT.md#stored-formats).

The fixed-geometry records of `primitives::aead::segmented` are a different
format, specified in that module's documentation.

### Notation and primitives

- `a || b` is concatenation. `u32(n)` is `n` as 4 bytes, big-endian. `x[a..b]`
  is bytes `a` to `b - 1`, counted from 0. A number in parentheses after a field
  is its size in bytes: `version (1)` is the one version byte.
- Text in quotes is its ASCII bytes, with no terminator and no length prefix.
- `SHA-256` and `SHA-512` are FIPS 180-4. `HMAC(key, message)` is HMAC-SHA256
  (FIPS 198-1).
- `HKDF(ikm, salt, info, L)` is HKDF-SHA256, extract then expand (RFC 5869),
  with `L` output bytes.
- `GCM(key, nonce, aad, plaintext)` is AES-256-GCM (SP 800-38D) with a 32-byte
  key and a 12-byte nonce. Its output is the ciphertext, as long as the
  plaintext, followed by the 16-byte tag.
- `ML-KEM` is FIPS 203. `X25519` is RFC 7748, including its clamping of the
  private key. Its base point `9` is the byte `0x09` followed by 31 zero bytes.

A reader must compare commitments in constant time, and should report every
failure that depends on a key in the same way. Unless a section gives an order,
checks may run in any order: data that fails one of them is refused.

## 1. Streaming AEAD

Inputs: a 32-byte `key` and the caller's associated data `aad`, the same bytes
that were used to encrypt. `aad` is not stored.

### Layout

A stream is one 78-byte header and one or more segments.

| Offset | Size | Field | Value |
|---|---|---|---|
| 0 | 1 | version | `0x02`, or `0x01` for the [older version](#version-1-of-the-stream) |
| 1 | 1 | flags | `0x00` |
| 2 | 4 | segment size `S` | `u32`, 64 to 16 777 216, both included |
| 6 | 1 | header length | `0x28` (40: this byte, the salt and the nonce prefix) |
| 7 | 32 | salt | random per stream |
| 39 | 7 | nonce prefix | random per stream |
| 46 | 32 | commitment | see below |

Segments are numbered from `i = 0`. Segment `i` is the GCM output for plaintext
part `i`, tag included:

| Segment | Plaintext bytes | Stored bytes |
|---|---|---|
| 0, not final | `S - 56` | `S - 40` |
| `i >= 1`, not final | `S - 16` | `S` |
| final | 0 up to the plaintext size above for the same `i` | plaintext + 16 |

Every stream has exactly one final segment, and it is the last one: a reader that
holds the segments as a list treats the last entry as final. Empty data is a
single final segment of 16 bytes. Data that exactly fills its segments may end
with a full final segment or with an extra, empty one; both are valid.

The crate returns the header and each segment separately, and the application
chooses where to keep them. If the segments are stored one after another,
segment 0 starts at offset 0 and segment `i >= 1` at `i * S - 40`. Add 78 if the
header is stored directly in front. A reader that knows only the total length
cuts segments of the non-final size from the front for as long as more bytes
follow; what remains is the final segment.

### Keys, nonces and associated data

```text
commitment  = HMAC(key, "LatticeArc-v2-StreamAead-Commitment" || header[0..46] || SHA-256(aad))
segment_key = HKDF(ikm = key, salt = salt, info = aad, L = 32)
last_i      = 0x01 for the final segment, 0x00 for every other
nonce_i     = nonce_prefix (7) || u32(i) || last_i (1)
aad_i       = SHA-256(header[0..78]) || u32(i) || last_i (1)
segment_i   = GCM(segment_key, nonce_i, aad_i, plaintext_i)
```

`header[0..46]` is every header byte before the commitment. The hash in `aad_i`
covers the whole header, commitment included. One `segment_key` serves the whole
stream.

### What a reader must refuse

Before decrypting anything, in any order:

- an empty `aad`, or an all-zero `key`;
- a header that is not exactly 78 bytes; an unknown version; flags other than
  `0x00`; a segment size outside 64 to 16 777 216; a header length byte other
  than `0x28`;
- a commitment that differs from the computed one. This is how a wrong key, a
  wrong `aad` or a changed header shows itself.

For each segment:

- a length that the segment table does not allow for its position, which for the
  final segment includes any length under 16;
- a GCM tag that does not verify for that index and last flag.

Plaintext may be used segment by segment, but the data is complete only once the
final segment has been accepted. A reader must report a stream that ends without
one, or that has no segments, as truncated, and must refuse anything after it.

### Limits

- The segment index is 32 bits and never wraps, so a stream has at most 2^32
  segments.
- The crate refuses an `aad` longer than its associated-data limit
  (`max_aad_size_bytes`, 1 MiB by default, configurable).

### Version 1 of the stream

Written by releases 0.13.0 to 0.15.x. The only differences are the version byte
`0x01`, which also enters every hash that covers the header, and the commitment:

```text
commitment = HMAC(key, "LatticeArc-v1-StreamAead-Commitment" || header[0..46])
```

`segment_key`, `nonce_i` and `aad_i` are computed as in version 2.

The commitment does not cover `aad`. A wrong `aad` still fails, but only at the
first segment, and someone who holds the key can build a stream that opens under
two different values of `aad`. The crate therefore refuses version 1 unless the
caller passes `FormatPolicy::AllowV1`.

## 2. Committing key wrap

Inputs: a 32-byte key-encryption key `kek` and the caller's `context`, the same
bytes that were used to wrap. `context` is not stored.

### Layout

`n` is the length of the encrypted payload. A record is `61 + n` bytes, so a
reader computes `n` as the record length minus 61.

| Offset | Size | Field | Value |
|---|---|---|---|
| 0 | 1 | version | `0x02`, or `0x01` for the [older version](#version-1-of-the-key-wrap) |
| 1 | 12 | nonce | random per record |
| 13 | 32 | commitment | see below |
| 45 | `n` | ciphertext | encrypted payload |
| 45 + `n` | 16 | tag | GCM tag |

The payload, before encryption:

| Offset | Size | Field | Value |
|---|---|---|---|
| 0 | 1 | key length `k` | 16, 32 or 64 |
| 1 | `k` | key | the wrapped key |
| 1 + `k` | `n - 1 - k` | padding | all `0x00`, possibly absent |

### Keys, nonces and associated data

```text
commitment        = HMAC(kek, "LatticeArc-v2-KeyWrap-Commitment" || version (1) || nonce || SHA-256(context))
ciphertext || tag = GCM(kek, nonce, version (1) || u32(n) || context, payload)
```

`kek` is used directly as the HMAC key and as the AES key; no key is derived from
it. The stored nonce is the GCM nonce.

### What a reader must refuse

- an empty `context`, or an all-zero `kek`;
- a record shorter than 78 bytes (61 plus the smallest payload: the length byte
  and a 16-byte key) or longer than 1 048 576, or an unknown version;
- a commitment that differs from the computed one, or a GCM tag that does not
  verify. Check both before reporting failure, so that the two cases look alike;
- after decryption: a key length other than 16, 32 or 64; a key length greater
  than `n - 1`; any padding byte that is not `0x00`.

### Limits

- Nonces are 96 random bits under `kek` itself. SP 800-38D allows at most 2^32
  records under one `kek` with nonces chosen this way. The crate does not count
  them.
- The associated-data limit of the stream applies to `context`.

### Version 1 of the key wrap

Written by releases 0.13.0 to 0.15.x. The only differences are the version byte
`0x01`, in the record and in the associated data, and the commitment:

```text
commitment = HMAC(kek, "LatticeArc-v1-KeyWrap-Commitment" || version (1) || nonce)
```

The GCM key, nonce and associated data are computed as in version 2, `u32(n)` and
`context` included.

The commitment does not cover `context`, which is then bound by the GCM tag
alone; someone who holds `kek` can defeat that. The crate refuses version 1
unless the caller passes `FormatPolicy::AllowV1`.

## 3. Hybrid KEM

The sender encapsulates to the recipient's ML-KEM and X25519 public keys. Both
sides obtain the same 64-byte `shared_secret`. What is stored is the
encapsulation: an ML-KEM ciphertext and an ephemeral X25519 public key.

### Layout

The wire encoding, type tag `0x02` of [WIRE_FORMAT.md](WIRE_FORMAT.md):

| Offset | Size | Field | Value |
|---|---|---|---|
| 0 | 2 | magic | `0x4C 0x41` (`"LA"`) |
| 2 | 1 | version | `0x01` |
| 3 | 1 | type tag | `0x02` |
| 4 | 1 | algorithm id | 1, 3 or 5, see below |
| 5 | `c` | `kem_ct` | ML-KEM ciphertext |
| 5 + `c` | 32 | `eph_pk` | ephemeral X25519 public key |

| Algorithm id | Parameter set | `kem_ct` (`c`) | Encapsulation key | Decapsulation key | Record |
|---|---|---|---|---|---|
| 1 | ML-KEM-512 | 768 | 800 | 1632 | 805 |
| 3 | ML-KEM-768 | 1088 | 1184 | 2400 | 1125 |
| 5 | ML-KEM-1024 | 1568 | 1568 | 3168 | 1605 |

The recipient holds an ML-KEM decapsulation key `dk` and a 32-byte X25519 private
key `x_sk`. `dk` is the expanded encoding of FIPS 203, with the length given in the
table, which also tells its parameter set; it is not the 64-byte seed. The
recipient's public keys enter the derivation and can be computed from these:
`x_pk = X25519(x_sk, 9)`, and `ek` is the part of `dk` with the length given in the
table that starts at offset 768 (ML-KEM-512), 1152 (ML-KEM-768) or 1536
(ML-KEM-1024).

### Shared secret

```text
ss_pq         = ML-KEM.Decaps(dk, kem_ct)                            (32 bytes)
ss_classical  = X25519(x_sk, eph_pk)                                 (32 bytes)
info          = "LatticeArc-Hybrid-KEM-SS-v1"
             || u32(32)          || x_pk
             || u32(len(ek))     || ek
             || u32(32)          || eph_pk
             || u32(len(kem_ct)) || kem_ct
             || u32(len(context)) || context            (only if a context is used)
shared_secret = HKDF(ikm = ss_pq || ss_classical, salt = 32 zero bytes, info = info, L = 64)
```

`eph_pk` and `kem_ct` enter `info` exactly as stored. The `context` line is
present when the sender used `encapsulate_with_context`; the context is then not
empty. Without a context the whole line is absent, its length prefix included.
The record does not say which form was used, so the recipient must know. The two
forms never give the same `info`.

There is no nonce and no associated data at this level: `shared_secret` is keying
material for another step, such as the key wrap above through a KDF.

### What a reader must refuse

- a wrong magic, version or type tag; an unknown algorithm id; a record whose
  length is not the one in the table for its algorithm id, even if it is the
  length of another one;
- an algorithm id that is not the parameter set of `dk`;
- a `dk` in which the 32 bytes after `ek` are not SHA3-256 of `ek` (the check of
  FIPS 203, section 7.3, which many ML-KEM libraries make themselves);
- an empty `context`, where one is expected;
- an `eph_pk` for which `ss_classical` is all zeros (the low-order points of
  RFC 7748, section 6.1). Some X25519 libraries report an error for these points
  instead of returning zeros; that is the same refusal.

**A changed `kem_ct` or `eph_pk`, or a wrong key or context, is not an error at
this level.** ML-KEM answers a changed ciphertext with an unrelated secret, and
the KEM has no tag of its own. The result is a different `shared_secret`, and the
authenticated step that uses it must be what fails. Do not treat a returned
secret as proof that the record is genuine.

### Limits

`u32` length prefixes bound every field, the context included, to 2^32 - 1
bytes.

### Versions

The label ending in `-v1` is the only one this crate reads. Any change to `info`
or to the order of the two secrets needs a new label. The wire version byte
covers the layout of the record, not this derivation.

## 4. Hybrid ciphertext

Data encrypted to a recipient: an encapsulation of the [hybrid KEM](#3-hybrid-kem)
and the data under AES-256-GCM.

Inputs: the recipient's keys `dk` and `x_sk` as in section 3, and the two values
of the sender's `HybridEncryptionContext`, neither of which is stored:

- `app_info`, which names the purpose of the encryption. It is
  `"LatticeArc-Hybrid-Encryption-v1"` unless the sender chose another with
  `HybridEncryptionContext::with_explicit_info`. That one then takes the place of
  the default; it is not added to it.
- `aad`, the associated data. It is empty unless the sender gave one.

### Layout

The wire encoding, type tag `0x03` of [WIRE_FORMAT.md](WIRE_FORMAT.md). The
algorithm id and `c` are those of [section 3](#3-hybrid-kem).

| Offset | Size | Field | Value |
|---|---|---|---|
| 0 | 2 | magic | `0x4C 0x41` (`"LA"`) |
| 2 | 1 | version | `0x01` |
| 3 | 1 | type tag | `0x03` |
| 4 | 1 | algorithm id | 1, 3 or 5 |
| 5 | `c` | `kem_ct` | ML-KEM ciphertext |
| 5 + `c` | 32 | `eph_pk` | ephemeral X25519 public key |
| 37 + `c` | 12 | nonce | random per record |
| 49 + `c` | 16 | tag | GCM tag |
| 65 + `c` | 4 | `n` | `u32`, 0 to 104 857 600, both included |
| 69 + `c` | `n` | ciphertext | as long as the plaintext |

The tag is stored before the ciphertext, not after it.

### Keys, nonces and associated data

```text
shared_secret     = the 64 bytes of section 3, in the form without a context
key_info          = u32(len(app_info)) || app_info
                 || u32(len(aad))      || aad
                 || u32(32)            || x_pk
                 || u32(len(ek))       || ek
                 || u32(32)            || eph_pk
                 || u32(len(kem_ct))   || kem_ct
key               = HKDF(ikm = shared_secret, salt = 32 zero bytes, info = key_info, L = 32)
ciphertext || tag = GCM(key, nonce, aad, plaintext)
```

All six parts of `key_info` are always present. An empty `app_info` or `aad` is
allowed and contributes its length prefix, four zero bytes. `aad` is used twice,
in `key_info` and as the GCM associated data.

### What a reader must refuse

- a wrong magic, version or type tag; an unknown algorithm id; an `n` above
  104 857 600; a record whose length is not exactly `69 + c + n`;
- an algorithm id that is not the parameter set of `dk`, a `dk` that fails the hash
  check, or an `eph_pk` for which `ss_classical` is all zeros, as in section 3;
- a GCM tag that does not verify. This is how a wrong key, a wrong `app_info` or
  `aad`, or a changed `kem_ct`, `eph_pk`, nonce or ciphertext shows itself.

The checks may run in any order, but no plaintext may be used before the tag has been
verified.

### Limits

The crate refuses an `aad` longer than 65 536 bytes, when encrypting and when
decrypting.

### Versions

There is one version of this derivation. The wire version byte covers the layout of
the record, not the derivation. If `app_info` is the sender's own, no label of the
crate stands in `key_info`, so a changed derivation would need a new type tag, not
only a new default label.

## 5. Hybrid signature

An ML-DSA signature and an Ed25519 signature over the same message. It is valid
only if both are.

Inputs: the signer's public key, the message `M`, the mode, and in two of the modes
the caller's `context`. The signature record does not say which mode was used and
does not contain `context`, so the verifier must know both.

| Mode | Made by | Read with | `context` |
|---|---|---|---|
| plain | `sign` | `verify` | none |
| context | `sign_with_context` | `verify_with_context` | 1 to 208 bytes |
| pre-hashed | `sign_prehashed` | `verify_prehashed` | 1 to 208 bytes |

### Layout

The wire encodings, type tags `0x04` and `0x05` of [WIRE_FORMAT.md](WIRE_FORMAT.md).
Both start with five bytes: the magic `0x4C 0x41`, the version `0x01`, the type tag
and the algorithm id.

| Record | Type tag | From offset 5 |
|---|---|---|
| public key | `0x04` | `ml_dsa_pk`, then `ed_pk` (32) |
| signature | `0x05` | `ml_dsa_sig`, then `ed_sig` (64) |

| Algorithm id | Parameter set | `ml_dsa_pk` | Public key record | `ml_dsa_sig` | Signature record |
|---|---|---|---|---|---|
| 2 | ML-DSA-44 | 1312 | 1349 | 2420 | 2489 |
| 3 | ML-DSA-65 | 1952 | 1989 | 3309 | 3378 |
| 5 | ML-DSA-87 | 2592 | 2629 | 4627 | 4696 |

### Signed bytes

Each mode has its own label for each parameter set. For ML-DSA-65; the other two
have `44` or `87` in place of `65`:

| Mode | `label` |
|---|---|
| plain | `"LatticeArc-Sig-hybrid-ml-dsa-65-ed25519-v1"` |
| context | `"LatticeArc-Sig-hybrid-ml-dsa-65-ed25519-ctx-v1"` |
| pre-hashed | `"LatticeArc-Sig-hybrid-ml-dsa-65-ed25519-ph-v1"` |

`len(x) (1)` is the length of `x` in one byte. `M` is the raw message in every mode,
never its digest. In the pre-hashed mode each half hashes `M` once: the ML-DSA half
puts `SHA-512(M)` into `M'`, and the Ed25519 half uses it as `PH(M)` of RFC 8032.

```text
plain:
  ctx    = label
  ed_msg = SHA-512(label || 0x00 || M)
  ML-DSA.Verify(ml_dsa_pk, M, ml_dsa_sig, ctx)
  Ed25519.Verify(ed_pk, ed_msg, ed_sig)

context:
  ctx    = label || 0x00 || context
  ed_msg = SHA-512(label || 0x00 || len(context) (1) || context || M)
  ML-DSA.Verify(ml_dsa_pk, M, ml_dsa_sig, ctx)
  Ed25519.Verify(ed_pk, ed_msg, ed_sig)

pre-hashed:
  ctx    = label || 0x00 || context
  HashML-DSA.Verify(ml_dsa_pk, M, ml_dsa_sig, ctx, SHA-512)
  Ed25519ph.Verify(ed_pk, M, ed_sig, ctx)
```

`context` is limited to 208 bytes because FIPS 204 and RFC 8032 allow a `ctx` of at
most 255 bytes, and the longest label (46) and the zero byte take 47.

- `ML-DSA.Verify` and `HashML-DSA.Verify` are algorithms 3 and 5 of FIPS 204, with
  `ctx` as the context string. The message `M'` they build is
  `0x00 || len(ctx) (1) || ctx || M`, and for the pre-hashed mode
  `0x01 || len(ctx) (1) || ctx || OID || SHA-512(M)`, where `OID` is the 11 bytes
  `06 09 60 86 48 01 65 03 04 02 03`.
- `Ed25519.Verify` is plain Ed25519 (RFC 8032, section 5.1.7) whose message is the
  64 bytes of `ed_msg`.
- `Ed25519ph.Verify` is the pre-hashed variant of the same section, with `ctx` as
  its context.

The crate's API differs in one point: `sign_prehashed` and `verify_prehashed` take the
64 bytes of `SHA-512(M)` as an argument, so that the caller can hash a large `M` in
pieces. The signed bytes are the ones above.

### What a verifier must refuse

- a record with a wrong magic, version or type tag, an unknown algorithm id, or a
  length that is not the one in the table for its algorithm id;
- a signature whose algorithm id is not that of the public key;
- in the context and pre-hashed modes, a `context` that is empty or longer than
  208 bytes;
- an `ml_dsa_sig` or an `ed_sig` that does not verify. Check both before reporting
  failure, and do not report which one failed;
- an `ed_pk` or an `R` that is a point of small order, see below.

The checks may run in any order. All but those of the first and third item should be
reported in the same way.

`ed_sig` is `R` (32 bytes) followed by `S` (32 bytes, little-endian). `ed_pk` and `R`
encode points: 255 bits of `y`, little-endian, then the sign bit of `x`. With `A` the
point of `ed_pk`, the crate does the following:

- It refuses an `S` that is not below the group order `L`, and an `ed_pk` or `R` that
  does not decode to a point of the curve.
- It refuses an `ed_pk` or `R` of small order. RFC 8032 does not ask for this check
  and not every library makes it; without it, one signature can fit many messages.
  The standard way is to decode the point `P`, compute `[8]P` by doubling it three
  times, and refuse it if the result is the identity. Comparing the bytes with a list
  of the eight canonical encodings is not enough: these points have other encodings
  that also decode.
- It computes `[S]B - [k]A`, without multiplying by the cofactor 8, and compares its
  canonical encoding with the bytes of `R`. This refuses every `R` that is not encoded
  canonically.
- It does not refuse an `ed_pk` merely because it is not encoded canonically (a `y` of
  `p = 2^255 - 19` or more): `y` is reduced modulo `p`, and the bytes as stored enter
  `k`. RFC 8032 refuses such a key when decoding it. A verifier may do so too, because
  key generation never produces one.

### Limits

In the plain and context modes the crate refuses a message longer than its signature
input limit (`max_signature_size_bytes`, configurable; by default 65 536 bytes are
still accepted). It is a limit of the crate, not a rule for other verifiers. The
pre-hashed mode has no limit on `M`.

### Versions

The labels ending in `-v1` are the only ones this crate reads. Any change to the
signed bytes needs a new label. ML-DSA signing draws fresh randomness, so signing the
same message again gives other bytes; only verification can be compared with the
vectors.

## 6. Hybrid signing key seed

`generate_keypair_from_seed` (at the crate root
`generate_hybrid_signing_keypair_from_seed`) rebuilds both signing keys of
[section 5](#5-hybrid-signature) from one 32-byte seed, so that an application can
store the seed alone.

### Layout

32 bytes, with no version and no parameter set. The application must know which
ML-DSA parameter set it uses. The seed must come from a cryptographic random
generator, and it must be kept like the private keys it stands for.

### Keys

```text
xi                     = HKDF(ikm = seed, salt = 32 zero bytes, info = "latticearc/v1/ml-dsa-seed", L = 32)
ed_seed                = HKDF(ikm = seed, salt = 32 zero bytes, info = "latticearc/v1/ed25519-seed", L = 32)
(ml_dsa_pk, ml_dsa_sk) = ML-DSA.KeyGen_internal(xi)
ed_pk                  = the Ed25519 public key of the private key ed_seed
```

`ML-DSA.KeyGen_internal` is algorithm 6 of FIPS 204, for the chosen parameter set.
`ed_seed` is the 32-byte private key of RFC 8032, section 5.1.5, which hashes it
itself. The parameter set does not enter HKDF, so the same seed gives the same Ed25519
key with all three.

### What a reader must refuse

- a seed that is not 32 bytes, or that is all zeros.

### Versions

The two labels are the only ones this crate reads. Another label, salt or order would
give a stored seed other keys without any error, so a changed derivation needs new
labels and a new function, and this one stays.

The same seed and parameter set give the same public key, and signatures made with the
rebuilt keys verify under it. The signatures themselves differ each time, as described
in section 5.

## Test vectors

`latticearc/tests/fixtures/encryption-formats.json` holds known-answer vectors,
every value in hexadecimal. Vectors already in the file are never edited or
removed; new ones are only added.

| List | Inputs | Expected |
|---|---|---|
| `stream` | `key_hex`, `aad_hex`, `header_hex`, `segments_hex` in order | `plaintext_hex`, all parts joined |
| `key_wrap` | `kek_hex`, `context_hex`, `record_hex` | `key_hex` |
| `hybrid_kem` | `ml_kem_dk_hex`, `x25519_sk_hex`, `context_hex` (`null`: no context), `record_hex` | `shared_secret_hex` |
| `hybrid_ciphertext` | `ml_kem_dk_hex`, `x25519_sk_hex`, `info_hex` (`app_info`; `null`: the default), `aad_hex`, `record_hex` | `plaintext_hex` |
| `hybrid_signature` | `mode` (`plain`, `context` or `prehashed`), `public_key_hex`, `message_hex` (`M`, the raw message in every mode), `context_hex` (`null`: none), `signature_hex` | none: both signatures verify |
| `hybrid_signing_key_seed` | `parameter_set`, `seed_hex` | `ml_dsa_pk_hex`, `ed25519_pk_hex` |

`name` describes the vector. `version`, in the first two lists only, repeats the
version byte of the header or record; the version 1 vectors need `AllowV1`. An
empty string is a value of length zero, not a missing one.

Each list has a companion ending in `_must_refuse`, with the same inputs and no
expected output. Commitments, tags and signatures in them are valid unless `name`
says otherwise, so checking those alone is not enough to refuse them. The two
signatures named `…-read-as-…` are valid in the mode they were made in.

`latticearc/tests/encryption_formats_kat.rs` checks all of them.
