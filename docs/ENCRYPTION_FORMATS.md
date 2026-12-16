# LatticeArc Encryption Formats

**Status**: Implemented (0.20)
**Modules**: `latticearc::primitives::aead::stream`,
`latticearc::primitives::aead::key_wrap`, `latticearc::hybrid::kem_hybrid`

## Overview

This document specifies three formats whose output applications store:

1. the [streaming AEAD](#1-streaming-aead), for data of any length;
2. the [committing key wrap](#2-committing-key-wrap), for one symmetric key;
3. the [hybrid KEM](#3-hybrid-kem), which gives a recipient a 64-byte shared
   secret.

It is normative and self-contained: with this text and the standard primitives
below, a program that does not use LatticeArc can read the data. How long the
crate itself keeps reading each version is stated in
[WIRE_FORMAT.md](WIRE_FORMAT.md#stored-formats).

The fixed-geometry records of `primitives::aead::segmented` are a different
format, specified in that module's documentation.

### Notation and primitives

- `a || b` is concatenation. `u32(n)` is `n` as 4 bytes, big-endian. `x[a..b]`
  is bytes `a` to `b - 1`, counted from 0.
- Text in quotes is its ASCII bytes, with no terminator and no length prefix.
- `SHA-256` is FIPS 180-4. `HMAC(key, message)` is HMAC-SHA256 (FIPS 198-1).
- `HKDF(ikm, salt, info, L)` is HKDF-SHA256, extract then expand (RFC 5869),
  with `L` output bytes.
- `GCM(key, nonce, aad, plaintext)` is AES-256-GCM (SP 800-38D) with a 32-byte
  key and a 12-byte nonce. Its output is the ciphertext, as long as the
  plaintext, followed by the 16-byte tag.
- `ML-KEM` is FIPS 203. `X25519` is RFC 7748, including its clamping of the
  private key.

A reader must compare commitments in constant time, and should report every
failure that depends on a key in the same way.

## 1. Streaming AEAD

Inputs: a 32-byte `key` and the caller's associated data `aad`, the same bytes
that were used to encrypt. `aad` is not stored.

### Layout

A stream is one 78-byte header and one or more segments.

| Offset | Size | Field | Value |
|---|---|---|---|
| 0 | 1 | version | `0x02`, or `0x01` for the [older version](#version-1-of-the-stream) |
| 1 | 1 | flags | `0x00` |
| 2 | 4 | segment size `S` | `u32`, 64 to 16 777 216 |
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

Every stream has exactly one final segment, and it is the last one. Empty data
is a single final segment of 16 bytes. Data that exactly fills its segments may
end with a full final segment or with an extra, empty one; both are valid.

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

Before decrypting anything:

- an empty `aad`, or an all-zero `key`;
- a header that is not exactly 78 bytes; an unknown version; flags other than
  `0x00`; a segment size outside 64 to 16 777 216; a header length byte other
  than `0x28`;
- a commitment that differs from the computed one. This is how a wrong key, a
  wrong `aad` or a changed header shows itself.

For each segment:

- a length that the segment table does not allow for its position;
- a GCM tag that does not verify for that index and last flag.

Plaintext may be used segment by segment, but the data is complete only once the
final segment has been accepted. A reader must report a stream that ends without
one as truncated, and must refuse anything after it.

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

It does not cover `aad`. A wrong `aad` still fails, but only at the first
segment, and someone who holds the key can build a stream that opens under two
different values of `aad`. The crate therefore refuses version 1 unless the
caller passes `FormatPolicy::AllowV1`.

## 2. Committing key wrap

Inputs: a 32-byte key-encryption key `kek` and the caller's `context`, the same
bytes that were used to wrap. `context` is not stored.

### Layout

`n` is the length of the encrypted payload. A record is `61 + n` bytes.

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
- a record shorter than 78 bytes or longer than 1 048 576, or an unknown version;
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

It does not cover `context`, which is then bound by the GCM tag alone; someone who
holds `kek` can defeat that. The crate refuses version 1 unless the caller passes
`FormatPolicy::AllowV1`.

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

The recipient holds an ML-KEM decapsulation key `dk` in the expanded encoding of
FIPS 203 and a 32-byte X25519 private key `x_sk`. The recipient's public keys
enter the derivation and can be computed from these: `x_pk = X25519(x_sk, 9)`,
and the encapsulation key `ek` is the part of `dk` that starts at offset 768,
1152 or 1536 for ML-KEM-512, 768 or 1024.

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

- a record whose length is not exactly the one in the table; a wrong magic,
  version or type tag; an unknown algorithm id;
- an algorithm id that is not the parameter set of `dk`;
- an empty `context`, where one is expected;
- an `eph_pk` for which `ss_classical` is all zeros (the low-order points of
  RFC 7748, section 6.1).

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

## Test vectors

`latticearc/tests/fixtures/encryption-formats.json` holds known-answer vectors,
every value in hexadecimal. Vectors already in the file are never edited or
removed; new ones are only added.

| List | Inputs | Expected |
|---|---|---|
| `stream` | `key_hex`, `aad_hex`, `header_hex`, `segments_hex` in order | `plaintext_hex`, all parts joined |
| `key_wrap` | `kek_hex`, `context_hex`, `record_hex` | `key_hex` |
| `hybrid_kem` | `ml_kem_dk_hex`, `x25519_sk_hex`, `context_hex` (`null`: no context), `record_hex` | `shared_secret_hex` |

`version` is the version byte; the version 1 vectors need `AllowV1`. Each list has
a companion ending in `_must_refuse`, with the same inputs and no expected
output. Where the format has a commitment and a tag, those of the refused records
are valid, so only the rule named by the vector can reject them.
`latticearc/tests/encryption_formats_kat.rs` checks all of them.
