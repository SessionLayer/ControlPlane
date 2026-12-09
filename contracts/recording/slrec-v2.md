# Session Recording Container - SLREC2 (specification)

**Status:** normative contract for the 1.0 recording format. It has two parts, and
Section 14 says how each may change:

- The **container profile** defines the bytes: Sections 3 to 8, the structure
  checks of Section 10, and Section 11.1. Once a released Gateway writes SLREC2,
  it is frozen.
- The **anchor profile** `slrec2-anchor/1` says how a reader decides whether an
  object is authentic, and what it tells a person: Sections 10.1, 10.2
  (authenticity), 10.3 steps 0 and 6, 10.5 to 10.8, 11.2 and 13. It can be
  extended additively.

**Parties.**

- The **Gateway** writes the object.
- The **Dashboard** player and offline tools (the export decryptor and any
  customer tooling) read it.
- The **Control Plane** records the values that anchor an object's
  authenticity. It never sees the plaintext or the data key (`recording.proto`,
  `Recording` service).

**Scope.** This document specifies:

- the byte format of a sealed recording object;
- its key schedule;
- the writer and reader algorithms;
- the writer's failure model;
- the error taxonomy;
- the plaintext payload carried inside the object (Section 12).

It does not cover upload credentials, WORM retention or REST access control. Those
live in `proto/.../recording.proto` and `openapi/openapi.yaml`.

---

## 1. Conventions

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD",
"SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this
document are to be interpreted as described in BCP 14 [RFC2119] [RFC8174] when,
and only when, they appear in all capitals, as shown here.

Every section is **normative** unless its heading says **(informative)**.
Paragraphs that begin "Note:" are informative wherever they appear.

- Integers are unsigned and **big-endian**: `u8`, `u16`, `u32`, `u64`.
- `a || b` is byte-string concatenation. `x[i..j)` is bytes `i` (inclusive) to
  `j` (exclusive) of `x`. `|x|` is the length of `x` in bytes.
- `0^n` is `n` zero **bytes**.
- Quoted labels such as `"SLREC2"` are ASCII byte strings with no terminator and
  no length prefix.
- `SHA-256` is the hash function of FIPS 180-4.
- `AES-256-GCM-Encrypt(key, nonce, plaintext, aad)` and its `Decrypt` are
  `AEAD_AES_256_GCM` from [RFC5116] Section 5.2.
  - The nonce is 12 bytes and the tag is 16 bytes.
  - The output is the ciphertext followed by the tag, so it is exactly 16 bytes
    longer than the plaintext.
  - `Decrypt` either returns the plaintext or fails.
- `HKDF-Extract`, `HKDF-Expand` and `HKDF-SHA256(salt, ikm, info, L)` are HKDF
  [RFC5869] with SHA-256.
- `SealBase`, `OpenBase`, `SetupBaseS`, `SetupBaseR`, `Encap`, `Decap`,
  `DeriveKeyPair` and `SerializePublicKey` are the HPKE functions of [RFC9180].
- Hex values are lowercase when displayed.

---

## 2. Overview (informative)

```
object  = header || data_frame* || final_frame

header  = common header (44 bytes)              magic, alg, flags, frame_pt_max, kid
          || key block for alg 1 (117 bytes)    HPKE enc, HPKE-sealed data key

frame   = type (1) || ct_len (u32) || ciphertext (ct_len bytes)
            type 0x00 DATA  : AES-256-GCM over the next slice of the payload
            type 0x01 FINAL : AES-256-GCM over the 49-byte trailer
```

**Key hierarchy.** The customer holds a P-256 key pair that is used for nothing
else. The Control Plane holds only the public half and hands it to the Gateway at
`BeginRecording`. For each recording, the Gateway:

1. derives a fresh 256-bit **data key** and an ephemeral HPKE key pair. It
   draws them from its CSPRNG, hedged against RNG failure (Section 6.2);
2. seals the data key to the customer public key with HPKE base mode,
   `DHKEM(P-256, HKDF-SHA256)`, `HKDF-SHA256`, `AES-256-GCM` [RFC9180]. The HPKE
   `info` commits to every header byte before the sealed key;
3. encrypts the payload in frames under the data key.

Only the customer private key can open the data key.

**What the format guarantees by itself.**

- Frames cannot be reordered, dropped, duplicated or spliced between objects
  without detection.
- Every header byte before the sealed key is authenticated.
- A FINAL frame proves that a holder of the data key closed the object. It
  carries the writer's account of what it wrote: status, plaintext length and
  hash-chain head. An object without one is INCOMPLETE.

**What it cannot guarantee.**

- Anyone holding the customer public key can produce a well-formed object that
  decrypts cleanly, because HPKE base mode has no sender authentication.
- A recording is **authenticated** only when its bytes match the
  `contentDigest` that the Control Plane recorded at `FinalizeRecording`, which
  is write-once and audit-chained.
- A reader always says whether an object was authenticated. It never
  calls a structurally valid but unauthenticated object verified (Section 10).

The frame construction is an instance of the STREAM pattern of [HRRV15]. Each
frame's nonce and associated data carry its position and a final-frame flag, so
the plaintext can be released frame by frame while truncation and reordering are
still detected.

---

## 3. Constants and limits

Values marked **alg 1** belong to the key block of `alg = 0x01`. A future `alg`
may define other values for them (Section 5.3).

| Name | Value | Meaning |
|---|---|---|
| `MAGIC` | `53 4C 52 45 43 32` (`"SLREC2"`) | Container identifier and version |
| `COMMON_HEADER_LEN` | 44 | Bytes `[0..44)`, the same layout for every `alg` |
| `HEADER_LEN` | 161 (alg 1) | Total header length |
| `INFO_END` | 113 (alg 1) | Header bytes `[0..113)` are committed to by the HPKE `info` |
| `ENC_LEN` | 65 (alg 1) | HPKE `enc`: an uncompressed P-256 point |
| `WRAPPED_KEY_LEN` | 48 (alg 1) | HPKE ciphertext of the 32-byte data key |
| `FRAME_HEADER_LEN` | 5 | `type` (1) + `ct_len` (4) |
| `TAG_LEN` | 16 | AES-GCM tag |
| `FRAME_PT_MAX_MIN` | 4 096 | Smallest legal `frame_pt_max` |
| `FRAME_PT_MAX_MAX` | 1 048 576 (2^20) | Largest legal `frame_pt_max` |
| `MIN_AVG` | 4 096 | Divisor of the frame-count bound (Section 7.2) |
| `FLUSH_ALLOWANCE` | 65 536 | Additive term of the frame-count bound (Section 7.2) |
| `TRAILER_LEN` | 49 | Plaintext of the FINAL frame |
| `FINAL_CT_LEN` | 65 | `TRAILER_LEN + TAG_LEN` |
| `FINAL_FRAME_LEN` | 70 | `FRAME_HEADER_LEN + FINAL_CT_LEN` |
| `MIN_OBJECT_LEN` | 231 (alg 1) | `HEADER_LEN + FINAL_FRAME_LEN`: a well-formed object with no DATA frames |
| `MAX_OBJECT_LEN` | 274 877 906 944 (2^38) | Largest legal object, in bytes |

Derived bounds:

- A DATA frame occupies 22 to 1 048 597 bytes in the object.
- The number of DATA frames never exceeds `ceil(|P| / MIN_AVG) +
  FLUSH_ALLOWANCE` (Section 7.2). An object therefore holds fewer than 2^27
  frames.
- A reader's work is bounded: it runs at most one AEAD operation per 4 096
  bytes of payload, plus at most 65 536 more per object, whatever the object's
  size.
- The total payload length is below 2^38 bytes.

`MAX_OBJECT_LEN`, `FRAME_PT_MAX_MIN`, `MIN_AVG` and `FLUSH_ALLOWANCE` are format
limits. They are set by the AES-GCM usage bound in Section 7.7 and by reader cost,
not by any deployment. Writers SHOULD use a much smaller per-object budget
(Section 9.8).

---

## 4. Customer key and key identifier

### 4.1 Customer key

The customer key is a key pair on NIST P-256 (secp256r1). It is the HPKE recipient
key pair `(skR, pkR)` of [RFC9180]. The Control Plane distributes the public half
as a DER `SubjectPublicKeyInfo` in `CustomerKey.public_key`, with `algorithm =
KEY_SEAL_ALGORITHM_ECIES_P256_HKDF_SHA256_AES256GCM` (`recording.proto`).

**Dedication.** The customer key MUST be used for nothing but opening SLREC2 data
keys. Anyone who can perform ECDH with the private key on points they choose can
open every recording sealed to it. Examples are a KMS `DeriveSharedSecret` grant
and a PKCS#11 session that allows raw ECDH. Granting that capability is
equivalent to granting read access to every such recording.

A writer MUST refuse to record if:

- `CustomerKey.algorithm` has any other value; or
- the key is not a valid P-256 point. That means not on the curve,
  coordinates not below the field prime, or the point at infinity.

Note: the `alg` byte in the object (Section 5.3) is a codepoint of this format, not
a copy of the `KeySealAlgorithm` enum. Both happen to be 1. Enum value 2
(`RSA_OAEP_SHA256`) has no SLREC2 meaning.

### 4.2 Canonical encoding

The canonical encoding of a P-256 public key `Q = (X, Y)` is a 91-byte DER
`SubjectPublicKeyInfo` that uses:

- algorithm `id-ecPublicKey` (1.2.840.10045.2.1);
- the `namedCurve` parameter `secp256r1` (1.2.840.10045.3.1.7), [RFC5480]
  Section 2.1.1;
- the uncompressed point form, [RFC5480] Section 2.2.

Byte for byte, it is this fixed 26-byte prefix followed by the 65-byte point:

```
CANONICAL_SPKI(Q) = 30 59 30 13 06 07 2A 86 48 CE 3D 02 01
                    06 08 2A 86 48 CE 3D 03 01 07 03 42 00
                    || 04 || X (32 bytes) || Y (32 bytes)
```

`X` and `Y` are left-padded with zeros to exactly 32 bytes each. The last 65 bytes
are `SerializePublicKey(pkR)` of [RFC9180] Section 7.1.1.

The same key can arrive in other valid encodings: a compressed point (`02`/`03`
prefix, 59 bytes), or a non-minimal DER that a lenient parser accepts. Every party
that computes a key identifier MUST first decode the point and then re-encode it
as `CANONICAL_SPKI`. It MUST NOT hash the bytes it received.

### 4.3 Key identifier (`kid`)

```
kid = SHA-256(CANONICAL_SPKI(Q))          32 bytes
```

The `kid` lets a reader pick the right private key without trying several
(Section 10.4). It sits in the header, which the HPKE `info` commits to
(Section 6.3), so an edited `kid` fails authentication.

### 4.4 Control Plane obligations

The Control Plane publishes an audited fingerprint of the customer recording key.
It is `RecordingCustomerKey.fingerprintSha256` in the OpenAPI contract, described as
"Lowercase hex SHA-256 over the DER SubjectPublicKeyInfo". The same resource returns
the public key as "the exact text that was submitted".

Operators match recordings to keys by comparing that fingerprint with `kid`, so the
two MUST be equal for the same key. A Control Plane MUST therefore reject a
submitted customer key whose DER is not exactly `CANONICAL_SPKI` of its point.
Rejecting it, rather than re-encoding it, keeps both OpenAPI promises: the stored
text is the submitted text, and its fingerprint is the `kid`.

The Control Plane MUST record, on the recording's metadata row, the `kid` of the key
it returned at `BeginRecording`, and expose it to readers (Section 13). The Gateway
still computes `kid` from the decoded point (Section 4.2). A non-canonical key that
reached it by some other route therefore still yields the right `kid`.

---

## 5. Header

### 5.1 Layout

| Offset | Size | Field | Value / constraint |
|---:|---:|---|---|
| 0 | 6 | `magic` | `53 4C 52 45 43 32` (`"SLREC2"`) |
| 6 | 1 | `alg` | `0x01` |
| 7 | 1 | `flags` | `0x00` |
| 8 | 4 | `frame_pt_max` | `u32`, 4 096 ≤ value ≤ 1 048 576 |
| 12 | 32 | `kid` | Section 4.3 |
| 44 | 2 | `enc_len` | `u16`, MUST be 65 (`00 41`) |
| 46 | 65 | `enc` | HPKE `enc` = `SerializePublicKey(pkE)` = `04 \|\| X \|\| Y` |
| 111 | 2 | `wrap_len` | `u16`, MUST be 48 (`00 30`) |
| 113 | 48 | `wrapped_key` | HPKE ciphertext of the data key (Section 6.3) |
| 161 | - | (first frame) | |

Bytes `[0..44)` are the **common header**. Their layout is the same for every `alg`
value, now and in any future revision. A reader that does not support an object's
`alg` can therefore still report its `kid` and `frame_pt_max`. Bytes `[44..161)`
are the **key block** for `alg = 1`. A future `alg` may define a different key
block, and readers MUST determine the key block's layout from `alg` alone.

### 5.2 Field rules

- **`magic`.** Identifies both the container and its version. There is no separate
  version byte. A reader MUST reject an object whose first six bytes are not
  `MAGIC` as `unsupported_format`.
- **`alg`.** A writer MUST write `0x01`. A reader MUST reject any other value as
  `unsupported_alg`.
- **`flags`.** All eight bits are reserved. A writer MUST write `0x00`. A reader
  MUST reject any non-zero value as `unsupported_flags`. The HPKE `info` commits
  to this byte (Section 6.3), so a flag defined by a future revision cannot be
  stripped without detection.
- **`frame_pt_max`.** The largest plaintext a DATA frame of this object may carry.
  - A writer MUST write a value in `[4 096, 1 048 576]`.
  - A reader MUST reject a value outside that range as `malformed_header`.
  - The reader uses the value to bound `ct_len` before it allocates (Section 10.3).
- **`kid`.** Section 4.3.
- **`enc_len`, `enc`.**
  - `enc_len` MUST be 65.
  - A reader MUST itself check that `enc[0]` is `0x04` and that `X` and `Y`, read as
    integers, are each below the field prime `p`. Only then does it hand `enc` to
    its ECDH or HPKE library, which validates the point as [RFC9180] Section 7.1.4
    requires.
  - Any failure is `malformed_header`.
  - The reader cannot leave the prefix check to its library. At least one widely
    used library accepts the X9.62 *hybrid* form (prefix `0x06` or `0x07`, also 65
    bytes) for a 65-byte input. HPKE commits to the `enc` bytes as received, so a
    writer can seal a valid object over such an encoding. A reader that relied on
    its library would then accept an object that other conforming readers reject.
    The vector `eph-hybrid-prefix` (Section 16) pins this case.
- **`wrap_len`, `wrapped_key`.** `wrap_len` MUST be 48.

### 5.3 `alg` registry

| Value | Meaning |
|---|---|
| `0x00` | Invalid. Never assigned. |
| `0x01` | HPKE base mode with `DHKEM(P-256, HKDF-SHA256)` (KEM `0x0010`), `HKDF-SHA256` (KDF `0x0001`) and `AES-256-GCM` (AEAD `0x0002`) for the data key; AES-256-GCM frames. Specified in this document. |
| `0x02` | **Reserved** for HPKE with a hybrid post-quantum KEM (for example `MLKEM768-P256`, `0x0050`, or `X-Wing`, `0x647A`, in the IANA HPKE KEM registry), with `HKDF-SHA256` and `AES-256-GCM`. Not specified. A writer MUST NOT write it, and a reader MUST reject it as `unsupported_alg` until a revision of this document specifies it. |
| `0x03`-`0xFF` | Unassigned. Assigned only by a revision of this document, never reused. |

The `0x02` reservation is documentation only. It names the migration path of
Section 15.5. It does not protect any object written under `alg = 0x01`.

### 5.4 `flags` registry

No bits are assigned. A bit is assigned only by a revision of this document.

---

## 6. Key schedule (`alg = 1`)

### 6.1 HPKE suite

| Parameter | Value | [RFC9180] identifier |
|---|---|---|
| Mode | base | `mode_base = 0x00` |
| KEM | `DHKEM(P-256, HKDF-SHA256)` | `0x0010` |
| KDF | `HKDF-SHA256` | `0x0001` |
| AEAD | `AES-256-GCM` | `0x0002` |
| API | single-shot `SealBase` / `OpenBase` ([RFC9180] Section 6.1), one message, sequence number 0 | |
| `aad` | the empty string | |
| `info` | Section 6.3 | |

The `aad` is empty so that single-shot APIs without an `aad` input can open the
data key. Everything the `aad` would have authenticated goes into `info` instead.

### 6.2 Hedged randomness

The writer derives the data key and the ephemeral HPKE key pair from its CSPRNG
through the construction of [RFC8937] Section 3. RFC 9180 Section 9.7.5
recommends that construction for HPKE senders:

```
G          = 32 bytes from the CSPRNG
tag2       = "SessionLayer/recording/SLREC2/hedge"
             || u16(|recording_id|) || recording_id || u64(counter)
okm        = HKDF-Expand(HKDF-Extract(salt = hedge_secret, ikm = G), info = tag2, L = 64)
data_key   = okm[0..32)
ikm_e      = okm[32..64)
(skE, pkE) = DeriveKeyPair(ikm_e)            # [RFC9180] Section 7.1.3, DHKEM(P-256, HKDF-SHA256)
```

- **`recording_id`.** The recording identifier string returned by
  `BeginRecording`, as UTF-8 bytes.
- **`counter`.** A `u64` that the writer increments for every object it writes.
  It may restart at zero when the process restarts. The recording ID is unique per
  object, so `tag2` stays unique for every use either way, as [RFC8937] Section 4
  requires.
- **`hedge_secret`.** 32 bytes that the writer holds for the life of its process.
  It MUST NOT be logged, exported or used for anything else. It SHOULD be computed
  per [RFC8937] Section 3:

  ```
  tag1         = "SessionLayer/recording/SLREC2/hedge-tag1"
                 || u16(|gateway_id|) || gateway_id
  hedge_secret = SHA-256(Sig(sk_hedge, tag1))
  ```

  - `gateway_id` is the Gateway's enrolled identity, as UTF-8 bytes. It binds
    `tag1` to the device and to this protocol, as [RFC8937] Section 4 recommends.
  - `Sig` MUST be deterministic, either RFC 6979 ECDSA or Ed25519, as [RFC8937]
    Section 3 requires.
  - `sk_hedge` MUST be a key that never signs a message an attacker can choose.
    It SHOULD be a key generated for this purpose alone ([RFC8937] Section 6), and
    kept with the Gateway's other long-term credentials.
  - If `hedge_secret` is instead drawn from the CSPRNG at start-up, the hedge
    still keeps two objects from sharing a data key or ephemeral key when the
    CSPRNG repeats itself. It no longer protects against a CSPRNG that is
    predictable from start-up.
- **RNG failure.** If the CSPRNG reports an error, the writer MUST refuse to record
  before it writes a header, and MUST NOT fall back to any other source.

The hedge changes nothing a reader sees. Vectors inject `G`, `hedge_secret`,
`recording_id` and `counter` (Section 16).

### 6.3 Sealing the data key

```
header[0..113) = "SLREC2" || 01 || 00 || u32(frame_pt_max) || kid
                 || u16(65) || SerializePublicKey(pkE) || u16(48)
info           = "SessionLayer/recording/SLREC2" || SHA-256(header[0..113))     (29 + 32 = 61 bytes)
(enc, ct)      = SealBase(pkR, info, aad = "", pt = data_key)                     # with the key pair (skE, pkE) of 6.2
wrapped_key    = ct                                                               (48 bytes)
```

- **The `info` commits to every header byte before `wrapped_key`.** That covers
  `alg`, `flags`, `frame_pt_max`, `kid`, both length fields and `enc`. A change to
  any of them changes the HPKE key schedule, and the open fails.
- **`info` is hashed** so that it stays within 64 bytes. [RFC9180] Section 7.2.1
  says "The RECOMMENDED limit for these values is 64 bytes", for interoperability
  with implementations that allocate statically.
- **The writer encapsulates with the key pair `(skE, pkE)` it derived in 6.2.**
  This is the `Encap` of [RFC9180] Section 4.1 with `GenerateKeyPair()` replaced by
  `DeriveKeyPair(ikm_e)`, the way RFC 9180's own test vectors use `ikmE`. The
  writer needs `pkE` before it can compute `info`, so it MUST NOT let its HPKE
  library draw the ephemeral key itself. `enc` is `SerializePublicKey(pkE)`, and
  the writer MUST check that the `enc` returned by `SealBase` equals the bytes it
  put in the header.
- **`kid` is not the only binding to the recipient.** DHKEM's
  `kem_context = concat(enc, pkRm)` ([RFC9180] Section 4.1) binds `pkR` itself.
  `kid` adds early key selection and the Control Plane cross-check.

### 6.4 Opening the data key

```
info     = "SessionLayer/recording/SLREC2" || SHA-256(object[0..113))
data_key = OpenBase(enc = object[46..111), skR, info, aad = "", ct = object[113..161))
```

- **`info` from the bytes read.** The reader MUST compute `info` from the bytes it
  read, not from re-encoded values.
- **Failure.** A failed open is `header_auth_failed`. The opened data key is
  exactly 32 bytes whenever the open succeeds, because `wrap_len` is fixed.
- **Single-shot libraries.** A reader whose HPKE library takes `enc` and `ct` as
  one buffer (single-shot `decrypt(enc || ct, skR, info)`) passes
  `object[46..111) || object[113..161)`.

### 6.5 HPKE conformance

Every writer and every reader MUST pass the [RFC9180] test-vector entry for this
suite in base mode. That entry has `mode = 0`, `kem_id = 16`, `kdf_id = 1` and
`aead_id = 2` in the file [HPKE-TV] (Section 17). The obligations are:

- **Readers:** from `skRm` (or `ikmR`), `enc` and `info`, reproduce
  `shared_secret`, `key` and `base_nonce`, and open `encryptions[0]`.
- **Writers:** additionally, from `ikmE`, reproduce `skEm`, `pkEm` and `enc`.

Some libraries offer no `aad` input, for example the single-shot API of
pyca/cryptography. Such a library cannot open `encryptions[0]`, because its
`aad` is not empty. A reader built on one MUST check every value it can compute
itself against the entry, and MUST open the SLREC2 vector `hpke-rfc-keys`
(Section 16.5) through its library. That vector reuses the entry's keys and
`info` with an empty `aad`.

Note: the three readers are the Gateway's own reader (Rust), the Dashboard
(browser WebCrypto) and the export decryptor (Python). WebCrypto has no native
HPKE. A browser reader uses an HPKE library built on WebCrypto, or implements
`DHKEM(P-256)` and the key schedule directly: `HKDF-Extract` as HMAC-SHA256,
`HKDF-Expand` as an HMAC loop, then ECDH and AES-GCM. The conformance obligation
is the same either way.

### 6.6 Parameter summary

| Parameter | Value |
|---|---|
| Recipient key | NIST P-256, dedicated (4.1) |
| Key wrap | HPKE base mode, suite `(0x0010, 0x0001, 0x0002)`, single-shot, `aad = ""` |
| HPKE `info` | `"SessionLayer/recording/SLREC2" \|\| SHA-256(header[0..113))`, 61 bytes |
| Ephemeral key | `DeriveKeyPair(ikm_e)`, with `ikm_e` from the hedge (6.2) |
| Data key | 32 bytes from the hedge (6.2), one per object |
| Hedge | [RFC8937]: HKDF-SHA256, `salt = hedge_secret`, `ikm` = 32 CSPRNG bytes, `info` = label, recording ID, counter |
| Frame AEAD | AES-256-GCM, 16-byte tag |
| Frame nonce | `0^3 \|\| u64(index) \|\| u8(type)` (Section 7.3) |
| Frame AAD | `u64(index) \|\| u8(type)` (Section 7.3) |
| Key identifier | `SHA-256(CANONICAL_SPKI(pkR))` |
| Hash chain | SHA-256, 32-byte zero genesis (Section 8) |

---

## 7. Frames

### 7.1 Layout

Frames follow the header back to back. There is no padding and no frame count.

| Offset (in frame) | Size | Field | Value |
|---:|---:|---|---|
| 0 | 1 | `type` | `0x00` DATA or `0x01` FINAL |
| 1 | 4 | `ct_len` | `u32`, the length of `ct` |
| 5 | `ct_len` | `ct` | `AES-256-GCM-Encrypt(data_key, nonce(index, type), pt, aad(index, type))` |

`index` is the frame's zero-based position among all the object's frames, the FINAL
frame included. It is never written to the object; both sides derive it by
counting.

### 7.2 Frame types and lengths

| `type` | Name | Plaintext | `ct_len` |
|---|---|---|---|
| `0x00` | DATA | the next 1 to `frame_pt_max` bytes of the payload | `17 ≤ ct_len ≤ frame_pt_max + 16` |
| `0x01` | FINAL | the 49-byte trailer (Section 7.5) | exactly 65 |
| other | - | - | invalid: `malformed_frame` |

- **Frame-count bound.** A DATA frame may be shorter than `frame_pt_max` at any
  position. A writer flushes short frames on a timer (W13), so that a crash costs
  at most one flush interval. To bound a reader's work, an object MUST satisfy,
  after every DATA frame:

  ```
  data frames so far  ≤  ceil(plaintext bytes so far / MIN_AVG) + FLUSH_ALLOWANCE
                      =  ceil(plaintext bytes so far / 4096) + 65536
  ```

  A reader MUST check this before it decrypts each DATA frame, taking that frame's
  plaintext length as `ct_len - 16`. It MUST reject a frame that would break the
  bound as `malformed_frame`, at that frame's index.
- **Why these values.**
  - **`MIN_AVG` equals `FRAME_PT_MAX_MIN`.** A writer that seals only frames of
    `frame_pt_max` bytes, plus a short last frame, never draws on the allowance,
    because `ceil(|P| / frame_pt_max) ≤ ceil(|P| / 4096)`. Every frame of a
    full-frame object is covered by the first term, so the allowance counts only
    short frames.
  - **`FLUSH_ALLOWANCE` is 65 536 short frames per object.** At the Gateway's
    flush rate of at most one per second of activity (W13), that covers more than
    18 hours of uninterrupted activity. After that the writer seals only full
    frames, and the recording continues unaffected.
  - **The work is bounded.** Beyond the full-frame rate, a reader performs at most
    65 536 extra AEAD operations per object, whatever the object's size. A crafted
    object cannot make a reader run one AEAD operation per payload byte.
  - **It can be checked while streaming.** The bound holds for every prefix, so a
    streaming reader enforces it without knowing the object's length.
- **No empty frames.** A writer MUST NOT emit an empty DATA frame. A reader MUST
  reject a DATA frame with `ct_len < 17` as `malformed_frame`, even when the
  ciphertext would authenticate.
- **No empty frames.** A writer MUST NOT emit an empty DATA frame. A reader MUST
  reject a DATA frame with `ct_len < 17` as `malformed_frame`, even when the
  ciphertext would authenticate.

### 7.3 Nonce and associated data

```
nonce(index, type) = 00 00 00 || u64(index) || u8(type)        12 bytes
aad(index, type)   =             u64(index) || u8(type)         9 bytes
```

- **What they carry.** Both carry the frame's position and the final flag.
- **Why the type is also in the nonce.** It is in the nonce as well as in the
  AAD, so a DATA frame and the FINAL frame at the same index use different
  nonces. The writer's failure paths rely on that (Section 9.4).
- **As an RFC 5116 nonce.** Read as an [RFC5116] Section 3.2 nonce, this is a
  3-byte zero Fixed field and a 9-byte Counter with value `256 * index + type`.
  The counter values a writer uses (`0, 256, 512, ..., 256(n-1), 256n + 1`)
  strictly increase, and that section permits skipped counter values.

### 7.4 Frame sequence

A well-formed object has this frame sequence:

1. `n ≥ 0` DATA frames at indexes `0, 1, ..., n-1`, then
2. exactly one FINAL frame at index `n`, which
3. ends exactly at the end of the object.

Rules for readers:

- **Bytes after FINAL.** Bytes after the FINAL frame are `trailing_data`, and
  that includes a second FINAL frame.
- **No FINAL.** A reader that reaches the end of the object without having read
  a FINAL frame reports INCOMPLETE (Section 10.2).
- **The payload.** The payload `P` is the concatenation of the DATA frame
  plaintexts in index order. Frame boundaries carry no meaning: a record
  (Section 8), or a multi-byte UTF-8 sequence, may span frames. A reader MUST NOT
  decode or interpret a frame's plaintext on its own.

### 7.5 Trailer (FINAL frame plaintext)

| Offset | Size | Field | Value |
|---:|---:|---|---|
| 0 | 1 | `status` | `0x00` COMPLETE, `0x01` TRUNCATED. Any other value is `malformed_trailer`. |
| 1 | 8 | `pt_len` | `u64`, `\|P\|` |
| 9 | 8 | `chain_count` | `u64`, the number of chain records in `P` (Section 8) |
| 17 | 32 | `chain_head` | the chain head over those records (Section 8) |

- **COMPLETE.** The writer sealed everything it captured for the session. `P`
  MUST then be empty or end with `0x0A`. A reader MUST reject a COMPLETE object
  whose `P` ends in any other byte as `trailer_mismatch`.
- **TRUNCATED.** The writer stopped capturing before the session ended (Section
  9.3). The object covers a prefix of the session, and `P` may end in the middle
  of a record.

The trailer is inside the AEAD, so the writer's `contentDigest` (Section 9.6)
commits to the status and the chain head as well as to the ciphertext.

### 7.6 Index arithmetic

`index` is a `u64`. Section 3 limits an object to fewer than 2^27 frames, so the
index cannot wrap.

### 7.7 Nonce uniqueness and usage bounds

[RFC5116] Section 2.1 requires: "Each nonce provided to distinct invocations of the
Authenticated Encryption operation MUST be distinct, for any particular value of the
key". Section 5.1.1 says reuse "undermines all of the authenticity and integrity
protection provided by that key".

- **Data key: how many encryptions.** A writer performs exactly `n + 1`
  encryptions under one data key, with nonces `nonce(i, 0)` for `i` in `0..n-1`
  and `nonce(n, 1)`. A sealed frame that the writer discards and never appends
  also used its nonce once (Section 9.4).
- **Data key: why the nonces never repeat.**
  - `nonce` is injective on `(index, type)`, and each pair is sealed at most once
    (W4), so the nonces are pairwise distinct.
  - `n + 1 < 2^27`, far below the 2^64 values of the index field.
  - The data key is fresh for every object (6.2). Even a CSPRNG that repeats its
    output yields distinct data keys, because `tag2` differs.
- **HPKE context.** Each object creates one HPKE sender context and uses it for
  one message, at sequence number 0.
- **Confidentiality bound.** [AEAD-LIMITS] Section 6.2.1 gives
  `CA <= ((s + q + 1)^2) / 2^129` for AES-GCM under one key.
  - `s` is the number of 16-byte blocks of plaintext and AAD; `q` is the number of
    encryptions.
  - Under `MAX_OBJECT_LEN = 2^38` and the frame-count bound: `q < 2^26.01` and
    `s < 2^34.1`, so `CA <= 2^-60.9`.
  - At the Gateway's default 4 GiB budget with 16 KiB frames, the bound is about
    2^-73.
- **Integrity bound.** [AEAD-LIMITS] Section 6.2.2 gives
  `IA <= 2 * (v * (L + 1)) / 2^128`. Frames are at most 2^16 + 1 blocks plus one
  AAD block, so even `v = 2^48` forgery attempts against one object leave
  `IA <= 2^-63`.
- **Per message.** A frame's plaintext is at most 2^20 bytes, far below `P_MAX`
  (`2^36 - 31` octets, [RFC5116] Section 5.1).

---

## 8. Hash chain

The hash chain commits to the payload record by record. The Control Plane stores its
head (`hashChainHead`) and audit-chains it, without being able to decrypt the
object.

**Records.**

- Split `P` into maximal byte sequences that each end with LF (`0x0A`). Each such
  sequence, LF included, is one record.
- If `P` does not end with LF, the bytes after the last LF are a **partial
  record**. A partial record is not part of the chain. It can occur only in a
  TRUNCATED or INCOMPLETE object.

**Chain.**

```
H_0 = 0^32
H_k = SHA-256(H_(k-1) || r_k)            for records r_1 .. r_m, in order
chain_count = m
chain_head  = H_m                         (= 0^32 when m = 0)
```

When displayed or sent to the Control Plane, the head is written as `"sha256:"`
followed by 64 lowercase hex digits.

The payload format forbids LF inside a record (Section 12.1), so splitting at LF
recovers exactly the records the writer emitted. The chain is therefore a pure
function of `P`:

- a reader recomputes it from the decrypted payload;
- a writer computes it from the bytes it has appended (W6).

---

## 9. Writer

### 9.1 Inputs

- The customer key and the recording identifier from `BeginRecording`.
- A `frame_pt_max`.
- A per-object byte budget `B`, with `MIN_OBJECT_LEN ≤ B ≤ MAX_OBJECT_LEN`.
- A spool: an append-only sink whose capacity is shared with other recordings
  (Section 9.7).
- The writer's `hedge_secret` and object counter (Section 6.2).
- A stream of payload records (Section 12).

### 9.2 Requirements

- **W1. Hedged secrets.** The writer MUST derive `data_key` and the ephemeral key
  pair as Section 6.2 specifies, fresh for every object. It MUST refuse to
  record, before writing a header, if its CSPRNG reports an error.
- **W2. Header first.** The writer MUST append the complete header before any
  frame. If it cannot append the header, there is no object, and it reports
  `FAILED` (Section 9.6).
- **W3. Budget.** Before it seals DATA plaintext `p`, the writer checks that the
  frame and the FINAL frame both still fit:

  ```
  committed_len + 5 + |p| + 16 + FINAL_FRAME_LEN ≤ B
  ```

  - If they do not fit, the writer MUST seal the longest prefix of `p` that does
    fit, if that prefix is at least one byte, and then truncate (Section 9.3).
  - That frame is the last DATA frame. The slack W13 keeps ensures it stays
    within the frame-count bound of 7.2.
  - Filling the budget this way keeps the last bytes captured before the stop.
    Those are often the bytes that matter most.
- **W4. One seal per position.** The writer MUST NOT seal two frames with the
  same `(index, type)`.
  - It seals the FINAL frame at most once. Every later use (a retry, the upload
    stream, a salvage) reuses those identical bytes, which is not a second seal
    (Section 9.4).
- **W5. Committed state.** The writer keeps a **committed state**:
  `committed_len`, the DATA count `n`, `pt_len`, and the chain state.
  - The committed state advances only when the sink confirms that a frame has been
    appended in full.
  - The FINAL frame's index MUST equal the committed DATA count.
- **W6. Chain over committed bytes.** `pt_len`, `chain_count` and `chain_head`
  MUST cover exactly the DATA plaintext of committed frames.
- **W7. One FINAL frame.** Every object the writer uploads MUST end in exactly one
  FINAL frame, and nothing may follow it.
- **W8. Restore or salvage on error.** When an append fails, the writer MUST
  restore the sink to `committed_len`: truncate the spool file to that length,
  check the length, and flush.
  - If the restore succeeds, the sink is back at a frame boundary. The writer
    continues as Section 9.4 says.
  - If the restore fails, or the writer cannot establish the sink's length, the
    writer **salvages**. It stops appending to the spool. It reads back the first
    `committed_len` bytes, and MUST check them against the running SHA-256 of the
    committed bytes (W12).
    - If they match, it uploads those bytes followed by the FINAL frame: the
      FINAL frame already sealed, or else one it seals now with
      `status = TRUNCATED` at index `n`. That is a well-formed TRUNCATED object.
    - If the read-back fails or does not match, the object is unusable. The writer
      MUST NOT upload it, and MUST report `FAILED`.
- **W9. Erase secrets.** The writer MUST erase `skE` and the HPKE context once
  `wrapped_key` is computed. It MUST erase `data_key` once the FINAL frame is
  sealed, or the object fails. It SHOULD zeroize plaintext it
  discards.
- **W10. The FINAL frame always fits.**
  - The writer MUST ensure, when it opens the object, that the FINAL frame's 70
    bytes can be written. It does this either by preallocating them in the spool,
    or by keeping the FINAL frame out of the spool and appending it to the upload
    stream.
  - The budget check (W3) reserves the bytes; this rule reserves the capacity
    behind them.
- **W11. Asynchronous sinks.** A writer whose appends complete asynchronously
  (for example, a background thread writing the spool):
  - MUST treat a frame as committed only once its append is confirmed;
  - MUST hold the frames it has sealed but not yet confirmed, and the state they
    would advance;
  - on an error, MUST discard those frames and their state, restore the sink to
    the committed boundary (W8), and truncate.
- **W12. Digest of what is uploaded.**
  - The writer keeps a running SHA-256 over the committed bytes. It extends it
    only when a frame is committed (W5).
  - It MUST compute `contentDigest` over the exact bytes it uploads, the FINAL
    frame included: the bytes read back from the spool, or streamed to the store.
    It MUST NOT compute it over the bytes it handed to a queue.
- **W13. Timer flushes.** A writer MAY seal buffered plaintext as a DATA frame
  shorter than `frame_pt_max` before its buffer fills. For example, the Gateway
  flushes at most once per second while a session is producing output, so a crash
  of the writer loses at most one flush interval of what reached the spool.
  - A writer that flushes SHOULD make the spool durable at the same time.
  - The writer MUST NOT flush unless, after the flush, the DATA frame count is at
    most `ceil(pt_len / 4096) + 65536 - 1`. That leaves one frame of slack, so the
    last DATA frame of W3, of the 9.3 flush, or of the session end always stays
    within the frame-count bound of 7.2.
  - A writer that seals at most 65 536 short frames, not counting the last DATA
    frame, meets this rule.

### 9.3 Truncation

The writer truncates when:

- a DATA frame does not fit the budget (W3);
- the spool cannot supply capacity (Section 9.7);
- an append fails and the sink is restored (W8);
- capture of the session fails in any other way.

On a capture failure that leaves the sink intact, the writer first **flushes**. It
seals the plaintext it has already buffered, at most `frame_pt_max - 1` bytes, as
the last DATA frame, subject to W3. Then it stops. This keeps the input captured
before the failure, which is the input an adversary who caused the failure most
wants gone.

To truncate, the writer:

1. stops sealing DATA frames;
2. discards, and SHOULD zeroize, all input that arrives later;
3. leaves `pt_len`, `chain_count` and `chain_head` at the committed state (W6);
4. at session end, appends the FINAL frame with `status = TRUNCATED` at index `n`,
   the committed DATA count.

The result is a well-formed, verifiable object that covers a prefix of the session.
Truncation never produces an out-of-sequence index.

Note: in strict recording mode the Gateway tears the session down on a capture
failure. In non-strict mode the session continues unrecorded. Either way the object
is TRUNCATED. The trailer records that the object covers a prefix, not why capture
stopped. The Gateway logs the reason, and the Control Plane audits the outcome.

### 9.4 Sink failures

| Failure | Writer action | Result |
|---|---|---|
| A DATA append fails; the restore succeeds | The sealed frame at `(n, DATA)` is discarded and never written anywhere. The writer truncates. | TRUNCATED. The FINAL frame at `(n, FINAL)` does not share a nonce with the discarded frame. |
| The FINAL append fails; the restore succeeds | The writer MUST NOT discard the object. It MUST retry with the identical FINAL bytes. If the spool still refuses, it MUST append the FINAL frame to the upload stream after the spool contents (W10). | COMPLETE or TRUNCATED, as sealed. |
| An append fails and the restore fails | The writer salvages (W8). It reads back and checks the committed prefix, then uploads it followed by the FINAL frame: the one already sealed, or else a TRUNCATED one. | TRUNCATED, or as already sealed. FAILED, with nothing uploaded, only if the read-back fails or does not match. |
| An asynchronous error appears after later frames were queued | W11: the queued frames are discarded, the sink is restored to the committed boundary, and the writer truncates. | TRUNCATED. |

Every sealed frame that is later discarded used its `(index, type)` exactly once.
Re-appending the identical FINAL bytes is not a reseal. W4 therefore holds on every
path.

### 9.5 Writer algorithm

```
open(customer_key, recording_id, identity, frame_pt_max, B, spool):
    require customer_key.algorithm == KEY_SEAL_ALGORITHM_ECIES_P256_HKDF_SHA256_AES256GCM
    pkR = decode P-256 point from customer_key.public_key;  require pkR valid      # 4.1
    require 4096 <= frame_pt_max <= 2^20 and MIN_OBJECT_LEN <= B <= MAX_OBJECT_LEN
    spool.admit(identity)                     # 9.7; on refusal: refuse the session
    G = CSPRNG(32)                            # on error: refuse to record (W1)
    (data_key, ikm_e) = hedge(hedge_secret, G, recording_id, counter++)           # 6.2
    (skE, pkE) = DeriveKeyPair(ikm_e)
    kid    = SHA-256(CANONICAL_SPKI(pkR))
    prefix = "SLREC2" || 01 || 00 || u32(frame_pt_max) || kid
             || u16(65) || SerializePublicKey(pkE) || u16(48)                     # 113 bytes
    info   = "SessionLayer/recording/SLREC2" || SHA-256(prefix)
    (enc, ct) = SealBase(pkR, info, "", data_key) using (skE, pkE)
    require enc == prefix[46..111);  erase skE
    append(prefix || ct)                      # on failure: no object, report FAILED (W2)
    committed = (len = 161, n = 0, pt_len = 0, chain = (H = 0^32, m = 0),
                 hash = SHA-256 running over prefix || ct)                         # W12
    pending = "";  status = COMPLETE;  stopped = false;  salvaging = false;  fin = none

push(record):                                 # record = one payload line, LF-terminated
    if stopped: erase record; return
    pending = pending || record
    while |pending| >= frame_pt_max and not stopped:
        seal_data(take(pending, frame_pt_max))

timer_flush():                                # W13, e.g. at most once per second of output
    if stopped or pending == "": return
    if committed.n + 2 > ceil((committed.pt_len + |pending|) / 4096) + 65536: return
    seal_data(take(pending, |pending|))

capture_failed():                             # any capture failure with the sink intact
    while pending != "" and not stopped:      # flush first (9.3)
        seal_data(take(pending, min(|pending|, frame_pt_max)))
    truncate()

seal_data(p):
    room = B - committed.len - FINAL_FRAME_LEN - 5 - 16
    if |p| > room:                            # W3
        if room >= 1: seal_data(p[0..room))
        truncate(); return
    if not spool.grant(identity, 5 + |p| + 16): truncate(); return                # 9.7
    c = AES-256-GCM-Encrypt(data_key, nonce(committed.n, 0x00), p, aad(committed.n, 0x00))
    r = append(00 || u32(|c|) || c)           # W8: restores the sink on error
    if r != OK:                               # RESTORED, or UNRESTORABLE (salvage at finish)
        if r == UNRESTORABLE: salvaging = true
        truncate(); return                    # the sealed frame is discarded (9.4)
    committed.len += 5 + |c|;  committed.n += 1;  committed.hash.update(00 || u32(|c|) || c)
    committed.pt_len += |p|;   chain_absorb(committed.chain, p)

truncate():
    stopped = true;  status = TRUNCATED;  erase pending

finish():                                     # at session end
    while pending != "" and not stopped:
        seal_data(take(pending, min(|pending|, frame_pt_max)))
    if fin is none:                           # sealed exactly once (W4)
        trailer = u8(status) || u64(committed.pt_len) || u64(committed.chain.m) || committed.chain.H
        fin = 01 || u32(65) || AES-256-GCM-Encrypt(data_key, nonce(committed.n, 0x01), trailer,
                                                   aad(committed.n, 0x01))
    erase data_key
    if not salvaging:
        r = append(fin), retried with the identical bytes on RESTORED                # 9.4
        if r == UNRESTORABLE: salvaging = true
    body = read back spool[0 .. committed.len)                                      # W8, W12
    if body unreadable or SHA-256(body) != committed.hash: return FAILED          # nothing uploaded
    upload body || fin     # fin is in the spool already when its append succeeded (W10)
    report status, committed.chain.H, SHA-256(body || fin), |body| + 70            # 9.6
```

`chain_absorb` keeps a running SHA-256, seeded with `H`, for the record in
progress. At each LF it finalizes the record, updates `H` and increments `m`. A
partial record at the end of `P` is left out, as Section 8 requires.

### 9.6 Reporting to the Control Plane

After it uploads the object, the writer calls `FinalizeRecording` with these
values:

| `FinalizeRecordingRequest` field | Value |
|---|---|
| `status` | `RECORDING_STATUS_FINALIZED` if the trailer says COMPLETE. `RECORDING_STATUS_TRUNCATED` if it says TRUNCATED. `RECORDING_STATUS_FAILED` if there is no well-formed object (W2; W8 when the read-back fails) or the upload did not succeed. |
| `hash_chain_head` | `"sha256:" \|\| hex(trailer.chain_head)` |
| `content_digest` | `"sha256:" \|\| hex(SHA-256(uploaded bytes))` (W12) |
| `byte_len` | the length of the uploaded bytes |
| `object_version_id` | the object-store version identifier the upload returned |

For `FAILED` there are two cases:

- **The upload did not succeed but a well-formed object existed.** The writer
  SHOULD still report that object's `content_digest`, `byte_len` and
  `hash_chain_head`. A PUT whose response was lost may still have stored the
  object, and the digest lets an offline reader verify it later.
- **There is no well-formed object.** The writer MUST leave all three empty or
  zero.

### 9.7 Spool capacity and admission

Recordings are spooled on a shared volume. Without accounting, a recorded user who
produces a lot of output can fill it. That fails the appends of every recording in
flight on the Gateway, including the recordings of other users. Even with a shared
cap alone, one user can use the whole cap: other users' recordings are truncated,
and their new sessions are refused. The writer therefore accounts for spool
capacity per identity.

**Identity.** The identity of a session is the authenticated SessionLayer identity
the Control Plane authorized it for (`DecisionContext.identity`). It is not the
login on the target node, so one person opening sessions under several logins is
still one identity.

**Caps.**

- **Per-object budget `B`.** Each object is limited by `B` (W3).
- **Aggregate cap `S`.** A writer MUST enforce a cap `S` on the bytes that all of
  its spooled objects occupy. `S` SHOULD leave headroom below the free space of
  the spool volume.
- **Per-identity cap `P`.** A writer MUST enforce a cap `P` on the bytes that all
  live recordings of one identity occupy: their admission reservations plus their
  growth.
  - `P` MUST be at least `G_min` and MUST NOT exceed `S / 2`. One identity can
    therefore never hold more than half of the spool, and every other identity
    together always keeps at least `S - P ≥ S / 2`.
  - It is RECOMMENDED that `P ≥ B`, so one session can use its whole budget, and
    `S ≥ 4 × P`.

**Admission.** Before a recorded session starts, the writer MUST reserve a
guaranteed share `G_min ≥ HEADER_LEN + FINAL_FRAME_LEN`. The share counts
against both `S` and the session's identity's `P`. The writer MUST also make the
FINAL frame's capacity physically available (W10).

- **If the identity's `P` cannot cover `G_min`:** the session is refused. This
  touches only the identity that has used up its own cap.
- **If `S` cannot cover `G_min`:** the session is refused, and the writer MUST
  raise an operator alert. Because no identity holds more than `S / 2`, this
  takes the combined use of several identities.
- **Mode.** Admission fails closed: the Gateway refuses the session in strict and
  non-strict mode alike. Spool exhaustion can be caused on purpose by a recorded
  user, so admitting the session unrecorded would let output switch recording
  off.
- **Size of `G_min`.** It SHOULD be at least 1 MiB.

**Growth.** Bytes beyond `G_min` are granted before the frame that needs them is
sealed (`spool.grant` in 9.5). A grant is made only if the identity's use stays
within `P` and `S` has room.

**Degradation.** When a grant is refused, the writer truncates (Section 9.3). The
recording stays well-formed and covers everything committed. What happens to the
session then depends on the cause:

| Cause | Session |
|---|---|
| The session's own budget `B`, or its own identity's `P` | Self-inflicted: the user can reach their own limits at will. The Gateway MUST end the session in strict mode, and SHOULD end it in non-strict mode too. Otherwise the user carries on unrecorded whenever they choose. |
| `S` is exhausted by the combined use of several identities | Not caused by this user. The Gateway applies its strict or non-strict policy, as for any capture failure, and MUST raise an operator alert. |

**Release.** A session's spool bytes return to `S` and to its identity's `P` when
its spool file is deleted, after the upload or after a failure.

**Guarantees.**

1. Every frame's bytes are granted before the frame is sealed, and every
   session's FINAL frame is reserved at admission. Exhausting a cap therefore
   never makes an append fail for lack of space. It cannot invalidate a frame
   already committed by any session, and it cannot stop any session from
   writing its FINAL frame. No recording is lost through spool exhaustion.
2. One identity's spool use cannot exhaust capacity for others: it is bounded by
   `P ≤ S / 2`. Another identity's sessions are truncated or refused only when
   several identities together exhaust `S`, and each is still recorded up to at
   least `G_min`.
3. A writer that reserves the full `B` at admission (`S ≥ concurrency × B`)
   removes even the cross-identity interaction of point 2.

**Unforeseen exhaustion.** Exhaustion the accounting did not foresee goes through
W8: restore to the committed boundary and truncate, or salvage. Examples are
another process filling the volume, and I/O errors.

### 9.8 Configuration bounds

A writer MUST reject the following at configuration load, not at first use:

- a `frame_pt_max` outside `[4 096, 1 048 576]`;
- a budget below `MIN_OBJECT_LEN` or above `MAX_OBJECT_LEN`;
- an aggregate cap `S` below `2 × G_min`;
- a per-identity cap `P` below `G_min` or above `S / 2`.

Note: the Gateway defaults are `frame_pt_max = 16 384` and a 4 GiB budget
(`max_object_bytes`).

---

## 10. Reader

### 10.1 Inputs

- **The object bytes.**
- **A keyring** of customer private keys, each indexed by the `kid` the reader
  computes from the key's public half (Section 4.2).
  - Note: WebCrypto does not expose the public half of a non-extractable PKCS#8
    key. A browser reader imports the key once as extractable, exports it as JWK
    to read `x` and `y`, and builds `CANONICAL_SPKI` from them. It then re-imports
    the key as non-extractable for use, and discards the extractable handle.
- **Optionally, the Control Plane record** for the recording, and its source
  (Section 13.3). The record is the REST `RecordingResource`. Readers use these
  fields:

  | Field | Meaning | Use |
  |---|---|---|
  | `id` | Recording identifier | Compared with the payload's `sessionlayer.recording_id` (step 6) |
  | `status` | `recording` \| `finalized` \| `truncated` \| `failed` | Step 6 |
  | `sizeBytes` | `byte_len` from `FinalizeRecording` | Step 0 |
  | `contentDigest` | `"sha256:" + 64 hex`, from `FinalizeRecording` | Step 0. If it is missing or empty, the outcome is `NO_ANCHOR`. |
  | `hashChainHead` | `"sha256:" + 64 hex` | Step 6, when present |
  | `kid` | 64 lowercase hex, the key the Control Plane returned at `BeginRecording` (4.4) | Step 6, when present |
  | `containerFormat` | `slrec2` for this container | Step 0, when present |
  | `objectVersionId` | The object-store version identifier | Fetch rule below |

  `status` and `containerFormat` are enums in the OpenAPI contract
  (`RecordingStatus`, `RecordingContainerFormat`). `contentDigest` is absent
  while a recording is open, and for a failed capture that left no object.

- **Fetch rule.** A reader that fetches the object from the store itself, and
  holds a record with a non-empty `objectVersionId`, MUST request that exact
  version.

### 10.2 Outcomes

A reader produces two independent verdicts.

**Structure** is exactly one of:

| Structure | Meaning |
|---|---|
| `COMPLETE` | A valid FINAL frame with status COMPLETE; every structure check of 10.3 passed. |
| `TRUNCATED` | A valid FINAL frame with status TRUNCATED; every structure check passed. The writer declared that capture stopped early. |
| `INCOMPLETE` | The object ends without a FINAL frame. The reason is `missing_final` (the end falls on a frame boundary) or `partial_frame` (it falls inside a frame). Every complete frame decrypted under the object's *own* header. That proves nothing about who wrote the object, unless the object is also authenticated. |
| `INVALID(code)` | A structure check failed. `code` comes from Section 11. |

**Authenticity** is exactly one of:

| Authenticity | Meaning |
|---|---|
| `ANCHORED` | A Control Plane record was supplied, and the object matches its `sizeBytes` and `contentDigest`. Where the record and the trailer or payload can both be compared, they also agree (10.3 step 6). |
| `UNANCHORED` | No record was supplied. |
| `NO_ANCHOR` | A record was supplied, but it has no `contentDigest`. Examples: a recording that was never finalized, or `failed` with empty values. |
| `MISMATCH(field)` | A record was supplied and disagrees on `container_format`, `byte_len`, `content_digest`, `status`, `hash_chain_head`, `kid` or `recording_id`. |

An object is **authenticated** if and only if it is `ANCHORED`. `UNANCHORED` and
`NO_ANCHOR` mean **not authenticated**: the object may be genuine, or it may be a
forgery by any holder of the public key (Section 15). `MISMATCH` is an
authenticity failure.

A reader MUST report both verdicts, and whether the object is authenticated. When
an object fails several checks, the structure verdict is the first failure in the
order of Section 10.3. That makes the outcome deterministic, which the shared test
vectors (Section 16) rely on.

### 10.3 Reader algorithm

The order of the checks is normative.

```
read(object, keyring, record = none):

  # 0. Anchor (anchor profile; independent of structure; over the exact bytes held)
  if record is none:                                   auth = UNANCHORED
  elif record.contentDigest is missing or empty:       auth = NO_ANCHOR
  elif record.containerFormat present and != "slrec2": auth = MISMATCH(container_format)
  elif |object| != record.sizeBytes:                   auth = MISMATCH(byte_len)
  elif "sha256:"||hex(SHA-256(object)) != record.contentDigest:
                                                       auth = MISMATCH(content_digest)
  else:                                                auth = ANCHORED

  # 1. Size and magic
  if |object| > MAX_OBJECT_LEN:                        return INVALID(limit_exceeded), auth
  if |object| < 6 or object[0..6) != "SLREC2":         return INVALID(unsupported_format), auth

  # 2. Common header
  if |object| < 8:                                     return INVALID(malformed_header), auth
  if object[6] != 0x01:                                return INVALID(unsupported_alg), auth
  if object[7] != 0x00:                                return INVALID(unsupported_flags), auth
  if |object| < 161:                                   return INVALID(malformed_header), auth
  F = u32(object[8..12));  if F < 4096 or F > 2^20:    return INVALID(malformed_header), auth
  kid = object[12..44)

  # 3. Key block
  if u16(object[44..46)) != 65 or u16(object[111..113)) != 48:
                                                       return INVALID(malformed_header), auth
  enc = object[46..111)
  if enc[0] != 0x04 or X(enc) >= p or Y(enc) >= p or enc is not a valid P-256 point:
                                                       return INVALID(malformed_header), auth

  # 4. Key selection and open
  skR = keyring[kid];  if absent:                      return INVALID(unknown_key), auth
  info = "SessionLayer/recording/SLREC2" || SHA-256(object[0..113))
  data_key = OpenBase(enc, skR, info, "", object[113..161))
  if the open failed:                                  return INVALID(header_auth_failed), auth

  # 5. Frames
  pos = 161;  i = 0;  P = ""
  loop:
    if pos == |object|:                                return INCOMPLETE(missing_final, P), auth
    if |object| - pos < 5:                             return INCOMPLETE(partial_frame, P), auth
    t = object[pos];  L = u32(object[pos+1 .. pos+5))
    if   t == 0x00: if L < 17 or L > F + 16:           return INVALID(malformed_frame, i), auth
    elif t == 0x01: if L != 65:                        return INVALID(malformed_frame, i), auth
    else:                                              return INVALID(malformed_frame, i), auth
    if t == 0x00 and i + 1 > ceil((|P| + L - 16) / 4096) + 65536:      # frame-count bound (7.2)
                                                       return INVALID(malformed_frame, i), auth
    if |object| - pos - 5 < L:                         return INCOMPLETE(partial_frame, P), auth
    pt = AES-256-GCM-Decrypt(data_key, nonce(i, t), object[pos+5 .. pos+5+L), aad(i, t))
    if decryption failed:                              return INVALID(frame_auth_failed, i), auth
    pos = pos + 5 + L
    if t == 0x00:  P = P || pt;  i = i + 1;  continue

    # FINAL frame at index i
    if pos != |object|:                                return INVALID(trailing_data, i), auth
    status = pt[0];  pt_len = u64(pt[1..9));  count = u64(pt[9..17));  head = pt[17..49)
    if status not in {0x00, 0x01}:                     return INVALID(malformed_trailer), auth
    if pt_len != |P|:                                  return INVALID(trailer_mismatch), auth
    if status == 0x00 and |P| > 0 and last byte of P != 0x0A:
                                                       return INVALID(trailer_mismatch), auth
    (m, H) = chain(P)                                  # Section 8
    if m != count or H != head:                        return INVALID(chain_mismatch), auth

    # 6. Record consistency (anchor profile; only when the digest matched)
    if auth == ANCHORED:
      if record.status not in {"finalized", "truncated", "failed"}
         or (record.status == "finalized" and status != 0x00)
         or (record.status == "truncated" and status != 0x01):   auth = MISMATCH(status)
      elif record.hashChainHead non-empty and != "sha256:"||hex(H): auth = MISMATCH(hash_chain_head)
      elif record.kid non-empty and != hex(kid):                    auth = MISMATCH(kid)
      elif the first record of P is complete, and it has a duplicate member name (R3),
           or its sessionlayer.recording_id is missing or != record.id:
                                                                    auth = MISMATCH(recording_id)
    return (COMPLETE if status == 0x00 else TRUNCATED, P), auth
```

Notes on the algorithm:

- **Bounds before reading.** `ct_len` is checked against its type's bounds before
  the reader compares it with the bytes remaining.
  - A huge `ct_len` is therefore `malformed_frame`, never INCOMPLETE.
  - A reader never allocates more than `frame_pt_max + 16` bytes for one frame.
- **Status `failed`.** A `failed` record whose digest still matches means the
  writer could not confirm its upload, but the object that landed is the one it
  reported (Section 9.6). The anchor holds.
  - The Control Plane does not issue replay URLs for `failed` recordings, so this
    case arises only for a reader that obtained the object some other way.
  - Such a reader SHOULD say that the Control Plane recorded the upload as
    failed.
- **Releasing plaintext.**
  - A reader MUST NOT release the plaintext of a frame that failed authentication.
  - It MUST NOT treat a frame as final unless its type byte is `0x01` and it
    authenticated as such.
- **Digest first.** A reader that holds the whole object and a record with a
  `contentDigest` MUST compute step 0 before it decrypts anything. A forged or
  corrupted object then costs a hash and not a decryption.
- **The header record in step 6.** It is the bytes of `P` before the first LF. It
  carries a recording ID only if it is one JSON text [RFC8259] in UTF-8 whose
  top-level object has an object member `sessionlayer` with a string member
  `recording_id`. Otherwise the recording ID is missing, and the verdict is
  `MISMATCH(recording_id)`. In particular:
  - a byte-order mark, bytes that are not UTF-8, or another encoding such as
    UTF-16 (R1; [RFC8259] Section 8.1). A reader MUST NOT use the latitude of
    [RFC8259] to ignore a byte-order mark;
  - anything outside the [RFC8259] grammar, including `NaN`, `Infinity` and
    `-Infinity`. A reader MUST NOT accept the extensions [RFC8259] Section 9 permits;
  - a member name repeated in any object of the record (R3).

  Numbers are checked against the grammar only. A value beyond a double's range,
  such as `1e400`, is valid JSON, and "A JSON parser MUST accept all texts that
  conform to the JSON grammar" ([RFC8259] Section 9). Member names and the recording
  ID are compared after unescaping, code unit by code unit, so `\u` escapes and an
  escaped unpaired surrogate are ordinary text. The check is skipped only when the
  first record is incomplete; no value of `recording_id`, such as `"<n/a>"`, means
  "not applicable". The `record-header-*` vectors pin each case.

### 10.4 Key selection

- **Select by `kid`.** A reader MUST select the private key whose `kid` equals
  the header `kid`.
- **No matching key.** If it holds no such key, it MUST report `unknown_key`
  without performing an ECDH, HPKE or AEAD operation with any key it holds.
- **No trial decryption.** A reader MUST NOT try several keys against one object,
  or fall back to other keys after a failure.
  - AES-GCM is not key-committing (Section 15.3).
  - Anyone holding two customer public keys can build an object whose data key
    opens under both. Such an object is harmless only if no reader tries more
    than one key.
  - The vector `kid-dual-wrap` fails a reader that does.

A reader SHOULD display the `kid` in lowercase hex in an `unknown_key` error, so an
operator can match it against the Control Plane's `fingerprintSha256`.

### 10.5 Presentation

Wherever a reader shows content or a result, it MUST say whether the object is
**authenticated** (10.2).

| Structure | Authenticity | A reader... |
|---|---|---|
| COMPLETE | ANCHORED | MAY present the payload as the authenticated recording. |
| TRUNCATED | ANCHORED | MAY present the payload as the authenticated recording, and MUST show that capture stopped before the session ended. |
| COMPLETE or TRUNCATED | UNANCHORED or NO_ANCHOR | MAY present the payload, labelled **structurally valid, not authenticated**. It MUST NOT call the content verified, authenticated or authentic. |
| INCOMPLETE | any | MUST NOT present it as a complete recording. MAY present the decrypted prefix, labelled INCOMPLETE. Unless the object is ANCHORED, it MUST also label the prefix **not authenticated**: anyone holding the public key can produce an INCOMPLETE object. A trailing partial record is ignored. |
| any | MISMATCH | MUST NOT present the payload as the recording. MAY expose the decrypted content in a separate forensic view, labelled as not matching the Control Plane record. |
| INVALID | any | MUST NOT present the payload as the recording. MAY expose the plaintext of the frames that decrypted before the failure, in a forensic view labelled with the error code and **not authenticated**. |

Each label MUST name the record source it relied on (Section 13.3), for example
"authenticated against the Control Plane record".

### 10.6 Command-line readers

- **Exit status 0** is used only for COMPLETE with ANCHORED.
- **Downgrade flag.** A command-line reader MAY offer an explicit flag, for
  example `--allow-unanchored`. With it, COMPLETE with UNANCHORED or NO_ANCHOR
  also exits 0.
  - The flag MUST NOT change the outcome of any other combination.
  - When the flag changes an exit status, the tool MUST print
    `COMPLETE, NOT AUTHENTICATED` and the reason to standard error.
- **Forensic flag.** A command-line reader MAY offer an explicit flag, for
  example `--forensic`, that writes the verified prefix of an INCOMPLETE
  object, as 10.5 allows: the plaintext of the frames that authenticated, in
  order, up to the last complete record, labelled INCOMPLETE and, unless the
  object is ANCHORED, **not authenticated**. When it writes that prefix, it
  exits 9, never 0.
  - The flag MUST NOT change the outcome of any other combination.
- **Output.** A command-line reader MUST always print both verdicts. It SHOULD
  accept the Control Plane record as an argument (a file or individual values),
  and MUST say where the record came from.

It is RECOMMENDED that command-line readers use these exit statuses, the first
matching row winning:

| Exit status | Outcome |
|---:|---|
| 5 | MISMATCH (any structure) |
| 6 | `unsupported_*` |
| 7 | `unknown_key` |
| 1 | any other INVALID |
| 9 | INCOMPLETE, and the forensic flag wrote its verified prefix |
| 4 | INCOMPLETE |
| 8 | TRUNCATED, not authenticated |
| 3 | TRUNCATED and ANCHORED |
| 2 | COMPLETE, not authenticated, without the downgrade flag |
| 0 | COMPLETE and ANCHORED, or COMPLETE and not authenticated with the downgrade flag |

### 10.7 Streaming readers

This section covers a reader that decrypts frame by frame without holding the
whole object, for example to play a long recording in bounded memory. Such a
reader:

- MUST count the bytes it consumes. It MUST stop with `limit_exceeded` once the
  count exceeds `MAX_OBJECT_LEN`, and with `MISMATCH(byte_len)` once it exceeds a
  supplied record's `sizeBytes`;
- MAY release each DATA frame's plaintext once that frame authenticates. It MUST
  label released content **unverified** until it has processed the FINAL frame
  and compared the digest over the complete byte stream;
- MUST NOT report COMPLETE, TRUNCATED or ANCHORED before that point;
- if the stream ends without a FINAL frame, MUST then report INCOMPLETE;
- if the digest check fails at the end, MUST then report MISMATCH, even though it
  has already shown content.

### 10.8 Resource limits

A reader MAY impose local limits below the format limits, for example on object
size, record length, or nesting depth when parsing markers (Section 12.3).

- Exceeding a local limit MUST be reported as `limit_exceeded`, never as a format
  or integrity error.
- Conformance runs (Section 16) disable local limits.

---

## 11. Error taxonomy

The codes are stable identifiers. Implementations MAY localise their messages, but
MUST expose the code to tests and logs.

### 11.1 Structure codes (container profile)

| Code | Class | Raised when | Usually means |
|---|---|---|---|
| `unsupported_format` | unsupported | The object is shorter than 6 bytes, or its magic is not `"SLREC2"` | A pre-1.0 `SLREC1` object (the reader SHOULD name it), a future format, or not a recording |
| `unsupported_alg` | unsupported | `alg != 0x01` | A newer format revision; the reader needs an upgrade |
| `unsupported_flags` | unsupported | `flags != 0x00` | A newer format revision; the reader needs an upgrade |
| `malformed_header` | malformed | Header shorter than 161 bytes; `frame_pt_max` out of range; `enc_len != 65`; `enc` not `0x04`-prefixed, a coordinate not below `p`, or not a valid point; `wrap_len != 48` | Corruption or a broken writer |
| `unknown_key` | key | No held key has the object's `kid` | The reader lacks the right customer key, for example after a rotation |
| `header_auth_failed` | integrity | The HPKE open fails | A header byte, `enc` or `wrapped_key` was altered |
| `malformed_frame` | malformed | Unknown `type`; `ct_len` outside its type's bounds; an empty DATA frame; a DATA frame beyond the frame-count bound (7.2) | Corruption, tampering or a broken writer |
| `frame_auth_failed` | integrity | A frame fails AEAD decryption. The index is reported. | Tampering, reordering, splicing, a skipped index, or corruption |
| `trailing_data` | malformed | Bytes after the FINAL frame | An appended frame, a second FINAL frame, or concatenated objects |
| `malformed_trailer` | malformed | The trailer `status` is not 0 or 1 | A broken writer, or a forgery by a key holder |
| `trailer_mismatch` | integrity | `pt_len != \|P\|`; or COMPLETE with `P` not ending in LF | A broken writer, or a forgery by a key holder |
| `chain_mismatch` | integrity | The recomputed `chain_count` or `chain_head` differs from the trailer | A broken writer, or a forgery by a key holder |
| `limit_exceeded` | limit | The object exceeds `MAX_OBJECT_LEN` or a local reader limit | Not a format error |

Structure verdicts that are not errors: `INCOMPLETE(missing_final)` and
`INCOMPLETE(partial_frame)`.

The `unsupported` class never by itself implies tampering. A reader MUST NOT
describe an `unsupported_*` object as tampered or corrupt.

### 11.2 Authenticity verdicts (anchor profile)

- `ANCHORED` is the only authenticated verdict.
- `UNANCHORED` and `NO_ANCHOR` mean not authenticated.
- `MISMATCH(field)` is an authenticity failure. This revision defines the fields
  `container_format`, `byte_len`, `content_digest`, `status`,
  `hash_chain_head`, `kid` and `recording_id`.

Later revisions of the anchor profile may add verdicts and `MISMATCH` fields
(Section 14.3).

---

## 12. Payload: the asciicast v2 profile

The payload `P` is an asciicast v2 recording [ASCIICAST2], restricted by the rules
below.

- Section 12.1 and the member and type definitions in 12.2 and 12.3 are
  normative.
- Section 12.4, how the Gateway maps SSH channel activity to events, is
  informative.

The payload evolves additively, independently of the container. New event codes,
marker types and members may be added without a new magic, and readers MUST
ignore what they do not recognise, as the rules below say.

### 12.1 Records

- **R1.** `P` is UTF-8 [RFC3629] with no byte-order mark. It is a sequence of
  records. Each record is one JSON text [RFC8259] followed by exactly one LF
  (`0x0A`).
- **R2.** A record MUST NOT contain LF anywhere except as its terminator. JSON
  strings escape LF, so this forbids only insignificant whitespace containing LF.
  A writer MUST serialise each record on a single line.
- **R3.** The first record is the **header**, a JSON object with these members:
  - `"version"`: integer, MUST be 2;
  - `"width"`, `"height"`: integers ≥ 1, the terminal columns and rows at the
    start;
  - `"timestamp"`: integer, Unix time in seconds at which capture began;
  - `"sessionlayer"`: an object with:
    - `"recording_id"`: string, the recording identifier returned by
      `BeginRecording`, verbatim. REQUIRED.
    - `"session_id"`: string, the session identifier. REQUIRED.
    - Readers MUST ignore other members of this object.

  **No duplicate member names.** No object in the header record may contain two
  members with the same name, in the sense of [RFC7493] Section 2.3: "Objects in
  I-JSON messages MUST NOT have members with duplicate names".
  - A writer MUST NOT emit one.
  - A reader MUST detect one and reject it: as `MISMATCH(recording_id)` in 10.3
    step 6, and as a non-conforming payload under R8.
  - The reason: [RFC8259] Section 4 warns that for an object with duplicate names
    "the behavior of software that receives such an object is unpredictable".
    Common parsers disagree. Some take the last member, some the first, and some
    fail. Without this rule, two readers would give different verdicts for the
    same anchored object.
  - Note: `JSON.parse` in JavaScript and Python's `json.loads` keep the last
    member silently. A reader built on them needs a parser that reports
    duplicates, for example Python's `object_pairs_hook`.

  The recording identifier sits in the payload rather than the header. That way
  it is encrypted, covered by the hash chain, and free to change format without
  touching the container. Readers check it against the Control Plane record
  (10.3 step 6), which catches a genuine object filed under the wrong
  recording.

  Other header members MAY be present. Readers MUST ignore unknown members, and
  MUST NOT depend on member order.
- **R4.** Every later record is an **event**, a JSON array of exactly three
  elements `[time, code, data]`:
  - `time` is a JSON number ≥ 0: the seconds elapsed since capture began. It MUST
    NOT decrease from one event to the next. Integer, fraction and exponent forms
    are all valid JSON numbers, and readers MUST accept each.
  - `code` is a JSON string.
  - `data` is a JSON string whose meaning depends on `code` (12.2).
- **R5.** A COMPLETE payload contains at least the header record. A TRUNCATED or
  INCOMPLETE payload may be empty, and may end in a partial record that readers
  MUST ignore (Section 8).
- **R6.** Writers MUST escape what [RFC8259] requires: quotation mark, reverse
  solidus and U+0000 to U+001F. They MAY leave other code points unescaped.
  Readers MUST accept any valid JSON string.

  Note: [ASCIICAST2] asks for "any non-printable Unicode codepoints encoded as
  \uXXXX". This profile requires only JSON validity.
- **R7.** A reader MUST ignore an event whose `code` it does not recognise. This
  matches [ASCIICAST2]: "A tool which interprets the event stream ... should ignore
  (or pass through) event codes it doesn't understand".
- **R8.** R1 to R6 bind writers. A reader that interprets the payload (a player)
  may find a record that is not valid UTF-8 JSON, or that lacks the shape R3 or R4
  requires.
  - It MUST NOT treat that payload as conforming.
  - It SHOULD show where the bad record is, and go on with the next record.
  - The container verdicts of Section 10 do not change. A malformed payload says
    nothing about whether the bytes are authenticated.

### 12.2 Event codes

| `code` | `data` | Meaning |
|---|---|---|
| `"o"` | string | Output: bytes the target node sent on a terminal channel, as text. |
| `"i"` | string | Input: bytes the client sent on a terminal channel, as text. The exec command line also appears as an `"i"` event (12.4). |
| `"r"` | string `"<cols>x<rows>"` | Resize. `cols` and `rows` are decimal integers with no sign and no leading zeros. |
| `"m"` | string holding a JSON object | Marker: a structured audit fact (12.3). |

### 12.3 Marker objects

The `data` of an `"m"` event is a string whose content is a JSON text of an object
with a string member `"type"`. Generic asciicast players show it as a marker label.
Readers that understand markers parse it. They MUST ignore unknown `type` values and
unknown members, and MUST accept values outside the vocabularies listed below.

**`"file-transfer"`.** One SFTP or SCP file operation. This is metadata only; file
content is never put into a marker.

| Member | JSON type | Values |
|---|---|---|
| `type` | string | `"file-transfer"` |
| `operation` | string | SFTP: `open`, `opendir`, `read`, `write`, `remove`, `mkdir`, `rmdir`, `setstat`, `rename`, `audit_incomplete`. SCP: `put`, `get`. |
| `path` | string | The path as the client sent it. For `rename`, `"<old> -> <new>"`. Empty for `audit_incomplete`. |
| `direction` | string | `"upload"` (client to node), `"download"` (node to client), or `""` for metadata operations |
| `size` | integer ≥ 0 | Bytes transferred. 0 for metadata operations. |
| `sha256` | string | `"sha256:"` + 64 lowercase hex digits over the transferred bytes; `"order-uncertain"`; or `""` |

The `sha256` member takes one of three forms:

- `"sha256:" + hex` is the digest over the transferred bytes. For a metadata
  operation it is the digest of the empty string.
- `"order-uncertain"` means the transfer was not observed as one ascending,
  contiguous run of offsets, so a streaming digest would not equal the file's
  digest.
- `""` appears only with `audit_incomplete`.

**`"port_forward.opened"` and `"x11_forward.opened"`.** A forwarded channel opened.

| Member | JSON type | Values |
|---|---|---|
| `type` | string | `"port_forward.opened"` or `"x11_forward.opened"` |
| `direction` | string | `"local"`, `"remote"`, `"x11"` |
| `capability` | string | `"port_forward_local"`, `"port_forward_remote"`, `"x11"` |
| `target` | string | A display string naming the forwarded endpoint (12.4) |

**`"port_forward.closed"` and `"x11_forward.closed"`.** The same members, with
`type` ending in `.closed`, plus:

| Member | JSON type | Values |
|---|---|---|
| `bytes_in` | integer ≥ 0 | Bytes forwarded from client to node |
| `bytes_out` | integer ≥ 0 | Bytes forwarded from node to client |
| `duration_secs` | number ≥ 0 | Seconds the channel was open |

Forwarded bytes themselves are never recorded.

### 12.4 How the Gateway produces events (informative)

- **One stream per SSH connection.** All channels of the connection write into one
  payload. Events from concurrent channels interleave in time order. They carry no
  channel identifier.
- **Header.**
  - It is written when the first channel opens.
  - `width` and `height` come from that channel's pty request. They are 80 and 24
    when the first channel is not a terminal or requested no size, and when no
    channel ever opened; the header is then written at finalization.
  - `timestamp` and the zero point of `time` are both taken when capture starts,
    just after `BeginRecording`.
- **Shell, exec and non-SFTP subsystems** are terminal channels:
  - Data from the node becomes `"o"`. Extended data (stderr) is merged into the
    same output stream.
  - Data from the client becomes `"i"`.
  - For an exec channel, the command line is recorded as one `"i"` event when the
    channel opens.
  - Window-change requests become `"r"`. A later channel's initial pty size is not
    recorded.
- **Text decoding.** Channel bytes are decoded as UTF-8 incrementally.
  - A sequence split across reads is carried over to the next read.
  - Invalid sequences become U+FFFD. An incomplete sequence left at channel close
    is flushed lossily.
  - Recorded text is therefore not byte-exact for binary output.
- **SFTP subsystem channels** produce no `"o"` or `"i"` events. The SFTP stream is
  decoded, and each operation becomes a `file-transfer` marker.
  - A read or write is reported once, when its handle closes, with the cumulative
    size and digest.
  - A stream the decoder cannot follow produces one `audit_incomplete` marker.
- **SCP over exec** is recorded twice, on purpose. It appears as a terminal channel
  (the command, plus the SCP protocol stream rendered as text, file bytes included)
  and as `file-transfer` markers (`put`/`get`). The command string therefore cannot
  suppress content capture.
- **Port forwarding and X11** channels produce only `opened` and `closed` markers.
  `target` has control characters removed and is at most 256 characters:
  - local forward: `"host:port"`;
  - remote forward: `"addr:port (from oaddr:oport)"`;
  - X11: `"x11 (from addr:port)"`.
- **Sensitive content.** `"i"` events contain every keystroke, including
  passwords typed at prompts that do not echo. The payload is as sensitive as the
  session.

The same file-transfer and tunnel facts also reach the Control Plane as metadata,
through `FinalizeRecordingRequest.sftp_audit` and `tunnel_audit`. The markers are
the copy that the hash chain and the customer-key encryption cover.

---

## 13. Integration with the Control Plane

### 13.1 What the Control Plane records

At `FinalizeRecording`, the Control Plane stores the following write-once on the
recording's metadata row:

- `status`;
- `hash_chain_head`;
- `content_digest`;
- `byte_len`;
- `object_version_id`.

It also writes them into the `recording.finalize` audit event. At `BeginRecording`
it records the `kid` of the key it returned (4.4). These values are the anchor of
Section 10.

### 13.2 What readers get

A 1.0 Control Plane MUST serve every field of the 10.1 table in
`RecordingResource`, as the OpenAPI contract (`info.version` 1.0.0) defines it:

- `containerFormat` is `slrec2` for every recording written in this container.
- The existing `format` value (`asciicast-v2`) keeps naming the payload
  (Section 12), not the container.
- `containerFormat` and `kid` are fixed when the recording begins, and the
  finalize values when it is finalized. All of them are write-once.

A Control Plane that does not serve them leaves every Dashboard read short of
`ANCHORED`. The digest is also in the `content_digest` detail of the
`recording.finalize` audit event, which `audit:read` can see.

The Control Plane does not issue replay or export URLs for recordings whose status
is `recording` or `failed`.

### 13.3 Record sources and exports

`ANCHORED` is only as strong as the source of the record. A reader MUST report which
source it used:

| Source | Strength |
|---|---|
| `control-plane` | Fetched from the Control Plane API over its authenticated channel. This is the full anchor. |
| `audit-event` | Taken from a `recording.finalize` audit event the reader fetched from the Control Plane, or verified against the audit hash chain. |
| `operator-supplied` | Values or a file the operator handed to the tool. The anchor is exactly as strong as the operator's trust in where they got them. |

A reader MUST NOT pick up a record file it found next to the object and use it as an
anchor unless the operator named that file. A forger who can deliver the object can
deliver a matching record file too.

**Exports.** A tool that exports a recording for offline review MUST deliver the
Control Plane record alongside the object, as a JSON file named
`<object name>.record.json`:

```json
{
  "schema": "sessionlayer.recording.record/v1",
  "id": "<recording id>",
  "status": "finalized | truncated | failed",
  "sizeBytes": 0,
  "contentDigest": "sha256:<64 hex>",
  "hashChainHead": "sha256:<64 hex>",
  "kid": "<64 hex>",
  "containerFormat": "slrec2",
  "objectVersionId": "<version id or empty>",
  "fetchedFrom": "<Control Plane base URL>",
  "fetchedAt": "<RFC 3339 timestamp>",
  "finalizeAuditEvent": { "...": "the recording.finalize audit event, with seq, prevHash and recordHash when the exporter may see them" }
}
```

An offline reader uses such a file as `operator-supplied` when the operator names
it, and as `audit-event` when it has verified `finalizeAuditEvent` against an audit
chain head obtained from the Control Plane.

---

## 14. Versioning and compatibility

### 14.1 General

- **No negotiation.** SLREC2 is a stored format, not a runtime protocol. Writers
  and readers never negotiate; a reader dispatches on the magic. The `major.minor`
  N-1 window of `VERSIONING.md` does not apply.
- **SLREC1 is unsupported.** `SLREC1` is the pre-1.0 format, and no installation
  holds SLREC1 objects that need to be read.
  - A 1.0 reader MUST reject SLREC1 as `unsupported_format`, and SHOULD say that it
    is the pre-1.0 format.
  - A 1.0 writer MUST NOT write it.
- **Reader retention.** Recordings outlive releases.
  - A reader release, whether the Dashboard or the export decryptor, MUST keep
    reading SLREC2, in every `alg` and `flags` combination it ever supported, for
    as long as any SLREC2 object can still be within retention.
  - Dropping support is a breaking change to every archive.

### 14.2 The container profile (frozen)

Once a released Gateway writes SLREC2, nothing in the container profile may change
for objects with magic `"SLREC2"`, `alg = 0x01` and `flags = 0x00`. The container
profile is:

- Sections 3 to 8;
- the structure checks of Section 10 (10.3 steps 1 to 5, and 10.4);
- the structure verdicts of 10.2;
- the structure codes of Section 11.1.

A change of that kind takes a new magic (`"SLREC3"`, and so on). A magic is never
reused with a different meaning.

A revision of this document may assign a new `alg` value, with its own key block
after offset 44, or a `flags` bit.

- Readers that predate the revision reject such objects as `unsupported_alg` or
  `unsupported_flags`, which is the intended failure.
- The common header (offsets 0 to 43) never changes, so those readers can still
  report the `kid` and the upgrade they need.
- Before any Gateway writes a new codepoint, the readers that must open those
  objects need to support it.

### 14.3 The anchor profile (additive)

The anchor profile is `slrec2-anchor/1`. It covers how a reader decides
authenticity and presents it:

- 10.1;
- the authenticity verdicts of 10.2;
- 10.3 steps 0 and 6;
- 10.5 to 10.8;
- Section 11.2;
- Section 13.

A revision of this document may extend the anchor profile without a new magic,
under these rules:

- **It may add authenticity verdicts** for objects that the current profile
  reports as `UNANCHORED`, `NO_ANCHOR` or `INCOMPLETE`.
  - For example, `PREFIX_ANCHORED`, based on a digest of the header that the
    Control Plane records before any data flows. That would tie an INCOMPLETE
    prefix to the genuine writer.
- **It may add record fields, record sources and `MISMATCH` conditions.**
- **It MUST NOT weaken a verdict.**
  - An object that a reader of an earlier revision reports as `MISMATCH` or
    `INVALID` MUST NOT become `ANCHORED`.
  - An existing verdict MUST NOT change its meaning.
- **Readers report their revision.** A reader SHOULD report the anchor-profile
  revision it implements.

### 14.4 Payload evolution

The payload changes additively under the rules of Section 12 (R3, R7, 12.3),
without a container change. A payload change that existing readers would
misinterpret, rather than ignore, needs a new payload `version` and, with it, a new
magic.

---

## 15. Security considerations

### 15.1 Adversaries

- **Storage or transport adversary.** It can read, delete, truncate, reorder or
  rewrite object bytes at rest or in transit. WORM storage limits this, but it
  cannot rule out a new object version or a misconfigured bucket.
- **Public-key holder.** It knows every customer public key, which are not secret.
  It chooses its own ephemeral keys, and it can deliver objects and record files
  to readers.
- **Malicious writer.** A compromised Gateway already sees the plaintext of the
  sessions it brokers. It can be stopped only from making readers disagree about
  what it wrote.
- **Recorded user.** An authenticated SSH user can drive the writer's resource
  paths, for example by producing enough output to fill the spool.
- **Customer-key holder.** It can open everything sealed to its key and can
  re-encrypt anything. It is trusted for confidentiality, not for authenticity.
- **Control Plane compromise, or a holder of `recording:key-manage`.** It holds
  the anchors, or can change the customer key. It does not hold the private key.

### 15.2 Threat table

| Threat | Adversary | Mechanism | Reader outcome | Residual risk |
|---|---|---|---|---|
| **Tail truncation** at a frame boundary | storage | Only a holder of the data key (the writer, or the customer-key holder) can produce a FINAL frame, and it must be last | `INCOMPLETE(missing_final)`; with a record, `MISMATCH(byte_len)` | Without a record, nothing proves who wrote the prefix (next row) |
| **Truncation inside a frame** | storage | The partial frame cannot authenticate | `INCOMPLETE(partial_frame)`; with a record, `MISMATCH` | As above |
| **Forged INCOMPLETE object** presented as a damaged genuine recording | public-key holder | None in the format: a forger seals its own content and cuts the object | `INCOMPLETE` with `UNANCHORED`, labelled **not authenticated** (10.5) | Offline holders without a record cannot tell it from a genuine object cut in storage. A future `PREFIX_ANCHORED` (14.3) would close this. |
| **Writer-side truncation** (budget, spool, capture or sink failure) | operational, or recorded user | Authenticated `status = TRUNCATED` covering every committed frame; flush before stopping (9.3); the record says `truncated` | `TRUNCATED`, `ANCHORED` | Activity after the stop is not recorded. That is visible, not silent. |
| **Spool exhaustion** to destroy, truncate or block other users' recordings | recorded user | Per-identity cap `P ≤ S / 2`; aggregate cap; guaranteed share and FINAL reservation at admission; capacity granted before sealing; restore or salvage on error (9.7, W8, W10) | The user's own sessions: `TRUNCATED`, and ended. Other identities: unaffected by one identity. New sessions of other identities: admitted. | Several identities acting together can exhaust `S`. Each affected session is still recorded up to `G_min` and never lost. |
| **Reordering, duplication, deletion or skipped index** of frames | storage | `index` is in the nonce and the AAD (7.3) | `frame_auth_failed` at the first displaced frame | None |
| **Splicing** frames from another object | storage | Each object has its own data key | `frame_auth_failed` | None |
| **Forging or stripping the final flag** | storage | `type` is in the nonce and the AAD; lengths are bounded per type | `frame_auth_failed` or `malformed_frame`; `trailing_data` after a FINAL frame | None |
| **Header tampering or downgrade**: flags, `frame_pt_max`, `kid`, `enc` | storage | The HPKE `info` commits to `header[0..113)`; `kem_context` binds `enc` and `pkR` | `header_auth_failed`. Unknown `alg` or non-zero `flags` are rejected earlier as `unsupported_*`. | None |
| **Point-encoding tricks**: hybrid prefix, negated `enc`, a coordinate ≥ `p` | public-key holder | Explicit prefix and range checks (5.2); `enc` bytes in `kem_context` and `info` | `malformed_header`, or `header_auth_failed` for a negated point | None |
| **Forgery with the public key**: a well-formed object that decrypts cleanly | public-key holder | None in the format; HPKE base mode has no sender authentication. The anchor is the Control Plane's write-once, audit-chained `contentDigest`. | With a record: `MISMATCH(content_digest)` or `MISMATCH(byte_len)`. Without one: structurally valid, `UNANCHORED`, labelled not authenticated. | Offline holders without a trustworthy record cannot tell a forgery from a genuine object (13.3) |
| **Substitution, replay or misfiling** of another genuine recording | storage, or writer bug | The digest is per recording; the payload carries the recording ID (R3); duplicate member names are rejected | `MISMATCH(content_digest)` or `MISMATCH(recording_id)` | None with a record |
| **Key mix-up**: wrong customer key, rotation | operational | `kid` selects the key before any cryptography; `info` commits to `kid` | `unknown_key`. An edited `kid` gives `header_auth_failed`. | None |
| **Multi-key object**: one object that opens under two customer keys | public-key holder, or malicious writer | Exactly one key per object, selected by `kid`; no trial decryption (10.4); vector `kid-dual-wrap` | One deterministic result per conforming reader | See 15.3 |
| **Key redirection**: future recordings sealed to a key the attacker holds | Control Plane compromise, or a `recording:key-manage` holder | The key change is audited with its fingerprint, and rotation requires the current fingerprint; the Control Plane records `kid` per recording | Readers of affected recordings get `unknown_key`, and the record's `kid` shows the foreign key | Detection only, after the fact: operators MUST alert on customer-key changes (15.8) |
| **Nonce reuse** | writer bug, RNG failure | Nonce from `(index, type)`, each sealed once (W4); data key from the hedge (6.2); one HPKE message per context | n/a (writer property); bound in 7.7 | A CSPRNG that is predictable *and* a `hedge_secret` that is known (15.4) |
| **Invalid-curve input** against the reader's private key | public-key holder | Partial public-key validation of `enc` (5.2, [RFC9180] Section 7.1.4); cofactor 1 | `malformed_header` | None |
| **Reader resource exhaustion** | public-key holder | `ct_len` bounded per type before allocation; the frame-count bound (7.2); `MAX_OBJECT_LEN` counted while streaming; digest checked before decryption (10.3) | `malformed_frame`, `limit_exceeded`, `MISMATCH` | Payload parsing limits are local (10.8) |
| **Escape-sequence injection on replay** | the node's user, an SFTP or forwarding client | Out of scope for the container: recorded `"o"` text is untrusted terminal output, and marker strings are client-supplied | n/a | 15.6 |

### 15.3 Key commitment

[RFC9180] Section 9.5 notes that "HPKE uses AEAD schemes that are not
key-committing", which enables partitioning-oracle attacks [LGR20]. The same is true
of the AES-GCM frames here.

**A public-key holder can build an ambiguous object.**

- It needs only the public keys `pkA` and `pkB` and an ephemeral key of its own.
- From those it derives the HPKE key schedule a holder of A computes, and the one
  a holder of B would compute if it ignored `kid`.
- It builds a `wrapped_key` that opens under both, to two different data keys.
- It builds DATA frames that decrypt under both data keys, to different content.

**The FINAL frame limits the damage in practice.** The trailer has no free bits:
status, `pt_len`, `chain_count` and `chain_head` are all fixed by the reader's
checks. An honest FINAL frame under one data key opens under another with
probability 2^-128. A FINAL frame forced to open under both must give up 16 trailer
bytes, and then fails the trailer checks under at least one key. Ambiguity
therefore survives only in INCOMPLETE objects, and only for readers that try more
than one key.

**Key selection by `kid` removes the case.** Readers select exactly one key and
never trial-decrypt (10.4).

- The vector `kid-dual-wrap` makes a reader that breaks this rule fail
  conformance.
- `info` commits to `kid`. A holder of B therefore rejects an object labelled for
  A (`unknown_key`), and an object relabelled with B's `kid` fails to open
  (`header_auth_failed`).

This version defines no commitment value.

### 15.4 Randomness

Without the hedge, confidentiality rests entirely on the CSPRNG.

- **A repeated data key** across two objects repeats every frame nonce under that
  key. The XOR of two ciphertexts and one known plaintext then reveal the other
  plaintext, with no key at all.
- **A predictable ephemeral key** lets anyone who knows the public key compute the
  data key.

**What the hedge of 6.2 ([RFC8937]) changes:**

- `tag2` contains the recording ID and a per-process counter. A CSPRNG that
  repeats its output (a cloned VM, or a forked process) still yields distinct
  data keys and ephemeral keys.
- `hedge_secret` keeps those values secret even when the CSPRNG output is
  predictable, provided the secret itself was not generated from that same
  broken source. [RFC8937] Section 3 derives it from a long-term private key for
  this reason.
- A CSPRNG that reports an error stops the recording before any byte is written
  (W1).

### 15.5 Long-term confidentiality

Objects are kept for years, and P-256 ECDH is not secure against a cryptographically
relevant quantum computer. An adversary who copies objects today could open their
data keys later from `enc` and the customer public key. AES-256 and SHA-256 keep
adequate margins.

- **Objects already written.** Objects are WORM and are never re-wrapped, so an
  object written under `alg = 0x01` stays exposed in this way for its whole
  retention.
- **The migration path.** It is `alg = 0x02` (Section 5.3): HPKE with a hybrid
  post-quantum KEM. Readers must gain support before any Gateway writes it.
- **No forward secrecy for the recipient key.** Losing the customer private key
  exposes every recording sealed to it, because there is no forward secrecy with
  respect to the recipient key. Rotation limits the exposure to the recordings
  sealed under the old key.

### 15.6 Replaying untrusted content

`"o"` data is whatever the node printed, including terminal control and escape
sequences. Some escape sequences act on the viewer's terminal: setting the title,
writing the clipboard, reporting the cursor position. Marker strings (`path`,
`target`) are chosen by clients.

- Players MUST render recorded output inside a terminal emulator that does not pass
  control sequences to the viewer's own terminal or to the host system.
- Command-line tools that print recorded text to a terminal SHOULD neutralise
  control characters, or require an explicit option to emit them raw.
- Marker strings MUST be escaped for the context in which they are displayed.

### 15.7 Metadata

- **Size.** The object's length tracks the payload's length, and therefore the
  volume of session activity. The format does not pad. Anyone who can list the
  object store, and the Control Plane (`byte_len`), learns approximate session
  volume.
- **Timing.** A writer that flushes on a timer (W13) produces short frames.
  Anyone who can read the object then learns roughly how much plaintext each
  flush interval produced: a coarse activity timeline, though not its content. A
  writer that seals only full frames reveals no timing. This trade buys crash
  recovery, so that at most one flush interval is lost.

### 15.8 Control Plane trust and key changes

**The anchor.** The anchor is only as trustworthy as the Control Plane that
serves it.

- The recording row is write-once, and the finalize event is in the audit hash
  chain, so changing an anchor after the fact means rewriting the audit chain.
- A compromised Control Plane that serves a forged digest at read time is outside
  what the container can defend against.

**The customer key.** A compromised Control Plane, or anyone holding
`recording:key-manage`, can also replace the customer key. Every recording sealed
from then on can be opened by the replacement key's holder, and not by the
customer.

- The replacement is visible: it is audited with the new fingerprint, rotation
  requires the current fingerprint, and the Control Plane records the `kid` of
  every recording.
- Operators MUST alert on every customer-key change.
- The Gateway SHOULD log the `kid` of every recording it writes.
- Tooling SHOULD warn when a recording's `kid` differs from the fingerprint the
  operator expects.

---

## 16. Test vectors

The vectors pin the format across the three readers (the Gateway's own reader, the
Dashboard and the export decryptor) and the writer. They are **generated, never
hand-authored**: a subtly wrong vector is a worse oracle than none.

- The Gateway's writer generates them, with randomness injected through a
  test-only constructor.
- The generator applies the mutations and key-holder re-encryptions afterwards.

### 16.1 Files

```
contracts/recording/vectors/slrec2-vectors.json     the manifest
contracts/recording/vectors/objects/<name>.slrec    large objects, referenced by path
```

The HPKE conformance of 6.5 uses the [HPKE-TV] file, which is not copied into
this repository.

### 16.2 Manifest format

The manifest is a JSON object [RFC8259]:

```json
{
  "schema": "sessionlayer.recording.slrec2.vectors/v1",
  "note": "Generated; do not hand-edit. See contracts/recording/slrec-v2.md Section 16.",
  "generator": "<implementation and version that produced the file>",
  "keys": {
    "<key name>": {
      "private_pkcs8_der_hex": "<hex, absent for public-only entries>",
      "public_spki_der_hex": "<hex, the encoding under test; canonical unless the name says otherwise>",
      "kid_hex": "<64 hex>"
    }
  },
  "vectors": [
    {
      "name": "<unique, stable>",
      "group": "positive | hpke | header | key | frame | incomplete | trailer | anchor | encoding | writer",
      "description": "<what it exercises>",
      "reader_keys": ["<key name>", "..."],
      "object_b64": "<base64 of the object, for objects of 64 KiB or less>",
      "object_file": "<path relative to vectors/, for larger objects>",
      "object_sha256_hex": "<64 hex, always present>",
      "cp_record": null,
      "inputs": null,
      "intermediates": null,
      "expected": {
        "structure": "complete | truncated | incomplete | invalid",
        "incomplete_reason": "missing_final | partial_frame",
        "error": "<Section 11 code>",
        "error_frame_index": 0,
        "authenticity": "anchored | unanchored | no_anchor | mismatch",
        "mismatch_field": "container_format | byte_len | content_digest | status | hash_chain_head | kid | recording_id",
        "authenticated": false,
        "data_frames": 0,
        "pt_len": 0,
        "chain_count": 0,
        "chain_head_hex": "<64 hex>",
        "payload_sha256_hex": "<64 hex of P, or of the decrypted prefix for incomplete>"
      }
    }
  ]
}
```

- **Object.** Exactly one of `object_b64` and `object_file` is present.
- **`cp_record`.** It is null, or a `RecordingResource` subset with the 10.1 fields
  in the Control Plane's string formats. Readers treat it as source
  `operator-supplied`.
- **`expected`.** Members that do not apply to an outcome are omitted. For
  example, `error` appears only with `invalid`.
- **`inputs`** is present for every vector whose object the writer produced
  unmodified:

  ```
  {"recipient", "recording_id", "counter", "hedge_secret_hex", "rng_hex",
   "frame_pt_max", "budget", "records_b64": [...],
   "flush_after_records": [k, ...],
   "capture_failure_after_record": null | k,
   "sink_failures": [ {"append": k, "mode": "refused | partial | unrestorable | unreadable", "count": c} ]}
  ```

  - `rng_hex` is the 32-byte `G` of 6.2.
  - `records_b64` is the sequence of records pushed.
  - `capture_failure_after_record` is the 1-based count of records pushed before a
    capture failure is signalled. Later records are still pushed, and are
    discarded.
  - `flush_after_records` lists the 1-based record counts after which the writer
    makes a timer flush (W13), subject to its slack rule.
  - `sink_failures` makes the test sink fail the `k`-th append, `c` times in a
    row:
    - `refused`: the sink is left unchanged;
    - `partial`: half the bytes are written and the restore succeeds;
    - `unrestorable`: half the bytes are written, the restore fails, and the
      read-back of the committed prefix succeeds;
    - `unreadable`: as `unrestorable`, but the read-back also fails.
  - A vector writer packs greedily, which is exactly Section 9.5.
- **`intermediates`** is present for positive vectors, to help debug a key
  schedule:

  ```
  {"kid_hex", "data_key_hex", "ikm_e_hex", "sk_e_hex", "enc_hex", "info_hex",
   "shared_secret_hex", "hpke_key_hex", "hpke_base_nonce_hex",
   "first_data_nonce_hex", "final_nonce_hex", "final_aad_hex"}
  ```

- **Vectors without an object.** A case that checks a derivation rather than a
  reader outcome has no `object_b64` or `object_file`, no `reader_keys` and no
  `cp_record`. It has a `kind` and, except for `writer-only`, a `data` member:

  | `kind` | Cases | `data` |
  |---|---|---|
  | `hpke` | `hpke-rfc-keys` | `key` (a `keys` entry), `enc_hex`, `ct_hex`, `info_hex`, `pt_hex`, `shared_secret_hex`, `key_hex`, `base_nonce_hex` |
  | `nonce-table` | `frame-nonces` | an array of `{index, type, nonce_hex, aad_hex}` |
  | `kid` | `kid-compressed-spki` | `key` (a public-only `keys` entry) and the `kid_hex` it maps to |
  | `hedge-tag1` | `writer-hedge-tag1` | `gateway_id`, `sk_hedge_seed_hex` (the 32-byte Ed25519 seed), `tag1_hex`, `signature_hex`, `hedge_secret_hex` |
  | `writer-only` | `writer-unreadable` | none: the vector has `inputs`, and `expected` is `{"object": null, "record": {...}}`, the values the writer reports |

  A vector without `kind` has an object.
- **Cases with more than one object or key set** become one vector each:
  - `writer-hedge` is `complete-basic` with `writer-hedge-counter` (`counter = 1`)
    and `writer-hedge-recording-id` (another `recording_id`);
  - `kid-dual-wrap` is the `["A", "B"]` case, and `kid-dual-wrap-only-b` the
    `["B"]` case.
- **`A-explicit-tag` and `kid-noncanonical-der`** are absent while the generator's
  DER encoder produces only canonical encodings.

### 16.3 Obligations

- **Readers.** Every reader MUST run every vector, with local limits disabled:
  - load the keys named in `reader_keys` into its keyring;
  - read the object with `cp_record` if it is non-null;
  - produce the `expected` structure, authenticity, `mismatch_field`,
    `authenticated`, error code and `error_frame_index`;
  - for non-invalid outcomes, also produce `data_frames`, `pt_len`, `chain_count`,
    `chain_head_hex` and `payload_sha256_hex`.
- **HPKE.** Every reader and the writer MUST pass the [HPKE-TV] entry of 6.5.
- **Writer.** The writer MUST reproduce, byte for byte, every vector that has
  `inputs`, including the `writer` group, and the `intermediates` of every vector
  that has them.
- **Key canonicalisation.** Every component that computes `kid` (the Gateway, the
  Control Plane and readers) MUST map every `keys` entry's `public_spki_der_hex` to
  its `kid_hex`.
- **Generator self-check.** The generator MUST run its own reader over every vector
  and fail if any outcome differs from `expected`. A new vector MUST be accepted by
  at least one reader other than the Gateway's before it is committed.
- **Immutability.** Published vectors are never edited. A corrected or additional
  case gets a new name.

### 16.4 Keys

| Key | Use |
|---|---|
| `A` | The default recipient |
| `B` | A second recipient, for `kid`, key mix-up and dual-wrap cases |
| `A-compressed` | Public only: key A's point in a compressed-form SPKI (59 bytes); its `kid_hex` equals A's |
| `A-explicit-tag` | Public only: key A in a DER that a lenient parser accepts but that is not canonical (for example a long-form length), if the generator's encoder can produce one; its `kid_hex` equals A's |
| `hpke-rfc` | The `skRm` / `pkRm` of the [HPKE-TV] entry of 6.5 |

These are test keys, generated for the vectors and used nowhere else.

### 16.5 Cases

Unless stated otherwise, a vector derives from `complete-basic`:

- recipient `A`, `frame_pt_max = 4 096`;
- a budget large enough that nothing is truncated;
- `reader_keys = ["A"]`;
- a `cp_record` with `id` equal to the payload's recording ID.

"Re-sealed" means the generator re-encrypts the named frame with the vector's data
key, the way a key holder could.

**Positive.** Every case is produced by the writer from `inputs`, and has
`intermediates`.

| Name | Construction and properties exercised | Expected |
|---|---|---|
| `complete-basic` | A header with `sessionlayer` members, plus `o`, `i`, `r` and `m` events: one `file-transfer` marker, one `port_forward.opened`/`.closed` pair, one `x11_forward.opened`/`.closed` pair. At least 3 DATA frames. One record and one multi-byte UTF-8 character each span a frame boundary. | complete, anchored, authenticated |
| `complete-unanchored` | `complete-basic` without `cp_record` | complete, unanchored, not authenticated |
| `complete-exact-multiple` | `\|P\|` is an exact multiple of `frame_pt_max`, so the last DATA frame is full | complete, anchored |
| `complete-fpm-min` | `frame_pt_max = 4 096`, with a short last frame | complete, anchored |
| `complete-fpm-max` | `frame_pt_max = 1 048 576`; one DATA frame of exactly 2^20 bytes (`object_file`) | complete, anchored |
| `complete-many-frames` | At least 257 DATA frames, so the index uses more than its low byte (`object_file`) | complete, anchored |
| `truncated-at-record-boundary` | The budget stops sealing where `P` ends in LF | truncated, anchored |
| `truncated-mid-record` | The budget stops inside a record, and the last DATA frame is the longest prefix that fits (W3). `chain_count` excludes the partial record; `pt_len` includes it. | truncated, anchored |
| `truncated-zero-frames` | `budget = 231`: header and FINAL only. `pt_len = 0`, `chain_count = 0`, `chain_head = 0^32`. | truncated, anchored |
| `truncated-capture-failure` | `capture_failure_after_record = 5`, with records 1 to 5 shorter than `frame_pt_max` in total. The flush keeps all five (9.3). | truncated, anchored; `P` = records 1 to 5 |
| `ecdh-x-leading-zero` | `G` chosen so that the ECDH x-coordinate between `skE` and `pkA` starts with `0x00` | complete, anchored |
| `enc-x-leading-zero` | `G` chosen so that `X(pkE)` starts with `0x00`; `enc` is still 65 bytes | complete, anchored |
| `writer-hedge` | The same `rng_hex` with a different `counter`, and with a different `recording_id` | three objects with pairwise different data keys and `enc` |

**HPKE.**

| Name | Construction | Expected |
|---|---|---|
| `hpke-rfc-keys` | The [HPKE-TV] entry of 6.5, with its `enc`, `skRm` and `info`, and `SealBase` of the entry's `encryptions[0].pt` with an **empty** `aad`. Given as `enc_hex`, `ct_hex`, `info_hex` and `pt_hex`. | Opening through the reader's HPKE library yields `pt`. `shared_secret`, `key` and `base_nonce` equal the entry's. |

**Header.** Each case is a mutation of `complete-basic`, or the named bytes.

| Name | Construction | Expected |
|---|---|---|
| `empty-object` | Zero bytes | invalid `unsupported_format` |
| `magic-slrec1` | A pre-1.0 SLREC1 object | invalid `unsupported_format` |
| `magic-other` | First six bytes `SLREC3` | invalid `unsupported_format` |
| `alg-00`, `alg-02`, `alg-ff` | Byte 6 set to that value | invalid `unsupported_alg` |
| `flags-01`, `flags-80` | Byte 7 set to that value. The check precedes the open. | invalid `unsupported_flags` |
| `fpm-low`, `fpm-over` | `frame_pt_max` set to 4 095, or to 1 048 577 | invalid `malformed_header` |
| `header-short` | First 160 bytes only | invalid `malformed_header` |
| `enc-len-64` | `enc_len` set to 64 | invalid `malformed_header` |
| `enc-compressed-prefix` | `enc[0]` set to `0x02` | invalid `malformed_header` |
| `eph-hybrid-prefix` | Generator-sealed over `enc` = `06` or `07` (by Y's parity) `\|\| X \|\| Y`: `kem_context` and `info` use those exact bytes, so a reader that skips the prefix check opens it | invalid `malformed_header` |
| `eph-x-plus-p` | `enc` = `04 \|\| I2OSP(p, 32) \|\| Y0`, where `(0, Y0)` is a point on P-256: the x-coordinate 0 written as `0 + p` | invalid `malformed_header` |
| `enc-off-curve` | One bit of `X(pkE)` flipped | invalid `malformed_header` |
| `enc-zero-point` | `enc` = `04 \|\| 0^64` | invalid `malformed_header` |
| `wrap-len-47` | `wrap_len` set to 47 | invalid `malformed_header` |

**Key.**

| Name | Construction | Expected |
|---|---|---|
| `kid-unknown` | `complete-basic` with `reader_keys = ["B"]`. The reader MUST NOT perform an ECDH. | invalid `unknown_key` |
| `kid-relabelled` | `kid` replaced with B's; `reader_keys = ["B"]` | invalid `header_auth_failed` |
| `kid-dual-wrap` | Built from `pkA` and `pkB` only. The header is labelled `kid = A`, and the `wrapped_key` opens under A's HPKE context and under the context a B-holder ignoring `kid` would derive, to different data keys. DATA frame 0 decrypts under both; the FINAL frame is valid under A's data key. | `reader_keys = ["B"]`: invalid `unknown_key`. `reader_keys = ["A", "B"]`: identical to `["A"]` (complete, unanchored). |
| `fpm-in-range-edited` | `frame_pt_max` changed from 4 096 to 4 097 | invalid `header_auth_failed` |
| `wrapped-key-flipped` | One bit of `wrapped_key` flipped | invalid `header_auth_failed` |
| `eph-substituted` | `enc` replaced by a different valid point | invalid `header_auth_failed` |
| `eph-negated` | `enc` replaced by `04 \|\| X \|\| (p − Y)`, which gives the same ECDH x-coordinate | invalid `header_auth_failed` |

**Frame.**

| Name | Construction | Expected |
|---|---|---|
| `data-ct-flipped` | One ciphertext bit of frame 1 flipped | invalid `frame_auth_failed`, index 1 |
| `data-tag-flipped` | One tag bit of frame 0 flipped | invalid `frame_auth_failed`, index 0 |
| `frames-swapped` | Frames 0 and 1 exchanged | invalid `frame_auth_failed`, index 0 |
| `frame-duplicated` | Frame 1 repeated after itself | invalid `frame_auth_failed`, index 2 |
| `frame-deleted` | Frame 1 removed | invalid `frame_auth_failed`, index 1 |
| `index-skipped` | FINAL re-sealed at index `n + 1`, as the SLREC1 writer's lost-index defect would produce | invalid `frame_auth_failed`, index `n` |
| `frame-from-other-object` | Frame 1 replaced by frame 1 of another object sealed to A | invalid `frame_auth_failed`, index 1 |
| `type-data-to-final-same-size` | An object whose only DATA frame carries 49 bytes; that frame's type set to `0x01` | invalid `frame_auth_failed`, index 0 |
| `type-final-to-data-same-size` | The same object; the FINAL type set to `0x00` | invalid `frame_auth_failed`, index 1 |
| `type-data-to-final-size` | The type of frame 0 set to `0x01` (`ct_len` 4 112, not 65) | invalid `malformed_frame`, index 0 |
| `type-unknown` | The type of frame 0 set to `0x02` | invalid `malformed_frame`, index 0 |
| `data-empty` | DATA frame 0 re-sealed with an empty plaintext (`ct_len = 16`) | invalid `malformed_frame`, index 0 |
| `data-ct-len-over` | `ct_len` of frame 0 set to `frame_pt_max + 17` | invalid `malformed_frame`, index 0 |
| `data-ct-len-huge` | `ct_len` of frame 0 set to `0xFFFFFFFF`. Bounds are checked before the bytes remaining. | invalid `malformed_frame`, index 0 |
| `final-ct-len-64` | The FINAL `ct_len` set to 64 | invalid `malformed_frame`, index `n` |
| `trailing-byte` | One `0x00` byte appended | invalid `trailing_data` |
| `two-finals` | The FINAL frame appended again | invalid `trailing_data` |
| `frame-nonces` | A table of `(index, type)` with the expected `nonce` and `aad` bytes, for indexes 0, 255, 256, 65 536, 2^32 and 2^34 − 1 | each derivation matches |
| `frame-count-at-bound` | 65 553 DATA frames of 1 byte each: `ceil(65553 / 4096) + 65536 = 65553`, exactly at the bound. The last byte is LF. No `cp_record`. (`object_file`) | complete, unanchored |
| `frame-count-over-bound` | 65 554 DATA frames of 1 byte each, one over the bound (`object_file`) | invalid `malformed_frame`, index 65 553 |
| `frame-count-full-plus-allowance` | Three full 4 096-byte frames, then 65 536 frames of 1 byte, then a last frame of 5 bytes (`object_file`) | complete, unanchored |

**Incomplete.**

| Name | Construction | Expected |
|---|---|---|
| `missing-final` | FINAL frame removed | incomplete `missing_final`, unanchored, not authenticated |
| `missing-final-with-record` | `missing-final` with the `cp_record` of `complete-basic` | incomplete `missing_final`, mismatch `byte_len` |
| `cut-in-final` | Object cut 3 bytes into the FINAL frame | incomplete `partial_frame` |
| `cut-in-data` | Object cut 7 bytes into frame 1 | incomplete `partial_frame`; prefix = frame 0's plaintext |
| `header-only` | First 161 bytes only | incomplete `missing_final`, `data_frames = 0` |
| `incomplete-forged` | An object built from `pkA` only, with forged content of at least two DATA frames, cut inside its last DATA frame | incomplete `partial_frame`, unanchored, **not authenticated** |

**Trailer.** In each case the FINAL frame is re-sealed by the generator.

| Name | Construction | Expected |
|---|---|---|
| `trailer-status-02` | `status = 0x02` | invalid `malformed_trailer` |
| `trailer-pt-len` | `pt_len` one more than `\|P\|` | invalid `trailer_mismatch` |
| `trailer-complete-partial-record` | A payload that ends without LF, sealed with `status = COMPLETE` | invalid `trailer_mismatch` |
| `trailer-chain-count` | `chain_count` one more than the true value | invalid `chain_mismatch` |
| `trailer-chain-head` | `chain_head = 0^32` | invalid `chain_mismatch` |

**Anchor.**

| Name | Construction | Expected |
|---|---|---|
| `forged-same-length` | A new object built from A's **public** key only, with a different payload of exactly the same `\|object\|` as `complete-basic`, given `complete-basic`'s `cp_record` | complete, mismatch `content_digest` |
| `forged-unanchored` | The same object with no `cp_record` | complete, unanchored, not authenticated |
| `record-no-digest` | `complete-basic` with a record of status `recording`, and empty `contentDigest`, `sizeBytes` and `hashChainHead` | complete, `no_anchor`, not authenticated |
| `record-byte-len` | `cp_record.sizeBytes` one less | complete, mismatch `byte_len` |
| `record-container-format` | `cp_record.containerFormat = "slrec3"` | complete, mismatch `container_format` |
| `record-status` | `cp_record.status = "truncated"` | complete, mismatch `status` |
| `record-status-failed` | `cp_record.status = "failed"`, with its true digest | complete, anchored |
| `record-chain-head` | `cp_record.hashChainHead` changed | complete, mismatch `hash_chain_head` |
| `record-kid` | `cp_record.kid` = B's `kid` | complete, mismatch `kid` |
| `record-recording-id` | `cp_record.id` differs from the payload's `sessionlayer.recording_id` | complete, mismatch `recording_id` |
| `record-payload-without-id` | A writer-produced object whose header record lacks `sessionlayer`, with its own true record | complete, mismatch `recording_id` |
| `record-header-duplicate-id` | An object whose header record holds `"recording_id"` twice, first a foreign ID, then the record's own `id`, sealed with its own true record. A reader that keeps the last member would wrongly report anchored. | complete, mismatch `recording_id` |

`limit_exceeded` has no vector: an object over 2^38 bytes cannot be shipped. Each
reader tests it, including the streaming byte count, with a length it fakes.

**Writer.** Each case is produced from `inputs` with `sink_failures`. Every reader
also runs it as an ordinary vector.

| Name | Construction | Expected object |
|---|---|---|
| `writer-data-refused` | The append of DATA frame 1 refused once | truncated, covering frame 0 only; anchored |
| `writer-data-partial` | A DATA append writes half its bytes and fails; the restore succeeds | truncated, covering every frame before it; anchored |
| `writer-final-refused` | The FINAL append refused 3 times in a row | the FINAL frame is appended to the upload stream; complete, anchored |
| `writer-unrestorable` | A DATA append writes half its bytes, and the restore fails | salvaged: the committed prefix plus a TRUNCATED FINAL frame; anchored |
| `writer-final-unrestorable` | The FINAL append writes half its bytes, and the restore fails | salvaged with the FINAL frame as sealed: identical to `complete-basic`; anchored |
| `writer-unreadable` | A DATA append fails, the restore fails, and the read-back fails | no object; the record is `failed` with empty values |
| `writer-flush` | `complete-basic`'s records with `flush_after_records` = every record | complete, anchored; same `P` as `complete-basic`, more DATA frames |
| `writer-hedge-tag1` | `tag1` for `gateway_id = "gw-test"`, and `hedge_secret` from an Ed25519 `sk_hedge` given in the vector (6.2) | `tag1` bytes and `hedge_secret` match |

**Encoding.** These run against the key-canonicalisation obligation, not the reader.

| Name | Construction | Expected |
|---|---|---|
| `kid-compressed-spki` | `A-compressed` SPKI | `kid` = `A.kid_hex` |
| `kid-noncanonical-der` | `A-explicit-tag` SPKI, if generated | `kid` = `A.kid_hex` |
| `writer-from-compressed` | The writer given `A-compressed`; otherwise the `complete-basic` inputs | object identical to `complete-basic` |

---

## 17. References

### 17.1 Normative

- **[RFC2119]** Bradner, S., "Key words for use in RFCs to Indicate Requirement
  Levels", BCP 14, RFC 2119.
- **[RFC8174]** Leiba, B., "Ambiguity of Uppercase vs Lowercase in RFC 2119 Key
  Words", BCP 14, RFC 8174.
- **[RFC9180]** Barnes, R., Bhargavan, K., Lipp, B. and C. Wood, "Hybrid Public Key
  Encryption", RFC 9180. Sections cited: 4.1 (DHKEM), 5.1.1 (`SetupBaseS`,
  `SetupBaseR`), 6.1 (single-shot API), 7.1.1 (serialization), 7.1.3
  (`DeriveKeyPair`), 7.1.4 (validation), 7.2.1 (input lengths), 9.5 (key
  commitment) and 9.7.5 (bad ephemeral randomness).
- **[HPKE-TV]** "HPKE Test Vectors", the file RFC 9180 references as [TestVectors]:
  <https://github.com/cfrg/draft-irtf-cfrg-hpke/blob/5f503c564da00b0687b3de75f1dfbdfc4079ad31/test-vectors.json>,
  SHA-256 `61fc662f01996cd06d713dacf5e133167bd309a1f329442d53f1e21a47b3ede6`.
- **[RFC5116]** McGrew, D., "An Interface and Algorithms for Authenticated
  Encryption", RFC 5116.
- **[RFC5869]** Krawczyk, H. and P. Eronen, "HMAC-based Extract-and-Expand Key
  Derivation Function (HKDF)", RFC 5869.
- **[RFC8937]** Cremers, C., Garratt, L., Smyshlyaev, S., Sullivan, N. and C. Wood,
  "Randomness Improvements for Security Protocols", RFC 8937. Section 3: the
  construction; Section 4: tags.
- **[RFC5480]** Turner, S., et al., "Elliptic Curve Cryptography Subject Public Key
  Information", RFC 5480.
- **[RFC8259]** Bray, T., Ed., "The JavaScript Object Notation (JSON) Data
  Interchange Format", RFC 8259.
- **[RFC7493]** Bray, T., Ed., "The I-JSON Message Format", RFC 7493. Section 2.3:
  object constraints.
- **[RFC3629]** Yergeau, F., "UTF-8, a transformation format of ISO 10646",
  RFC 3629.
- **[ASCIICAST2]** asciinema, "asciicast v2",
  <https://docs.asciinema.org/manual/asciicast/v2/>.
- **FIPS 180-4**, "Secure Hash Standard (SHS)".

### 17.2 Informative

- **[HPKE-BIS]** Barnes, R., et al., "Hybrid Public Key Encryption",
  draft-ietf-hpke-hpke-06 (work in progress). It obsoletes RFC 9180 if approved,
  and states that it is "intended to be backwards-compatible with RFC 9180" for
  functionality both specify. Base mode is unchanged.
- **IANA, "Hybrid Public Key Encryption (HPKE)" registry**, KEM identifiers,
  <https://www.iana.org/assignments/hpke/>. Source of the `0x0050` and `0x647A`
  identifiers in 5.3.
- **[HRRV15]** Hoang, V.T., Reyhanitabar, R., Rogaway, P. and D. Vizár, "Online
  Authenticated-Encryption and its Nonce-Reuse Misuse-Resistance", CRYPTO 2015,
  IACR ePrint 2015/189. The STREAM construction.
- **[AEAD-LIMITS]** Günther, F., Thomson, M. and C. A. Wood, "Usage Limits on AEAD
  Algorithms", draft-irtf-cfrg-aead-limits-13 (work in progress).
- **[LGR20]** Len, J., Grubbs, P. and T. Ristenpart, "Partitioning Oracle
  Attacks". The reference that RFC 9180 Section 9.5 cites.

---

## Appendix A. Differences from SLREC1 (informative)

SLREC1 is the pre-1.0 format, and 1.0 readers reject it (Section 14). Its header is
`"SLREC1" | alg u8 | reserved u8 | ephLen u16 | ephPub | wrapNonce(12) | wrapLen
u16 | wrappedKey`, and its frames have the form `ctLen u32 | ct`.

| Area | SLREC1 | SLREC2 |
|---|---|---|
| Unknown `alg`, reserved byte | Not checked by every reader | Rejected as `unsupported_*` |
| Recipient key identifier | None; readers must guess the key after a rotation | `kid` in the header, committed to by the HPKE `info` |
| Key wrap | Custom ECIES: a KEK from HKDF over the ECDH output, then AES-GCM with a constant AAD | HPKE base mode [RFC9180] with a test-vector obligation; `info` commits to `header[0..113)` |
| Writer randomness | CSPRNG only | Hedged per [RFC8937] |
| End of stream | None: a tail-truncated object decrypts cleanly | An authenticated FINAL frame with status, length and chain head |
| Frame header | `ctLen` only, unbounded | `type` + `ct_len`, bounded per type; frame count bounded by payload size |
| Nonce / AAD | `0^4 \|\| u64(i)` / `u64(i)` | `0^3 \|\| u64(i) \|\| u8(type)` / `u64(i) \|\| u8(type)` |
| Ephemeral key encoding | Any length accepted by some readers | Exactly 65 bytes, uncompressed, prefix checked by the reader |
| Write failure | The index advances before the append, so a later frame lands at the wrong position and the whole object becomes unreadable | Committed state, restore or salvage on error, the FINAL frame reserved and retried, and per-identity spool admission. The object stays readable and verifiable unless the committed prefix itself cannot be read back. |
| Hash chain | Extended before sealing, so it can cover lines that were never written | Covers committed records only |
| Authenticity anchor | Not checked by readers | Readers report authenticated or not, checked against the record's `contentDigest` |
