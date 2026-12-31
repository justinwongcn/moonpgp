# Changelog

All notable changes to this project are documented in this file. The format
follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the
project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

The module version lives in `moon.mod` (`version`); a section is only renamed to
a released version when that version is published to mooncakes.io.

## [Unreleased]

## [0.4.2] - 2026-12-30

### Fixed

- KeyRing verification lookup (`find_verification_key`) now rejects a
  signing subkey whose binding lacks a valid embedded Primary Key
  Binding (cross-certification), matching `can_verify`,
  `verify_signature_packet` and GnuPG's default
  `--require-cross-certification` behavior. Malformed embedded
  signatures are treated as uncrossed.
- Key expiration selection now follows GnuPG's `merge_selfsigs_main`
  precedence: a Direct Key signature with a nonzero Key Expiration Time
  wins; otherwise the latest valid User ID self-signature that declares
  a nonzero Key Expiration Time supplies the key lifetime. Revoked or
  already-expired UID self-signatures do not contribute. This fixes
  multi-UID certificates whose non-primary UID carries an expiry
  declaration and direct-vs-UID precedence conflicts.
- Added differential tests for both behaviors and extended the private
  `make_direct_key_signature` test helper with an optional `key_expiry`
  fixture parameter.

### Changed

- Removed the deprecated `moonbit-community/flate@0.9.0` runtime
  dependency. The `compress` package now uses the SDK's
  `moonbitlang/core/compress/flate` and `moonbitlang/core/compress/zlib`
  APIs directly; `moon.mod` and `THIRD-PARTY-NOTICES.md` are updated.
  Raw DEFLATE/ZLIB decompression and both capped variants keep the same
  hard output ceilings.

## [0.4.1] - 2026-12-30

### Fixed

- A replayed, older self-certification can no longer roll back a key's
  expiry, flags, or features: import keeps the **newest** certification
  per User ID (ordered by creation time; timestamp-less duplicates keep
  the first seen) instead of the last one in the file, and
  `self_signature()` reports the Primary User ID's binding rather than
  whichever UID came first. This is a behaviour change — a certificate
  carrying several self-signatures for one UID now resolves to the
  newest, matching gpg, and the previous last-wins rule is superseded.
- MIME parsing is bounded per message: 100k parts and 256 MiB of spanned
  part bytes, charged before a node is built and inside the multipart
  splitter itself. A body that opened a part every five bytes used to
  materialise millions of nodes — each keeping two full-span copies —
  during the pre-decryption parse, with no key required.
- The release workflow no longer hands a write token to the job that
  runs third-party code: `permissions` is `contents: read` at workflow
  level with write only on the publish job, checkouts stop persisting
  credentials, and the tag push authenticates for that single step. The
  toolchain installer is downloaded and checked against a pinned SHA-256
  instead of being piped into `bash`, and the `actions/*` steps are
  pinned to commit SHAs.
- `Cast5State::wipe()` no longer aborts on its first call: the scheduled
  words (`km`, 32 entries) and the rotation words (`kr`, 16) are cleared
  against their own lengths instead of sharing one loop bound.
- Key import no longer treats a third party's User ID certification as a
  self-signature. Foreign certifications are ignored before they can
  overwrite the real certification or make the whole certificate fail
  validation; v6 candidate matching requires the authenticated Issuer
  Fingerprint, while v4 retains its legacy key-id fallback.
- Algorithm purpose is now enforced independently of Key Flags:
  RSA Sign-Only keys cannot encrypt, RSA Encrypt-Only keys cannot sign,
  and version-incompatible or unimplemented algorithms are rejected on
  both generation and verification/decryption paths. The same truth table
  is used by PKESK creation, signature creation, component selection and
  KeyRing lookups.
- v6 signature signer selection now uses only the authenticated Issuer
  Fingerprint from the hashed subpacket area. Issuer Key ID is ignored for
  v6, an unhashed fingerprint is not trusted, and a v6 signature without a
  valid hashed fingerprint fails verification instead of falling back to
  the primary key.
- Document-signature verification now checks the actual issuing
  component's Key Flags. Cross-certification proves a subkey accepts its
  primary key; it does not grant signing capability, so an
  encryption-only subkey and a certify-only primary can no longer verify
  document signatures.
- v6 secret-key unlock now rejects MD5, SHA-1 and RIPEMD-160 S2K before
  derivation, as required by RFC 9580 §9.5. v4 legacy protection remains
  readable.

- BZip2 bit-reader crash: the limit comparison `pos + n <= length * 8`
  ran in Int32, so a Compressed packet of ~256 MB wrapped the guard into
  passing and the read aborted the process out of bounds (reproduced by
  a whitebox probe). The bit cursor is Int64 now.
- A poisoned PKESK no longer kills private-key decryption: an ESK that
  matches the key but cannot open the payload — a version misaligned
  with the SEIPD (RFC 9580 §10.3.2.1 Table 26), corrupt framing, or a
  failed unwrap — is discarded with its error recorded and the scan
  continues, mirroring the password path. `decrypt_and_verify` also
  tolerates a failing key mid-list instead of aborting before the next
  one is tried.
- IMAP response lists cap nesting at 50 levels: one line of `(` from a
  hostile server overflowed the native stack and aborted the client,
  pre-authentication. MIME responses had a depth cap all along.
- Import no longer spends quadratic CPU before any signature
  verification: last-wins certification replacement uses a uid→index
  map instead of a full scan per certification.
- netmail reads are bounded: per-line 1 MiB, per-logical-line 64 MB,
  10k untagged lines per reply, 1000 SMTP continuation lines, and a
  512 MiB cumulative session budget over every literal and line. A
  hostile or hijacked server can no longer hang the client with a
  trickle or grow memory without limit, and FETCH literals are capped
  at 4 MB (headers are KB-scale; the old cap was 100 MB).
- Decoded RFC 2047 words strip C0 control characters (tab survives):
  the encode side always refused them, and a B-encoded word let CR/LF/
  ESC reach terminal-bound From/Subject output — list-row forgery and
  terminal escape injection.
- `sanitize_filename` scans separators in UTF-16 code-unit space (it
  counted characters while slicing by code units) and refuses a base
  that starts with a separator, closing the index-drift path to a
  leading `/`.
- The String MIME helpers (`content_type_boundary`, `split_multipart`)
  now use the strict parameter parser and exact close-delimiter
  semantics of the byte layer: a quoted `note="see boundary=REAL"` no
  longer hijacks the boundary, quoted-pair escapes resolve, and
  `--B--evil` does not close a part.
- PGP/MIME delivery matches the verified surface: the delivered body is
  the canonicalized text the signature was checked over, so trailing
  whitespace an attacker appends in transit can verify `Ok` without
  changing what the recipient sees. Binary attachments stay byte-exact.
- AES key unwrap checks the integrity value with a constant-time
  comparison like every other check in the library.
- A non-empty plaintext under an AEAD final tag is refused in the tag-20
  layer (the v2 SEIPD layer already refused it).
- SMTP envelope addresses are validated at the wire layer (netmail is a
  published library; the check used to live only in @mail's builder),
  and a reply code must be followed by SP, `-` or end of line —
  "2500 oops" no longer parses as 250.
- `SELECT` folder arguments get the same character whitelist LOGIN had.
- The folded-header join in mailreader is StringBuilder-based; a
  server-controlled HEADER.FIELDS literal no longer buys quadratic CPU.
- `aes_key_unwrap`'s integrity check went through `ct_equal` like every
  other check (the early-exit byte loop was the lone constant-time
  outlier).
- Decoded header output gets a full control-character filter (C0, C1,
  DEL) applied once at the decode boundary: raw header text never went
  through the encoded-word-only filter, so a plain `Subject: \x1B[2J`
  reached the terminal verbatim, and UTF-8 C1 controls (U+009B CSI,
  U+0085 NEL) plus DEL rode through the byte filter inside multibyte
  sequences. The encode side refuses the C1 band too.
- The String MIME helpers (`split_multipart`) match the byte layer on
  two more RFC 2046 shapes: delimiter lines may carry transport padding
  (trailing blanks/tabs), and a message missing its closing delimiter
  delivers the trailing part instead of failing.
- Armor END lines tolerate trailing transport whitespace exactly like
  BEGIN lines (a regression from the 2026-11-12 strictness round: one
  trailing space made valid armor unparseable).
- S2K derivation caps `key_len` on every specifier flavor (Iterated and
  Argon2 were unbounded on direct construction), Argon2 parameters must
  be positive rather than merely non-zero, the decrypt entry points
  refuse a zero/negative Argon2 memory cap, and a budget charge can
  never decrease the counter — a negative cap used to disable the S2K
  budget for the rest of the message.
- X25519/ECDH PKESK parsing consumes the body exactly; trailing octets
  were silently dropped (and dropped again on re-serialization) while
  the RSA branch already refused them.
- Issuer Key ID/Fingerprint length gates cover the unhashed signature
  area too — where gpg actually places Issuer Key ID — and
  `issuer_key_id()` skips ragged bodies on directly constructed packets.
- mailreader header parsing: a nameless header line (`:junk`) no longer
  glues attacker-controlled text onto the next header's value, nor
  blanks the last real one (a StringBuilder-rewrite regression).
- SMTP validates the EHLO domain with the same wire discipline as the
  envelope addresses (a CRLF in the pub `ehlo_domain` parameter
  injected commands), and the TLS path's line reader carries the same
  1 MiB per-line cap the plaintext path has.
- The mailreader UIDVALIDITY state file percent-encodes `|`, `%`, CR
  and LF in its key components (a folder like `Work|2024` collided
  across entries and false-rejected a legitimate generation), SELECT
  scans the bracketed response code for UIDVALIDITY in any position
  (RFC 3501 allows any code order), and the value parses the full
  unsigned 32-bit range.
- The export gate requires EVERY component locked, not just one: a
  mixed certificate (plaintext primary key, passphrase-protected
  subkey) passed the old "any component locked" check and wrote the
  primary's plaintext secret material to disk by default.
- mailreader's list rows pass server-controlled fields (IMAP flags,
  dates) through the same terminal-control filter as decoded headers —
  a hostile server could otherwise escape the terminal through the
  sibling field.
- `verify_pgp_mime_signed` and `decrypt_mime` verify against the same
  canonicalizer: they used to disagree on messages carrying trailing
  whitespace or an extra blank line (one reported Ok, the other Failed).
- The String `split_multipart` ignores the epilogue after the closing
  delimiter exactly like the byte layer (an epilogue line shaped like
  the boundary used to revive a phantom part).

- Debug formatting of the pki value carriers (`RsaPrivateKey`,
  `Ed25519SecretKey`, `X25519SecretKey`) is redacted to lengths; the
  derived Debug printed CRT factors, Ed25519 seeds and X25519 scalars
  into any log or snapshot.
- RFC 2047 decoding is linear again: every failed encoded-word opener
  rescanned the whole remaining header value, so a Subject crafted from
  `=?A?B?C?D?` repetitions made mailreader hang (600 KB ran for tens of
  minutes; the scan is bounded to the RFC 2047 word length now, ~1 ms).
- `verify_cleartext` accepts CRLF line endings (Windows gpg clearsign,
  SMTP-stored mail): the header-section parser treated the CR of the
  blank-line terminator as a header and raised "illegal armor header".
- `decrypt_mime` locates the armored payload by MIME structure instead
  of scanning the whole mail for the first armor block: a decoy PUBLIC
  KEY or SIGNATURE part placed earlier used to hijack the decryption
  attempt and break delivery of the real message. Bare armored input
  still decrypts through the fallback scan.
- A headerless decrypted payload (bare armored message carrying plain
  text) delivers its content as text/plain instead of an empty body:
  its lines were parsed AS headers and dropped.
- `SecretKeyPacket::to_body` refuses S2K usage 255 and legacy cipher-id
  usage octets on a v6 packet — the same shapes `parse` rejects — so a
  direct construction can no longer serialize a packet this library
  refuses to read.
- mailreader's delivery gate now matches its own comment: NotSigned and
  NoVerifier with verifiers requested exit non-zero instead of
  archiving silently.
- JEV audit round 2026-11-15 (17 findings, all fixed; full table in
  `plan-jev-round-2026-11-15.md`). Highlights:
  - Cleartext signatures over text ending in a whitespace-only line now
    verify — including gpg-produced messages (fixtures pinned against
    gpg 2.4.5): the canonical form excludes exactly one final line
    ending, and the display is built from the raw text.
  - The encryption builder honors its documented combinations:
    `.password()` + `.recipient()` seal one shared session key under
    both a PKESK and a v4 SKESK, and `.sign_with()` applies on the
    password paths too (it used to be dropped silently).
  - `recover_session_key_with_key` no longer returns the RSA
    Bleichenbacher-mask random session key as a bogus success — a
    corrupted RSA PKESK now raises.
  - `verify_detached` tries every Signature packet in the armor block
    (gpg multi-`-u` detached signatures no longer report NoVerifier for
    the second key).
  - Old-format packet serialization refuses tags above 15 (tags 16–20
    came out as a different new-format tag), public-key packets reject
    trailing octets (v4 fingerprints no longer drift from gpg), v6
    signatures/one-pass signatures enforce salt and fingerprint shapes
    on the write side, and literal `'l'` (RFC 9580 LF-text) round-trips
    its wire octet.
  - Argon2 caps `passes`/`parallelism` at 255 (the one-octet wire size):
    `8 * parallelism` overflowed Int32 at 2^28, defeating the
    minimum-memory guard into a zero-length allocation and SIGABRT.
  - `decrypt_with_password` also reads the legacy RFC 4880 checksummed
    SKESK shape; the RFC 9580 §5.3.1 checksum-free shape stays the wire
    format (gpg 2.4.5 rejects the checksummed variant).
  - `from_armored` refuses armor text carrying several key blocks
    instead of silently importing the first one.
  - mail: 7-bit text also requires lines ≤ 998 chars (RFC 2045 §2.10);
    mailreader's `--resync` no longer swallows the following CLI
    argument; `lock`/`unlock` replace the key file atomically
    (temp file + rename(2) on native); IMAP FETCH refuses a
    non-positive window instead of sending `FETCH n:0`.
  - Same-day diff review of the round (round 2): the decryption
    builder's password branch verifies the embedded inline signature
    when verifiers are configured (`decrypt_password_and_verify`) — a
    signed password-encrypted message used to surface as plain `Data`,
    indistinguishable from a stripped signature;
    `.password_v6(...).recipient(...)` fails loudly instead of silently
    dropping the v6 SKESK (real support for the RFC 9580 v6 SKESK +
    v6 PKESK combination is a registered follow-up); `verify_detached`
    keeps its `VerifyStatus` classification when a later signature
    packet is structurally corrupt; `lock`/`unlock` chmod the temp file
    to 0600 before the atomic swap and clean it up on failure.
  - Same-day round 3: the password verification rides inside the shared
    SKESK retry loop (the standalone round-2 entry lost the multi-SKESK
    retry, the shared S2K budget and the wrong-passphrase error class);
    `.password_v6(...).recipient(...)` rejects loudly; mailer value flags
    reject `--`-prefixed values and `--smtp-port` validates strictly;
    mailer file mode fails loudly on the four smtp flags it used to
    ignore; mailer attachment names extract the filename token instead
    of the whole Content-Disposition value; `scripts/interop_check.sh`
    uses `--pass-env` (the positional-passphrase calls predated the D1
    change and failed the symmetric direction falsely).
  - Same-day round 4 (diff review): mailer attachment names scan quoted
    values to the closing quote — `filename="a;b.pdf"` was truncated at
    the semicolon to "a"; a regression test pins the multi-SKESK retry ×
    verifiers combination that the verification rewire moved.
  - Round 5: the mailreader attachment-name extraction gets the same
    quote-aware scan (the twin of the mailer fix) — a quoted semicolon
    in an attacker-supplied Content-Disposition truncated the saved
    filename; the traversal whitelist is unaffected.
  - Key-path normalization (registered in round 11, resolved): a
    verifier whose signature carries an unknown hash algorithm now
    yields `(data, Failed)` on BOTH decryption paths (the key path used
    to re-raise with the data lost); `verify_cleartext` gets the same
    tolerance.
  - **Added:** `.password_v6(...).recipient(...)` now seals for real —
    v6 SKESKs ride alongside v6 PKESKs under one shared session key
    (RFC 9580 §10.3.2.1; the round-2 interim explicit rejection is
    replaced). The v4-recipient × v6-passphrase mix and an entry AEAD
    that mismatches the recipient ciphersuite still fail loudly.
  - Round 16 (final review): the mailer file-mode guard introduced in
    round 3 compared against the wrong default host ("localhost" vs the
    actual "127.0.0.1" default) and rejected the documented default
    file-mode delivery outright; the guard now matches the real defaults
    and still fails loudly on explicitly set smtp flags.
  - Round 7 (acceptance deep verification): the slow RFC 9580 A.5
    unlock test still expected the pre-typed-variant generic PgpError —
    its expectation drifted when the Oct-27 typed-variant round
    reclassified the AEAD unlock failure, and the `#skip`ed slow suite
    had not been run since. The catch accepts the typed WrongPassphrase
    now.
- RFC 9580 conformance + attack round 2026-11-19/20 (17 MUST-level gaps
  from a requirements-driven matrix, plus 4 attack hits against the fix
  boundary itself; full tables in `report-conformance-20261119.md`).
  Highlights:
  - **Breaking:** a signature whose packet stream declares an unknown
    critical packet tag (Type IDs 0–39) is rejected per RFC 9580 §4.3;
    tags 40–63 stay non-critical and are ignored (tag 21 Padding
    exempt).
  - **Breaking:** MD5 signatures verify as `Failed` outright, and
    SHA-1/RIPEMD-160 signatures made after 2020-01-01 (SHAttered) — or
    carrying no creation time at all, which cannot prove they are not
    recent — verify as `Failed` (RFC 9580 §9.5 MUST NOT validate).
  - **Breaking:** an Ed25519 signature over a hash with a digest below
    256 bits (SHA-224) is rejected on verification (RFC 9580
    §5.2.3.4), and RSA verification/signing/encryption refuses keys
    below 2048 bits (§12.4).
  - **Breaking:** a v6 secret key or v6 SKESK whose S2K derives through
    MD5/SHA-1/RIPEMD-160 is refused on the receiving side (§9.5), and
    issuing refuses SHA-1/RIPEMD-160 for new signatures.
  - **Breaking:** the v4-recipient cipher selection reads the recipient
    certificate's Preferred Symmetric Algorithms (strongest common AES
    wins, AES-256 fallback) instead of hard-coding AES-256.
  - A One-Pass Signature now pairs with the trailing signature (RFC
    9580 §5.2.5, Table 27): a signature disagreeing with the OPS in
    version row/type/hash/pub-algo is ignored for validation, the OPS
    state survives compression boundaries, an unparseable OPS voids
    the stream, and the generated nested bit is set (§5.4).
  - Issuer Fingerprint subpackets cross-check the version octet against
    the signature version (§5.2.3.35) and lock the length to the
    declared version (21/33); Issuer Key ID/Fingerprint bodies are
    exact-length in both subpacket areas.
  - v4 SKESK unwrapping derives the zero IV from the wrapping cipher's
    block size (CAST5/3DES legacy messages no longer fail as
    wrong-passphrase), a usage-0 secret key verifies its trailing
    2-octet checksum on import (§5.5.3, plaintext branch only), and
    RSA key generation normalizes p < q.
  - Marker packets are ignored inside decrypted payloads (§5.8), the
    password message path walks them the same way.
  - Attack-round hits fixed (the round deliberately attacked the fix
    boundary itself): the checksum gate had landed in the encrypted
    branch and broke every locked-key import (moved to the usage-0
    branch), OPS pairing did not survive compression layers, and the
    missing-creation-time weak-hash bypass above.
- The strict CI gate (`moon check --target all --deny-warn`) is clean
  again on the current toolchain: buffer writes use `write_bytesview`,
  the intentionally opaque public structs suppress the new
  `pub_struct_all_private` lint at package level, and an unused import
  plus two test warnings are removed. The MoonBit setup action pins the
  current upstream installer SHA-256 so CI and the release gate can
  install the toolchain.

### Changed

- **Breaking:** RSA key generation caps at 16384 bits (OpenSSH's limit;
  audit M3) on top of the 3072-bit floor — `generate_rsa_key` and the
  `keygen [bits]` CLI argument reject anything above.
- **Breaking:** `decrypt_binary_with_password` returns
  `(Bytes, VerifyStatus)` and takes an optional `verifiers` list (the
  password-path signature verification), and
  `pki.ecdh_anonymous_sender` raises with the other signature changes
  below — call sites either want the status or can `.0` it.
- **Breaking:** `ArmorType::encode`/`encode` and
  `OnePassSigPacket::to_body` raise now, and `utf8_bytes` validates its
  input: a lone surrogate used to abort the whole process inside core's
  encoder — uncatchable for embedders — and armor header values could
  carry CR/LF to forge armor lines. Both now fail with a catchable
  error (`armor/armor.mbt`, `primitives/util.mbt`).
- **Breaking:** `KeyRing::find_encryption_key`/`find_verification_key`
  take `now` as a required argument — the old `0` default silently
  skipped the expiry half of the lifecycle gate, and the omission was
  invisible at call sites. Callers should pass `@primitives.unix_now()`.
- **Breaking:** `PrivateKey::to_bytes`/`to_armored` refuse to serialize
  an unlocked key unless `allow_unlocked: true` is passed — an unlocked
  export writes the raw secret material to disk. Locked keys export
  unchanged.
- **Breaking:** RSA key generation refuses below 3072 bits (RFC 9580
  §12.4 says MUST NOT generate below 3072; the code previously accepted
  2048 while its own comment quoted the 3072 rule). Verification of
  smaller keys is unchanged. Measured cost: ~10 s per 3072-bit keygen
  (`pki/bench_test.mbt`).
- **Breaking (behavior):** `decrypt_and_verify` and the PGP/MIME body
  delivery described above return/emit canonicalized text where they
  previously returned the raw bytes; both changes align the delivered
  surface with the verified one.
- **Breaking:** `ImapClient` carries a `budget : LineBudget` field (512
  MiB session read cap); struct-literal constructions must supply it.
- Debug formatting of `SecretKeyPacket` and `SessionKey` is hand-written
  and redacted: `secret_material`/session keys render as lengths, never
  octets. The derived Debug printed live key material (an Ed25519 seed,
  RSA d/p/q/u) into any log or snapshot.
- Signature creation refuses MD5 (`make_document_signature_with`): the
  verification side already rejected MD5; a mint path that produced
  signatures this library itself fails was the lenient outlier. SHA-1
  stays mintable for legacy interop.
- RSA public keys from the wire must carry `3 <= e < n` with e odd: an
  attacker-minted `e = 1` key with a victim-shaped UID made every
  signature trivially forgeable for anyone who imported it.
- The per-message S2K budget computes in Int64 (a caller-supplied cap
  above 2^23 KiB overflowed the unit product negative and bypassed the
  clamp), and the budget parameter of the single-SKESK unwrap is
  required — a defaulted budget silently granted unlimited derivations
  to any future call site that forgot it.
- The C3 verification gate (signing-subkey cross-certification)
  reports `Failed` on a malformed embedded signature instead of raising;
  mailreader now persists per-folder UIDVALIDITY and refuses a `--fetch`
  against a different mailbox generation than the one last listed.
- **Breaking:** `serialize_packet_old` raises on unknown packet tags;
  the old-format header truncated the tag number and silently
  re-labeled `Unknown(70)` as tag 6 (PublicKey). Signature changes from
  `Bytes` to `Bytes raise`.
- **Breaking (behavior):** PGP/MIME delivers unsigned bodies byte-exact;
  only signature-covered bodies are canonicalized. The previous blanket
  canonicalization silently edited unsigned mail (stripped trailing
  spaces, forced a trailing CRLF).
- FETCH literals are capped at 64 MB (was 4 MB): a full-message
  `BODY.PEEK[]` fetch is one literal and real attachment mail exceeds
  4 MB, which made legitimate mail unfetchable. The 512 MiB cumulative
  session budget still bounds abuse, and headers stay KB-scale.
- `MailboxState::uidvalidity` widened to Int64: UIDVALIDITY is an
  unsigned 32-bit value and Int32 parsing turned every value >= 2^31
  into "unparsed", mismatching the stored generation and hard-rejecting
  legitimate sessions.

### Security

- Full line-by-line audit of cipher/, primitives/ and pki/ (the last
  unaudited packages) closed the coverage gap: RFC-level re-derivation
  of CFB/SEIPD/AEAD framing, GCM/EAX/OCB arithmetic, Argon2, BLAKE2b,
  CAST5, 3DES, the bigint layer and the curve/Ed/RSA surfaces found the
  key-unwrap constant-time outlier above and confirmed the rest clean.

- An expired primary key no longer decrypts to a working encryption path:
  `can_encrypt`/`encryption_packet_at` and both KeyRing `usable_at` gates
  only judged a subkey by its own binding, so a live encryption subkey
  kept a dead certificate encrypting. The primary's expiry now binds the
  whole certificate on the encryption side too (the verify path already
  did). Expiry arithmetic moved to Int64 over the unsigned wire domain —
  a legal lifetime crossing 2038 used to wrap negative and expire the
  key at creation, and a revocation dated past 2038 fired early.
- `add_user_id` re-certifying the first User ID silently dropped the Key
  Expiration Time: one natural operation turned an expired certificate
  into an immortal one, locally and on export. The re-issued
  certification inherits the expiry the way it already inherited key
  flags.
- A single unparseable ESK packet (a future version, an unknown S2K
  usage) aborted the whole message's decryption even when a later ESK
  would have opened it; RFC 9580 §10.3.2.1 says discard and continue. A
  legal v6 anonymous PKESK (size octet 0, §5.1.2/§5.1.8) was skipped
  outright, so a hidden recipient could never decrypt.
- Import now refuses mixed-generation certificates (v6 primary with a
  v4 subkey or the reverse): the message layer would wire a v3 PKESK to
  a v2 SEIPD, a pairing RFC 9580 Table 26 forbids and every recipient
  must discard.
- `verify_key_signature` checked unknown-critical subpackets but not the
  v6 fast-hash tag, accepting signatures gpg must reject (RFC 9580
  §5.2.4); the document-verification path already checked it.
- Verification answered `Ok` for signatures issued by a signing subkey
  without a valid embedded cross-certification — the issuing side
  refuses to create one and gpg refuses to trust one.
- The OCB key-dependent L table was built with one entry per message
  block; a 1 GiB tag-20 message allocated ~6.7e7 `Bytes` objects before
  any length gate. It is capped at 32 entries (every lookup is
  `l[ocb_ntz(i)]`, so 28 entries cover Int32-sized messages).
- mailreader archived mail signed by revoked or expired keys with exit
  code 0; only `Failed` aborted. `KeyRevoked` and `Expired` abort now.
- CLI passphrases moved off argv: `encpass`, `decpass`, `lock`,
  `unlock` (and the optional `decpriv` passphrase) take `--pass-env
  NAME` and read the environment variable, matching the example
  scripts; argv values land in shell history and `ps` output.

- Release smoke script synced to the `--pass-env` CLI: `ci_smoke.sh`
  still passed the passphrase as a positional argument in six places,
  which fails outright on the new CLI and would have broken the release
  gate at the next publish.
- SECURITY.md supported-versions table moved to 0.4.x (0.3.x and earlier
  end of life, matching the newest-line-only policy); it still said
  0.3.x after 0.4.0 shipped.
- THIRD-PARTY-NOTICES records the flate version actually pinned in
  `moon.mod` (0.9.0; the file's own sync rule was violated at 0.8.4).
- Armor version string regenerated per release line: `Version: moonpgp
  0.1.0` was still stamped on every cleartext signature and armor block
  while the module is at 0.4.0.
- Chinese README no longer claims its code blocks are executed by
  `moon test` (only `.mbt.md` files are literate-checked; the Chinese
  file is plain Markdown) and its examples are re-synced with the
  English blocks, including the package-qualified `PgpError` pattern.
- The scheduled OpenWiki workflow was removed: its inputs (openwiki/,
  AGENTS.md, CLAUDE.md) are deliberately kept out of the public
  repository, so a hosted run has no source to regenerate from and its
  pull request would try to add ignored files — the job could only ever
  fail. Regeneration happens locally via the openwiki-update skill.

### Security

- Key-lifecycle hardening after the B2 gate: imported User ID and
  subkey revocations are verified before acceptance (invalid ones are
  ignored, the earliest effective one wins), a newer imported
  certification can no longer clear an attached revocation, and a
  revocation that precedes its first certification
  (`UID || Revocation || Certification`) is buffered and attached when
  the binding appears. Revoked User IDs are filtered out of `user_id`,
  `self_signature` and recipient preference selection; `can_verify`
  now checks subkey revocation, signing purpose and
  cross-certification; the encryption gate checks primary-key
  revocation; a self-signature carrying an expiry without a creation
  time fails closed; and the clockless `now = 0` path treats
  lifetime-bound components as expired and active revocations as
  effective. Expiry generated on the primary key no longer leaks into
  independent subkey bindings.
- Password decryption shares a per-message KDF budget (S3): every SKESK
  attempt costs a full derivation before it can prove the passphrase
  wrong, so an ESK-stuffed message was a pre-authentication CPU
  amplifier — ~10 KB of attacker input bought minutes of victim CPU.
  Each attempt books its derivation work against the cumulative
  per-message budget (about three saturated Argon2 attempts, or roughly
  six gpg-default iterated derivations), and further attempts are
  refused explicitly once the line is crossed. Honest multi-recipient
  messages are unaffected.

## [0.4.0] - 2026-10-31

### Added

- CLI: `lock` and `unlock` subcommands — passphrase-protect or unprotect
  a stored secret key file, closing the key-management scenario's CLI
  gap (`keygen` writes an unprotected key; it can now be locked in
  place). `encpass` stamps the literal packet with the input's file
  name so encrypted backups keep a trace of their origin.
- Nightly CI job (`interop.yml`) running the live GnuPG interop scripts
  (`scripts/interop_check.sh`, `scripts/interop_aead_gpg.sh`) on a
  schedule instead of manual-only, plus `workflow_dispatch`.

### Fixed

- `KeyRing::find_verification_key` judged a signature's subkey by its
  siblings: a signature issued by a revoked or expired subkey passed
  the ring gate whenever some other signing subkey of the same key was
  healthy. The matched packet is now judged by its own binding,
  mirroring the encryption-side twin.
- Session-key encryption (`encrypt_to_session_key`) accepted non-AES
  ciphers, contradicting the "anything this library encrypts uses AES"
  guarantee; CAST5/3DES session keys are decryption-only there too.
- Malformed hashed-area subpackets silently downgraded lifecycle
  semantics: a wrong-length creation/expiration timestamp read as
  "never expires" and a body-less Key Flags subpacket read as "all
  capabilities". Wrong lengths are now a parse error; a present-but-
  empty Key Flags subpacket means no capability (fail-closed).
- Missing-capability differentials pin all of the above, plus two gaps
  the review found: ring-level expired/valid key selection, and the
  signing-subkey cross-certification refusal (8 new tests).

### Security

- The example mail scripts carry no real account addresses, key file
  paths or subkey ids any more; every account, key and credential is
  provided through environment variables with placeholder defaults, and
  the recipient's encryption subkey id is derived from the key file at
  runtime.

### Fixed — BZip2 truncated-stream crash (2026-10-28)

- A stream truncated mid-header crashed the process (out-of-bounds bit
  read) instead of raising: the 48-bit magic and 32-bit CRC reads in
  the decoder's wide bit reader skipped the bounds guard their narrow
  sibling has. Truncated input now raises the same malformed error.
  Found by the new hand-crafted malformed-bitstream tests.

### Added — test-completeness round (2026-10-28)

- 24 new tests pinning the extension features' failure modes, driven by
  a JEV review of what no existing test would catch: BZip2 malformed
  streams (stored block/stream CRC fields, randomized blocks, bad block
  magic and level digit, empty symbol map, bad group count, selector
  out of range and over budget, empty block, run overflow, invalid
  Huffman code — crafted bit for bit with a test-side bit writer),
  multi-User-ID expiry re-issuance, the v6 Direct Key signature stamp,
  explicit `created` stamps on every re-signing operation, locked-key
  refusals for the add-operations, the lifetime cap, v6 User ID
  revocation round-trips, primary-flag idempotency, and the
  cryptographic rejection of foreign-signed User ID revocations.
- `add_user_id` on an existing User ID now replaces its binding outright
  (the same last-certification-wins rule import applies), so a formerly
  revoked identity becomes usable again and the in-memory state matches
  what a round trip produces.
- `moon coverage analyze` uncovered-expression count for the three
  extension-round source files dropped from 41 to 13; the remainder are
  fail-closed guards reachable only with a fully forged multi-symbol
  Huffman table.

### Added — certificate extension round (2026-10-28)

- BZip2 decompression (RFC 9580 §9.4 algorithm 3) in pure MoonBit: the
  full block decode — symbol map, MTF-coded Huffman selectors, canonical
  Huffman, MTF/RLE2, inverse Burrows-Wheeler transform, leading run
  layer — with the block and stream CRCs verified on the way out. Mail
  that gpg emits under `--compress-algo bzip2` decrypts now; encoding
  stays ZIP/ZLIB-only and the output-side error says so explicitly.
  Live-verified against gpg 2.4.5 (`interop_gpg_bzip2_message.asc`).
- Subkey rotation for existing certificates: `add_encryption_subkey`
  (Curve25519Legacy ECDH on a v4 key, native X25519 on a v6 one) and
  `add_signing_subkey` (EdDSA legacy / native Ed25519, whose binding
  carries the cross-certification gpg requires).
- Expiry management: `set_expiry` re-issues every governing
  self-signature with a Key Expiration Time (0 clears it),
  `set_subkey_expiry` re-issues one binding by subkey id, and
  `KeyGenBuilder::expires` stamps the lifetime at generation time.
  gpg 2.4.5 shows the extended key with the exact requested expiry.
- User ID management: `add_user_id` certifies a new identity with the
  key's existing capability flags, `revoke_user_id` attaches a
  CertificationRevocation (reason 32, "User ID no longer valid") that
  survives export and re-import (gpg marks the identity `uid:r`),
  `set_primary_user_id` moves the Primary User ID flag, and
  `user_id()` now reports the flagged identity.
  `is_user_id_revoked` verifies the revocation cryptographically,
  lazily like key revocations. `UserIdBinding` gained a `revocation`
  field — a breaking change for external constructors, in line with the
  0.2.0 subkey-model change.
- gpg 2.4.5 live cross-checks (2026-10-28): it imports the extended
  certificates, signs through the added signing subkey (the
  cross-certification gate), encrypts to the added encryption subkey
  with moonpgp decrypting, lists the flagged User ID first, and marks
  the revoked one revoked.

### Added — open-source hygiene round (2026-10-28)

- SECURITY.md: supported versions, a private reporting channel via GitHub
  private vulnerability reporting, and an explicit end-of-life warning for
  0.1.0. Private vulnerability reporting is enabled on the repository, and
  a draft advisory covers the 0.1.0 subkey-injection flaw (fixed in 0.2.0).
- Release gate: the dispatchable **Release** workflow runs the full
  pipeline (fmt, strict check, build and test on all backends, smoke) and
  only then tags and publishes the GitHub Release, taking the notes from
  the CHANGELOG section of that version; `scripts/release_gate.sh` mirrors
  it locally. Released versions 0.2.0 and 0.3.0 got retroactive `v` tags
  and GitHub Releases.
- CONTRIBUTING.md, issue and pull-request templates, and the Contributor
  Covenant code of conduct.
- The README install sections (both languages) now ask for at least 0.2.0.

### Added — v6 dual-subkey generation and v6 subkey-revocation coverage (2026-10-26)

- `generate_ed25519_v6_key_with_signing_subkey` builds the gpg dual-subkey
  shape on a v6 certificate: a cert-only Ed25519 primary (self-signature
  key flags 0x01), an X25519 encryption subkey and an Ed25519 signing
  subkey whose v6 binding embeds a v6 Primary Key Binding
  (cross-certification, RFC 9580 §5.2.3.26 — a v6 key's self-signatures
  must be v6). With a cert-only primary, document signatures flow through
  the signing subkey, which makes the v6 embedded-signature branch (added
  with the R3 review fix) publicly reachable for the first time.
  `api/v6_signing_subkey_test.mbt` pins the shape end to end: flags, both
  bindings verifying, the embedded signature's v6 issuer fingerprint,
  signing-subkey issuer on detached signatures, and export/encryption
  round trips.
- v6 subkey revocation is covered too: `revoke_subkey` on a v6 key emits
  a version-6 SubkeyRevocation (no Issuer Key ID, the primary named by
  fingerprint in the hashed area), and the new test in
  `api/revocation_test.mbt` pins selection drop-out, decryption of mail
  that predates the revocation, and re-export survival.
- Interop boundary probed (2026-10-26): gpg 2.4.5 rejects v6 key and
  signature packets outright ("packet with unknown version 6"), so the
  gpg fixtures necessarily remain v4; v6 verification rests on the
  library's own cryptographic checks and round trips until a
  RFC 9580-capable GnuPG is available.

### Changed — performance: Argon2 permutation round in registers

- `argon2_round16` replaces the per-word `blamka_gb`/`argon2_round` pair:
  one P round now loads its 16 words into locals, runs the eight GB
  mixings with rotations inlined as shift-or (the old shape made ~640
  calls per 1 KiB block: 128 GB calls × 8 array round-trips plus a
  `rotr64` call per rotation), and stores back once. Math is unchanged —
  the RFC 9106 §5.3 KAT pass trace, the x/crypto vectors and the
  go-crypto 64 MiB S2K derive vectors all stay byte-identical. Measured
  for 64 MiB/t=3/p=4 on this machine (moon 0.1.20261023): native debug
  1.28s → 1.15s, native release 0.15s → 0.11s.
- **Stale baselines re-measured** (context for the 0.3.0-era notes): on
  the 2026-10-23 toolchain the core `BigInt::pow` is Montgomery with a
  4-bit window, and RSA-2048 keygen (`pki/bench_test.mbt`) measures
  0.9–1.9s wall including startup — the earlier ≈9.5s figure no longer
  reproduces, and with it the need to rework prime-candidate filtering.
  Argon2 64 MiB likewise measures 1.2–1.3s debug / 0.15s release before
  this change (the earlier ≈6.6s figure came from a different
  toolchain/machine state). Both recorded with the caveat that this
  machine's timings vary ~2× under background load; comparisons here
  were made by interleaving freshly built binaries.

## [0.3.0] - 2026-10-26

### Added / Changed — task 3 of the Jev-prioritized plan (2026-10-26)

- **v6 password shape in the encryption builder**: `.password_v6(pass)`
  adds a passphrase recipient as a v6 SKESK (AEAD + HKDF key separation)
  over a shared session key with a single v2 SEIPD payload — multiple
  passphrases get one SKESK each, options mirror
  `encrypt_with_password_v6` (`aead`, `argon2`, `passes`, `parallelism`,
  `memory_exp`; Argon2id by default). Mixing v4 (`.password`) and v6
  (`.password_v6`) shapes in one message is rejected. Under the hood
  `encrypt_with_password_v6` now delegates to the shared multi-recipient
  sealer (`seal_skesks_v6_with_passwords`).
- **Iterated S2K derivation streams instead of materializing** the
  ~54 MiB salt‖passphrase repetition: `primitives.hash_repetition` feeds
  the repetition through the streaming SHA-256/SHA-512/MD5/SHA-224/
  RIPEMD-160 forms (SHA-1/SHA-384 fall back to materializing). Measured
  on this machine: one 56 MB derivation 4s → ~1.8s, the two heaviest
  password tests 38.6s → 18.4s and 35.2s → 15.8s (≈2.2×); the remaining
  cost is the SHA-256 compression itself. RSA-2048 keygen (≈9.5s) and
  Argon2 64 MiB (≈6.6s) are bigint/BLAKE2-bound and unchanged — the
  recorded baselines for future optimization.

### Added — signing-subkey signing, closing the multi-subkey loop (2026-10-26, task 2b)

- Document signatures (`sign_detached` / `sign_inline` / `sign_and_encrypt`
  / `sign_cleartext*`) now choose their issuing component by certificate
  capability: a sign-capable primary keeps signing itself; a cert-only
  primary delegates to the last sign-capable bound subkey in wire order —
  the dual-subkey GnuPG shape this library can now both VERIFY (since N2)
  and PRODUCE. Certifications, bindings and revocations remain
  primary-issued (RFC 9580 §5.2.1). Revoked or expired primaries refuse
  to sign (their signatures would verify as rejected anyway).
- **Signing-subkey bindings embed the cross-certification** gpg requires:
  an Embedded Signature (subpacket 32) carrying the subkey's
  PrimaryKeyBinding (0x19) over the primary, carried in the unhashed area
  like gpg itself. Without it gpg refuses every signature from the subkey
  ("signing subkey is not cross-certified"). The PrimaryKeyBinding hash
  covers BOTH framed key packets (primary first) — the binding shape, not
  the direct-key shape; pinned empirically against gpg 2.4.5 and now by a
  fixture test that verifies gpg's own embedded signature.
- gpg 2.4.5 cross-verified in both directions: our subkey-issued detached
  signature imports and verifies as "Good signature", and we verify gpg's
  subkey-issued fixture signatures.
- `make_self_signature` gained a `key_flags` parameter (genuinely signed
  certify-only primaries, replacing in-memory flag surgery in tests).

### Added — revocation certificate generation (2026-10-26, task 2a of the Jev-prioritized plan)

- `revoke_key` / `revoke_subkey`: generate a primary-key (0x20) or subkey
  (0x28) revocation signature over the owner's key and return a revoked
  copy — every existing lifecycle gate (`is_revoked`, `can_encrypt`,
  `can_verify`, signature verification → `KeyRevoked`) sees it immediately,
  the revocation survives export/import, and decryption of pre-revocation
  mail keeps working.
- `generate_revocation_certificate`: the standalone armored `.rev` form
  (PUBLIC KEY BLOCK armor holding the signature, the shape gpg
  `--gen-revoke` emits); `PrivateKey::apply_revocation_certificate` /
  `PublicKey::apply_revocation_certificate` validate one cryptographically
  before applying — wrong-key or non-revocation certificates are rejected.
- `RevocationReason` (NoReason / Superseded / Compromised / Retired) with
  the reason + message subpacket (RFC 9580 §5.2.3.31).
- Cross-checked against gpg 2.4.5 in both directions during development:
  gpg imports our revoked certificate (marks the key revoked) and applies
  our standalone certificate; two interop tests pin gpg's own .rev file
  and a real gpg subkey-issued signature verifying as `KeyRevoked` after
  our subkey revocation.

### Fixed / Added — consolidation round (2026-10-26, task 1 of the Jev-prioritized plan)

- **Tag-20 AEAD containers decrypt on the private-key path** (found by the
  new GnuPG dual-subkey fixture): gpg 2.4 emits the 4880bis AEAD packet
  (tag 20) for recipients whose self-signature advertises the AEAD feature;
  `decrypt_with_private_key` / `decrypt_and_verify` used to recognize only
  SEIPD (tag 18). The ESK session key now opens the container directly,
  mirroring the password path's lenient GnuPG-interop handling.
- **Primary-key revocations survive re-export**: `PrivateKey::to_bytes` /
  `PublicKey::to_bytes` silently dropped `revocations`, so a round-tripped
  certificate lost its revocation status (`is_revoked` went back to false).
- **BZip2 honestly unsupported**: the old comment claimed "BZip2 is
  decode-only", which was never true — the registry's bzip2 package is a
  native libbz2 binding this pure-MoonBit library does not take. Comments
  and error messages now say "not implemented" in both directions, with
  regression tests.
- Real-GnuPG dual-subkey interop fixtures (Ed25519 cert-only primary +
  cv25519 encryption subkey + Ed25519 signing subkey; generation script
  `testdata/gen_gpg_dual_subkey_vectors.sh`): import keeps both subkeys, a
  signature issued by the signing subkey verifies, a gpg-encrypted message
  decrypts, and our encryption selects the encryption subkey — the
  multi-subkey model (N2) now has real-world data behind it.
- 12 targeted tests for coverage-report gaps: private import of a
  public-only bound subkey, same-UID re-certification (last wins),
  revocation packet attach/re-export, bare-v6 accessors, structural
  `encryption_key`, unlock no-op, wrong-passphrase error paths (cheap-S2K
  fixture), v6 password round-trip, literal-walk chains (OPS / algo-0 /
  ZIP), `verify_detached` armor shape errors, `NoVerifier` without a
  verifier, v6 session-key recovery.

## [0.2.0] - 2026-10-26

### Fixed — second review round N1–N10 (2026-10-26)

- **N1 (P1, security)**: a subkey packet without a SubkeyBinding signature
  is now rejected at import (RFC 9580 §10.1). Previously such a subkey was
  accepted and treated as encryption-capable with "all capabilities",
  so a subkey injected into a forwarded public key received the mail
  without any authentication by the primary key (probe-verified exploit).
- **N2**: transferable keys keep EVERY bound subkey (`PublicKey::subkeys :
  Array[SubkeyCert]` / `PrivateKey::subkeys : Array[SecretSubkeyCert]`,
  each carrying its own binding and revocation) instead of only the last
  one. Encryption selection judges each subkey by its own key flags, and
  document signatures issued by a signing subkey verify against the
  certificate. **Breaking**: replaces the `encryption_subkey` /
  `subkey_binding` / `subkey_revocation` fields.
- **N3**: persona (0x11) and casual (0x12) self-certifications bind a
  User ID like positive ones; keys certified only that way now import.
- **N4**: password decryption tries every SKESK in the message — the
  retry spans the payload decryption, so a wrong passphrase whose v4 SKESK
  unwraps to plausible garbage still falls through at the SEIPD integrity
  check. The encryption builder now seals to every configured passphrase
  (one SKESK each, shared session key) instead of silently using only the
  first, and the decryption builder tries all configured passphrases.
- **N5**: the decryption builder consults the configured verifiers even
  with several decryption keys (best-ranked status per gopenpgp's
  prioritizeSignatureErrors), instead of silently returning "no signature".
- **N6 (documented)**: old-format indeterminate-length packets consume the
  rest of the stream by design (go-crypto parity); the limitation is now
  documented at the parse site.
- **N7**: a cryptographically valid subkey signature is `Expired` (not
  `Ok`) when the primary key has expired.
- **N8**: v5 (RFC 4880bis draft) key packets are rejected at parse with a
  clear message instead of parsing and failing at first use.
- **N9**: `sign_inline` / `sign_and_encrypt` gained `file_name?` (default
  "message.txt"); the encryption builder passes its `file_name` through
  the sign+encrypt path too.
- **N10**: comment typo in `packet/sig.mbt` ("v0.16 subpacket" → type 16
  Issuer Key ID).
- Gates: 8 new regression tests (subkey injection, dual-subkey selection
  and subkey signing, persona/casual import, two-password messages,
  multi-key builder verification, expired-primary subkey signatures, v5
  rejection, file_name). `moon test` 414/414.

### Added — root facade package (2026-10-12)

- `import "justinwongcn/moonpgp"` now gives the complete high-level
  workflow directly (`@moonpgp.*`): the full `@api` surface (11 types, 27
  functions, `DEFAULT_MAX_DECOMPRESSED_BYTES`) re-exported via `pub using`,
  plus the option types used in those signatures (`@cipher.AeadMode`,
  `@compress.CompressedAlgo`, `@primitives.CipherAlgo` / `HashId`).
  Types keep their owning package, so methods resolve through the usual
  owner loading. Black-box acceptance tests cover the consumer workflow
  (password and key roundtrips, `pub(all)` enum pattern matching, builder
  chains, sign/verify). README / README.zh-CN.md quick-start updated.

### Changed — file splits, zero public-API change (2026-10-12)

- `api/key.mbt` (1227 lines) → `key.mbt` (types + accessors),
  `key_signing.mbt` (PKI adapters, self-signature machinery,
  `verify_key_signature`), `key_generate.mbt` (secret-key packet builders
  + the three `generate_*` entry points), `key_codec.mbt` (serialization
  + import parsing). All same-package `///|` block moves;
  `api/pkg.generated.mbti`: zero diff.
- `example/netmail/imap.mbt` (845 lines) → `imap.mbt` (client state +
  protocol state machine + session helpers), `imap_syntax.mbt`
  (logical-line/literal reading, quote/paren/atom scanners),
  `imap_fetch.mbt` (FETCH summaries + full-message fetch). The 627-line
  `imap_wbtest.mbt` is untouched; `example/netmail/pkg.generated.mbti`:
  zero diff.
- Gates: `moon check --target all --deny-warn` 0 errors / 0 warnings,
  `moon fmt --check` clean; native 389/389, wasm 381/381, js 381/381
  (previous baselines 385/377/377 + 4 new root-facade tests per target).

### Added — gopenpgp v3 gap closure (2026-10-11, plan
[`docs/plan-gap-closure-gopenpgp.md`](../docs/plan-gap-closure-gopenpgp.md))

- **Key lifecycle (M1)**: import-time cryptographic validation of every
  User-ID certification, subkey binding and (v6) Direct Key signature;
  `is_expired` / `is_revoked` / `can_encrypt` / `can_verify` on both key
  types (gopenpgp-aligned, `now = 0` disables time checks on the
  clockless targets); revocation signatures (0x20/0x28) parsed, verified
  lazily, and enforced at key selection; `KeyRing::find_encryption_key` /
  `find_verification_key` now take an optional `now`, consult key flags
  and cover all public-key algorithms (they were RSA-only).
- **Legacy symmetric ciphers (M2)**: self-implemented CAST5 (RFC 2144,
  KATs from Appendix B + OpenSSL cross-checks) and 3DES (FIPS 46-3,
  OpenSSL `des-ede3-ecb` cross-checks, EDE-degeneracy test), wired into
  the read side only: SEIPD v1 payloads, S2K derivation, usage-254/255
  secret-key unlocking, and GnuPG `--allow-old-cipher-algos` messages in
  both algorithms. Generation still emits AES only. Also fixed a latent
  bug the new fixtures exposed: the SEIPD v1 quick-check and inner-slice
  offsets were hardcoded to 16-byte blocks, so no 8-byte-block cipher
  (CAST5/3DES) could ever decrypt.
- **Session keys (M3)**: `SessionKey` type with validated construction,
  `generate_session_key`, bare-SEIPD `encrypt_to_session_key` /
  `decrypt_to_session_key` (out-of-band key), and
  `recover_session_key_with_password` / `recover_session_key_with_key`
  (gopenpgp `RetrieveSessionKey` analogs).
- **Compression (M4)**: optional ZIP/ZLIB compression on every
  encryption entry point and the builder (`EncryptionBuilder::compress`),
  output byte-verified by GnuPG; `DEFAULT_MAX_DECOMPRESSED_BYTES`
  (512 MiB) ceiling with `max_decompressed` overrides on the decrypt
  entry points and `DecryptionBuilder::max_decompressed`, enforced by
  allocation-bounded streaming decompression (flate limited inflate /
  chunked zlib decoder).
- **Multiple User IDs (M5)**: transferable keys carry every certified
  User ID (`user_ids : Array[UserIdBinding]`, wire order preserved,
  last certification per User ID wins); `user_id()` / `self_signature()`
  accessors keep the previous single-uid ergonomics; to_bytes re-emits
  all bindings. A GnuPG `--quick-add-uid` fixture guards the import.

### Changed (breaking)

- **Module renamed: `justinwongcn/openpgp` → `justinwongcn/moonpgp`**, and the
  flat layout replaced the `src/` layer. Import paths lose both the old module
  name and the intermediate directory:
  - `justinwongcn/openpgp/src/api` → `justinwongcn/moonpgp/api`
  - `justinwongcn/openpgp/src/mime` → `justinwongcn/moonpgp/mime`
  - `justinwongcn/openpgp/src/mail` → `justinwongcn/moonpgp/mail`
  - …and likewise for `primitives`, `armor`, `s2k`, `packet`, `cipher`, `pki`,
    `compress` and `interop`.
  Dependents must update `moon add justinwongcn/moonpgp` and every import path.
  The former `justinwongcn/openpgp@0.1.0` release is deprecated on mooncakes.io
  in favour of this module; no further versions will be published under it.
- `moon.mod` `repository` now points at `https://github.com/justinwongcn/moonpgp`.
- Documentation, CI and the interop scripts follow the new module name and the
  flat layout.

## [0.1.0] - 2026-10-08

First complete milestone: a pure-MoonBit OpenPGP (RFC 4880/9580) email
encryption, decryption, signing and verification library, interoperable with
GnuPG 2.4.5, OpenSSL 3.x, ProtonMail gopenpgp v3 and go-crypto v1.4.1.

### Added

- **ASCII Armor** — CRC-24 checksum, multi-block parsing, CRLF tolerance.
- **Packet engine** — RFC 9580 packet headers (old and new formats, partial
  lengths), PKESK v3 + v6, SKESK v4/v5/v6, PublicKey/SecretKey/SecretSubkey
  (v4 + v6), UserID, Signature v4 + v6 (with subpacket parsing), OnePassSig
  v3 + v6, Literal, Padding, Compressed, SEIPD v1 (MDC) and v2.
- **Symmetric encryption** — AES-128/192/256, OpenPGP-CFB with and without
  resync, MDC integrity protection.
- **S2K** — Simple / Salted / Iterated+Salted (SHA-256, SHA-1, RIPEMD-160,
  MD5) and Argon2 (specifier type 4, RFC 9580 §3.7.1.4).
- **Self-implemented primitives** (`primitives`) — BLAKE2b (RFC 7693),
  Argon2id (RFC 9106, v=0x13), HKDF-SHA256 (RFC 5869), with an explicit
  memory cap enforced *before* allocation when parsing untrusted messages.
- **RSA** — PKCS#1 v1.5 encryption, signing, verification, and key generation
  (Miller-Rabin, CRT, extended-Euclid modular inverse).
- **Ed25519** — EdDSA legacy (algorithm 22) signing/verification and key
  generation, self-implemented over `@bigint`.
- **X25519 / ECDH** — v6 (algorithm 25) native key wrap/unwrap with HKDF-SHA256
  (`info = "OpenPGP X25519"`) + AES-128 Key Wrap, addressed by fingerprint;
  Curve25519Legacy (algorithm 18) with the RFC 9580 §11.4 SHA-256 KDF and
  RFC 3394 key wrap in the PKESK v3 ephemeral-point format.
- **AEAD modes** — OCB (RFC 7253, MTI), EAX and GCM (RFC 9580
  §5.13.3–5.13.5), all three usable for v2 SEIPD, v5/v6 SKESK and usage-253
  secret keys.
- **v6 message encryption** — v6 PKESK (§5.1.2) + v2 SEIPD (§5.13.2) for v6
  X25519 subkeys, v6 SKESK (§5.3.2) for passphrases, v6 One-Pass Signatures,
  and the Features / Preferred AEAD Ciphersuites subpackets.
- **Key management** — transferable-key assembly/parsing, self-signatures and
  subkey binding signatures, passphrase locking/unlocking (usage 254 CFB and
  usage 253 AEAD + HKDF), armored import/export, keyring.
- **Signing** — inline, detached and cleartext (RFC 9580 §7) with text-mode
  CRLF normalisation.
- **Compression** — Compressed packet with ZIP (raw DEFLATE), ZLIB and
  uncompressed payloads; the decompressor supports dynamic Huffman coding.
- **MIME** — PGP/MIME (RFC 3156): `multipart/signed` construction and
  verification, `multipart/encrypted` parsing, RFC 5322 header parsing,
  Content-Type parameter parsing, Content-Transfer-Encoding decoding
  (base64/quoted-printable), byte-exact MIME tree parsing, body/attachment
  collection with gomime semantics, and one-shot `decrypt_mime` with callback
  delivery and the gopenpgp signature-status merge (Ok/NotSigned/NoVerifier/
  Failed).
- **Email assembly** (`mail`) — RFC 5322 headers (Date, Message-ID,
  atext-quoting addresses, RFC 2047 encoded words), multipart/mixed with the
  RFC 3156 §3 7-bit strategy, generalised `multipart/signed` over pre-built
  entities, and one-shot `build_encrypted_mail` (sign-then-encrypt).
- **Top-level API** — `pgp().encryption()/decryption()/key_generation()`
  builders and `KeyRing`.
- **CLI demo** — `cmd/main` with `keygen`, `edkeygen`, `v6keygen`, `encpass`,
  `decpass`, `encpub`, `decpriv`, `sign` and `verify` subcommands.
- **Examples** — `example/mailer` (SMTP submission over implicit TLS 465 or
  STARTTLS 587, with certificate pinning), `example/mailreader` (IMAP4rev1
  subset client) and `example/netmail` (wire transports).
- **Interoperability test suite** — GnuPG 2.4.5 in both directions, OpenSSL
  3.x, gopenpgp v3 test vectors, go-crypto v1.4.1 differentials, RFC 9580
  Appendix A.4/A.5/A.8–A.12, RFC 9106 §5.3, RFC 7693, RFC 5869, RFC 4493 and
  RFC 3394 Appendix B known-answer tests.
- **Documentation** — English and Chinese READMEs, plus
  `THIRD-PARTY-NOTICES.md` recording every dependency and test-vector source
  with its license.
- **CI / release tooling** — `scripts/acceptance.sh`,
  `scripts/interop_check.sh`, `scripts/interop_aead_gpg.sh`.

### Known limitations

- Ed25519/X25519 field arithmetic is **not constant time**; see the security
  notes in the README.
- The Argon2 fixtures from RFC 9580 Appendix A.5/A.12 are `#skip`ped by
  default because each derivation allocates 2 GiB.
- wasm-gc has no platform entropy source, so the 100 tests that generate key
  material (keygen, random IV/salt, Argon2) cannot run there; native, wasm and
  js run the full suite.
- `example/netmail` (and therefore the SMTP/IMAP transports) is native-only
  and is demo/test infrastructure rather than published library API.
