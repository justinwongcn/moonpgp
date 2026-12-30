///|
/// Serialize to binary packets: SecretKey || [revocation] ||
/// [DirectKeySig] || [UserID || cert] || [SecretSubkey || binding ]. A v6
/// key without a User ID writes only the Direct Key signature.
/// Serialize the transferable private key. `allow_unlocked~` gates the
/// dangerous state (audit F17): an UNLOCKED key serializes its raw secret
/// material (an Ed25519 seed, RSA d/p/q/u) — exactly what `lock` exists
/// to keep off disk — so exporting one requires the explicit opt-in,
/// matching the weight the lock/unlock state machine already carries.
/// Locked keys are unaffected: their material is encrypted on the wire.
pub fn PrivateKey::to_bytes(
  self : PrivateKey,
  allow_unlocked~ : Bool = false,
) -> Bytes raise {
  // The gate needs EVERY component locked (hacker-round E1): is_locked's
  // "any component" semantics let a mixed certificate export its
  // plaintext components by default.
  guard allow_unlocked || self.is_fully_locked() else {
    @error.fail(
      "api: refusing to export a private key with unlocked components (their secret material would be written in plaintext); pass allow_unlocked=true if this is intentional, or lock the key first",
    )
  }
  let w = @packet.Writer::new()
  w.bytes(
    @packet.serialize_packet(
      @packet.SecretKey,
      self.primary.to_body().exact_view(),
    ).exact_view(),
  )
  // Primary-key revocations sit straight after the primary key, before
  // any Direct Key signature or User ID (RFC 9580 §10.1.1/§10.1.3;
  // consolidation fix: these were silently dropped on re-export, so a
  // round-tripped certificate lost its revocation status).
  for r in self.revocations {
    w.bytes(
      @packet.serialize_packet(@packet.Signature, r.to_body().exact_view()).exact_view(),
    )
  }
  match self.direct_signature {
    Some(b) =>
      w.bytes(
        @packet.serialize_packet(@packet.Signature, b.to_body().exact_view()).exact_view(),
      )
    None => ()
  }
  // Emit every certified User ID with its own certification (M5). A
  // bare v6 key emits none here; its Direct Key signature was already
  // written above.
  for binding in self.user_ids {
    let uid = @primitives.utf8_bytes(binding.user_id)
    w.bytes(
      @packet.serialize_packet(@packet.UserId, uid.exact_view()).exact_view(),
    )
    w.bytes(
      @packet.serialize_packet(
        @packet.Signature,
        binding.self_signature.to_body().exact_view(),
      ).exact_view(),
    )
    match binding.revocation {
      Some(r) =>
        w.bytes(
          @packet.serialize_packet(@packet.Signature, r.to_body().exact_view()).exact_view(),
        )
      None => ()
    }
  }
  for c in self.subkeys {
    w.bytes(
      @packet.serialize_packet(
        @packet.SecretSubkey,
        c.secret.to_body().exact_view(),
      ).exact_view(),
    )
    w.bytes(
      @packet.serialize_packet(
        @packet.Signature,
        c.binding.to_body().exact_view(),
      ).exact_view(),
    )
    match c.revocation {
      Some(r) =>
        w.bytes(
          @packet.serialize_packet(@packet.Signature, r.to_body().exact_view()).exact_view(),
        )
      None => ()
    }
  }
  w.to_bytes()
}

///|
/// Export as ASCII-armored private key block.
pub fn PrivateKey::to_armored(
  self : PrivateKey,
  allow_unlocked~ : Bool = false,
) -> String raise {
  @armor.PrivateKey.encode(self.to_bytes(allow_unlocked~).exact_view())
}

///|
/// The Preferred AEAD Ciphersuites advertised by a key as (cipher, AEAD)
/// id pairs, most preferred first (RFC 9580 §5.2.3.15). Reads the
/// self-signature first, then the Direct Key signature of a v6 key, and
/// returns an empty list when the key advertises none.
pub fn PublicKey::preferred_aead(self : PublicKey) -> Array[(Int32, Int32)] {
  match self.self_signature().preferred_aead() {
    Some(list) => if !list.is_empty() { return list }
    None => ()
  }
  match self.direct_signature {
    Some(sig) =>
      match sig.preferred_aead() {
        Some(list) => return list
        None => ()
      }
    None => ()
  }
  []
}

///|
/// True when the key advertises v2 SEIPD support in its Features
/// subpacket (RFC 9580 §5.2.3.32).
pub fn PublicKey::supports_seipd_v2(self : PublicKey) -> Bool {
  if self.self_signature().supports_seipd_v2() {
    return true
  }
  match self.direct_signature {
    Some(sig) => sig.supports_seipd_v2()
    None => false
  }
}

///|
/// Public half to binary packets.
pub fn PublicKey::to_bytes(self : PublicKey) -> Bytes raise {
  let w = @packet.Writer::new()
  w.bytes(
    @packet.serialize_packet(
      @packet.PublicKey,
      self.primary.to_body().exact_view(),
    ).exact_view(),
  )
  // Primary-key revocations sit straight after the primary key (see
  // PrivateKey::to_bytes).
  for r in self.revocations {
    w.bytes(
      @packet.serialize_packet(@packet.Signature, r.to_body().exact_view()).exact_view(),
    )
  }
  match self.direct_signature {
    Some(b) =>
      w.bytes(
        @packet.serialize_packet(@packet.Signature, b.to_body().exact_view()).exact_view(),
      )
    None => ()
  }
  // Emit every certified User ID with its own certification (M5). A
  // bare v6 key emits none here; its Direct Key signature was already
  // written above.
  for binding in self.user_ids {
    let uid = @primitives.utf8_bytes(binding.user_id)
    w.bytes(
      @packet.serialize_packet(@packet.UserId, uid.exact_view()).exact_view(),
    )
    w.bytes(
      @packet.serialize_packet(
        @packet.Signature,
        binding.self_signature.to_body().exact_view(),
      ).exact_view(),
    )
    match binding.revocation {
      Some(r) =>
        w.bytes(
          @packet.serialize_packet(@packet.Signature, r.to_body().exact_view()).exact_view(),
        )
      None => ()
    }
  }
  for c in self.subkeys {
    w.bytes(
      @packet.serialize_packet(
        @packet.PublicSubkey,
        c.key.to_body().exact_view(),
      ).exact_view(),
    )
    w.bytes(
      @packet.serialize_packet(
        @packet.Signature,
        c.binding.to_body().exact_view(),
      ).exact_view(),
    )
    match c.revocation {
      Some(r) =>
        w.bytes(
          @packet.serialize_packet(@packet.Signature, r.to_body().exact_view()).exact_view(),
        )
      None => ()
    }
  }
  w.to_bytes()
}

///|
/// Export as ASCII-armored public key block.
pub fn PublicKey::to_armored(self : PublicKey) -> String raise {
  @armor.PublicKey.encode(self.to_bytes().exact_view())
}

///|
fn packets_of(data : BytesView) -> Array[@packet.RawPacket] raise {
  @packet.parse_packets(data)
}

///|
/// One subkey as it appeared on the wire during a transferable-key walk:
/// the public half, the secret packet when the wire carried one, and the
/// binding/revocation signatures that followed it.
priv struct ParsedSubkey {
  public : @packet.PublicKeyPacket
  secret : @packet.SecretKeyPacket?
  mut binding : @packet.SignaturePacket?
  mut revocation : @packet.SignaturePacket?
}

///|
/// The result of walking a transferable key's packets once, shared by the
/// public and private import paths so the two cannot disagree about what
/// the wire said.
priv struct ParsedKey {
  primary_pub : @packet.PublicKeyPacket
  primary_secret : @packet.SecretKeyPacket?
  user_ids : Array[UserIdBinding]
  direct : @packet.SignaturePacket?
  subkeys : Array[ParsedSubkey]
  revocations : Array[@packet.SignaturePacket]
}

///|
/// Walk the packet stream of a transferable key once: primary packet,
/// User IDs with their certifications, the Direct Key signature, every
/// subkey with its own binding (and revocation), and primary-key
/// revocations. Bindings and revocations attach to the most recent
/// subkey, so a normal `Subkey || Binding [|| Revocation]` sequence pairs
/// correctly no matter how many subkeys the certificate carries (N2).
fn parse_transferable(packets : Array[@packet.RawPacket]) -> ParsedKey raise {
  let mut primary_pub : @packet.PublicKeyPacket? = None
  let mut primary_secret : @packet.SecretKeyPacket? = None
  // User IDs pair with the certification that follows them (wire order;
  // a later certification of the same User ID replaces the earlier one).
  let bindings : Array[UserIdBinding] = []
  // uid → position in `bindings`; keeps last-wins replacement O(1). The
  // old full-scan made N certifications O(N²) before any signature
  // verification ran — minutes of CPU for a few MB of hostile armor (F5).
  let uid_index : Map[String, Int32] = Map([], capacity=16)
  // A CertificationRevocation can precede the first certification that
  // creates its binding (`UID || Revocation || Certification`). Verified
  // revocations are buffered per User ID here and attached when that
  // binding first appears; the earliest-effective rule still applies.
  let pending_revocations : Map[String, @packet.SignaturePacket] = Map(
    [],
    capacity=4,
  )
  let mut pending_uid : String? = None
  let mut direct : @packet.SignaturePacket? = None
  let subkeys : Array[ParsedSubkey] = []
  let revocations : Array[@packet.SignaturePacket] = []
  for p in packets {
    match p.tag() {
      @packet.PublicKey =>
        primary_pub = Some(
          @packet.PublicKeyPacket::parse(p.body().exact_view()),
        )
      @packet.SecretKey => {
        let sk = @packet.SecretKeyPacket::parse(p.body().exact_view())
        primary_pub = Some(sk.public)
        primary_secret = Some(sk)
      }
      @packet.UserId =>
        // Lossy on purpose: a key with an undecodable User ID stays usable
        // for its subkeys (gopenpgp keeps raw bytes; we keep a best-effort
        // string instead of failing the whole key).
        pending_uid = Some(@utf8.decode_lossy(p.body().exact_view()))
      @packet.Signature => {
        let s = @packet.SignaturePacket::parse(p.body().exact_view())
        match s.sig_type() {
          // All four self-certification types 0x10-0x13 bind the User ID
          // (N3): gpg keys certified as casual/persona self-sigs are just
          // as much transferable keys as positive ones.
          @packet.PositiveCertification
          | @packet.GenericCertification
          | @packet.PersonaCertification
          | @packet.CasualCertification => {
            // B2.1: a transferable key may carry certifications made by
            // other people. They are not self-signatures: letting one
            // overwrite the real certification made the whole import
            // fail when it was validated against the primary key. Filter
            // them out before the pending-UID check so an unrelated
            // certification is simply ignored.
            let self_candidate = match primary_pub {
              Some(primary) => certification_claims_primary(s, primary)
              None => false
            }
            if !self_candidate {
              continue
            }
            let uid = match pending_uid {
              Some(u) => u
              // A certification before any User ID cannot be bound to
              // anything; keys are not required to interleave, so treat
              // it as an unbound stray and reject the import (strict).
              None =>
                @error.fail("api: certification without a preceding user id")
            }
            let cert = UserIdBinding::{
              user_id: uid,
              self_signature: s,
              revocation: None,
            }
            // The newest certification of a User ID wins (gpg semantics,
            // B1.1): replaying an OLDER self-signature must not roll back
            // key flags or expiry, so a late-arriving stale cert is
            // ignored instead of overwriting the current one.
            match uid_index.get(uid) {
              Some(i) =>
                if certification_is_newer(s, bindings[i].self_signature) {
                  // A newer certification supersedes the old one, but a
                  // revocation already attached to an imported binding is
                  // never cleared by importing another certification:
                  // replaying/re-importing certifications cannot revive a
                  // revoked User ID. Reviving requires explicit local
                  // re-certification via `add_user_id`, which emits a fresh
                  // binding without the revocation.
                  bindings[i] = { ..cert, revocation: bindings[i].revocation, }
                }
              None => {
                let pending_revocation = pending_revocations.remove_and_get(uid)
                uid_index.set(uid, bindings.length())
                bindings.push({ ..cert, revocation: pending_revocation, })
              }
            }
          }
          @packet.DirectSignature =>
            // Keep the newer Direct Key signature (B1.1): replaying an
            // older Direct Key signature must not roll back expiry or
            // flags.
            match direct {
              Some(cur) => if signature_is_newer(s, cur) { direct = Some(s) }
              None => direct = Some(s)
            }
          @packet.CertificationRevocation =>
            // The revocation of the certification just seen: attach it to
            // the matching User ID binding so it survives re-export and
            // `is_user_id_revoked` can verify it lazily. Only a
            // cryptographically valid revocation is accepted, and among
            // valid ones the earliest-effective survives: a forged or
            // future-dated revocation cannot erase or delay a real one.
            // If the revocation precedes the first certification that
            // creates its binding (`UID || Revocation || Certification`),
            // buffer it per User ID until that binding is created.
            match pending_uid {
              Some(uid) => {
                let valid = match primary_pub {
                  Some(primary) =>
                    verify_key_signature(s, primary, primary, user_id=uid) catch {
                      _ => false
                    }
                  None => false
                }
                if valid {
                  match uid_index.get(uid) {
                    Some(i) => {
                      let kept = keep_earlier_revocation(
                        bindings[i].revocation,
                        s,
                      )
                      bindings[i] = { ..bindings[i], revocation: Some(kept), }
                    }
                    None => {
                      let kept = keep_earlier_revocation(
                        pending_revocations.get(uid),
                        s,
                      )
                      pending_revocations.set(uid, kept)
                    }
                  }
                }
              }
              None => ()
            }
          @packet.SubkeyBinding =>
            // A binding after the last subkey re-binds it, but only when
            // it is newer (B1.1): replaying an older still-valid binding
            // must not roll back the subkey's expiry or flags.
            if subkeys.length() > 0 {
              let last = subkeys[subkeys.length() - 1]
              match last.binding {
                Some(cur) =>
                  if signature_is_newer(s, cur) {
                    last.binding = Some(s)
                  }
                None => last.binding = Some(s)
              }
            }
          @packet.KeyRevocation => revocations.push(s)
          @packet.SubkeyRevocation =>
            // Only a revocation that verifies over (primary, subkey) is
            // kept; an invalid one never displaces an existing valid
            // revocation. Among valid revocations the earliest-effective
            // one wins so a later future-dated revocation cannot delay an
            // already-effective one.
            if subkeys.length() > 0 {
              let last = subkeys[subkeys.length() - 1]
              let valid = match primary_pub {
                Some(primary) =>
                  verify_key_signature(s, primary, last.public) catch {
                    _ => false
                  }
                None => false
              }
              if valid {
                match last.revocation {
                  None => last.revocation = Some(s)
                  Some(cur) =>
                    if revocation_is_earlier(s, cur) {
                      last.revocation = Some(s)
                    }
                }
              }
            }
          // CertificationRevocation withdrawals are not modeled.
          _ => ()
        }
      }
      @packet.PublicSubkey =>
        subkeys.push(ParsedSubkey::{
          public: @packet.PublicKeyPacket::parse(p.body().exact_view()),
          secret: None,
          binding: None,
          revocation: None,
        })
      @packet.SecretSubkey => {
        let sk = @packet.SecretKeyPacket::parse(p.body().exact_view())
        subkeys.push(ParsedSubkey::{
          public: sk.public,
          secret: Some(sk),
          binding: None,
          revocation: None,
        })
      }
      _ => ()
    }
  }
  match primary_pub {
    Some(p) =>
      ParsedKey::{
        primary_pub: p,
        primary_secret,
        user_ids: bindings,
        direct,
        subkeys,
        revocations,
      }
    None => @error.fail("api: no key packet found")
  }
}

///|
/// Structural requirements plus cryptographic validation of everything
/// the key model relies on — shared by the public and private import
/// paths so neither can accept what the other rejects.
fn check_transferable(parsed : ParsedKey) -> Unit raise {
  // RFC 9580 §5.2.3.10: a v6 key must carry a valid Direct Key
  // signature before it may be used. A v6 key without a User ID uses
  // that signature as its key-level self-signature.
  if parsed.primary_pub.version() >= 6 && parsed.direct is None {
    @error.fail("api: v6 key has no direct-key signature")
  }
  // Only a bare key (no User ID) may rely on its Direct signature
  // alone; every certified User ID must carry a certification.
  if parsed.user_ids.is_empty() && parsed.direct is None {
    @error.fail("api: key has no self-signature")
  }
  validate_key_signatures(
    parsed.primary_pub,
    parsed.user_ids,
    parsed.direct,
    parsed.subkeys,
  )
}

///|
/// Import-time structural and cryptographic validation, then assembly
/// into a `PublicKey`.
fn build_public(packets : Array[@packet.RawPacket]) -> PublicKey raise {
  let parsed = parse_transferable(packets)
  check_transferable(parsed)
  let subkeys : Array[SubkeyCert] = []
  for s in parsed.subkeys {
    // N1: validation above guarantees the binding exists and verifies.
    subkeys.push(SubkeyCert::{
      key: s.public,
      binding: s.binding.unwrap(),
      revocation: s.revocation,
    })
  }
  PublicKey::{
    primary: parsed.primary_pub,
    user_ids: parsed.user_ids,
    direct_signature: parsed.direct,
    subkeys,
    revocations: parsed.revocations,
  }
}

///|
/// Import-time cryptographic validation (M1): every signature the key
/// model relies on must verify over the material it certifies. Revocation
/// signatures are excluded — their validity is time-dependent and they
/// are verified lazily by `is_revoked`.
fn validate_key_signatures(
  primary : @packet.PublicKeyPacket,
  bindings : Array[UserIdBinding],
  direct : @packet.SignaturePacket?,
  subkeys : Array[ParsedSubkey],
) -> Unit raise {
  for b in bindings {
    let ok = verify_key_signature(
      b.self_signature,
      primary,
      primary,
      user_id=b.user_id,
    ) catch {
      _ => false
    }
    if !ok {
      @error.fail("api: user id self-signature does not verify over the key")
    }
  }
  match direct {
    Some(d) => {
      let ok = verify_key_signature(d, primary, primary, direct=true) catch {
        _ => false
      }
      if !ok {
        @error.fail("api: direct-key signature does not verify over the key")
      }
    }
    None => ()
  }
  for s in subkeys {
    // C1: uniform generations are a certificate invariant. A v6 primary
    // with a v4 subkey (or the reverse) makes the message layer wire a v3
    // PKESK to a v2 SEIPD — a pairing RFC 9580 Table 26 forbids and every
    // recipient discards, i.e. a certificate nobody can be written to.
    // The builder enforces this at key-build time; import re-checks
    // because certificates arrive from the outside world.
    guard s.public.version() == primary.version() else {
      @error.fail(
        "api: subkey packet version \{s.public.version()} does not match primary key version \{primary.version()} (RFC 9580 Table 26)",
      )
    }
    // N1 (RFC 9580 §10.1): a transferable subkey MUST carry a binding
    // signature. Accepting an unbound subkey let a subkey injected into a
    // forwarded certificate be treated as encryption-capable without any
    // authentication by the primary key.
    let b = match s.binding {
      Some(b) => b
      None =>
        @error.fail("api: subkey has no binding signature (RFC 9580 §10.1)")
    }
    let ok = verify_key_signature(b, primary, s.public) catch { _ => false }
    if !ok {
      @error.fail("api: subkey binding signature does not verify over the key")
    }
  }
}

///|
/// Parse a transferable public key from binary packets.
pub fn PublicKey::from_bytes(data : BytesView) -> PublicKey raise {
  build_public(packets_of(data))
}

///|
/// Parse a transferable private key from binary packets. The secret
/// material stays in whatever state the wire had it (locked or unlocked);
/// use `PrivateKey::unlock` for locked keys.
pub fn PrivateKey::from_bytes(data : BytesView) -> PrivateKey raise {
  let parsed = parse_transferable(packets_of(data))
  check_transferable(parsed)
  let primary = match parsed.primary_secret {
    Some(p) => p
    None => @error.fail("api: no secret key packet found")
  }
  // A private certificate may carry public-only subkeys (an export that
  // skipped some secret material); they are validated like any other
  // subkey but contribute no usable secret here.
  let subkeys : Array[SecretSubkeyCert] = []
  for s in parsed.subkeys {
    let secret = match s.secret {
      Some(sk) => sk
      None => continue
    }
    subkeys.push(SecretSubkeyCert::{
      secret,
      binding: s.binding.unwrap(),
      revocation: s.revocation,
    })
  }
  PrivateKey::{
    primary,
    user_ids: parsed.user_ids,
    direct_signature: parsed.direct,
    subkeys,
    revocations: parsed.revocations,
  }
}

///|
/// Parse an armored key block (public or private) into a PrivateKey when
/// it carries secret material.
///
/// # Example
///
/// ```mbt check
/// test "armor round trip preserves the fingerprint" {
///   let key = @api.generate_ed25519_key("A <a@example.com>")
///   // Fresh keys are unlocked: exporting one needs the explicit opt-in
///   // (audit F17) — or lock it first.
///   let re = @api.PrivateKey::from_armored(key.to_armored(allow_unlocked=true))
///   assert_eq(re.fingerprint(), key.fingerprint())
/// }
/// ```
pub fn PrivateKey::from_armored(text : String) -> PrivateKey raise {
  // Refuse to silently drop keys (audit api4): @armor.decode returns the
  // FIRST block, and a concatenated keyring — `cat a.asc b.asc > ring.asc`,
  // the gpg --import everyday shape — used to import one key and bury the
  // rest. decode_all scans the whole text; extra KEY blocks fail loudly
  // (decoy Message/Signature blocks stay tolerated as garbage, matching
  // decode's documented first-block scan).
  let blocks = @armor.decode_all(text)
  let mut extra = 0
  for b in blocks {
    if b.armor_type() is (@armor.PublicKey | @armor.PrivateKey) {
      extra = extra + 1
    }
  }
  guard extra <= 1 else {
    @error.malformed(
      "api: armored text contains \{extra} key blocks; import them one file per key",
    )
  }
  let block = @armor.decode(text)
  match block.armor_type() {
    @armor.PrivateKey => PrivateKey::from_bytes(block.data().exact_view())
    _ => @error.fail("api: not a private key armor block")
  }
}

///|
/// Parse an armored key block into a public key; a private-key block is
/// accepted and stripped to its public half.
pub fn PublicKey::from_armored(text : String) -> PublicKey raise {
  // Same multi-key refusal as PrivateKey::from_armored (audit api4).
  let blocks = @armor.decode_all(text)
  let mut extra = 0
  for b in blocks {
    if b.armor_type() is (@armor.PublicKey | @armor.PrivateKey) {
      extra = extra + 1
    }
  }
  guard extra <= 1 else {
    @error.malformed(
      "api: armored text contains \{extra} key blocks; import them one file per key",
    )
  }
  let block = @armor.decode(text)
  match block.armor_type() {
    @armor.PublicKey => PublicKey::from_bytes(block.data().exact_view())
    @armor.PrivateKey =>
      PrivateKey::from_bytes(block.data().exact_view()).to_public()
    _ => @error.fail("api: not a key armor block")
  }
}

///|
/// True when a certification claims to have been issued by the primary
/// key itself (B2.1). This is only a candidate filter: the surviving
/// self-signature is still cryptographically verified by
/// `validate_key_signatures`. v6 never falls back to the unauthenticated
/// Issuer Key ID; it requires the certified Issuer Fingerprint.
fn certification_claims_primary(
  sig : @packet.SignaturePacket,
  primary : @packet.PublicKeyPacket,
) -> Bool raise {
  if sig.version() != primary.version() {
    return false
  }
  match
    @packet.find_subpacket(
      sig.hashed_subpackets,
      @packet.SIGSUB_ISSUER_FINGERPRINT,
    ) {
    Some(fp) => {
      let expected = primary.fingerprint()
      fp.length() == expected.length() + 1 &&
      fp[0].to_int() == primary.version() &&
      fp[1:fp.length()].to_owned().equal(expected)
    }
    None =>
      if primary.version() == 4 {
        match sig.issuer_key_id() {
          Some(id) => id.equal(primary.key_id())
          None => false
        }
      } else {
        false
      }
  }
}

///|
/// A signature's creation time as its unsigned 32-bit wire value (F09):
/// timestamps past 2038 arrive as negative Int32s and must order after
/// every pre-2038 stamp.
fn creation_u32(sig : @packet.SignaturePacket) -> Int64? {
  match sig.creation_time() {
    Some(t) => Some(u32_secs(t))
    None => None
  }
}

///|
/// True when `candidate` supersedes `current` as the governing signature
/// of a component (B1.1): the later unsigned creation time wins. A
/// signature without a creation subpacket never supersedes one that
/// carries it, and equal times keep the first-seen one, so a replay or a
/// byte-for-byte duplicate cannot flip the choice.
fn signature_is_newer(
  candidate : @packet.SignaturePacket,
  current : @packet.SignaturePacket,
) -> Bool {
  match (creation_u32(candidate), creation_u32(current)) {
    (Some(a), Some(b)) => a > b
    (Some(_), None) => true
    _ => false
  }
}

///|
/// True when `candidate` supersedes `current` as the governing
/// certification of one User ID (B1.1).
fn certification_is_newer(
  candidate : @packet.SignaturePacket,
  current : @packet.SignaturePacket,
) -> Bool {
  signature_is_newer(candidate, current)
}

///|
/// True when `candidate` is an earlier-effective revocation than
/// `current`: the earliest valid revocation must survive so an appended
/// future-dated one cannot delay it. Undated revocations count as
/// immediately effective (earliest); equal times keep the first-seen one.
fn revocation_is_earlier(
  candidate : @packet.SignaturePacket,
  current : @packet.SignaturePacket,
) -> Bool {
  match (creation_u32(candidate), creation_u32(current)) {
    (Some(a), Some(b)) => a < b
    (None, Some(_)) => true
    _ => false
  }
}

///|
/// Keep the earliest-effective revocation among `current` and a freshly
/// verified `candidate`; equal timestamps keep the first-seen one.
fn keep_earlier_revocation(
  current : @packet.SignaturePacket?,
  candidate : @packet.SignaturePacket,
) -> @packet.SignaturePacket {
  match current {
    None => candidate
    Some(cur) =>
      if revocation_is_earlier(candidate, cur) {
        candidate
      } else {
        cur
      }
  }
}
