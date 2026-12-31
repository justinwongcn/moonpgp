///|
/// Key lifecycle (M1): expiry, revocation and capability checks aligned
/// with gopenpgp's `Key.IsExpired / IsRevoked / CanEncrypt / CanVerify`.
///
/// Every function takes `now` as seconds since the Unix epoch. `now = 0`
/// means the clock is unknown (the non-native targets have no clock:
/// `@primitives.unix_now` yields 0 there), and is treated FAIL-CLOSED:
/// any component that declares an expiry statement (a nonzero Key
/// Expiration Time or Signature Expiration Time) is treated as expired,
/// because an unknown clock cannot prove it is still live. Components
/// with no expiry declaration stay usable. Revocations are unaffected by
/// the clock: `now = 0` still validates them cryptographically and treats
/// them as already effective.

///|
/// Key flag bits (RFC 9580 §5.2.3.29). The capability masks used here
/// span octet 0 only, where all the classic capabilities live.
const FLAG_CERTIFY : Int32 = 0x01

///|
const FLAG_SIGN : Int32 = 0x02

///|
const FLAG_ENCRYPT_COMM : Int32 = 0x04

///|
const FLAG_ENCRYPT_STORAGE : Int32 = 0x08

///|
const FLAG_ENCRYPT : Int32 = FLAG_ENCRYPT_COMM | FLAG_ENCRYPT_STORAGE

///|
const FLAG_SIGN_OR_CERTIFY : Int32 = FLAG_SIGN | FLAG_CERTIFY

///|
/// Reinterpret a wire u32 timestamp/duration carried as a two's-complement
/// Int32 (F09) as its unsigned value in Int64. All expiry arithmetic runs
/// here so legal 4-octet lifetimes up to 2^32-1 seconds and creation times
/// past 2038 compare correctly instead of wrapping negative.
fn u32_secs(t : Int32) -> Int64 {
  t.to_int64() & 0xFFFFFFFFL
}

///|
/// True when a key packet expired at `now`: the governing signature's
/// Key Expiration Time is nonzero and `now` lies after the key's creation
/// time plus that many seconds (go-crypto's `keyExpired` semantics: the
/// lifetime counts from the key packet's creation, not the signature's).
/// A zero lifetime means "never expires" and is always false. When the
/// lifetime is nonzero but `now = 0` (unknown clock), the declared
/// expiry cannot be proven unexpired, so this fails closed as expired.
/// Both operands are unsigned (F09), summed in Int64 — a lifetime whose
/// absolute expiry crosses 2038 must not wrap into "already expired".
fn packet_expired_at(
  packet : @packet.PublicKeyPacket,
  governing_sig : @packet.SignaturePacket?,
  now : Int64,
) -> Bool {
  let lifetime = match governing_sig {
    Some(s) => s.key_expiration_time()
    None => 0
  }
  if lifetime == 0 {
    return false
  }
  if now == 0L {
    return true
  }
  now > u32_secs(packet.creation_time) + u32_secs(lifetime)
}

///|
/// True when a signature has itself expired at `now`: its Signature
/// Expiration Time is nonzero and either `now = 0` (unknown clock:
/// fail-closed), its Creation Time is missing (RFC 9580 §5.2.3.3 requires
/// one, so expiry cannot be ruled out), or `now` lies after its creation
/// time plus that many seconds. A zero lifetime means the signature never
/// expires. An expired governing signature leaves the component it
/// certifies without a current statement of capability.
fn sig_expired_at(sig : @packet.SignaturePacket, now : Int64) -> Bool {
  let lifetime = sig.sig_expiration_time()
  if lifetime == 0 {
    return false
  }
  if now == 0L {
    return true
  }
  match sig.creation_time() {
    Some(created) => now > u32_secs(created) + u32_secs(lifetime)
    None => true
  }
}

///|
fn sig_expired_opt(sig : @packet.SignaturePacket?, now : Int64) -> Bool {
  match sig {
    Some(s) => sig_expired_at(s, now)
    None => false
  }
}

///|
/// True when any stored primary-key revocation verifies over the key and
/// has already taken effect at `now`. A revocation whose cryptographic
/// check fails or errors is ignored — an invalid revocation must not be
/// able to disable a key. `now = 0` (unknown clock) still validates the
/// signature and deliberately treats it as already effective.
fn primary_revoked_at(
  revocations : Array[@packet.SignaturePacket],
  primary : @packet.PublicKeyPacket,
  now : Int64,
) -> Bool {
  for sig in revocations {
    let verified = verify_key_signature(sig, primary, primary, direct=true) catch {
      _ => false
    }
    if revocation_effective_at(sig, now) && verified {
      return true
    }
  }
  false
}

///|
/// True when a subkey revocation verifies over (primary, subkey) and has
/// taken effect at `now`.
fn subkey_revoked_at(
  sig : @packet.SignaturePacket?,
  primary : @packet.PublicKeyPacket,
  subkey : @packet.PublicKeyPacket,
  now : Int64,
) -> Bool {
  match sig {
    Some(s) => {
      let verified = verify_key_signature(s, primary, subkey) catch {
        _ => false
      }
      if revocation_effective_at(s, now) && verified {
        return true
      }
    }
    None => ()
  }
  false
}

///|
/// A future-dated revocation has not taken effect yet; undated ones are
/// treated as immediately effective. `now = 0` (unknown clock) is
/// deliberately fail-closed for revocation too: every stored revocation
/// that cryptographically verifies is treated as already effective.
fn revocation_effective_at(sig : @packet.SignaturePacket, now : Int64) -> Bool {
  if now == 0L {
    return true
  }
  match sig.creation_time() {
    // Unsigned comparison: a revocation dated past 2038 (u32 top bit set,
    // negative as Int32) must stay dormant until its stamp, not fire early.
    Some(created) => u32_secs(created) <= now
    None => true
  }
}

///|
/// Key flags octet 0 from a signature's hashed area; None when the
/// subpacket is absent, which means "assume every capability" (the
/// legacy rule gopenpgp encodes as `FlagsValid = false`). A present
/// but empty subpacket is a different statement: zero flags mean no
/// capability at all (fail-closed), not "no information".
fn governing_flags(sig : @packet.SignaturePacket?) -> Int32? {
  match sig {
    Some(s) =>
      match s.key_flags() {
        Some(b) => if b.length() > 0 { Some(b[0].to_int()) } else { Some(0) }
        None => None
      }
    None => None
  }
}

///|
/// Usable for `capability` at `now`: the governing signature's flags
/// permit it (or are absent), the packet has not expired, and the
/// governing signature has not itself expired.
fn component_usable(
  packet : @packet.PublicKeyPacket,
  governing_sig : @packet.SignaturePacket?,
  capability : Int32,
  now : Int64,
) -> Bool {
  let flag_ok = match governing_flags(governing_sig) {
    Some(f) => (f & capability) != 0
    None => true
  }
  flag_ok &&
  !packet_expired_at(packet, governing_sig, now) &&
  !sig_expired_opt(governing_sig, now)
}

///|
/// The signature that supplies the primary key's Key Expiration Time,
/// following GnuPG's merge_selfsigs_main precedence: a Direct Key
/// signature with a nonzero Key Expiration Time wins; otherwise the
/// latest valid User ID self-signature that declares a nonzero Key
/// Expiration Time. Revoked or already-expired UID self-signatures do
/// not contribute. Returns None when no valid self-signature declares a
/// key lifetime.
fn key_expiration_signature_at(
  self : PublicKey,
  now : Int64,
) -> @packet.SignaturePacket? {
  match self.direct_signature {
    Some(d) => if d.key_expiration_time() != 0 { return Some(d) }
    None => ()
  }
  let mut best : @packet.SignaturePacket? = None
  for b in self.user_ids {
    if user_id_binding_revoked(b, self.primary, now) ||
      sig_expired_at(b.self_signature, now) ||
      b.self_signature.key_expiration_time() == 0 {
      continue
    }
    best = match best {
      None => Some(b.self_signature)
      Some(cur) =>
        if signature_is_newer(b.self_signature, cur) {
          Some(b.self_signature)
        } else {
          Some(cur)
        }
    }
  }
  best
}

///|
/// True when the primary key expired at `now`. Key expiration follows
/// GnuPG's rule (Direct Key signature with a nonzero Key Expiration Time
/// first, else the latest valid UID self-signature with one); an expired
/// governing self-signature (or Direct Key signature) still binds the
/// whole certificate, and a signature that declares a lifetime without
/// the RFC-required Creation Time also counts as expired. Subkey expiry
/// is judged separately inside `can_encrypt`/`can_verify`.
pub fn PublicKey::is_expired(self : PublicKey, now : Int64) -> Bool {
  let self_sig = self.self_signature_at(now)
  if sig_expired_at(self_sig, now) {
    return true
  }
  match self.direct_signature {
    Some(d) => if sig_expired_at(d, now) { return true }
    None => ()
  }
  match key_expiration_signature_at(self, now) {
    Some(sig) => packet_expired_at(self.primary, Some(sig), now)
    None => false
  }
}

///|
/// True when a cryptographically valid, already-effective self-revocation
/// of the primary key is on record. Subkey revocations only affect
/// `can_encrypt` (they say nothing about the primary).
pub fn PublicKey::is_revoked(self : PublicKey, now : Int64) -> Bool {
  primary_revoked_at(self.revocations, self.primary, now)
}

///|
/// The encryption-capable packet to use at `now`: the last usable
/// encryption subkey in wire order (each judged by its own binding —
/// flags, expiry, revocation), otherwise the primary for RSA. None when
/// nothing on the key may encrypt at `now`. A revoked or expired primary
/// invalidates every component (the rule the verification path applies,
/// N7): a subkey only exists as part of its certificate, so nothing is
/// selectable once the primary itself is revoked or expired.
pub fn PublicKey::encryption_packet_at(
  self : PublicKey,
  now : Int64,
) -> @packet.PublicKeyPacket? {
  if self.is_revoked(now) || self.is_expired(now) {
    return None
  }
  let mut chosen : @packet.PublicKeyPacket? = None
  for c in self.subkeys {
    if !subkey_revoked_at(c.revocation, self.primary, c.key, now) &&
      public_key_allows_encrypt(c.key) &&
      component_usable(c.key, Some(c.binding), FLAG_ENCRYPT, now) {
      chosen = Some(c.key)
    }
  }
  match chosen {
    Some(k) => return Some(k)
    None => ()
  }
  if self.primary.algo().is_rsa() &&
    public_key_allows_encrypt(self.primary) &&
    component_usable(
      self.primary,
      Some(self.self_signature_at(now)),
      FLAG_ENCRYPT,
      now,
    ) {
    return Some(self.primary)
  }
  None
}

///|
/// True when, at `now`, the key has an encryption-capable component:
/// the key is not revoked and not expired (an expired primary invalidates
/// its subkeys too), some component carries the encryption key flags
/// (absence of the subpacket counts as capable) and that component has
/// not expired.
pub fn PublicKey::can_encrypt(self : PublicKey, now : Int64) -> Bool {
  if self.is_revoked(now) {
    return false
  }
  self.encryption_packet_at(now) is Some(_)
}

///|
/// True when, at `now`, some component may sign or certify: not revoked,
/// not expired (the primary's expiry binds the whole certificate), the
/// component's algorithm is signing-capable, its flags permit
/// signing/certifying with the governing signatures unexpired, and a
/// subkey additionally is not revoked and carries a verifying embedded
/// Primary Key Binding cross-certification (the real verification path
/// in `verify_signature_packet` refuses uncrossed subkeys).
pub fn PublicKey::can_verify(self : PublicKey, now : Int64) -> Bool {
  if self.is_revoked(now) || self.is_expired(now) {
    return false
  }
  if public_key_allows_sign(self.primary) &&
    component_usable(
      self.primary,
      Some(self.self_signature_at(now)),
      FLAG_SIGN_OR_CERTIFY,
      now,
    ) {
    return true
  }
  for c in self.subkeys {
    if !subkey_revoked_at(c.revocation, self.primary, c.key, now) &&
      public_key_allows_sign(c.key) &&
      component_usable(c.key, Some(c.binding), FLAG_SIGN_OR_CERTIFY, now) {
      let crossed = subkey_cross_certified(c.binding, self.primary, c.key) catch {
        _ => false
      }
      if crossed {
        return true
      }
    }
  }
  false
}

///|
/// See `PublicKey::is_expired`. Delegates to the public half.
pub fn PrivateKey::is_expired(self : PrivateKey, now : Int64) -> Bool {
  self.to_public().is_expired(now)
}

///|
/// See `PublicKey::is_revoked`. Delegates to the public half.
pub fn PrivateKey::is_revoked(self : PrivateKey, now : Int64) -> Bool {
  self.to_public().is_revoked(now)
}

///|
/// See `PublicKey::can_encrypt`. Delegates to the public half.
pub fn PrivateKey::can_encrypt(self : PrivateKey, now : Int64) -> Bool {
  self.to_public().can_encrypt(now)
}

///|
/// See `PublicKey::can_verify`. Delegates to the public half.
pub fn PrivateKey::can_verify(self : PrivateKey, now : Int64) -> Bool {
  self.to_public().can_verify(now)
}
