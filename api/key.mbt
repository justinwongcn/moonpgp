///|
/// An OpenPGP transferable private key: v4 RSA primary key, one User ID
/// with its self-certification, and an RSA encryption subkey with its
/// binding signature. Fields are read-only from outside the package —
/// obtain keys through `generate_key` / `from_armored` / `from_bytes` and
/// mutate them through `lock` / `unlock` so the cross-field invariants hold.
#derive(Debug)
pub struct PrivateKey {
  primary : @packet.SecretKeyPacket
  /// All certified User IDs, in wire order (M5). A bare v6 key carries
  /// none and is self-signed by its Direct Key signature instead.
  user_ids : Array[UserIdBinding]
  /// v6 keys: the Direct Key signature (type 0x1F) over the primary key,
  /// required by RFC 9580 §5.2.3.10 before a v6 key may be used.
  direct_signature : @packet.SignaturePacket?
  /// Every bound subkey in wire order (N2). Import guarantees each entry's
  /// binding signature verifies over (primary, subkey) — a subkey without
  /// a binding is rejected rather than trusted (RFC 9580 §10.1).
  subkeys : Array[SecretSubkeyCert]
  /// Primary-key revocation signatures (type 0x20) found on import;
  /// verified lazily by `is_revoked` (their validity is time-dependent).
  revocations : Array[@packet.SignaturePacket]
}

///|
/// The public half of a transferable key. Read-only like `PrivateKey`;
/// obtain values via `to_public` / `from_armored` / `from_bytes`.
#derive(Debug)
pub struct PublicKey {
  primary : @packet.PublicKeyPacket
  /// All certified User IDs, in wire order (M5).
  user_ids : Array[UserIdBinding]
  direct_signature : @packet.SignaturePacket?
  /// Every bound subkey in wire order (N2); see `PrivateKey::subkeys`.
  subkeys : Array[SubkeyCert]
  /// Primary-key revocation signatures (type 0x20) found on import.
  revocations : Array[@packet.SignaturePacket]
}

///|
/// One bound subkey of a public transferable key: the public key packet,
/// the SubkeyBinding signature by the primary (import-verified), and the
/// SubkeyRevocation signature when the wire carried one.
#derive(Debug)
pub(all) struct SubkeyCert {
  key : @packet.PublicKeyPacket
  binding : @packet.SignaturePacket
  revocation : @packet.SignaturePacket?
}

///|
/// The private-key half of one bound subkey: the secret key packet plus
/// the same binding/revocation signatures as its public twin.
#derive(Debug)
pub(all) struct SecretSubkeyCert {
  secret : @packet.SecretKeyPacket
  binding : @packet.SignaturePacket
  revocation : @packet.SignaturePacket?
}

///|
/// One certified User ID: the identifier plus the self-signature that
/// binds it to the primary key. A revoked User ID keeps its place on the
/// certificate with the CertificationRevocation signature attached —
/// that is how the wire tells verifiers the identity is no longer valid.
#derive(Debug)
pub(all) struct UserIdBinding {
  user_id : String
  self_signature : @packet.SignaturePacket
  revocation : @packet.SignaturePacket?
}

///|
pub extend UserIdBinding with @moonbitlang/core/debug.Debug::{to_repr}

///|
/// 8-octet key id of the primary key (low 64 bits of the v4 fingerprint).
pub fn PrivateKey::key_id(self : PrivateKey) -> Bytes raise {
  self.primary.public.key_id()
}

///|
/// 20-octet v4 fingerprint of the primary key.
pub fn PrivateKey::fingerprint(self : PrivateKey) -> Bytes raise {
  self.primary.public.fingerprint()
}

///|
/// The primary User ID string: the one whose self-certification carries
/// the Primary User ID flag among the non-revoked bindings, else the
/// first non-revoked User ID; empty for a bare v6 key or when every
/// User ID has an effective revocation.
pub fn PrivateKey::user_id(self : PrivateKey) -> String {
  primary_user_id_of(self.user_ids, self.primary.public, @primitives.unix_now())
}

///|
/// True when `b` carries a CertificationRevocation signature by `primary`
/// over its own User ID that cryptographically verifies and has already
/// taken effect at `now`. A forged, foreign, or future-dated revocation
/// is ignored — an invalid revocation must not hide an identity.
fn user_id_binding_revoked(
  b : UserIdBinding,
  primary : @packet.PublicKeyPacket,
  now : Int64,
) -> Bool {
  match b.revocation {
    Some(s) =>
      (verify_key_signature(s, primary, primary, user_id=b.user_id) catch {
        _ => false
      }) &&
      revocation_effective_at(s, now)
    None => false
  }
}

///|
/// The binding selected as the certificate's primary identity: the first
/// non-revoked binding carrying the Primary User ID flag, else the first
/// non-revoked binding; None when every User ID is revoked.
fn primary_user_id_binding(
  bindings : Array[UserIdBinding],
  primary : @packet.PublicKeyPacket,
  now : Int64,
) -> UserIdBinding? {
  let mut first : UserIdBinding? = None
  for b in bindings {
    if user_id_binding_revoked(b, primary, now) {
      continue
    }
    if first is None {
      first = Some(b)
    }
    if b.self_signature.is_primary_user_id() {
      return Some(b)
    }
  }
  first
}

///|
fn primary_user_id_of(
  bindings : Array[UserIdBinding],
  primary : @packet.PublicKeyPacket,
  now : Int64,
) -> String {
  match primary_user_id_binding(bindings, primary, now) {
    Some(b) => b.user_id
    None => ""
  }
}

///|
/// The key-level self-signature: the first User ID certification, or the
/// Direct Key signature of a bare v6 key. Import guarantees one of the
/// two exists, so this never aborts on a key obtained through
/// `from_bytes`/`from_armored`/`generate_*`.
pub fn PrivateKey::self_signature(self : PrivateKey) -> @packet.SignaturePacket {
  self.self_signature_at(@primitives.unix_now())
}

///|
/// Internal time-explicit counterpart of `self_signature`: selects the
/// governing certification with User ID revocation effectiveness judged
/// at `now`, not at the wall clock. Callers that already carry an
/// explicit lifecycle timestamp must use this to stay time-consistent.
fn PrivateKey::self_signature_at(
  self : PrivateKey,
  now : Int64,
) -> @packet.SignaturePacket {
  key_level_self_signature(
    self.user_ids,
    self.direct_signature,
    self.primary.public,
    now,
  )
}

///|
/// 8-octet key id of the primary key.
pub fn PublicKey::key_id(self : PublicKey) -> Bytes raise {
  self.primary.key_id()
}

///|
/// 20-octet v4 fingerprint of the primary key.
pub fn PublicKey::fingerprint(self : PublicKey) -> Bytes raise {
  self.primary.fingerprint()
}

///|
/// The primary User ID string: the one whose self-certification carries
/// the Primary User ID flag among the non-revoked bindings, else the
/// first non-revoked User ID; empty for a bare v6 key or when every
/// User ID has an effective revocation.
pub fn PublicKey::user_id(self : PublicKey) -> String {
  primary_user_id_of(self.user_ids, self.primary, @primitives.unix_now())
}

///|
/// The key-level self-signature: the first User ID certification, or the
/// Direct Key signature of a bare v6 key. Import guarantees one of the
/// two exists, so this never aborts on a key obtained through
/// `from_bytes`/`from_armored`/`generate_*`.
pub fn PublicKey::self_signature(self : PublicKey) -> @packet.SignaturePacket {
  self.self_signature_at(@primitives.unix_now())
}

///|
/// Internal time-explicit counterpart of `self_signature`: selects the
/// governing certification with User ID revocation effectiveness judged
/// at `now`, not at the wall clock. Lifecycle, keyring and verification
/// paths that take an explicit `now` must use this.
fn PublicKey::self_signature_at(
  self : PublicKey,
  now : Int64,
) -> @packet.SignaturePacket {
  key_level_self_signature(
    self.user_ids,
    self.direct_signature,
    self.primary,
    now,
  )
}

///|
/// The public key packet of an encryption-capable key, structurally (no
/// clock): the last subkey whose binding flags permit encryption (absent
/// flags count as capable), otherwise the RSA primary key. The
/// lifecycle-aware choice is `encryption_packet_at`.
pub fn PublicKey::encryption_key(self : PublicKey) -> @packet.PublicKeyPacket? {
  let mut chosen : @packet.PublicKeyPacket? = None
  for c in self.subkeys {
    if public_key_allows_encrypt(c.key) {
      match governing_flags(Some(c.binding)) {
        Some(f) => if (f & FLAG_ENCRYPT) != 0 { chosen = Some(c.key) }
        None => chosen = Some(c.key)
      }
    }
  }
  match chosen {
    Some(k) => return Some(k)
    None => ()
  }
  if self.primary.algo().is_rsa() && public_key_allows_encrypt(self.primary) {
    Some(self.primary)
  } else {
    None
  }
}

///|
/// Strip the secret material, producing a transferable public key.
pub fn PrivateKey::to_public(self : PrivateKey) -> PublicKey {
  let subkeys : Array[SubkeyCert] = []
  for c in self.subkeys {
    subkeys.push(SubkeyCert::{
      key: c.secret.public,
      binding: c.binding,
      revocation: c.revocation,
    })
  }
  PublicKey::{
    primary: self.primary.public,
    user_ids: self.user_ids,
    direct_signature: self.direct_signature,
    subkeys,
    revocations: self.revocations,
  }
}

///|
pub extend PrivateKey with @moonbitlang/core/debug.Debug::{to_repr}

///|
pub extend PublicKey with @moonbitlang/core/debug.Debug::{to_repr}

///|
pub extend SubkeyCert with @moonbitlang/core/debug.Debug::{to_repr}

///|
pub extend SecretSubkeyCert with @moonbitlang/core/debug.Debug::{to_repr}

///|
/// The binding that governs key-level parameters (B1.1): the Primary User
/// ID's certification — the same binding `user_id` reports — so `user_id`
/// and `self_signature` can never describe different User IDs. Falls back
/// to the Direct Key signature of a bare v6 key.
fn key_level_self_signature(
  bindings : Array[UserIdBinding],
  direct : @packet.SignaturePacket?,
  primary : @packet.PublicKeyPacket,
  now : Int64,
) -> @packet.SignaturePacket {
  match primary_user_id_binding(bindings, primary, now) {
    Some(b) => return b.self_signature
    None => ()
  }
  // Every User ID is revoked (or there is none): `self_signature` keeps
  // its non-aborting structural contract by falling back to the Direct
  // Key signature when present, else the first stored binding.
  match direct {
    Some(d) => d
    None =>
      if bindings.length() > 0 {
        bindings[0].self_signature
      } else {
        abort("api: key has no self-signature")
      }
  }
}
