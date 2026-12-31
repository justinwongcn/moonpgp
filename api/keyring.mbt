///|
/// A collection of public and private keys with id lookup, mirroring the
/// gopenpgp KeyRing role.
#derive(Debug)
pub struct KeyRing {
  priv public_keys : Array[PublicKey]
  priv private_keys : Array[PrivateKey]
}

///|
/// Create an empty key ring.
pub fn KeyRing::new() -> KeyRing {
  KeyRing::{ public_keys: [], private_keys: [], }
}

///|
/// Add a public key (available to encryption/verification lookups).
pub fn KeyRing::add_public(self : KeyRing, key : PublicKey) -> Unit {
  self.public_keys.push(key)
}

///|
/// Add a private key (available to decryption lookups).
pub fn KeyRing::add_private(self : KeyRing, key : PrivateKey) -> Unit {
  self.private_keys.push(key)
}

///|
/// Number of public keys in the ring.
pub fn KeyRing::public_count(self : KeyRing) -> Int32 {
  self.public_keys.length()
}

///|
/// Number of private keys in the ring.
pub fn KeyRing::private_count(self : KeyRing) -> Int32 {
  self.private_keys.length()
}

///|
/// All public key packets (primary + subkeys) of a key, with their packets.
fn all_public_packets(key : PublicKey) -> Array[@packet.PublicKeyPacket] {
  let out = [key.primary]
  for c in key.subkeys {
    out.push(c.key)
  }
  out
}

///|
/// True when the packet is an encryption-capable component of `key` that
/// is still usable at `now` (key not revoked and not expired — an expired
/// primary invalidates its subkeys too —, flags permit, absent flags count
/// as capable, nothing expired). Each subkey is judged by its own binding
/// (N2).
fn key_packet_encryption_usable_at(
  key : PublicKey,
  packet : @packet.PublicKeyPacket,
  now : Int64,
) -> Bool raise {
  if key.is_revoked(now) || key.is_expired(now) {
    return false
  }
  for c in key.subkeys {
    if c.key.key_id().equal(packet.key_id()) {
      return public_key_allows_encrypt(c.key) &&
        !subkey_revoked_at(c.revocation, key.primary, c.key, now) &&
        component_usable(c.key, Some(c.binding), FLAG_ENCRYPT, now)
    }
  }
  key.primary.algo().is_rsa() &&
  public_key_allows_encrypt(key.primary) &&
  component_usable(
    key.primary,
    Some(key.self_signature_at(now)),
    FLAG_ENCRYPT,
    now,
  )
}

///|
/// True when the packet is a component of `key` that may verify at `now`
/// (not revoked, not expired — the primary's expiry binds the whole
/// certificate —, sign/certify flags permit). The matched packet is judged
/// by its own binding (N2): a sibling subkey's health says nothing about
/// the subkey that actually issued the signature.
fn key_packet_verify_usable_at(
  key : PublicKey,
  packet : @packet.PublicKeyPacket,
  now : Int64,
) -> Bool raise {
  if key.is_revoked(now) || key.is_expired(now) {
    return false
  }
  if !public_key_allows_sign(packet) {
    return false
  }
  if packet.key_id().equal(key.primary.key_id()) {
    return component_usable(
      key.primary,
      Some(key.self_signature_at(now)),
      FLAG_SIGN_OR_CERTIFY,
      now,
    )
  }
  for c in key.subkeys {
    if c.key.key_id().equal(packet.key_id()) {
      if subkey_revoked_at(c.revocation, key.primary, c.key, now) ||
        !component_usable(c.key, Some(c.binding), FLAG_SIGN_OR_CERTIFY, now) {
        return false
      }
      // GnuPG's verification-key lookup skips a signing subkey without a
      // valid embedded Primary Key Binding; keep KeyRing aligned with
      // can_verify / verify_signature_packet (gpg default).
      let crossed = subkey_cross_certified(c.binding, key.primary, c.key) catch {
        _ => false
      }
      return crossed
    }
  }
  false
}

///|
/// Find an encryption-capable public key packet by 8-octet key id that is
/// still usable at `now` (lifecycle-checked: revocation, key flags and
/// expiry — a key without key flags counts as capable). All public-key
/// algorithms participate; errors from key-id computation propagate (F15):
/// the keys were parsed on the way in, so a failure here is an invariant
/// violation, not a lookup miss. `now` is REQUIRED (audit F15): the old
/// `0` default silently skipped the expiry half of the gate — an expired
/// key looked selectable — and the omission was invisible at call sites.
/// On non-native targets `unix_now()` returns 0; pass it explicitly
/// there. `now = 0` is fail-closed for expiry: a component that declares
/// a Key Expiration Time or Signature Expiration Time is treated as
/// expired (see `api/lifecycle.mbt`), while components without an expiry
/// declaration remain usable and revocation is still validated and
/// applied cryptographically.
pub fn KeyRing::find_encryption_key(
  self : KeyRing,
  key_id : BytesView,
  now~ : Int64,
) -> @packet.PublicKeyPacket? raise {
  for key in self.public_keys {
    for p in all_public_packets(key) {
      let id = p.key_id()
      if id.equal(key_id.to_owned()) &&
        key_packet_encryption_usable_at(key, p, now) {
        return Some(p)
      }
    }
  }
  None
}

///|
/// Find the unlocked private key packet matching a PKESK key id.
/// Deliberately NOT lifecycle-gated: decrypting mail that arrived before
/// a key expired must keep working (mirrors gopenpgp, whose decryption
/// path does not check expiry either).
pub fn KeyRing::find_decryption_key(
  self : KeyRing,
  key_id : BytesView,
) -> @packet.SecretKeyPacket? raise {
  for key in self.private_keys {
    let candidates : Array[@packet.SecretKeyPacket] = [key.primary]
    for c in key.subkeys {
      candidates.push(c.secret)
    }
    for sk in candidates {
      let id = sk.public.key_id()
      if id.equal(key_id.to_owned()) && sk.s2k_usage == 0 {
        return Some(sk)
      }
    }
  }
  None
}

///|
/// Find a transferable key that can verify a signature from `key_id` and
/// is still usable at `now` (revocation, sign/certify flags, expiry).
/// `now` is REQUIRED — see `find_encryption_key` (audit F15).
pub fn KeyRing::find_verification_key(
  self : KeyRing,
  key_id : BytesView,
  now~ : Int64,
) -> PublicKey? raise {
  for key in self.public_keys {
    for p in all_public_packets(key) {
      let id = p.key_id()
      if id.equal(key_id.to_owned()) && key_packet_verify_usable_at(key, p, now) {
        return Some(key)
      }
    }
  }
  None
}

///|
pub extend KeyRing with @moonbitlang/core/debug.Debug::{to_repr}
