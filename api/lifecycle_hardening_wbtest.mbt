///|
/// Hardening differentials for lifecycle issues 3/4/6 and the missing
/// creation-time half of issue 8: revoked-primary encryption selection,
/// `can_verify` capability/revocation/cross-certification gates,
/// signature expiration on governing self-signatures, fail-closed
/// `now = 0`, and Signature Expiration without a Creation Time.

///|
/// A 4-octet big-endian Signature Expiration Time subpacket body.
fn sig_expiration_subpacket(lifetime : Int32) -> @packet.SigSubpacket {
  {
    critical: false,
    sub_type: @packet.SIGSUB_SIG_EXPIRATION_TIME,
    body: Bytes::from_array([
      ((lifetime >> 24) & 0xFF).to_byte(),
      ((lifetime >> 16) & 0xFF).to_byte(),
      ((lifetime >> 8) & 0xFF).to_byte(),
      (lifetime & 0xFF).to_byte(),
    ]),
  }
}

///|
/// Re-sign the User ID self-certification of `key` with `created` as its
/// Creation Time and `extra` appended to the hashed area (dropping any
/// existing expiry statements so the fixture is deterministic).
fn recertify_with_creation(
  key : PrivateKey,
  created : Int32,
  extra : Array[@packet.SigSubpacket],
) -> @packet.SignaturePacket raise {
  let uid = key.user_id()
  let base = key.self_signature()
  let hashed : Array[@packet.SigSubpacket] = []
  let mut has_creation = false
  for sp in base.hashed_subpackets {
    if sp.sub_type == @packet.SIGSUB_CREATION_TIME {
      hashed.push({ ..sp, body: creation_subpacket(created).body, })
      has_creation = true
    } else if sp.sub_type != @packet.SIGSUB_SIG_EXPIRATION_TIME &&
      sp.sub_type != @packet.SIGSUB_KEY_EXPIRATION_TIME {
      hashed.push(sp)
    }
  }
  if !has_creation {
    hashed.push(creation_subpacket(created))
  }
  for sp in extra {
    hashed.push(sp)
  }
  let cert : @packet.SignaturePacket = {
    ..base,
    hashed_subpackets: hashed,
    raw_hashed_area: Bytes::make(0, b'\x00'),
  }
  let digest = hash_certification(cert, key.primary.public, uid)
  finish_signature(cert, key.primary, @primitives.Sha256, digest.exact_view())
}

///|
/// Replace the primary key flags of `pk`'s governing self-signature with
/// `flags` (in-memory only: lifecycle reads subpackets, and the subkey
/// cross-certifications are unaffected by the primary self-signature).
fn with_primary_flags(pk : PublicKey, flags : Int32) -> PublicKey {
  let base = pk.self_signature()
  let hashed : Array[@packet.SigSubpacket] = []
  let mut replaced = false
  for sp in base.hashed_subpackets {
    if sp.sub_type == @packet.SIGSUB_KEY_FLAGS {
      hashed.push({ ..sp, body: Bytes::from_array([flags.to_byte()]), })
      replaced = true
    } else {
      hashed.push(sp)
    }
  }
  if !replaced {
    hashed.push(key_flags_subpacket(flags))
  }
  let updated : @packet.SignaturePacket = { ..base, hashed_subpackets: hashed, }
  { ..pk, user_ids: [{ ..pk.user_ids[0], self_signature: updated, }], }
}

///|
test "hardening: encryption_packet_at returns None for a revoked primary" {
  let key = generate_ed25519_key("RevEnc <re@example.com>")
  let now = @primitives.unix_now()
  let live = key.to_public()
  assert_true(live.encryption_packet_at(now) is Some(_))
  let revoked = revoke_key(key, created=now.to_int()).to_public()
  assert_true(revoked.is_revoked(now))
  assert_true(revoked.encryption_packet_at(now) is None)
  assert_false(revoked.can_encrypt(now))
  // Revocation is cryptographically validated at the unknown clock too,
  // and still refuses selection.
  assert_true(revoked.is_revoked(0L))
  assert_true(revoked.encryption_packet_at(0L) is None)
}

///|
test "hardening: can_verify rejects a revoked signing subkey" {
  let key = generate_ed25519_key("RevSign <rs@example.com>").add_signing_subkey()
  let now = @primitives.unix_now()
  // Mask the primary's own certify+sign flags so only the signing subkey
  // can satisfy `can_verify`; otherwise the primary branch would keep it
  // true regardless of the subkey.
  let live = with_primary_flags(key.to_public(), 0x00)
  assert_true(live.can_verify(now))
  let sign_sub = key.subkeys[1].secret.public.key_id()
  let revoked = with_primary_flags(
    revoke_subkey(key, sign_sub, created=now.to_int()).to_public(),
    0x00,
  )
  assert_false(revoked.can_verify(now))
}

///|
test "hardening: can_verify rejects non-signing-capable algorithms" {
  let now = @primitives.unix_now()
  // Primary branch: flags and expiry are fine, but the algorithm cannot
  // sign (RSA Encrypt-Only carries no signing capability).
  let base = generate_ed25519_key("NonSignPrim <ns@example.com>")
  let non_signing_primary : PublicKey = {
    ..base.to_public(),
    primary: { ..base.to_public().primary, algo: @packet.RsaEncryptOnly, },
  }
  assert_false(non_signing_primary.can_verify(now))
  // Subkey branch: a signing subkey whose algorithm is non-signing is
  // refused even when its binding claims the sign capability.
  let key = generate_ed25519_key("NonSignSub <nsu@example.com>").add_signing_subkey()
  let pubbed = with_primary_flags(key.to_public(), 0x00)
  assert_true(pubbed.can_verify(now))
  let subkeys : Array[SubkeyCert] = []
  for c in pubbed.subkeys {
    subkeys.push({ ..c, key: { ..c.key, algo: @packet.Ecdh, }, })
  }
  let mutated : PublicKey = { ..pubbed, subkeys, }
  assert_false(mutated.can_verify(now))
}

///|
test "hardening: an expired self-certification expires the whole key" {
  let key = generate_ed25519_key("SigExp <se@example.com>")
  let now = @primitives.unix_now()
  let data = @primitives.utf8_bytes("payload")
  let live_pub = key.to_public()
  assert_false(live_pub.is_expired(now))
  assert_true(live_pub.can_encrypt(now))
  assert_true(live_pub.can_verify(now))
  let issued = sign_detached(data, key)
  assert_eq(verify_detached(data, issued, live_pub), Ok)
  // Self-certification created at a fixed old stamp with a 60 s Signature
  // Expiration Time: expired long before any real clock, and also
  // fail-closed at now = 0.
  let expired_self = recertify_with_creation(key, 1_600_000_000, [
    sig_expiration_subpacket(60),
  ])
  let expired_priv : PrivateKey = {
    ..key,
    user_ids: [{ ..key.user_ids[0], self_signature: expired_self, }],
  }
  let expired_pub = expired_priv.to_public()
  let later = 1_600_000_120L
  assert_true(expired_pub.is_expired(later))
  assert_false(expired_pub.can_encrypt(later))
  assert_false(expired_pub.can_verify(later))
  assert_true(expired_pub.encryption_packet_at(later) is None)
  // Issuing refuses.
  let raised = try {
    let _ = sign_detached(data, expired_priv)
    false
  } catch {
    _ => true
  }
  assert_true(raised)
  // Verification of a cryptographically valid signature from the same
  // key reports Expired (on a real clock past the lifetime and at now = 0
  // fail-closed alike).
  assert_eq(verify_detached(data, issued, expired_pub), Expired)
}

///|
test "hardening: now = 0 fails closed on declared expiries only" {
  // No expiry declaration anywhere: still usable at the unknown clock.
  let fresh = generate_ed25519_key("NoExp <ne@example.com>")
  let fresh_pub = fresh.to_public()
  assert_false(fresh_pub.is_expired(0L))
  assert_true(fresh_pub.can_encrypt(0L))
  assert_true(fresh_pub.can_verify(0L))
  assert_true(fresh_pub.encryption_packet_at(0L) is Some(_))
  // A key-level Key Expiration Time fails closed.
  let key_exp = generate_ed25519_key("KeyExp <ke@example.com>").set_expiry(3600)
  let key_exp_pub = key_exp.to_public()
  assert_true(key_exp_pub.is_expired(0L))
  assert_false(key_exp_pub.can_encrypt(0L))
  assert_false(key_exp_pub.can_verify(0L))
  assert_true(key_exp_pub.encryption_packet_at(0L) is None)
  // A Signature Expiration Time on the governing self-certification fails
  // closed at now = 0 even when its creation time is current.
  let sig_key = generate_ed25519_key("SigClock <sc@example.com>")
  let created = @primitives.unix_now().to_int()
  let expiring_self = recertify_with_creation(sig_key, created, [
    sig_expiration_subpacket(3600),
  ])
  let sig_pub : PublicKey = {
    ..sig_key.to_public(),
    user_ids: [{ ..sig_key.user_ids[0], self_signature: expiring_self, }],
  }
  assert_true(sig_pub.is_expired(0L))
  assert_false(sig_pub.can_encrypt(0L))
  assert_false(sig_pub.can_verify(0L))
  // A single subkey component that declares a Key Expiration Time fails
  // closed while its primary (no expiry statement) stays usable.
  let sub_key = generate_ed25519_key("SubExp <su@example.com>")
  let expired_binding = with_key_expiration(sub_key.subkeys[0].binding, 60)
  let sub_pub : PublicKey = {
    ..sub_key.to_public(),
    subkeys: [
      SubkeyCert::{
        key: sub_key.subkeys[0].secret.public,
        binding: expired_binding,
        revocation: None,
      },
    ],
  }
  assert_false(sub_pub.is_expired(0L))
  assert_false(sub_pub.can_encrypt(0L))
  assert_true(sub_pub.encryption_packet_at(0L) is None)
  assert_true(sub_pub.can_verify(0L))
}

///|
test "hardening: Signature Expiration without Creation Time counts as expired" {
  let key = generate_ed25519_key("NoCreate <nc@example.com>")
  let base = key.self_signature()
  let hashed_without_creation : Array[@packet.SigSubpacket] = []
  for sp in base.hashed_subpackets {
    if sp.sub_type != @packet.SIGSUB_CREATION_TIME &&
      sp.sub_type != @packet.SIGSUB_SIG_EXPIRATION_TIME {
      hashed_without_creation.push(sp)
    }
  }
  let malformed : @packet.SignaturePacket = {
    ..base,
    hashed_subpackets: [
      ..hashed_without_creation,
      sig_expiration_subpacket(3600),
    ],
  }
  assert_true(malformed.creation_time() is None)
  assert_eq(malformed.sig_expiration_time(), 3600)
  assert_true(sig_expired_at(malformed, 1_700_000_000L))
  assert_true(sig_expired_at(malformed, 0L))
  let pk : PublicKey = {
    ..key.to_public(),
    user_ids: [{ ..key.user_ids[0], self_signature: malformed, }],
  }
  assert_true(pk.is_expired(1_700_000_000L))
  assert_true(pk.is_expired(0L))
  assert_false(pk.can_verify(1_700_000_000L))
  // Without a Signature Expiration Time, a missing creation time is not
  // an expiry statement (lifetime 0 still means never expires).
  let plain_missing : @packet.SignaturePacket = {
    ..base,
    hashed_subpackets: hashed_without_creation,
  }
  assert_true(plain_missing.creation_time() is None)
  assert_false(sig_expired_at(plain_missing, 1_700_000_000L))
}
