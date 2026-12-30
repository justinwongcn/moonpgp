///|
/// Differential tests for transferable-key parser selection (audit issues
/// 1, 2 and 5): revocations are verified before being accepted, an earlier
/// effective revocation beats a later future-dated one, replayed older
/// Direct Key / subkey-binding signatures cannot roll back newer state,
/// and creation-time comparisons are unsigned past 2038.

///|
fn kcl_write_sig(
  w : @packet.Writer,
  sig : @packet.SignaturePacket,
) -> Unit raise {
  w.bytes(
    @packet.serialize_packet(@packet.Signature, sig.to_body().exact_view()).exact_view(),
  )
}

///|
fn kcl_primary_wire(key : PrivateKey) -> @packet.Writer raise {
  let w = @packet.Writer::new()
  w.bytes(
    @packet.serialize_packet(
      @packet.SecretKey,
      key.primary.to_body().exact_view(),
    ).exact_view(),
  )
  w
}

///|
fn kcl_write_uid(w : @packet.Writer, uid : String) -> Unit raise {
  w.bytes(
    @packet.serialize_packet(
      @packet.UserId,
      @primitives.utf8_bytes(uid).exact_view(),
    ).exact_view(),
  )
}

///|
fn kcl_cert_wire(
  key : PrivateKey,
  certs : Array[@packet.SignaturePacket],
  revocations : Array[@packet.SignaturePacket],
) -> Bytes raise {
  let w = kcl_primary_wire(key)
  let uid = key.user_ids[0].user_id
  for cert in certs {
    kcl_write_uid(w, uid)
    kcl_write_sig(w, cert)
  }
  for r in revocations {
    kcl_write_sig(w, r)
  }
  w.to_bytes()
}

///|
fn kcl_subkey_wire(
  key : PrivateKey,
  bindings : Array[@packet.SignaturePacket],
  revocations : Array[@packet.SignaturePacket],
) -> Bytes raise {
  let w = kcl_primary_wire(key)
  kcl_write_uid(w, key.user_ids[0].user_id)
  kcl_write_sig(w, key.user_ids[0].self_signature)
  w.bytes(
    @packet.serialize_packet(
      @packet.SecretSubkey,
      key.subkeys[0].secret.to_body().exact_view(),
    ).exact_view(),
  )
  for b in bindings {
    kcl_write_sig(w, b)
  }
  for r in revocations {
    kcl_write_sig(w, r)
  }
  w.to_bytes()
}

///|
fn kcl_direct_wire(
  key : PrivateKey,
  directs : Array[@packet.SignaturePacket],
) -> Bytes raise {
  let w = kcl_primary_wire(key)
  for d in directs {
    kcl_write_sig(w, d)
  }
  w.to_bytes()
}

///|
/// Keep a structurally valid signature packet but flip a bit in its
/// signature material, making the cryptographic check fail.
fn kcl_tamper_sig_params(
  sig : @packet.SignaturePacket,
) -> @packet.SignaturePacket {
  let tampered : Array[Bytes] = []
  for part in sig.sig_params() {
    let bytes = part.to_array()
    if bytes.length() > 0 {
      bytes[0] = bytes[0] ^ b'\x01'
    }
    tampered.push(Bytes::from_array(bytes))
  }
  { ..sig, sig_params: tampered, }
}

///|
test "appended tampered subkey revocation does not displace a valid one" {
  let key = generate_ed25519_key("KCL-V <kcl-v@example.com>")
  let created = key.primary.public.creation_time
  let sub = key.subkeys[0].secret.public
  let valid = make_subkey_revocation_signature(
    key.primary,
    key.primary.public,
    sub,
    NoReason,
    None,
    created - 10,
  )
  // Earlier creation stamp: if the parser trusted an unverified packet it
  // would win the earliest-effective tiebreak and clear the real one.
  let bad_base = make_subkey_revocation_signature(
    key.primary,
    key.primary.public,
    sub,
    NoReason,
    None,
    created - 20,
  )
  let bad = kcl_tamper_sig_params(bad_base)
  assert_false(verify_key_signature(bad, key.primary.public, sub))
  let wire = kcl_subkey_wire(key, [key.subkeys[0].binding], [valid, bad])
  let re = PrivateKey::from_bytes(wire.exact_view())
  assert_eq(
    re.subkeys[0].revocation.unwrap().creation_time(),
    Some(created - 10),
  )
  assert_true(
    subkey_revoked_at(
      re.subkeys[0].revocation,
      re.primary.public,
      re.subkeys[0].secret.public,
      0L,
    ),
  )
  assert_false(re.to_public().can_encrypt(0L))
  let re_pub = PublicKey::from_bytes(wire.exact_view())
  assert_eq(
    re_pub.subkeys[0].revocation.unwrap().creation_time(),
    Some(created - 10),
  )
}

///|
test "appended future subkey revocation does not delay an effective one" {
  let key = generate_ed25519_key("KCL-F <kcl-f@example.com>")
  let created = key.primary.public.creation_time
  let sub = key.subkeys[0].secret.public
  let past = make_subkey_revocation_signature(
    key.primary,
    key.primary.public,
    sub,
    NoReason,
    None,
    created - 100,
  )
  // u32 0xFFFFFFFF (2106) arrives as Int32 -1.
  let future = make_subkey_revocation_signature(
    key.primary,
    key.primary.public,
    sub,
    NoReason,
    None,
    -1,
  )
  let re = PrivateKey::from_bytes(
    kcl_subkey_wire(key, [key.subkeys[0].binding], [past, future]).exact_view(),
  )
  assert_eq(
    re.subkeys[0].revocation.unwrap().creation_time(),
    Some(created - 100),
  )
  let now = @primitives.unix_now()
  if now != 0L {
    assert_true(
      subkey_revoked_at(
        re.subkeys[0].revocation,
        re.primary.public,
        re.subkeys[0].secret.public,
        now,
      ),
    )
    assert_false(re.to_public().can_encrypt(now))
  }
  assert_true(
    subkey_revoked_at(
      re.subkeys[0].revocation,
      re.primary.public,
      re.subkeys[0].secret.public,
      0L,
    ),
  )
  // An earlier valid revocation still replaces a later future one even
  // when the wire carried the future packet first.
  let re2 = PrivateKey::from_bytes(
    kcl_subkey_wire(key, [key.subkeys[0].binding], [future, past]).exact_view(),
  )
  assert_eq(
    re2.subkeys[0].revocation.unwrap().creation_time(),
    Some(created - 100),
  )
}

///|
test "appended tampered certification revocation does not displace a valid one" {
  let key = generate_ed25519_key("KCL-CR <kcl-cr@example.com>")
  let uid = key.user_ids[0].user_id
  let created = key.primary.public.creation_time
  let valid = make_uid_revocation_signature(
    key.primary,
    key.primary.public,
    uid,
    None,
    created - 10,
  )
  let bad_base = make_uid_revocation_signature(
    key.primary,
    key.primary.public,
    uid,
    None,
    created - 20,
  )
  let bad = kcl_tamper_sig_params(bad_base)
  assert_false(
    verify_key_signature(
      bad,
      key.primary.public,
      key.primary.public,
      user_id=uid,
    ),
  )
  let re = PrivateKey::from_bytes(
    kcl_cert_wire(key, [key.user_ids[0].self_signature], [valid, bad]).exact_view(),
  )
  assert_eq(
    re.user_ids[0].revocation.unwrap().creation_time(),
    Some(created - 10),
  )
  assert_true(re.is_user_id_revoked(uid, 0L))
}

///|
test "appended future certification revocation does not delay an effective one" {
  let key = generate_ed25519_key("KCL-CF <kcl-cf@example.com>")
  let uid = key.user_ids[0].user_id
  let created = key.primary.public.creation_time
  let past = make_uid_revocation_signature(
    key.primary,
    key.primary.public,
    uid,
    None,
    created - 100,
  )
  let future = make_uid_revocation_signature(
    key.primary,
    key.primary.public,
    uid,
    None,
    -1,
  )
  let re = PrivateKey::from_bytes(
    kcl_cert_wire(key, [key.user_ids[0].self_signature], [past, future]).exact_view(),
  )
  assert_eq(
    re.user_ids[0].revocation.unwrap().creation_time(),
    Some(created - 100),
  )
  let now = @primitives.unix_now()
  if now != 0L {
    assert_true(re.is_user_id_revoked(uid, now))
  }
  assert_true(re.is_user_id_revoked(uid, 0L))
}

///|
test "replayed older valid subkey binding does not roll back expiry or flags" {
  let base = generate_ed25519_key("KCL-B <kcl-b@example.com>")
  let created = base.primary.public.creation_time
  let sub = base.subkeys[0].secret.public
  let newer = make_binding_signature(
    base.primary,
    base.primary.public,
    sub,
    created + 20,
    key_flags=0x0C,
    key_expiry=7200L,
  )
  let older = make_binding_signature(
    base.primary,
    base.primary.public,
    sub,
    created + 10,
    key_flags=0x08,
    key_expiry=60L,
  )
  let re = PrivateKey::from_bytes(
    kcl_subkey_wire(base, [newer, older], []).exact_view(),
  )
  let binding = re.subkeys[0].binding
  assert_eq(binding.creation_time(), Some(created + 20))
  assert_eq(binding.key_expiration_time(), 7200)
  assert_eq(governing_flags(Some(binding)), Some(0x0C))
  // The genuine forward update still takes the newer binding.
  let re2 = PrivateKey::from_bytes(
    kcl_subkey_wire(base, [older, newer], []).exact_view(),
  )
  assert_eq(re2.subkeys[0].binding.creation_time(), Some(created + 20))
  assert_eq(re2.subkeys[0].binding.key_expiration_time(), 7200)
}

///|
test "replayed older valid v6 direct key signature does not roll back expiry" {
  let base = generate_ed25519_v6_key("KCL-D <kcl-d@example.com>")
  let created = base.primary.public.creation_time
  let old_direct = base.direct_signature.unwrap()
  let extended = base.set_expiry(3600, created=created + 10)
  let new_direct = extended.direct_signature.unwrap()
  let bare : PrivateKey = {
    ..extended,
    user_ids: [],
    subkeys: [],
    direct_signature: Some(new_direct),
  }
  let re = PrivateKey::from_bytes(
    kcl_direct_wire(bare, [new_direct, old_direct]).exact_view(),
  )
  let stored = re.direct_signature.unwrap()
  assert_eq(stored.creation_time(), Some(created + 10))
  assert_eq(stored.key_expiration_time(), 3600)
  // The genuine forward extension still wins when appended later.
  let re2 = PrivateKey::from_bytes(
    kcl_direct_wire(bare, [old_direct, new_direct]).exact_view(),
  )
  assert_eq(re2.direct_signature.unwrap().creation_time(), Some(created + 10))
  assert_eq(re2.direct_signature.unwrap().key_expiration_time(), 3600)
}

///|
test "post-2038 certification ordering is unsigned" {
  let key = generate_ed25519_key("KCL-2038 <kcl-2038@example.com>")
  let uid = key.user_ids[0].user_id
  // 0x7FFFFFFF (2038-01-19) as Int32 max; 0x80000000 and 0xFFFFFFFF are
  // negative as Int32 but later on the unsigned wire clock.
  let old = make_self_signature(
    key.primary,
    key.primary.public,
    uid,
    2_147_483_647,
  )
  let just_after = make_self_signature(
    key.primary,
    key.primary.public,
    uid,
    -2_147_483_648,
  )
  let last = make_self_signature(key.primary, key.primary.public, uid, -1)
  // Replaying the pre-2038 signature after a post-2038 one must not roll
  // the binding back.
  let re1 = PrivateKey::from_bytes(
    kcl_cert_wire(key, [just_after, old], []).exact_view(),
  )
  assert_eq(
    re1.user_ids[0].self_signature.creation_time(),
    Some(-2_147_483_648),
  )
  let re2 = PrivateKey::from_bytes(
    kcl_cert_wire(key, [last, old], []).exact_view(),
  )
  assert_eq(re2.user_ids[0].self_signature.creation_time(), Some(-1))
  // A genuinely newer post-2038 certification still supersedes.
  let re3 = PrivateKey::from_bytes(
    kcl_cert_wire(key, [old, just_after], []).exact_view(),
  )
  assert_eq(
    re3.user_ids[0].self_signature.creation_time(),
    Some(-2_147_483_648),
  )
  let re4 = PrivateKey::from_bytes(
    kcl_cert_wire(key, [just_after, last], []).exact_view(),
  )
  assert_eq(re4.user_ids[0].self_signature.creation_time(), Some(-1))
  // Helper-level semantics: unsigned ordering, undated never supersedes,
  // and equal times keep the first-seen signature.
  assert_true(signature_is_newer(last, just_after))
  assert_false(signature_is_newer(just_after, last))
  assert_true(signature_is_newer(just_after, old))
  assert_false(signature_is_newer(old, just_after))
  let undated : @packet.SignaturePacket = { ..last, hashed_subpackets: [], }
  assert_false(signature_is_newer(undated, last))
  assert_true(signature_is_newer(last, undated))
  assert_false(signature_is_newer(last, last))
}

///|
/// Replaying a certification that is newer than the stored one must not
/// erase an attached revocation. Imported revocations stay fail-closed;
/// revival requires explicit `add_user_id` re-certification (which emits
/// a fresh binding without the revocation).
test "replayed certification preserves uid revocation" {
  let key = generate_ed25519_key("KCL-UR <kcl-ur@example.com>")
  let uid = key.user_ids[0].user_id
  let created = key.primary.public.creation_time
  let cert0 = key.user_ids[0].self_signature
  let cert1 = make_self_signature(
    key.primary,
    key.primary.public,
    uid,
    created + 10,
  )
  let rev = make_uid_revocation_signature(
    key.primary,
    key.primary.public,
    uid,
    None,
    created + 20,
  )
  let w = kcl_primary_wire(key)
  kcl_write_uid(w, uid)
  kcl_write_sig(w, cert0)
  kcl_write_sig(w, rev)
  kcl_write_sig(w, cert1)
  let re = PrivateKey::from_bytes(w.to_bytes().exact_view())
  assert_eq(re.user_ids[0].self_signature.creation_time(), Some(created + 10))
  assert_true(re.user_ids[0].revocation is Some(_))
  assert_eq(
    re.user_ids[0].revocation.unwrap().creation_time(),
    Some(created + 20),
  )
  assert_true(re.is_user_id_revoked(uid, 0L))
  assert_true(re.to_public().is_user_id_revoked(uid, 0L))
  let again = PrivateKey::from_bytes(
    re.to_bytes(allow_unlocked=true).exact_view(),
  )
  assert_true(again.user_ids[0].revocation is Some(_))
  assert_true(again.is_user_id_revoked(uid, 0L))
  // Even a certification newer than the revocation cannot clear an
  // imported revocation; only explicit add_user_id re-certification may.
  let cert2 = make_self_signature(
    key.primary,
    key.primary.public,
    uid,
    created + 30,
  )
  let w2 = kcl_primary_wire(key)
  kcl_write_uid(w2, uid)
  kcl_write_sig(w2, cert0)
  kcl_write_sig(w2, rev)
  kcl_write_sig(w2, cert2)
  let re2 = PrivateKey::from_bytes(w2.to_bytes().exact_view())
  assert_eq(re2.user_ids[0].self_signature.creation_time(), Some(created + 30))
  assert_true(re2.user_ids[0].revocation is Some(_))
  assert_true(re2.is_user_id_revoked(uid, 0L))
  // Explicit local re-certification remains the documented revival path.
  let revived = re2.add_user_id(uid, created=created + 40)
  assert_true(revived.user_ids[0].revocation is None)
  assert_false(revived.is_user_id_revoked(uid, 0L))
}

///|
/// Two valid revocations with a certification stamped between them:
/// cert(t0) + rev(t0+10) + rev(t0+20) + cert(t0+15). Imported revocation
/// state is fail-closed, so cert_mid cannot clear the earlier revocation
/// even though the parser retains only the earliest-effective signature;
/// this sequence also survives a re-export/re-import round trip.
test "certification between two revocations does not revive uid" {
  let key = generate_ed25519_key("KCL-DR <kcl-dr@example.com>")
  let uid = key.user_ids[0].user_id
  let created = key.primary.public.creation_time
  let cert0 = key.user_ids[0].self_signature
  let rev_early = make_uid_revocation_signature(
    key.primary,
    key.primary.public,
    uid,
    None,
    created + 10,
  )
  let rev_late = make_uid_revocation_signature(
    key.primary,
    key.primary.public,
    uid,
    None,
    created + 20,
  )
  let cert_mid = make_self_signature(
    key.primary,
    key.primary.public,
    uid,
    created + 15,
  )
  let w = kcl_primary_wire(key)
  kcl_write_uid(w, uid)
  kcl_write_sig(w, cert0)
  kcl_write_sig(w, rev_early)
  kcl_write_sig(w, rev_late)
  kcl_write_sig(w, cert_mid)
  let re = PrivateKey::from_bytes(w.to_bytes().exact_view())
  assert_eq(re.user_ids[0].self_signature.creation_time(), Some(created + 15))
  assert_eq(
    re.user_ids[0].revocation.unwrap().creation_time(),
    Some(created + 10),
  )
  assert_true(re.is_user_id_revoked(uid, 0L))
  let exported = re.to_bytes(allow_unlocked=true)
  let re2 = PrivateKey::from_bytes(exported.exact_view())
  assert_true(re2.is_user_id_revoked(uid, 0L))
  let cert_between = make_self_signature(
    key.primary,
    key.primary.public,
    uid,
    created + 16,
  )
  let w2 = @packet.Writer::new()
  w2.bytes(exported.exact_view())
  kcl_write_sig(w2, cert_between)
  let re3 = PrivateKey::from_bytes(w2.to_bytes().exact_view())
  assert_true(re3.is_user_id_revoked(uid, 0L))
  assert_true(re3.user_ids[0].revocation is Some(_))
}

///|
/// A valid User ID revocation may appear on the wire before the first
/// certification that creates the binding: `UID || Revocation ||
/// Certification`. It must be verified, stashed for that User ID, and
/// attached when the binding appears — never silently dropped.
test "revocation before certification stays attached" {
  let key = generate_ed25519_key("KCL-RBC <kcl-rbc@example.com>")
  let uid = key.user_ids[0].user_id
  let created = key.primary.public.creation_time
  let cert = key.user_ids[0].self_signature
  let rev = make_uid_revocation_signature(
    key.primary,
    key.primary.public,
    uid,
    None,
    created + 10,
  )
  let w = kcl_primary_wire(key)
  kcl_write_uid(w, uid)
  kcl_write_sig(w, rev)
  kcl_write_sig(w, cert)
  let bytes = w.to_bytes()
  let re = PrivateKey::from_bytes(bytes.exact_view())
  assert_eq(
    re.user_ids[0].revocation.unwrap().creation_time(),
    Some(created + 10),
  )
  assert_true(re.is_user_id_revoked(uid, 0L))
  let pub_key = PublicKey::from_bytes(bytes.exact_view())
  assert_true(pub_key.user_ids[0].revocation is Some(_))
  assert_true(pub_key.is_user_id_revoked(uid, 0L))
  let again = PrivateKey::from_bytes(
    re.to_bytes(allow_unlocked=true).exact_view(),
  )
  assert_eq(
    again.user_ids[0].revocation.unwrap().creation_time(),
    Some(created + 10),
  )
  assert_true(again.is_user_id_revoked(uid, 0L))
}

///|
/// Revocations buffered before the first certification still follow the
/// same selection rules as immediate ones: invalid signatures are
/// ignored and the earliest-effective valid revocation survives.
test "pending revocations ignore invalid and keep earliest valid" {
  let key = generate_ed25519_key("KCL-RBS <kcl-rbs@example.com>")
  let uid = key.user_ids[0].user_id
  let created = key.primary.public.creation_time
  let cert = key.user_ids[0].self_signature
  let bad = kcl_tamper_sig_params(
    make_uid_revocation_signature(
      key.primary,
      key.primary.public,
      uid,
      None,
      created - 20,
    ),
  )
  assert_false(
    verify_key_signature(
      bad,
      key.primary.public,
      key.primary.public,
      user_id=uid,
    ),
  )
  let late = make_uid_revocation_signature(
    key.primary,
    key.primary.public,
    uid,
    None,
    created + 20,
  )
  let early = make_uid_revocation_signature(
    key.primary,
    key.primary.public,
    uid,
    None,
    created - 10,
  )
  let w = kcl_primary_wire(key)
  kcl_write_uid(w, uid)
  kcl_write_sig(w, bad)
  kcl_write_sig(w, late)
  kcl_write_sig(w, early)
  kcl_write_sig(w, cert)
  let re = PrivateKey::from_bytes(w.to_bytes().exact_view())
  assert_true(re.user_ids[0].revocation is Some(_))
  assert_eq(
    re.user_ids[0].revocation.unwrap().creation_time(),
    Some(created - 10),
  )
  assert_true(re.is_user_id_revoked(uid, 0L))
}

///|
/// Pending revocations are keyed by User ID, not kept in a single slot:
/// two User IDs that each carry a revocation before their certification
/// must both retain their own revocation.
test "pending revocations attach per user id" {
  let key = generate_ed25519_key("KCL-RBM <kcl-rbm@example.com>")
  let uid_a = key.user_ids[0].user_id
  let uid_b = "KCL-RBM2 <kcl-rbm2@example.com>"
  let created = key.primary.public.creation_time
  let cert_a = key.user_ids[0].self_signature
  let cert_b = make_self_signature(
    key.primary,
    key.primary.public,
    uid_b,
    created,
  )
  let rev_a = make_uid_revocation_signature(
    key.primary,
    key.primary.public,
    uid_a,
    None,
    created + 10,
  )
  let rev_b = make_uid_revocation_signature(
    key.primary,
    key.primary.public,
    uid_b,
    None,
    created + 20,
  )
  let w = kcl_primary_wire(key)
  kcl_write_uid(w, uid_a)
  kcl_write_sig(w, rev_a)
  kcl_write_sig(w, cert_a)
  kcl_write_uid(w, uid_b)
  kcl_write_sig(w, rev_b)
  kcl_write_sig(w, cert_b)
  let re = PrivateKey::from_bytes(w.to_bytes().exact_view())
  assert_eq(re.user_ids.length(), 2)
  assert_eq(re.user_ids[0].user_id, uid_a)
  assert_eq(re.user_ids[1].user_id, uid_b)
  assert_eq(
    re.user_ids[0].revocation.unwrap().creation_time(),
    Some(created + 10),
  )
  assert_eq(
    re.user_ids[1].revocation.unwrap().creation_time(),
    Some(created + 20),
  )
  assert_true(re.is_user_id_revoked(uid_a, 0L))
  assert_true(re.is_user_id_revoked(uid_b, 0L))
}
