///|
/// User-ID lifecycle (issue 8): an effective revocation must remove a
/// User ID from primary-identity selection and from recipient algorithm
/// preferences, while forged, foreign, or future-dated revocations leave
/// the identity intact.

///|
/// Replace (or add) the Preferred Symmetric Algorithms subpacket on a
/// certification without re-signing it — whitebox fixtures only need the
/// subpacket visible to `recipient_symmetric_prefs`, not a valid
/// certification signature.
fn with_sym_prefs(
  sig : @packet.SignaturePacket,
  prefs : Array[Int32],
) -> @packet.SignaturePacket {
  let raw : Array[Byte] = []
  for p in prefs {
    raw.push(p.to_byte())
  }
  let body = Bytes::from_array(raw)
  let out : Array[@packet.SigSubpacket] = []
  let mut replaced = false
  for s in sig.hashed_subpackets {
    if s.sub_type == @packet.SIGSUB_PREFERRED_SYM_ALGOS {
      if !replaced {
        out.push({ ..s, body, })
        replaced = true
      }
    } else {
      out.push(s)
    }
  }
  if !replaced {
    out.push({
      critical: false,
      sub_type: @packet.SIGSUB_PREFERRED_SYM_ALGOS,
      body,
    })
  }
  { ..sig, hashed_subpackets: out, }
}

///|
test "revoking the primary-flagged user id promotes another valid user id" {
  let base = generate_ed25519_key("Main <main@example.com>")
    .add_user_id("Alt <alt@example.com>", created=1_700_000_000)
    .set_primary_user_id("Main <main@example.com>", created=1_700_000_001)
  let main_binding = base.user_ids
    .iter()
    .filter(fn(b) { b.user_id == "Main <main@example.com>" })
    .collect()[0]
  assert_true(main_binding.self_signature.is_primary_user_id())
  let alt_binding = base.user_ids
    .iter()
    .filter(fn(b) { b.user_id == "Alt <alt@example.com>" })
    .collect()[0]
  let revoked = base.revoke_user_id(
    "Main <main@example.com>",
    created=1_700_000_002,
  )
  // Private and public halves both pick the surviving identity and its
  // certification, not the revoked primary-flagged one.
  assert_eq(revoked.user_id(), "Alt <alt@example.com>")
  assert_eq(revoked.to_public().user_id(), "Alt <alt@example.com>")
  assert_eq(
    revoked.self_signature().to_body(),
    alt_binding.self_signature.to_body(),
  )
  assert_eq(
    revoked.to_public().self_signature().to_body(),
    alt_binding.self_signature.to_body(),
  )
  assert_true(
    verify_key_signature(
      revoked.self_signature(),
      revoked.primary.public,
      revoked.primary.public,
      user_id=revoked.user_id(),
    ),
  )
  // The selection survives a full wire round-trip.
  let re = PrivateKey::from_armored(revoked.to_armored(allow_unlocked=true))
  assert_eq(re.user_id(), "Alt <alt@example.com>")
  assert_eq(re.to_public().user_id(), "Alt <alt@example.com>")
  assert_eq(re.self_signature().to_body(), alt_binding.self_signature.to_body())
}

///|
test "revoking every user id empties user_id and never aborts self_signature" {
  let base = generate_ed25519_key("One <one@example.com>").add_user_id(
    "Two <two@example.com>",
    created=1_700_000_000,
  )
  let revoked = base
    .revoke_user_id("One <one@example.com>", created=1_700_000_010)
    .revoke_user_id("Two <two@example.com>", created=1_700_000_011)
  assert_eq(revoked.user_id(), "")
  assert_eq(revoked.to_public().user_id(), "")
  // v4 without a Direct Key signature: fall back to the first binding.
  let first_sig = revoked.user_ids[0].self_signature
  assert_eq(revoked.self_signature().to_body(), first_sig.to_body())
  assert_eq(revoked.to_public().self_signature().to_body(), first_sig.to_body())
  // v6 with a Direct Key signature: fall back to the Direct Key packet.
  let v6base = generate_ed25519_v6_key("V6One <v6one@example.com>").add_user_id(
    "V6Two <v6two@example.com>",
    created=1_700_000_000,
  )
  let v6revoked = v6base
    .revoke_user_id("V6One <v6one@example.com>", created=1_700_000_020)
    .revoke_user_id("V6Two <v6two@example.com>", created=1_700_000_021)
  assert_eq(v6revoked.user_id(), "")
  assert_eq(v6revoked.to_public().user_id(), "")
  let direct = v6base.direct_signature.unwrap()
  assert_eq(v6revoked.self_signature().to_body(), direct.to_body())
  assert_eq(v6revoked.to_public().self_signature().to_body(), direct.to_body())
}

///|
test "forged and foreign revocations do not hide a user id" {
  let target = generate_ed25519_key("Main <main@example.com>")
    .add_user_id("Alt <alt@example.com>", created=1_700_000_000)
    .set_primary_user_id("Main <main@example.com>", created=1_700_000_001)
  let main_binding = target.user_ids
    .iter()
    .filter(fn(b) { b.user_id == "Main <main@example.com>" })
    .collect()[0]
  // Foreign: another key's genuine revocation over the same User ID text.
  let foreign = generate_ed25519_key("Main <main@example.com>").revoke_user_id(
    "Main <main@example.com>",
    created=1_700_000_002,
  )
  let foreign_rev = foreign.user_ids[0].revocation.unwrap()
  // Forged: a genuine revocation whose signed hashed area was mutated.
  let own_rev = target.revoke_user_id(
    "Main <main@example.com>",
    created=1_700_000_003,
  ).user_ids
  .iter()
  .filter(fn(b) { b.user_id == "Main <main@example.com>" })
  .collect()[0].revocation.unwrap()
  let forged_rev : @packet.SignaturePacket = {
    ..own_rev,
    hashed_subpackets: [creation_subpacket(1_700_000_004)],
  }
  let foreign_bindings : Array[UserIdBinding] = []
  let forged_bindings : Array[UserIdBinding] = []
  for b in target.user_ids {
    if b.user_id == "Main <main@example.com>" {
      foreign_bindings.push({ ..b, revocation: Some(foreign_rev), })
      forged_bindings.push({ ..b, revocation: Some(forged_rev), })
    } else {
      foreign_bindings.push(b)
      forged_bindings.push(b)
    }
  }
  let with_foreign : PrivateKey = { ..target, user_ids: foreign_bindings, }
  assert_eq(with_foreign.user_id(), "Main <main@example.com>")
  assert_eq(with_foreign.to_public().user_id(), "Main <main@example.com>")
  assert_eq(
    with_foreign.self_signature().to_body(),
    main_binding.self_signature.to_body(),
  )
  let with_forged : PrivateKey = { ..target, user_ids: forged_bindings, }
  assert_eq(with_forged.user_id(), "Main <main@example.com>")
  assert_eq(with_forged.to_public().user_id(), "Main <main@example.com>")
  assert_eq(
    with_forged.self_signature().to_body(),
    main_binding.self_signature.to_body(),
  )
  let with_forged_pub : PublicKey = {
    ..target.to_public(),
    user_ids: forged_bindings,
  }
  assert_eq(with_forged_pub.user_id(), "Main <main@example.com>")
  assert_eq(
    with_forged_pub.self_signature().to_body(),
    main_binding.self_signature.to_body(),
  )
}

///|
test "a future-dated user id revocation has not taken effect yet" {
  let now = @primitives.unix_now()
  if now != 0L {
    let target = generate_ed25519_key("Main <main@example.com>")
      .add_user_id("Alt <alt@example.com>", created=1_700_000_000)
      .set_primary_user_id("Main <main@example.com>", created=1_700_000_001)
    let future = target.revoke_user_id(
      "Main <main@example.com>",
      created=(now + 3600L).to_int(),
    )
    assert_eq(future.user_id(), "Main <main@example.com>")
    assert_eq(future.to_public().user_id(), "Main <main@example.com>")
  }
}

///|
test "a revoked user id's symmetric preferences do not steer recipient choice" {
  // Wire order [Alt, Main]: Main is flagged primary and carries only
  // AES-128 (7); Alt carries only AES-192 (8). With both live the last
  // certification carrying a preference (Main) wins; once Main is
  // revoked its list must be skipped and Alt's AES-192 list must win.
  let base = generate_key("Alt <alt@example.com>", bits=3072)
    .add_user_id("Main <main@example.com>", created=1_700_000_000)
    .set_primary_user_id("Main <main@example.com>", created=1_700_000_001)
  let bindings : Array[UserIdBinding] = []
  for b in base.user_ids {
    if b.user_id == "Alt <alt@example.com>" {
      bindings.push({
        ..b,
        self_signature: with_sym_prefs(b.self_signature, [8]),
      })
    } else {
      bindings.push({
        ..b,
        self_signature: with_sym_prefs(b.self_signature, [7]),
      })
    }
  }
  let key : PrivateKey = { ..base, user_ids: bindings, }
  let now = @primitives.unix_now()
  let before = key.to_public()
  assert_eq(recipient_symmetric_prefs(before, now), Some([7]))
  assert_eq(pick_v4_symmetric([before], now~), @primitives.Aes128)
  let revoked = key.revoke_user_id(
    "Main <main@example.com>",
    created=1_700_000_002,
  )
  let after = revoked.to_public()
  assert_eq(recipient_symmetric_prefs(after, now), Some([8]))
  assert_eq(pick_v4_symmetric([after], now~), @primitives.Aes192)
  // The seal path reads its own clock and must skip the revoked list too.
  let armored : String = encrypt_to_recipients(b"payload", [after])
  let packets = @packet.parse_packets(
    @armor.decode(armored).data().exact_view(),
  )
  let mut pkesk : @packet.PkeskPacket? = None
  for p in packets {
    if p.tag() is @packet.PacketTag::Pkesk {
      pkesk = Some(@packet.PkeskPacket::parse(p.body().exact_view()))
    }
  }
  let (algo, _session) = rsa_unwrap_session_key(
    pkesk.unwrap(),
    revoked.subkeys[0].secret,
  )
  assert_eq(algo, 8)
}

///|
/// Explicit lifecycle timestamps must judge User ID revocation
/// effectiveness at that timestamp, never at the wall clock. The key is
/// built at t=1.5e9 with the first UID carrying a 3600 s key lifetime;
/// its revocation is stamped at 1.7e9. At explicit now=1.6e9 the first
/// UID still governs (and is expired); after 1.7e9 the second UID governs
/// (no expiry). Reusing the wall clock for UID selection makes both
/// answer with the post-revocation UID and turns the first assert red.
test "explicit lifecycle now selects the uid revocation state at that time" {
  let created : Int32 = 1_500_000_000
  let primary = build_eddsa_secret_key_packet(
    @primitives.random_bytes(32),
    created,
  )
  let main_uid = "Main <main@example.com>"
  let alt_uid = "Alt <alt@example.com>"
  let main_sig = make_self_signature(
    primary,
    primary.public,
    main_uid,
    created,
    key_expiry=3600L,
  )
  let alt_sig = make_self_signature(primary, primary.public, alt_uid, created)
  let key : PrivateKey = {
    primary,
    user_ids: [
      UserIdBinding::{
        user_id: main_uid,
        self_signature: main_sig,
        revocation: None,
      },
      UserIdBinding::{
        user_id: alt_uid,
        self_signature: alt_sig,
        revocation: None,
      },
    ],
    direct_signature: None,
    subkeys: [],
    revocations: [],
  }
  let revoked = key.revoke_user_id(main_uid, created=1_700_000_000)
  let before_revocation = 1_600_000_000L
  let after_revocation = 1_700_000_001L
  assert_eq(
    revoked.self_signature_at(before_revocation).key_expiration_time(),
    3600,
  )
  assert_eq(
    revoked.self_signature_at(after_revocation).key_expiration_time(),
    0,
  )
  assert_true(revoked.to_public().is_expired(before_revocation))
  assert_false(revoked.to_public().is_expired(after_revocation))
  // Keyring visibility uses the same explicit timestamp.
  let ring = KeyRing::new()
  ring.add_public(revoked.to_public())
  assert_true(
    ring.find_verification_key(revoked.key_id(), now=before_revocation) is None,
  )
  assert_true(
    ring.find_verification_key(revoked.key_id(), now=after_revocation)
    is Some(_),
  )
}

///|
/// `add_user_id` must inherit flags and Key Expiration Time from the
/// governing self-signature at its explicit `created` time, not from the
/// wall-clock-selected binding. Main carries flags 0x03 + 3600 s expiry
/// and is revoked at 1.7e9; Alt has flags 0x0C and no expiry. Growing the
/// certificate at created=1.6e9 must still inherit Main's statements.
test "add_user_id inherits governance at the explicit created time" {
  let created : Int32 = 1_500_000_000
  let primary = build_eddsa_secret_key_packet(
    @primitives.random_bytes(32),
    created,
  )
  let main_uid = "Main <main@example.com>"
  let alt_uid = "Alt <alt@example.com>"
  let main_sig = make_self_signature(
    primary,
    primary.public,
    main_uid,
    created,
    key_flags=0x03,
    key_expiry=3600L,
  )
  let alt_sig = make_self_signature(
    primary,
    primary.public,
    alt_uid,
    created,
    key_flags=0x0C,
  )
  let key : PrivateKey = {
    primary,
    user_ids: [
      UserIdBinding::{
        user_id: main_uid,
        self_signature: main_sig,
        revocation: None,
      },
      UserIdBinding::{
        user_id: alt_uid,
        self_signature: alt_sig,
        revocation: None,
      },
    ],
    direct_signature: None,
    subkeys: [],
    revocations: [],
  }
  let revoked = key.revoke_user_id(main_uid, created=1_700_000_000)
  let added = revoked.add_user_id(
    "New <new@example.com>",
    created=1_600_000_000,
  )
  let fresh = added.user_ids
    .iter()
    .filter(fn(b) { b.user_id == "New <new@example.com>" })
    .collect()[0]
  assert_eq(fresh.self_signature.creation_time(), Some(1_600_000_000))
  assert_eq(governing_flags(Some(fresh.self_signature)), Some(0x03))
  assert_eq(fresh.self_signature.key_expiration_time(), 3600)
}
