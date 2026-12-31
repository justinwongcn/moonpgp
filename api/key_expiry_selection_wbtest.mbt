///|
/// GnuPG-compatible Key Expiration Time selection (merge_selfsigs_main):
/// a Direct Key signature with a nonzero Key Expiration Time wins;
/// otherwise the latest valid UID self-signature that declares a nonzero
/// Key Expiration Time supplies the key lifetime. These are differential
/// tests for the primary-binding / OR rule used before 0.4.1.

///|
fn expiry_key_v4(
  created : Int32,
  entries : Array[(String, Int32, Int64)],
) -> PrivateKey raise {
  let primary = build_eddsa_secret_key_packet(
    @primitives.random_bytes(32),
    created,
  )
  let bindings : Array[UserIdBinding] = []
  for entry in entries {
    let (uid, sig_created, expiry) = entry
    let sig = make_self_signature(
      primary,
      primary.public,
      uid,
      sig_created,
      key_expiry=expiry,
    )
    bindings.push(UserIdBinding::{
      user_id: uid,
      self_signature: sig,
      revocation: None,
    })
  }
  PrivateKey::{
    primary,
    user_ids: bindings,
    direct_signature: None,
    subkeys: [],
    revocations: [],
  }
}

///|
fn expiry_key_v6(
  created : Int32,
  uid_expiry : Int64,
  direct_expiry : Int64,
) -> PrivateKey raise {
  let primary = build_ed25519_v6_secret_key_packet(
    @primitives.random_bytes(32),
    created,
  )
  let uid = "V6 Expiry <v6-expiry@example.com>"
  let self_sig = make_self_signature(
    primary,
    primary.public,
    uid,
    created,
    key_flags=0x01,
    key_expiry=uid_expiry,
  )
  let direct = make_direct_key_signature(
    primary,
    primary.public,
    created,
    key_expiry=direct_expiry,
  )
  PrivateKey::{
    primary,
    user_ids: [
      UserIdBinding::{
        user_id: uid,
        self_signature: self_sig,
        revocation: None,
      },
    ],
    direct_signature: Some(direct),
    subkeys: [],
    revocations: [],
  }
}

///|
test "gpg expiry: a non-primary uid key expiration is honored" {
  let created : Int32 = 1_500_000_000
  let key = expiry_key_v4(created, [
    ("Main <main@example.com>", created, 0L),
    ("Alt <alt@example.com>", created + 100, 5000L),
  ]).to_public()
  assert_false(key.is_expired((created + 4999).to_int64()))
  assert_true(key.is_expired((created + 5001).to_int64()))
}

///|
test "gpg expiry: latest valid uid self-signature with expiration wins" {
  let created : Int32 = 1_500_000_000
  let key = expiry_key_v4(created, [
    ("Main <main@example.com>", created, 10_000L),
    ("Alt <alt@example.com>", created + 1000, 5000L),
  ])
  let live = key.to_public()
  // Alt has the newer self-signature and the earlier absolute lifetime
  // (key creation + 5000), so GnuPG expires the key at t+5000 even
  // though Main (the first binding) still carries a 10000 s lifetime.
  assert_true(live.is_expired((created + 5001).to_int64()))
  // Once Alt is revoked its expiry no longer contributes; Main's
  // 10000 s lifetime governs again.
  let revoked = key
    .revoke_user_id("Alt <alt@example.com>", created=created + 2000)
    .to_public()
  assert_false(revoked.is_expired((created + 5001).to_int64()))
  assert_true(revoked.is_expired((created + 10_001).to_int64()))
}

///|
test "gpg expiry: direct key signature expiration takes precedence" {
  let created : Int32 = 1_500_000_000
  // Direct Key lifetime 7200, UID lifetime 3600: the direct signature
  // wins, so the earlier UID lifetime must not expire the key.
  let long_direct = expiry_key_v6(created, 3600L, 7200L).to_public()
  assert_false(long_direct.is_expired((created + 3601).to_int64()))
  assert_true(long_direct.is_expired((created + 7201).to_int64()))
  // A shorter direct lifetime governs over a longer UID lifetime.
  let short_direct = expiry_key_v6(created, 7200L, 3600L).to_public()
  assert_true(short_direct.is_expired((created + 3601).to_int64()))
  assert_false(short_direct.is_expired((created + 3599).to_int64()))
  // A zero/missing direct lifetime falls back to the valid UID self-sig.
  let fallback = expiry_key_v6(created, 3600L, 0L).to_public()
  assert_true(fallback.is_expired((created + 3601).to_int64()))
}
