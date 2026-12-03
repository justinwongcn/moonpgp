///|
/// B2.2 algorithm-purpose regressions. The RSA family predicate is not a
/// capability predicate: Sign-Only must never encrypt and Encrypt-Only
/// must never sign, on both the generation and the verification side.
fn raises_bool(f : () -> Unit raise) -> Bool {
  try {
    f()
    false
  } catch {
    _ => true
  }
}

///|
test "B2.2: RSA Sign-Only cannot encrypt, Encrypt-Only can" {
  let rsa = generate_key("B22 <b22@example.com>", bits=3072)
  let session = @primitives.random_bytes(32)
  let sign_only : @packet.PublicKeyPacket = {
    ..rsa.primary.public,
    algo: @packet.RsaSignOnly,
  }
  assert_true(
    raises_bool(fn() raise {
      ignore(create_pkesk(sign_only, session.exact_view(), @primitives.Aes256))
    }),
  )
  let encrypt_only : @packet.PublicKeyPacket = {
    ..rsa.primary.public,
    algo: @packet.RsaEncryptOnly,
  }
  let pkesk = create_pkesk(
    encrypt_only,
    session.exact_view(),
    @primitives.Aes256,
  )
  assert_eq(pkesk.pub_algo(), @packet.RsaEncryptOnly)
}

///|
test "B2.2: RSA Encrypt-Only cannot sign, Sign-Only can" {
  let rsa = generate_key("B22s <b22s@example.com>", bits=3072)
  let digest = @primitives.Sha256.digest(
    @primitives.utf8_bytes("B2.2 digest").exact_view(),
  )
  let encrypt_only : PrivateKey = {
    ..rsa,
    primary: {
      ..rsa.primary,
      public: { ..rsa.primary.public, algo: @packet.RsaEncryptOnly, },
    },
    subkeys: [],
  }
  assert_true(
    raises_bool(fn() raise {
      ignore(
        sign_digest_with_key(
          encrypt_only.primary,
          @primitives.Sha256,
          digest.exact_view(),
        ),
      )
    }),
  )
  assert_true(raises_bool(fn() raise { ignore(signing_packet(encrypt_only)) }))
  let sign_only : PrivateKey = {
    ..rsa,
    primary: {
      ..rsa.primary,
      public: { ..rsa.primary.public, algo: @packet.RsaSignOnly, },
    },
    subkeys: [],
  }
  assert_true(signing_packet(sign_only).public.algo() is @packet.RsaSignOnly)
  assert_eq(
    sign_digest_with_key(
      sign_only.primary,
      @primitives.Sha256,
      digest.exact_view(),
    ).length(),
    1,
  )
}

///|
test "B2.2: encryption selection rejects Sign-Only components" {
  let rsa = generate_key("B22e <b22e@example.com>", bits=3072)
  let sign_only : PrivateKey = {
    ..rsa,
    primary: {
      ..rsa.primary,
      public: { ..rsa.primary.public, algo: @packet.RsaSignOnly, },
    },
    subkeys: [],
  }
  let pubkey = sign_only.to_public()
  assert_true(pubkey.encryption_packet_at(0L) is None)
  assert_true(pubkey.encryption_key() is None)
  let encrypt_only : PrivateKey = {
    ..rsa,
    primary: {
      ..rsa.primary,
      public: { ..rsa.primary.public, algo: @packet.RsaEncryptOnly, },
    },
    subkeys: [],
  }
  let encrypt_only = with_self_sig_flags(encrypt_only, 0x03 | FLAG_ENCRYPT)
  let pub2 = encrypt_only.to_public()
  assert_true(pub2.primary.algo() is @packet.RsaEncryptOnly)
  assert_true(public_key_allows_encrypt(pub2.primary))
  assert_false(pub2.is_expired(0L))
  assert_true(
    component_usable(
      pub2.primary,
      Some(pub2.self_signature()),
      FLAG_ENCRYPT,
      0L,
    ),
  )
  assert_true(pub2.encryption_packet_at(0L) is Some(_))
  assert_true(pub2.encryption_key() is Some(_))
}

///|
test "B2.2: KeyRing does not offer wrong-purpose algorithms" {
  let rsa = generate_key("B22r <b22r@example.com>", bits=3072)
  let sign_only : PrivateKey = {
    ..rsa,
    primary: {
      ..rsa.primary,
      public: { ..rsa.primary.public, algo: @packet.RsaSignOnly, },
    },
    subkeys: [],
  }
  let sign_pub = sign_only.to_public()
  let ring1 = KeyRing::new()
  ring1.add_public(sign_pub)
  assert_true(ring1.find_encryption_key(sign_pub.key_id(), now=0L) is None)
  let encrypt_only : PrivateKey = {
    ..rsa,
    primary: {
      ..rsa.primary,
      public: { ..rsa.primary.public, algo: @packet.RsaEncryptOnly, },
    },
    subkeys: [],
  }
  let enc_pub = encrypt_only.to_public()
  let ring2 = KeyRing::new()
  ring2.add_public(enc_pub)
  assert_true(ring2.find_verification_key(enc_pub.key_id(), now=0L) is None)
}

///|
test "B2.2: version-incompatible and unimplemented algorithms are rejected" {
  let v6 = generate_ed25519_v6_key("B22v6 <b22v6@example.com>")
  let session = @primitives.random_bytes(32)
  // v4 X25519 is parse-only; PKESK generation remains v6-only.
  let v4_x : @packet.PublicKeyPacket = {
    ..v6.subkeys[0].secret.public,
    version: 4,
  }
  assert_true(
    raises_bool(fn() raise {
      ignore(create_pkesk(v4_x, session.exact_view(), @primitives.Aes256))
    }),
  )
  // ECDH is v4-only in this implementation.
  let v4 = generate_ed25519_key("B22v4 <b22v4@example.com>")
  let v6_ecdh : @packet.PublicKeyPacket = {
    ..v4.subkeys[0].secret.public,
    version: 6,
  }
  assert_true(
    raises_bool(fn() raise {
      ignore(create_pkesk(v6_ecdh, session.exact_view(), @primitives.Aes256))
    }),
  )
  for algo in [@packet.Dsa, @packet.Ecdsa, @packet.Unknown(99)] {
    let bad : @packet.PublicKeyPacket = { ..v4.primary.public, algo, }
    assert_true(
      raises_bool(fn() raise {
        ignore(create_pkesk(bad, session.exact_view(), @primitives.Aes256))
      }),
    )
  }
  // v6 EdDsaLegacy is not a legal signing shape.
  let bad_sign : @packet.SecretKeyPacket = {
    ..v6.primary,
    public: { ..v6.primary.public, algo: @packet.EdDsaLegacy, },
  }
  assert_true(
    raises_bool(fn() raise {
      ignore(
        sign_digest_with_key(bad_sign, @primitives.Sha256, session.exact_view()),
      )
    }),
  )
}

///|
test "B2.2: verification and decryption reject wrong-purpose material" {
  let rsa = generate_key("B22rx <b22rx@example.com>", bits=3072)
  let encrypt_only : @packet.PublicKeyPacket = {
    ..rsa.primary.public,
    algo: @packet.RsaEncryptOnly,
  }
  let digest = @primitives.Sha256.digest(
    @primitives.utf8_bytes("B2.2 verify").exact_view(),
  )
  assert_false(
    verify_sig_material(encrypt_only, @primitives.Sha256, digest.exact_view(), []),
  )
  let sign_only : @packet.SecretKeyPacket = {
    ..rsa.primary,
    public: { ..rsa.primary.public, algo: @packet.RsaSignOnly, },
  }
  let pkesk : @packet.PkeskPacket = {
    version: 3,
    key_id: sign_only.public.key_id(),
    key_version: 0,
    fingerprint: Bytes::make(0, b'\x00'),
    pub_algo: @packet.RsaEncryptOrSign,
    encrypted: Bytes::make(0, b'\x00'),
    ecdh_ephemeral: Bytes::make(0, b'\x00'),
  }
  assert_true(
    raises_bool(fn() raise { ignore(unwrap_pkesk(pkesk, sign_only)) }),
  )
  assert_true(
    raises_bool(fn() raise { ignore(unwrap_pkesk_checked(pkesk, sign_only)) }),
  )
}
