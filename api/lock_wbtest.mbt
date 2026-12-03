///|
/// `is_locked` / `is_aead_protected` must describe the whole private key,
/// not just the primary packet: `unlock` handles the primary and the
/// encryption subkey together, and gopenpgp's `IsLocked` counts protected
/// subkeys too. Reporting `false` for "primary plaintext + subkey
/// protected" made callers treat a key whose subkey still needs a
/// passphrase as ready to use.
///
/// White-box because `PrivateKey` is `pub struct` (fields readable,
/// constructor not public), so the mixed protection state is built here by
/// functional update.

///|
test "is_locked / is_aead_protected consider the encryption subkey" {
  let key = generate_ed25519_v6_key("Sub <sub@test.local>")
  assert_false(key.is_locked())
  assert_false(key.is_aead_protected())
  let locked = key.lock_argon2("pw", passes=1, parallelism=1, memory_exp=5)
  assert_true(locked.is_locked())
  assert_true(locked.is_aead_protected())
  // The same key with the primary packet's protection stripped: the only
  // protected component left is the encryption subkey.
  let mixed : PrivateKey = {
    ..locked,
    primary: { ..locked.primary, s2k_usage: 0, },
  }
  assert_true(mixed.is_locked())
  assert_true(mixed.is_aead_protected())
  // Unlocking the mixed key really does clear every component.
  assert_false(mixed.unlock("pw").is_locked())
}

///|
/// B2.5: RFC 9580 §9.5 forbids MD5, SHA-1 and RIPEMD-160 as the S2K hash
/// for v6 secret keys. The gate must run before any derivation/decryption
/// and report Malformed, not WrongPassphrase.
test "B2.5: v6 secret keys refuse weak S2K hashes" {
  let public : @packet.PublicKeyPacket = {
    version: 6,
    creation_time: 0,
    algo: @packet.Ed25519,
    params: [Bytes::make(32, b'\x11')],
  }
  for hash in [@primitives.Md5, @primitives.Sha1, @primitives.Ripemd160] {
    for usage in [253, 254] {
      let weak : @packet.SecretKeyPacket = {
        public,
        s2k_usage: usage,
        cipher_algo: @primitives.Aes256.number(),
        aead_algo: if usage == 253 {
          2
        } else {
          0
        },
        s2k_spec: @s2k.Iterated(
          hash,
          Bytes::make(8, b'\x00'),
          @s2k.encode_count(1024),
        ).encode(),
        iv: Bytes::make(if usage == 253 { 15 } else { 16 }, b'\x00'),
        // No real ciphertext is needed: the gate must fire before any
        // derivation or decryption is attempted.
        secret_material: Bytes::make(32, b'\x00'),
        dummy: false,
      }
      let key : PrivateKey = {
        primary: weak,
        user_ids: [],
        direct_signature: None,
        subkeys: [],
        revocations: [],
      }
      let raised = try {
        ignore(key.unlock("pw"))
        false
      } catch {
        @error.Malformed(msg~) => msg.contains("weak S2K hash")
        _ => false
      }
      assert_true(raised)
    }
  }
}
