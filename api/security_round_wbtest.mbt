///|
/// Security-fix-round tests (2026-11): S1–S5 gates and C1–C5 correctness
/// fixes, each written as a before/after differential — the buggy behavior
/// is exactly what turns the assert red, and the honest-path behavior keeps
/// it green.

///|
test "add_user_id inherits the key-level expiry (S2)" {
  let key = generate_ed25519_key("AU <au@example.net>").set_expiry(3600)
  let now = @primitives.unix_now()
  if now != 0L {
    let later = now + 7200
    assert_true(key.is_expired(later))
    assert_eq(key.user_ids[0].self_signature.key_expiration_time(), 3600)
    // Re-certifying the first user id used to drop the Key Expiration
    // Time (S2): the certificate turned from expired to immortal, on
    // disk and for every verifying peer.
    let recert = key.add_user_id("AU <au@example.net>")
    assert_eq(recert.user_ids[0].self_signature.key_expiration_time(), 3600)
    assert_true(recert.is_expired(later))
    // The re-issued certification is wire-valid: re-import keeps the gate.
    let re = PrivateKey::from_bytes(
      recert.to_bytes(allow_unlocked=true).exact_view(),
    )
    assert_true(re.is_expired(later))
    // Appending a fresh user id (the first untouched) keeps it too.
    let append = key.add_user_id("AU2 <au2@example.net>")
    assert_true(append.is_expired(later))
  }
}

///|
test "s2k budget books saturated argon2 and clamps iterated overcharges (S3)" {
  let b = S2KBudget::new()
  assert_false(b.exhausted())
  // One saturated Argon2 specifier (t=255 over the 64 MiB cap) books 255.
  b.charge_argon2(255, 65536)
  assert_eq(b.charged, 255)
  // A gopenpgp-default derivation (t=3) books 3.
  b.charge_argon2(3, 65536)
  assert_eq(b.charged, 258)
  // Two more saturated attempts reach the budget line exactly.
  b.charge_argon2(255, 65536)
  b.charge_argon2(255, 65536)
  assert_true(b.exhausted())
  // A max-count iterated specifier books far more raw units than its
  // milliseconds of SHA-256 cost; the clamp keeps it at the Argon2 worst.
  b.charge_iterated(65011712)
  assert_eq(b.charged, 1023)
}

///|
test "a message packed with heavy SKESKs hits the per-message budget (S3)" {
  // Six v4 SKESKs, each with a max-cost iterated S2K (count byte 255 →
  // 65011712 hashed octets): the old retry loop paid all six on a wrong
  // passphrase — ~10 KB of message buying minutes of CPU. The budget
  // refuses attempt five with an explicit error.
  let skesk : @packet.SkeskPacket = {
    version: 4,
    cipher_algo: @primitives.Aes256.number(),
    aead_algo: 0,
    s2k: @s2k.Iterated(@primitives.Sha256, Bytes::make(8, 0x42), 255),
    iv: Bytes::make(0, b'\x00'),
    encrypted_session_key: Bytes::make(48, 0x00),
  }
  let body = skesk.to_body()
  let w = @packet.Writer::new()
  for _ in 0..<6 {
    w.bytes(
      @packet.serialize_packet(@packet.Skesk, body.exact_view()).exact_view(),
    )
  }
  let armored = @armor.Message.encode(w.to_bytes().exact_view())
  let raised = try {
    let _ = decrypt_binary_with_password(
      @armor.ArmorBlock::data(@armor.decode(armored)).exact_view(),
      "definitely-wrong",
    )
    false
  } catch {
    e => {
      let msg = "\{e}"
      msg.contains("budget")
    }
  }
  assert_true(raised)
}

///|
test "an unparseable ESK does not abort the message (S4)" {
  let key = generate_ed25519_key("S4 <s4@example.net>")
  let msg = encrypt_to_recipients(b"hello", [key.to_public()])
  let data = @armor.ArmorBlock::data(@armor.decode(msg))
  let packets = @packet.parse_packets(data.exact_view())
  let w = @packet.Writer::new()
  // A PKESK whose version byte no parser accepts — RFC 9580 §10.3.2.1
  // says discard and continue, not fail the whole message.
  w.bytes(
    @packet.serialize_packet(
      @packet.Pkesk,
      Bytes::from_array([0x07, 0x00, 0x00]).exact_view(),
    ).exact_view(),
  )
  for p in packets {
    w.bytes(
      @packet.serialize_packet(p.tag(), p.body().exact_view()).exact_view(),
    )
  }
  let poisoned = @armor.Message.encode(w.to_bytes().exact_view())
  let plain = decrypt_with_private_key(poisoned, key)
  assert_eq(plain, @primitives.utf8_bytes("hello"))
}

///|
test "a v6 anonymous PKESK (size octet 0) decrypts (S5)" {
  let key = generate_ed25519_v6_key("S5 <s5@example.net>")
  let msg = encrypt_to_recipients(b"hello", [key.to_public()])
  let data = @armor.ArmorBlock::data(@armor.decode(msg))
  let packets = @packet.parse_packets(data.exact_view())
  let w = @packet.Writer::new()
  for p in packets {
    if p.tag() == @packet.Pkesk {
      // v6 PKESK body: [6, size, keyver, fp(32), algo, eph(32), len,
      // wrapped…]. The anonymous shape (§5.1.2/§5.1.8) drops keyver+fp:
      // [6, 0, algo, eph, len, wrapped…].
      guard p.body()[1].to_int() == 33 else {
        fail("unexpected v6 PKESK shape")
      }
      let anon = Bytes::from_array([p.body()[0], 0]).add(
        p.body()[35:].to_owned(),
      )
      w.bytes(
        @packet.serialize_packet(@packet.Pkesk, anon.exact_view()).exact_view(),
      )
    } else {
      w.bytes(
        @packet.serialize_packet(p.tag(), p.body().exact_view()).exact_view(),
      )
    }
  }
  let hidden = @armor.Message.encode(w.to_bytes().exact_view())
  // The library used to skip this legal shape entirely — the hidden
  // recipient could never decrypt.
  let plain = decrypt_with_private_key(hidden, key)
  assert_eq(plain, @primitives.utf8_bytes("hello"))
  // And a foreign key still unwraps nothing.
  let other = generate_ed25519_v6_key("O5 <o5@example.net>")
  let raised = try {
    let _ = decrypt_with_private_key(hidden, other)
    false
  } catch {
    _ => true
  }
  assert_true(raised)
}

///|
test "import refuses a mixed-generation certificate (C1)" {
  let v6 = generate_ed25519_v6_key("M6 <m6@example.net>")
  let v4 = generate_ed25519_key("M4 <m4@example.net>")
  // A v4 subkey bound by the v6 primary: the binding verifies
  // cryptographically, so only the generation guard can reject it. (The
  // builder-side guard refuses to CREATE such a binding; import re-checks
  // because certificates arrive from the outside world.) The base
  // signature's pub_algo must already name the v6 signer — the digest
  // covers it, and re-signing a legacy-labelled packet with native
  // Ed25519 material would produce a malformed signature.
  let sub = v4.subkeys[0].secret
  let base = { ..v4.subkeys[0].binding, pub_algo: v6.primary.public.algo(), }
  let forged_binding = reissue_sig(
    base,
    v6.primary,
    v4.subkeys[0].binding.hashed_subpackets,
    s => hash_binding(s, v6.primary.public, sub.public),
  )
  let mixed : PrivateKey = {
    ..v6,
    subkeys: [
      SecretSubkeyCert::{
        secret: sub,
        binding: forged_binding,
        revocation: None,
      },
    ],
  }
  let raised = try {
    let _ = PrivateKey::from_bytes(
      mixed.to_bytes(allow_unlocked=true).exact_view(),
    )
    false
  } catch {
    e => {
      let msg = "\{e}"
      msg.contains("does not match primary key version")
    }
  }
  assert_true(raised)
}

///|
test "a tampered v6 fast_hash fails key-signature verification (C2)" {
  let key = generate_ed25519_v6_key("F6 <f6@example.net>")
  let sig = key.user_ids[0].self_signature
  assert_true(
    verify_key_signature(
      sig,
      key.primary.public,
      key.primary.public,
      user_id=key.user_id(),
    ),
  )
  // RFC 9580 §5.2.4: the left 16 digest bits are a MUST-check for v6
  // verifiers — document verification had it, key signatures did not.
  let tampered = { ..sig, fast_hash: sig.fast_hash() ^ 1, }
  assert_false(
    verify_key_signature(
      tampered,
      key.primary.public,
      key.primary.public,
      user_id=key.user_id(),
    ),
  )
}

///|
test "verification refuses an uncrossed signing subkey (C3)" {
  let key = generate_ed25519_v6_key_with_signing_subkey("U6 <u6@example.net>")
  let data : Bytes = b"payload"
  let sig = sign_detached(data.exact_view(), key)
  // Control: the intact key verifies.
  assert_true(verify_detached(data.exact_view(), sig, key.to_public()) is Ok)
  // Strip the embedded Primary Key Binding in memory: the issuing side
  // refuses such a subkey outright; the verify side used to answer Ok
  // where gpg says Failed.
  let stripped : PrivateKey = {
    ..key,
    subkeys: key.subkeys.map(fn(c) {
      { ..c, binding: strip_embedded_signatures(c.binding), }
    }),
  }
  assert_true(
    verify_detached(data.exact_view(), sig, stripped.to_public()) is Failed,
  )
}

///|
test "an MD5 document signature fails verification (C5)" {
  let key = generate_ed25519_key("M5 <m5@example.net>")
  let data : Bytes = b"md5 payload"
  // A cryptographically REAL MD5 signature — before C5 it verified as Ok
  // and only gpg said no. Minted below the issuing gate (F13) so this
  // test pins the VERIFY side of the MD5 refusal.
  let sha_sig = make_document_signature_with(
    key.primary,
    data.exact_view(),
    @packet.BinaryDocument,
    @primitives.Sha1,
    policy_gate=false,
  )
  let md5_proto = { ..sha_sig, hash_algo: 1, }
  let md5_digest = document_hash(
    md5_proto,
    data.exact_view(),
    @packet.BinaryDocument,
  )
  let md5_sig = finish_signature(
    md5_proto,
    key.primary,
    @primitives.Md5,
    md5_digest.exact_view(),
  )
  let armored_md5 = @armor.Signature.encode(
    @packet.serialize_packet(@packet.Signature, md5_sig.to_body().exact_view()).exact_view(),
  )
  assert_true(
    verify_detached(data.exact_view(), armored_md5, key.to_public()) is Failed,
  )
  // SHA-256 stays the honest path.
  let sha_sig = make_document_signature_with(
    key.primary,
    data.exact_view(),
    @packet.BinaryDocument,
    @primitives.Sha256,
  )
  let armored_sha = @armor.Signature.encode(
    @packet.serialize_packet(@packet.Signature, sha_sig.to_body().exact_view()).exact_view(),
  )
  assert_true(
    verify_detached(data.exact_view(), armored_sha, key.to_public()) is Ok,
  )
  // The same refusal guards the key-signature entry point: a real MD5
  // certification must not re-validate.
  let base = key.user_ids[0].self_signature
  let fresh : @packet.SignaturePacket = {
    ..base,
    hash_algo: @primitives.Md5.number(),
    raw_hashed_area: Bytes::make(0, b'\x00'),
    fast_hash: 0,
    sig_params: [],
  }
  let digest = hash_certification(fresh, key.primary.public, key.user_id())
  let md5cert = finish_signature(
    fresh,
    key.primary,
    @primitives.Md5,
    digest.exact_view(),
  )
  assert_false(
    verify_key_signature(
      md5cert,
      key.primary.public,
      key.primary.public,
      user_id=key.user_id(),
    ),
  )
}

///|
test "a poisoned PKESK does not kill a later valid one (F19)" {
  let key = generate_ed25519_key("F19 <f19@example.net>")
  let msg = encrypt_to_recipients(b"hello", [key.to_public()])
  let data = @armor.ArmorBlock::data(@armor.decode(msg))
  let packets = @packet.parse_packets(data.exact_view())
  // The victim's encryption subkey id: the poison addresses it so the
  // match succeeds and the poisoned unwrap actually runs — which used
  // to abort the whole message with its error (audit F19).
  let subkey_id : Bytes = key.to_public().subkeys[0].key.key_id()
  let w = @packet.Writer::new()
  // A v3 ECDH-shaped PKESK (algo 18) with an empty ephemeral MPI: the
  // address match hits, the unwrap fails ("X25519 inputs must be 32
  // octets each"), and per RFC 9580 §10.3.2.1 the ESK is discarded —
  // the later genuine ESK still opens the message.
  let body = Bytes::from_array([0x03])
    .add(subkey_id)
    .add(Bytes::from_array([0x12, 0x00, 0x00, 0x00]))
  w.bytes(
    @packet.serialize_packet(@packet.Pkesk, body.exact_view()).exact_view(),
  )
  for p in packets {
    w.bytes(
      @packet.serialize_packet(p.tag(), p.body().exact_view()).exact_view(),
    )
  }
  let poisoned = @armor.Message.encode(w.to_bytes().exact_view())
  let plain = decrypt_with_private_key(poisoned, key)
  assert_eq(plain, @primitives.utf8_bytes("hello"))
  // A poison-only message still fails cleanly (no ESK opens it).
  let w2 = @packet.Writer::new()
  w2.bytes(
    @packet.serialize_packet(@packet.Pkesk, body.exact_view()).exact_view(),
  )
  let poison_only = @armor.Message.encode(w2.to_bytes().exact_view())
  let raised = try {
    let _ = decrypt_with_private_key(poison_only, key)
    false
  } catch {
    _ => true
  }
  assert_true(raised)
}

///|
test "import parse survives 50k same-uid certifications linearly (F5)" {
  let key = generate_ed25519_key("F5 <f5@example.net>")
  let w = @packet.Writer::new()
  w.bytes(
    @packet.serialize_packet(
      @packet.SecretKey,
      key.primary.to_body().exact_view(),
    ).exact_view(),
  )
  w.bytes(
    @packet.serialize_packet(
      @packet.UserId,
      @primitives.utf8_bytes("F5 <f5@example.net>").exact_view(),
    ).exact_view(),
  )
  // Minimal v4 certification shells with no hashed subpackets, so none
  // carries a creation time. Each carries the primary key's Issuer Key ID
  // in the unhashed area: B2.1 ignores third-party certifications, and the
  // 50k path must still exercise the primary-certificate candidate logic.
  let issuer = key.primary.public.key_id()
  for i in 0..<50000 {
    let last_fast = i & 0xFFFF
    let sig_w = @packet.Writer::new()
    sig_w.u8(0x04)
    sig_w.u8(0x10)
    sig_w.u8(22)
    sig_w.u8(8)
    sig_w.u16(0)
    // One subpacket: length(1) || type(1) || 8-octet key id.
    sig_w.u16(10)
    sig_w.u8(9)
    sig_w.u8(@packet.SIGSUB_ISSUER_KEY_ID)
    sig_w.bytes(issuer.exact_view())
    sig_w.u16(last_fast)
    // EdDsaLegacy signature material: two 8-bit MPIs of one octet.
    sig_w.u16(8)
    sig_w.u8(1)
    sig_w.u16(8)
    sig_w.u8(1)
    w.bytes(
      @packet.serialize_packet(@packet.Signature, sig_w.to_bytes().exact_view()).exact_view(),
    )
  }
  let parsed = parse_transferable(
    @packet.parse_packets(w.to_bytes().exact_view()),
  )
  assert_eq(parsed.user_ids.length(), 1)
  // i = 0 is the first-seen certification, so its fast hash is 0.
  assert_eq(parsed.user_ids[0].self_signature.fast_hash(), 0)
}

///|
test "Debug output redacts secret material (F16)" {
  let key = generate_ed25519_key("F16 <f16@example.net>")
  let sk = key.primary
  let hex = @primitives.to_hex(sk.secret_material.exact_view())
  let repr = sk.to_repr().to_string()
  assert_true(repr.contains("secret_material=<"))
  assert_true(!repr.contains(hex))
  // Nested holders (PrivateKey derives Debug over SecretKeyPacket)
  // inherit the redaction.
  let key_repr = key.to_repr().to_string()
  assert_true(!key_repr.contains(hex))
  // The session key shows a length, never octets.
  let session = SessionKey::new(
    @primitives.random_bytes(32),
    @primitives.Aes256,
  )
  let srepr = session.to_repr().to_string()
  assert_true(srepr.contains("key=<32 octets>"))
  assert_true(!srepr.contains(@primitives.to_hex(session.key().exact_view())))
}

///|
test "issuing refuses MD5, SHA-1 and RIPEMD-160 (F13 + c2g2)" {
  let key = generate_ed25519_key("F13 <f13@example.net>")
  for hash in [@primitives.Md5, @primitives.Sha1, @primitives.Ripemd160] {
    let raised = try {
      let _ = sign_cleartext_with("hi\n", key, hash)
      false
    } catch {
      e => e.to_string().contains("SHA-1 or RIPEMD-160")
    }
    assert_true(raised)
  }
}

///|
test "RSA public exponent sanity gates the key surface (F18)" {
  let n = Bytes::make(64, b'\xab')
  let mk = fn(e : Bytes) -> @packet.PublicKeyPacket {
    {
      version: 4,
      creation_time: 0,
      algo: @packet.RsaEncryptOrSign,
      params: [n, e],
    }
  }
  // e = 1 makes verification trivially forgeable: refuse.
  let e1 = try {
    let _ = rsa_public_parts(mk(Bytes::from_array([0x01])))
    false
  } catch {
    _ => true
  }
  assert_true(e1)
  // Even exponents are never legitimate: refuse.
  let e2 = try {
    let _ = rsa_public_parts(mk(Bytes::from_array([0x02])))
    false
  } catch {
    _ => true
  }
  assert_true(e2)
  // e = 65537 over a larger modulus passes.
  let ok = try {
    let _ = rsa_public_parts(mk(Bytes::from_array([0x01, 0x00, 0x01])))
    true
  } catch {
    _ => false
  }
  assert_true(ok)
  // e >= n is not a valid exponent: refuse.
  let big = try {
    let _ = rsa_public_parts(mk(Bytes::make(65, b'\xff')))
    false
  } catch {
    _ => true
  }
  assert_true(big)
}

///|
fn corrupt_embedded_signatures(
  binding : @packet.SignaturePacket,
) -> @packet.SignaturePacket {
  let wreck = fn(
    subs : Array[@packet.SigSubpacket],
  ) -> Array[@packet.SigSubpacket] {
    let out : Array[@packet.SigSubpacket] = []
    for sp in subs {
      if sp.sub_type == @packet.SIGSUB_EMBEDDED_SIGNATURE {
        out.push({ ..sp, body: Bytes::from_array([0xff, 0xff]), })
      } else {
        out.push(sp)
      }
    }
    out
  }
  {
    ..binding,
    hashed_subpackets: wreck(binding.hashed_subpackets),
    unhashed_subpackets: wreck(binding.unhashed_subpackets),
  }
}

///|
test "a malformed embedded signature reports Failed, not a raise (F12)" {
  let key = generate_ed25519_v6_key_with_signing_subkey("F12 <f12@example.net>")
  let data : Bytes = b"payload"
  // Sign with the intact key, then swap in a binding whose Embedded
  // Signature body is garbage: the verify side used to raise out of
  // parse; the VerifyStatus contract says Failed.
  let sig = sign_detached(data.exact_view(), key)
  let corrupted : PrivateKey = {
    ..key,
    subkeys: key.subkeys.map(fn(c) {
      { ..c, binding: corrupt_embedded_signatures(c.binding), }
    }),
  }
  assert_true(
    verify_detached(data.exact_view(), sig, corrupted.to_public()) is Failed,
  )
}

///|
test "unlocked export requires explicit opt-in (F17)" {
  let key = generate_ed25519_key("F17 <f17@example.net>")
  let raised = try {
    // The ungated call is the intentional violation under test (F17).
    let _ = key.to_armored()
    false
  } catch {
    _ => true
  }
  assert_true(raised)
  let armored = key.to_armored(allow_unlocked=true)
  assert_true(armored.contains("BEGIN PGP PRIVATE KEY BLOCK"))
  // A locked key exports without the opt-in: its material is encrypted.
  // The third state needs its own assertion (hacker-round A6): if the
  // gate were ever tightened to `allow_unlocked || is_locked` becoming
  // `&&`, this is the assertion that goes red.
  let locked = key.lock("passphrase-1")
  assert_true(locked.to_armored().contains("BEGIN PGP PRIVATE KEY BLOCK"))
  assert_true(
    locked
    .to_armored(allow_unlocked=true)
    .contains("BEGIN PGP PRIVATE KEY BLOCK"),
  )
}

///|
test "decrypt_and_verify tolerates a failing first key (F14)" {
  let decoy = generate_ed25519_key("D7 <d7@example.net>")
  let target = generate_ed25519_key("D7t <d7t@example.net>")
  let msg = encrypt_to_recipients(b"hello", [target.to_public()])
  let data = @armor.ArmorBlock::data(@armor.decode(msg))
  let packets = @packet.parse_packets(data.exact_view())
  // A poison PKESK addressing the FIRST key's subkey: the old loop let
  // its error kill the whole function, skipping the second key.
  let decoy_id : Bytes = decoy.to_public().subkeys[0].key.key_id()
  let w = @packet.Writer::new()
  let body = Bytes::from_array([0x03])
    .add(decoy_id)
    .add(Bytes::from_array([0x12, 0x00, 0x00, 0x00]))
  w.bytes(
    @packet.serialize_packet(@packet.Pkesk, body.exact_view()).exact_view(),
  )
  for p in packets {
    w.bytes(
      @packet.serialize_packet(p.tag(), p.body().exact_view()).exact_view(),
    )
  }
  let poisoned = @armor.Message.encode(w.to_bytes().exact_view())
  let (plain, _) = decrypt_and_verify(poisoned, [decoy, target], None)
  assert_eq(plain, @primitives.utf8_bytes("hello"))
}

///|
/// B1.1: replaying a validly signed but OLDER self-certification must not
/// roll back the key's expiry. Before the fix the last certification won
/// unconditionally, so appending a stale signature made an expiring key
/// look immortal while still verifying cryptographically.
test "an appended older self-signature cannot roll back the expiry (B1.1)" {
  let key = generate_ed25519_key("B11 <b11@example.net>")
  let uid = key.user_id()
  // Base the two stamps on the key's creation time (0 on clock-less
  // targets) so the older stamp stays an unsigned-earlier value instead
  // of wrapping to 0xFFFFFFFF when creation is 0.
  let base = key.primary.public.creation_time
  let current = key.set_expiry(3600, created=base + 1)
  let cur_sig = current.self_signature()
  let cur_created = match cur_sig.creation_time() {
    Some(t) => t
    None => abort("test: re-issued certification has no creation time")
  }
  assert_eq(cur_created, base + 1)
  // Same key, same User ID, no expiry at all, validly signed — one second
  // older than the certification it tries to replace.
  let older = resign_sig_with_expiry(cur_sig, current.primary, 0, base, s => {
    hash_certification(s, current.primary.public, uid)
  })
  let w = @packet.Writer::new()
  w.bytes(
    @packet.serialize_packet(
      @packet.SecretKey,
      current.primary.to_body().exact_view(),
    ).exact_view(),
  )
  w.bytes(
    @packet.serialize_packet(
      @packet.UserId,
      @primitives.utf8_bytes(uid).exact_view(),
    ).exact_view(),
  )
  w.bytes(
    @packet.serialize_packet(@packet.Signature, cur_sig.to_body().exact_view()).exact_view(),
  )
  w.bytes(
    @packet.serialize_packet(@packet.Signature, older.to_body().exact_view()).exact_view(),
  )
  let parsed = PrivateKey::from_bytes(w.to_bytes().exact_view())
  assert_eq(parsed.self_signature().creation_time(), Some(cur_created))
  assert_true(parsed.is_expired(cur_created.to_int64() + 3601))
}

///|
/// B2.1: a certification made by somebody else is not a self-signature.
/// It used to overwrite the real certification when newer, then failed
/// import-wide validation against the target primary key. The foreign
/// certification must be ignored instead.
test "B2.1: a newer third-party certification is ignored on import" {
  let target = generate_ed25519_key("Target <target@example.com>")
  let signer = generate_ed25519_key("Signer <signer@example.com>")
  let uid = target.user_id()
  let base_created = match target.self_signature().creation_time() {
    Some(t) => t
    None => abort("test: target certification has no creation time")
  }
  let foreign : @packet.SignaturePacket = {
    version: target.primary.public.version(),
    sig_type: @packet.PositiveCertification,
    pub_algo: signer.primary.public.algo(),
    hash_algo: @primitives.Sha256.number(),
    hashed_subpackets: [creation_subpacket(base_created + 100)],
    unhashed_subpackets: [
      {
        critical: false,
        sub_type: @packet.SIGSUB_ISSUER_KEY_ID,
        body: signer.primary.public.key_id(),
      },
    ],
    raw_hashed_area: Bytes::make(0, b'\x00'),
    fast_hash: 0,
    salt: Bytes::make(0, b'\x00'),
    sig_params: [],
  }
  // Valid certification of the target UID, but signed by the other key.
  let digest = hash_certification(foreign, target.primary.public, uid)
  let foreign = finish_signature(
    foreign,
    signer.primary,
    @primitives.Sha256,
    digest.exact_view(),
  )
  let w = @packet.Writer::new()
  w.bytes(
    @packet.serialize_packet(
      @packet.PublicKey,
      target.primary.public.to_body().exact_view(),
    ).exact_view(),
  )
  w.bytes(
    @packet.serialize_packet(
      @packet.UserId,
      @primitives.utf8_bytes(uid).exact_view(),
    ).exact_view(),
  )
  w.bytes(
    @packet.serialize_packet(
      @packet.Signature,
      target.self_signature().to_body().exact_view(),
    ).exact_view(),
  )
  w.bytes(
    @packet.serialize_packet(@packet.Signature, foreign.to_body().exact_view()).exact_view(),
  )
  let imported = PublicKey::from_bytes(w.to_bytes().exact_view())
  assert_eq(imported.user_ids.length(), 1)
  assert_eq(imported.self_signature().creation_time(), Some(base_created))
}
