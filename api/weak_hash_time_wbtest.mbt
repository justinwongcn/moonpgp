///|
/// Weak-hash time-gate tests (RFC 9580 §9.5): a wire creation time is an
/// unsigned 32-bit second count, so post-2038 stamps (high bit set) arrive
/// as negative Int32 values. The recent-signature refusal must compare them
/// unsigned — a signed comparison misreads 2038+ as pre-2020 legacy data.

///|
fn weak_time_doc_sig(
  key : PrivateKey,
  data : BytesView,
  hash : @primitives.HashId,
  created : Int32,
) -> @packet.SignaturePacket raise {
  make_document_signature_with(
    key.primary,
    data,
    @packet.BinaryDocument,
    hash,
    created~,
    policy_gate=false,
  )
}

///|
fn weak_time_resign_cert(
  key : PrivateKey,
  hash : @primitives.HashId,
  hashed : Array[@packet.SigSubpacket],
) -> @packet.SignaturePacket raise {
  let base = key.user_ids[0].self_signature
  let fresh : @packet.SignaturePacket = {
    ..base,
    hash_algo: hash.number(),
    hashed_subpackets: hashed,
    raw_hashed_area: Bytes::make(0, b'\x00'),
    fast_hash: 0,
    sig_params: [],
  }
  let digest = hash_certification(fresh, key.primary.public, key.user_id())
  finish_signature(fresh, key.primary, hash, digest.exact_view())
}

///|
fn weak_time_cert_sig(
  key : PrivateKey,
  hash : @primitives.HashId,
  created : Int32,
) -> @packet.SignaturePacket raise {
  let base = key.user_ids[0].self_signature
  let hashed : Array[@packet.SigSubpacket] = []
  let mut found = false
  for sp in base.hashed_subpackets {
    if sp.sub_type == @packet.SIGSUB_CREATION_TIME {
      hashed.push(creation_subpacket(created))
      found = true
    } else {
      hashed.push(sp)
    }
  }
  if !found {
    hashed.push(creation_subpacket(created))
  }
  weak_time_resign_cert(key, hash, hashed)
}

///|
fn weak_time_without_creation(
  subs : Array[@packet.SigSubpacket],
) -> Array[@packet.SigSubpacket] {
  let out : Array[@packet.SigSubpacket] = []
  for sp in subs {
    if sp.sub_type != @packet.SIGSUB_CREATION_TIME {
      out.push(sp)
    }
  }
  out
}

///|
fn weak_time_armor_sig(sig : @packet.SignaturePacket) -> String raise {
  @armor.Signature.encode(
    @packet.serialize_packet(@packet.Signature, sig.to_body().exact_view()).exact_view(),
  )
}

///|
test "post-2038 weak-hash document signatures are recent (verify paths)" {
  let key = generate_ed25519_key("WT <wt@example.net>")
  let data : Bytes = b"post-2038 weak-hash document"
  let pk = key.to_public()
  // (Int32 wire value, unsigned 32-bit value); -2147483648 == 0x80000000.
  let high : Array[(Int32, Int64)] = [
    (-2_147_483_647 - 1, 0x80000000L),
    (-1, 0xFFFFFFFFL),
  ]
  for hash in [@primitives.Sha1, @primitives.Ripemd160] {
    for entry in high {
      let (created, wire) = entry
      let sig = weak_time_doc_sig(key, data.exact_view(), hash, created)
      let stamped = match sig.creation_time() {
        Some(t) => t.to_int64() & 0xFFFFFFFFL
        None => fail("test: signed document signature lost its creation time")
      }
      assert_eq(stamped, wire)
      assert_eq(verify_signature_packet(sig, data.exact_view(), pk), Failed)
      let armored = weak_time_armor_sig(sig)
      assert_true(verify_detached(data.exact_view(), armored, pk) is Failed)
    }
    // Legacy (pre-cutoff) weak-hash signatures stay verifiable.
    let old = weak_time_doc_sig(key, data.exact_view(), hash, 1577836799)
    assert_eq(verify_signature_packet(old, data.exact_view(), pk), Ok)
    // A timestamp-less weak-hash signature remains fail-closed.
    let stripped : @packet.SignaturePacket = {
      ..old,
      hashed_subpackets: weak_time_without_creation(old.hashed_subpackets),
      raw_hashed_area: Bytes::make(0, b'\x00'),
      fast_hash: 0,
      sig_params: [],
    }
    let digest = document_hash(
      stripped,
      data.exact_view(),
      @packet.BinaryDocument,
    )
    let no_time = finish_signature(
      stripped,
      key.primary,
      hash,
      digest.exact_view(),
    )
    assert_eq(verify_signature_packet(no_time, data.exact_view(), pk), Failed)
  }
  // SHA-256 is unaffected by the same post-2038 timestamps.
  for entry in high {
    let (created, _) = entry
    let sig = weak_time_doc_sig(
      key,
      data.exact_view(),
      @primitives.Sha256,
      created,
    )
    assert_eq(verify_signature_packet(sig, data.exact_view(), pk), Ok)
    let armored = weak_time_armor_sig(sig)
    assert_true(verify_detached(data.exact_view(), armored, pk) is Ok)
  }
}

///|
test "post-2038 weak-hash key signatures are recent (verify_key_signature)" {
  let key = generate_ed25519_key("WKT <wkt@example.net>")
  let pk = key.primary.public
  let uid = key.user_id()
  let high : Array[(Int32, Int64)] = [
    (-2_147_483_647 - 1, 0x80000000L),
    (-1, 0xFFFFFFFFL),
  ]
  for hash in [@primitives.Sha1, @primitives.Ripemd160] {
    for entry in high {
      let (created, wire) = entry
      let cert = weak_time_cert_sig(key, hash, created)
      let stamped = match cert.creation_time() {
        Some(t) => t.to_int64() & 0xFFFFFFFFL
        None => fail("test: signed certification lost its creation time")
      }
      assert_eq(stamped, wire)
      assert_false(verify_key_signature(cert, pk, pk, user_id=uid))
    }
    // Legacy (pre-cutoff) weak-hash certification stays valid.
    let old = weak_time_cert_sig(key, hash, 1577836799)
    assert_true(verify_key_signature(old, pk, pk, user_id=uid))
    // A timestamp-less weak-hash certification remains fail-closed.
    let no_time = weak_time_resign_cert(
      key,
      hash,
      weak_time_without_creation(old.hashed_subpackets),
    )
    assert_false(verify_key_signature(no_time, pk, pk, user_id=uid))
  }
  // SHA-256 is unaffected by the same post-2038 timestamps.
  for entry in high {
    let (created, _) = entry
    let cert = weak_time_cert_sig(key, @primitives.Sha256, created)
    assert_true(verify_key_signature(cert, pk, pk, user_id=uid))
  }
}
