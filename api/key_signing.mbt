///|
/// Algorithm-purpose truth table (B2.2). `is_rsa()` only identifies the
/// RSA family; it does not say whether a particular RSA variant may
/// encrypt or sign. Keep this version-aware because the wire parser and
/// the generation paths support different v4/v6 algorithm sets.
fn public_key_allows_encrypt(p : @packet.PublicKeyPacket) -> Bool {
  match (p.version(), p.algo()) {
    (4, @packet.RsaEncryptOrSign | @packet.RsaEncryptOnly | @packet.Ecdh) =>
      true
    (6, @packet.RsaEncryptOrSign | @packet.RsaEncryptOnly | @packet.X25519) =>
      true
    _ => false
  }
}

///|
fn public_key_allows_sign(p : @packet.PublicKeyPacket) -> Bool {
  match (p.version(), p.algo()) {
    (
      4,
      @packet.RsaEncryptOrSign
      | @packet.RsaSignOnly
      | @packet.EdDsaLegacy
      | @packet.Ed25519,
    ) => true
    (6, @packet.RsaEncryptOrSign | @packet.RsaSignOnly | @packet.Ed25519) =>
      true
    _ => false
  }
}

///|
/// RSA MPI helpers: extract n/e/d/p/q/u as BigInts.
fn rsa_public_parts(p : @packet.PublicKeyPacket) -> (BigInt, BigInt) raise {
  let params = p.params()
  guard params.length() == 2 else {
    @error.fail("api: bad RSA public parameters")
  }
  let n = BigInt::from_octets(params[0].exact_view(), signum=1)
  let e = BigInt::from_octets(params[1].exact_view(), signum=1)
  // Import-side RSA sanity (audit F18): e = 1 makes signature
  // verification trivially forgeable (s^1 mod n = s, so a key the
  // attacker minted with a victim-shaped UID forges every signature),
  // and even or tiny exponents are never legitimate. Go's
  // rsa.PublicKey.Validation draws the same line. Keys arrive from the
  // outside world, so the parse path re-checks what the generator
  // guarantees.
  guard e.compare_int(3) >= 0 else {
    @error.fail("api: RSA public exponent below 3")
  }
  guard e.mod(BigInt::from_int(2)).equal_int(1) else {
    @error.fail("api: RSA public exponent must be odd")
  }
  guard e.compare(n) < 0 else {
    @error.fail("api: RSA public exponent must be less than the modulus")
  }
  (n, e)
}

///|
fn rsa_secret_parts(p : @packet.SecretKeyPacket) -> @pki.RsaPrivateKey raise {
  guard p.s2k_usage == 0 else {
    @error.fail("api: secret key material is locked; unlock it first")
  }
  let (n, e) = rsa_public_parts(p.public)
  let r = @packet.Reader::new(p.secret_material.exact_view())
  let d = BigInt::from_octets(r.read_mpi().exact_view(), signum=1)
  let pbig = BigInt::from_octets(r.read_mpi().exact_view(), signum=1)
  let qbig = BigInt::from_octets(r.read_mpi().exact_view(), signum=1)
  let u = BigInt::from_octets(r.read_mpi().exact_view(), signum=1)
  // RFC 9580 §5.5.3 (audit c2g5): the cleartext MPIs MUST consume the
  // material up to exactly the 2-octet checksum, and the checksum must
  // match — trailing garbage or a bad checksum makes the key unusable.
  let end = r.position()
  // Two legal shapes (audit c2g5 refinement): wire-parsed material ends
  // with the 2-octet checksum (verify it); an in-memory unlocked packet
  // (the 254/255 unlock strips the check) ends right after the MPIs —
  // its integrity was verified at unlock time.
  match r.remaining() {
    2 => {
      let want = (p.secret_material[end].to_int() << 8) |
        p.secret_material[end + 1].to_int()
      guard @packet.session_key_checksum(p.secret_material[0:end].exact_view()) ==
        want else {
        @error.fail("api: RSA secret key checksum failed")
      }
    }
    0 => ()
    _ => @error.fail("api: RSA secret material length misaligned")
  }
  @pki.RsaPrivateKey::{ public: { n, e, }, d, p: pbig, q: qbig, u, }
}

///|

///|
/// EdDSA legacy secret parts: one MPI holding the 32-octet seed.
fn eddsa_secret_parts(
  p : @packet.SecretKeyPacket,
) -> @pki.Ed25519SecretKey raise {
  guard p.s2k_usage == 0 else {
    @error.fail("api: secret key material is locked; unlock it first")
  }
  let r = @packet.Reader::new(p.secret_material.exact_view())
  // MPI strips leading zero octets; a seed whose first octet is 0x00
  // (probability 1/256) arrives as 31 bytes. Pad back to the fixed
  // 32-octet scalar on read.
  let seed_mpi = r.read_mpi()
  guard seed_mpi.length() <= 32 else {
    @error.fail("api: bad EdDSA seed length")
  }
  // RFC 9580 §5.5.3 (audit c2g5): exact consumption + checksum.
  let end = r.position()
  guard r.remaining() == 2 else {
    @error.fail("api: EdDSA secret material length misaligned")
  }
  match r.remaining() {
    2 => {
      let want = (p.secret_material[end].to_int() << 8) |
        p.secret_material[end + 1].to_int()
      guard @packet.session_key_checksum(p.secret_material[0:end].exact_view()) ==
        want else {
        @error.fail("api: EdDSA secret key checksum failed")
      }
    }
    0 => ()
    _ => @error.fail("api: EdDSA secret material length misaligned")
  }
  let seed = @primitives.pad_left(seed_mpi.exact_view(), 32)
  let point = p.public.params()[1]
  guard point.length() == 33 else { @error.fail("api: bad EdDSA point") }
  @pki.Ed25519SecretKey::{ seed, public: point[1:point.length()].to_owned(), }
}

///|
/// Native Ed25519 secret parts: the secret material is 32 raw octets (no
/// MPI, no framing — RFC 9580 §5.5.5.9) and the public point is the
/// single 32-octet native parameter. A v4 secret key packet appends the
/// 2-octet checksum after the raw octets (v6 does not); strip it.
fn ed25519_native_secret_parts(
  p : @packet.SecretKeyPacket,
) -> @pki.Ed25519SecretKey raise {
  guard p.s2k_usage == 0 else {
    @error.fail("api: secret key material is locked; unlock it first")
  }
  // Two legal shapes (audit c2g5 refinement): 34 = wire material ending
  // with the 2-octet checksum (verify it); 32 = in-memory unlocked (the
  // unlock verified the SHA-1/AEAD integrity at unlock time). v6 is
  // always 32.
  let material_len = p.secret_material.length()
  guard material_len == 32 || material_len == 34 else {
    @error.fail("api: bad Ed25519 secret key length")
  }
  if material_len == 34 {
    let want_sum = (p.secret_material[32].to_int() << 8) |
      p.secret_material[33].to_int()
    guard @packet.session_key_checksum(p.secret_material[0:32].exact_view()) ==
      want_sum else {
      @error.fail("api: Ed25519 secret key checksum failed")
    }
  }
  let seed = if material_len == 32 {
    p.secret_material
  } else {
    p.secret_material[0:32].to_owned()
  }
  let params = p.public.params()
  guard params.length() == 1 && params[0].length() == 32 else {
    @error.fail("api: bad Ed25519 public key")
  }
  @pki.Ed25519SecretKey::{ seed, public: params[0], }
}

///|
/// Sign `digest` with the key's algorithm; returns the algorithm-specific
/// signature material in wire order (RSA: DigestInfo-encoded EM; EdDSA
/// legacy: r and s MPIs; Ed25519 v6: one raw 64-octet blob).
fn sign_digest_with_key(
  secret_packet : @packet.SecretKeyPacket,
  hash : @primitives.HashId,
  digest : BytesView,
) -> Array[Bytes] raise {
  guard public_key_allows_sign(secret_packet.public) else {
    @error.fail("api: key algorithm cannot sign")
  }
  match secret_packet.public.algo() {
    @packet.EdDsaLegacy => {
      let ed = eddsa_secret_parts(secret_packet)
      let sig64 = ed.sign(digest)
      [sig64[0:32].to_owned(), sig64[32:64].to_owned()]
    }
    @packet.Ed25519 => {
      let ed = ed25519_native_secret_parts(secret_packet)
      [ed.sign(digest)]
    }
    _ => {
      let rsa = rsa_secret_parts(secret_packet)
      [rsa.pkcs1_v15_sign(hash, digest)]
    }
  }
}

///|
/// Verify algorithm-specific signature material against a public key packet.
fn verify_sig_material(
  pub_packet : @packet.PublicKeyPacket,
  hash : @primitives.HashId,
  digest : BytesView,
  sig_params : Array[Bytes],
) -> Bool raise {
  if !public_key_allows_sign(pub_packet) {
    return false
  }
  match pub_packet.algo() {
    @packet.EdDsaLegacy => {
      guard sig_params.length() == 2 else { return false }
      let point = pub_packet.params()[1]
      guard point.length() == 33 && point[0] == b'\x40' else { return false }
      let r = @primitives.pad_left(sig_params[0].exact_view(), 32)
      let sv = @primitives.pad_left(sig_params[1].exact_view(), 32)
      let pub_bytes = point[1:point.length()]
      let pk = @pki.ed25519_public_key(pub_bytes.exact_view())
      let sig64 = r.add(sv)
      pk.verify(digest, sig64.exact_view())
    }
    @packet.Ed25519 => {
      // v6: one raw 64-octet signature over a 32-octet native point.
      guard sig_params.length() == 1 && sig_params[0].length() == 64 else {
        return false
      }
      let params = pub_packet.params()
      guard params.length() == 1 && params[0].length() == 32 else {
        return false
      }
      let pk = @pki.ed25519_public_key(params[0].exact_view())
      pk.verify(digest, sig_params[0].exact_view())
    }
    _ => {
      guard sig_params.length() == 1 else { return false }
      let rsa = rsa_public_key(pub_packet)
      rsa.pkcs1_v15_verify(hash, digest, sig_params[0].exact_view())
    }
  }
}

///|
/// Preferred algorithm subpackets used in our self-signatures.
fn preferred_subpackets(v6 : Bool) -> Array[@packet.SigSubpacket] {
  let out : Array[@packet.SigSubpacket] = [
    {
      critical: false,
      sub_type: @packet.SIGSUB_PREFERRED_SYM_ALGOS,
      body: Bytes::from_array([9, 8, 7]),
    },
    {
      critical: false,
      sub_type: @packet.SIGSUB_PREFERRED_HASH_ALGOS,
      body: Bytes::from_array([10, 9, 8]),
    },
    {
      critical: false,
      sub_type: @packet.SIGSUB_PREFERRED_COMP_ALGOS,
      body: Bytes::from_array([2, 1, 0]),
    },
    {
      critical: false,
      sub_type: @packet.SIGSUB_FEATURES,
      // §5.2.3.32: v1 SEIPD is always supported; v6 keys additionally
      // advertise v2 SEIPD so peers know they may send the AEAD shape.
      body: Bytes::from_array([
        (if v6 {
          @packet.FEATURE_SEIPD_V1 | @packet.FEATURE_SEIPD_V2
        } else {
          @packet.FEATURE_SEIPD_V1
        }).to_byte(),
      ]),
    },
  ]
  if v6 {
    // §5.2.3.15: AES-256/OCB, AES-256/GCM, AES-128/OCB (the mandatory
    // AES-128/OCB pair is implicit and need not be listed).
    out.push({
      critical: false,
      sub_type: @packet.SIGSUB_PREFERRED_AEAD,
      body: Bytes::from_array([9, 2, 9, 3, 7, 2]),
    })
  }
  out
}

///|
fn creation_subpacket(now : Int32) -> @packet.SigSubpacket {
  {
    critical: false,
    sub_type: @packet.SIGSUB_CREATION_TIME,
    body: Bytes::makei(4, i => (now >> (24 - i * 8)).to_byte()),
  }
}

///|
fn key_flags_subpacket(flags : Int32) -> @packet.SigSubpacket {
  {
    critical: false,
    sub_type: @packet.SIGSUB_KEY_FLAGS,
    body: Bytes::from_array([flags.to_byte()]),
  }
}

///|
/// Attach the fast-hash (first two octets of the DIGEST, RFC 9580
/// §5.2.4) and the algorithm-specific signature material.
fn finish_signature(
  sig : @packet.SignaturePacket,
  secret_packet : @packet.SecretKeyPacket,
  hash : @primitives.HashId,
  digest : BytesView,
) -> @packet.SignaturePacket raise {
  let params = sign_digest_with_key(secret_packet, hash, digest)
  let fast = (digest[0].to_int() << 8) | digest[1].to_int()
  { ..sig, fast_hash: fast, sig_params: params, }
}

///|
/// Create a self-certification of `user_id` over the primary key. Any of
/// the four certification types 0x10-0x13 binds the User ID (N3); the
/// default is PositiveCertification, what gpg and this library emit.
fn make_self_signature(
  secret_packet : @packet.SecretKeyPacket,
  pub_packet : @packet.PublicKeyPacket,
  user_id : String,
  now : Int32,
  cert_type~ : @packet.SigType = @packet.PositiveCertification,
  key_flags~ : Int32 = 0x03,
  key_expiry~ : Int64 = 0L,
) -> @packet.SignaturePacket raise {
  let v6 = pub_packet.version() >= 6
  let hashed : Array[@packet.SigSubpacket] = [
    creation_subpacket(now),
    key_flags_subpacket(key_flags),
    ..preferred_subpackets(v6),
  ]
  let hashed = if key_expiry != 0L {
    hashed_with_key_expiration(hashed, key_expiry, now)
  } else {
    hashed
  }
  if v6 {
    // §5.2.3.12/33: v6 keys identify the issuer by fingerprint.
    hashed.push(issuer_fingerprint_subpacket(pub_packet))
  }
  let unhashed : Array[@packet.SigSubpacket] = if v6 {
    []
  } else {
    [
      {
        critical: false,
        sub_type: @packet.SIGSUB_ISSUER_KEY_ID,
        body: pub_packet.key_id(),
      },
    ]
  }
  let salt : Bytes = if v6 {
    @primitives.random_bytes(
      @packet.salt_size_of_hash(@primitives.Sha256.number()),
    )
  } else {
    Bytes::make(0, b'\x00')
  }
  let sig : @packet.SignaturePacket = {
    version: if v6 {
      6
    } else {
      4
    },
    sig_type: cert_type,
    pub_algo: secret_packet.public.algo(),
    hash_algo: @primitives.Sha256.number(),
    hashed_subpackets: hashed,
    unhashed_subpackets: unhashed,
    raw_hashed_area: Bytes::make(0, b'\x00'),
    fast_hash: 0,
    salt,
    sig_params: [],
  }
  let digest = hash_certification(sig, pub_packet, user_id)
  finish_signature(sig, secret_packet, @primitives.Sha256, digest.exact_view())
}

///|
/// Create the Direct Key signature (type 0x1F) over the primary key that
/// RFC 9580 §5.2.3.10 requires before a v6 key may be used.
fn make_direct_key_signature(
  secret_packet : @packet.SecretKeyPacket,
  pub_packet : @packet.PublicKeyPacket,
  now : Int32,
  key_expiry~ : Int64 = 0L,
) -> @packet.SignaturePacket raise {
  guard pub_packet.version() >= 6 else {
    @error.fail("api: direct key signatures are a v6 construct")
  }
  let hashed : Array[@packet.SigSubpacket] = [
    { ..creation_subpacket(now), critical: true, },
    key_flags_subpacket(0x03),
    ..preferred_subpackets(true),
    issuer_fingerprint_subpacket(pub_packet),
  ]
  let hashed = if key_expiry != 0L {
    hashed_with_key_expiration(hashed, key_expiry, now)
  } else {
    hashed
  }
  let sig : @packet.SignaturePacket = {
    version: 6,
    sig_type: @packet.DirectSignature,
    pub_algo: secret_packet.public.algo(),
    hash_algo: @primitives.Sha256.number(),
    hashed_subpackets: hashed,
    unhashed_subpackets: [],
    raw_hashed_area: Bytes::make(0, b'\x00'),
    fast_hash: 0,
    salt: @primitives.random_bytes(
      @packet.salt_size_of_hash(@primitives.Sha256.number()),
    ),
    sig_params: [],
  }
  let digest = hash_direct_key(sig, pub_packet)
  finish_signature(sig, secret_packet, @primitives.Sha256, digest.exact_view())
}

///|
/// Create a subkey binding signature (0x18): version 4 for a v4 primary
/// key, version 6 (with a hash salt and the fingerprint issuer subpacket)
/// for a v6 one. A v6 primary key may only certify v6 subkeys.
/// `key_flags` states the subkey's capabilities (default encrypt-only,
/// 0x0C — what this library generates; N2 tests bind signing subkeys
/// with 0x02).

///|
/// The Embedded Signature (RFC 9580 §5.2.3.26): a PrimaryKeyBinding
/// (0x19) signature by the SUBKEY over the primary. gpg refuses to verify
/// anything signed by a subkey whose binding lacks it ("signing subkey is
/// not cross-certified") — it is the subkey's proof that its holder
/// accepted this primary.
fn make_primary_key_binding(
  subkey_secret : @packet.SecretKeyPacket,
  primary_pub : @packet.PublicKeyPacket,
  subkey_pub : @packet.PublicKeyPacket,
  now : Int32,
) -> @packet.SignaturePacket raise {
  // The embedded signature is a self-signature of the SUBKEY, so a v6
  // subkey must issue a v6 signature (RFC 9580 §10.1.1: every
  // self-signature made by a version 6 key MUST be a version 6
  // signature) — salt and Issuer Fingerprint in the hashed area, no
  // Issuer Key ID. v4 keeps the issuer-key-id shape.
  let v6 = subkey_pub.version() >= 6
  let hashed : Array[@packet.SigSubpacket] = [creation_subpacket(now)]
  if v6 {
    hashed.push(issuer_fingerprint_subpacket(subkey_pub))
  }
  let unhashed : Array[@packet.SigSubpacket] = if v6 {
    []
  } else {
    [
      {
        critical: false,
        sub_type: @packet.SIGSUB_ISSUER_KEY_ID,
        body: subkey_secret.public.key_id(),
      },
    ]
  }
  let sig : @packet.SignaturePacket = {
    version: if v6 {
      6
    } else {
      4
    },
    sig_type: @packet.PrimaryKeyBinding,
    pub_algo: subkey_secret.public.algo(),
    hash_algo: @primitives.Sha256.number(),
    hashed_subpackets: hashed,
    unhashed_subpackets: unhashed,
    raw_hashed_area: Bytes::make(0, b'\x00'),
    fast_hash: 0,
    salt: if v6 {
      @primitives.random_bytes(
        @packet.salt_size_of_hash(@primitives.Sha256.number()),
      )
    } else {
      Bytes::make(0, b'\x00')
    },
    sig_params: [],
  }
  // A PrimaryKeyBinding hashes BOTH framed key packets, primary first —
  // the same input shape as the SubkeyBinding it rides in (empirically
  // pinned against gpg: the direct-key shape fails verification).
  let digest = hash_binding(sig, primary_pub, subkey_pub)
  finish_signature(sig, subkey_secret, @primitives.Sha256, digest.exact_view())
}

///|
fn make_binding_signature(
  secret_packet : @packet.SecretKeyPacket,
  primary_pub : @packet.PublicKeyPacket,
  subkey_pub : @packet.PublicKeyPacket,
  now : Int32,
  key_flags~ : Int32 = 0x0C,
  subkey_secret? : @packet.SecretKeyPacket,
  key_expiry~ : Int64 = 0L,
) -> @packet.SignaturePacket raise {
  let v6 = primary_pub.version() >= 6
  guard !v6 || subkey_pub.version() >= 6 else {
    @error.fail("api: a v6 primary key must certify v6 subkeys")
  }
  let hashed : Array[@packet.SigSubpacket] = [
    creation_subpacket(now),
    key_flags_subpacket(key_flags),
    ..preferred_subpackets(v6),
  ]
  let hashed = if key_expiry != 0L {
    hashed_with_key_expiration(hashed, key_expiry, now)
  } else {
    hashed
  }
  let unhashed_embedded : Array[@packet.SigSubpacket] = []
  if (key_flags & 0x02) != 0 {
    // Cross-certification (RFC 9580 §5.2.3.26): a sign-capable subkey
    // binds itself to the primary with an embedded PrimaryKeyBinding —
    // gpg refuses to verify signatures from a subkey without it. gpg
    // carries the embedded signature in the UNHASHED area; match that
    // shape for interoperability.
    let sub_secret = match subkey_secret {
      Some(sk) => sk
      None =>
        @error.fail(
          "api: binding a signing subkey requires its secret key for cross-certification",
        )
    }
    unhashed_embedded.push({
      critical: false,
      sub_type: @packet.SIGSUB_EMBEDDED_SIGNATURE,
      body: make_primary_key_binding(sub_secret, primary_pub, subkey_pub, now).to_body(),
    })
  }
  if v6 {
    hashed.push(issuer_fingerprint_subpacket(primary_pub))
  }
  let unhashed : Array[@packet.SigSubpacket] = if v6 {
    []
  } else {
    [
      {
        critical: false,
        sub_type: @packet.SIGSUB_ISSUER_KEY_ID,
        body: primary_pub.key_id(),
      },
    ]
  }
  let sig : @packet.SignaturePacket = {
    version: if v6 {
      6
    } else {
      4
    },
    salt: if v6 {
      @primitives.random_bytes(
        @packet.salt_size_of_hash(@primitives.Sha256.number()),
      )
    } else {
      Bytes::make(0, b'\x00')
    },
    sig_type: @packet.SubkeyBinding,
    pub_algo: secret_packet.public.algo(),
    hash_algo: @primitives.Sha256.number(),
    hashed_subpackets: hashed,
    unhashed_subpackets: [..unhashed, ..unhashed_embedded],
    raw_hashed_area: Bytes::make(0, b'\x00'),
    fast_hash: 0,
    sig_params: [],
  }
  let digest = hash_binding(sig, primary_pub, subkey_pub)
  finish_signature(sig, secret_packet, @primitives.Sha256, digest.exact_view())
}

///|
/// Frame a key packet for certification hashing: v4 uses 0x99 + u16
/// length, v6 uses 0x9B + u32 length (RFC 9580 §5.2.4).
fn write_key_framing(
  w : @packet.Writer,
  pub_packet : @packet.PublicKeyPacket,
) -> Unit raise {
  let body = pub_packet.to_body()
  if pub_packet.version() >= 6 {
    w.u8(0x9B)
    w.u32(body.length())
    w.bytes(body.exact_view())
  } else {
    // v4 hash framing encodes the packet length as u16 (F09): a larger key
    // packet would silently truncate and produce an unverifiable signature.
    guard body.length() <= 0xFFFF else {
      @error.fail("api: key packet too large")
    }
    w.u8(0x99)
    w.u16(body.length())
    w.bytes(body.exact_view())
  }
}

///|
/// Hash data for a User ID certification.
fn hash_certification(
  sig : @packet.SignaturePacket,
  pub_packet : @packet.PublicKeyPacket,
  user_id : String,
) -> Bytes raise {
  let uid = @primitives.utf8_bytes(user_id)
  let w = @packet.Writer::new()
  write_key_framing(w, pub_packet)
  w.u8(0xB4)
  w.u32(uid.length())
  w.bytes(uid.exact_view())
  finish_signed_digest(sig, w.to_bytes().exact_view())
}

///|
/// Hash data for a Direct Key signature: the framed key packet alone.
fn hash_direct_key(
  sig : @packet.SignaturePacket,
  pub_packet : @packet.PublicKeyPacket,
) -> Bytes raise {
  let w = @packet.Writer::new()
  write_key_framing(w, pub_packet)
  finish_signed_digest(sig, w.to_bytes().exact_view())
}

///|
/// Hash data for a subkey binding signature.
fn hash_binding(
  sig : @packet.SignaturePacket,
  primary_pub : @packet.PublicKeyPacket,
  subkey_pub : @packet.PublicKeyPacket,
) -> Bytes raise {
  let w = @packet.Writer::new()
  write_key_framing(w, primary_pub)
  write_key_framing(w, subkey_pub)
  finish_signed_digest(sig, w.to_bytes().exact_view())
}

///|
/// Verify a self-certification or binding signature over key material.
/// Deliberately public (F14 review decision): it is the key-management
/// entry point for validating third-party keys, exercised from outside
/// the package by the gopenpgp self-certification cross-validation tests.
pub fn verify_key_signature(
  sig : @packet.SignaturePacket,
  signer_pub : @packet.PublicKeyPacket,
  certified_pub : @packet.PublicKeyPacket,
  user_id? : String,
  direct~ : Bool = false,
) -> Bool raise {
  // Same critical rule as document verification (S01): a certification,
  // binding or revocation carrying an unrecognized critical subpacket is
  // in error. For revocations this is the safe direction — an invalid
  // revocation cannot disable a key.
  if sig.has_unknown_critical_subpacket() {
    return false
  }
  let digest : Bytes = if direct {
    hash_direct_key(sig, certified_pub)
  } else if sig.sig_type() == @packet.PrimaryKeyBinding {
    // An embedded PrimaryKeyBinding is signed by the SUBKEY (the signer
    // argument) over the pair primary-then-subkey, matching the binding
    // shape — the caller passes signer = subkey, certified = primary.
    hash_binding(sig, certified_pub, signer_pub)
  } else {
    match user_id {
      Some(uid) => hash_certification(sig, certified_pub, uid)
      None => hash_binding(sig, signer_pub, certified_pub)
    }
  }
  let hash_id = match @primitives.hash_id_of_number(sig.hash_algo()) {
    Some(h) => h
    None => return false
  }
  // RFC 9580 §5.2.4: a v6 verifier MUST reject the signature when the
  // left 16 bits of the digest do not match the stored hash tag — the
  // same check document verification applies (C2). Without it a corrupted
  // revocation or binding could pass where gpg refuses.
  if sig.version() >= 6 {
    let tag = (digest[0].to_int() << 8) | digest[1].to_int()
    if tag != sig.fast_hash() {
      return false
    }
  }
  // C5: MD5 is dead for signatures (RFC 9580 §9.5 MUST NOT, and gpg
  // refuses it); a prefix collision must not validate a certification,
  // binding or revocation. SHA-1 stays verification-only for legacy mail.
  if hash_id is @primitives.Md5 {
    return false
  }
  // RFC 9580 §9.5 (audit c2g7): recent weak-hash signatures are not
  // validated (cutoff = the SHAttered demonstration, 2020-01-01), and
  // §5.2.3.4 (audit c1g3): an Ed25519 signature must use a hash with a
  // digest of at least 256 bits.
  if hash_id is @primitives.Sha1 || hash_id is @primitives.Ripemd160 {
    match sig.creation_time() {
      Some(t) if weak_hash_recent(t) => return false
      Some(_) => ()
      // (audit hit-3) no creation time: "not recent" is unprovable.
      None => return false
    }
  }
  if sig.pub_algo() is @packet.Ed25519 && hash_id.digest_size() < 32 {
    return false
  }
  verify_sig_material(
    signer_pub,
    hash_id,
    digest.exact_view(),
    sig.sig_params(),
  ) catch {
    _ => false
  }
}

///|
/// True when the subkey binding carries an embedded Primary Key Binding
/// (RFC 9580 §5.2.3.26) that cryptographically verifies: the subkey's
/// signed acceptance of the primary. gpg carries it in the unhashed area;
/// a hashed-area copy is equally valid, so both are accepted.
fn subkey_cross_certified(
  binding : @packet.SignaturePacket,
  primary_pub : @packet.PublicKeyPacket,
  subkey_pub : @packet.PublicKeyPacket,
) -> Bool raise {
  let body = match
    @packet.find_subpacket(
      binding.unhashed_subpackets,
      @packet.SIGSUB_EMBEDDED_SIGNATURE,
    ) {
    Some(b) => b
    None =>
      match
        @packet.find_subpacket(
          binding.hashed_subpackets,
          @packet.SIGSUB_EMBEDDED_SIGNATURE,
        ) {
        Some(b) => b
        None => return false
      }
  }
  let embedded = @packet.SignaturePacket::parse(body.exact_view())
  guard embedded.sig_type() == @packet.PrimaryKeyBinding else { return false }
  verify_key_signature(embedded, subkey_pub, primary_pub)
}

///|
/// RSA public key view of a public key packet.
fn rsa_public_key(
  pub_packet : @packet.PublicKeyPacket,
) -> @pki.RsaPublicKey raise {
  let (n, e) = rsa_public_parts(pub_packet)
  @pki.RsaPublicKey::{ n, e, }
}
