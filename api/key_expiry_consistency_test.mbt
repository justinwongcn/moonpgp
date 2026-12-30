///|
/// Regression coverage for problem 7: the expiry stamped at generation
/// must govern the primary key only, so clearing or extending it with
/// `set_expiry` is not blocked by a stale subkey binding lifetime.
test "generate_key/expiry: primary renewal is independent of subkey binding" {
  // One RSA generation shared across all assertions (3072-bit keygen is
  // expensive): 20s for two keys on the reference machine.
  let key = @api.generate_key("C <c@example.com>", bits=3072, expiry=3600L)
  // 0 is the fail-closed unknown-clock sentinel; 1 stays inside the 3600 s
  // lifetime when key creation time is the clockless placeholder 0.
  let now = if @primitives.unix_now() == 0L {
    1L
  } else {
    @primitives.unix_now()
  }
  assert_eq(key.subkeys[0].binding.key_expiration_time(), 0)
  assert_false(key.is_expired(now))
  assert_true(key.can_encrypt(now))
  assert_true(key.is_expired(now + 3601))
  assert_false(key.can_encrypt(now + 3601))
  // Clearing the primary expiry must make both the primary and its
  // encryption subkey usable again. Before the fix the stale binding
  // lifetime kept can_encrypt(now + 3601) false.
  let cleared = key.set_expiry(0)
  assert_false(cleared.is_expired(now + 3601))
  assert_true(cleared.can_encrypt(now + 3601))
  // Extending the primary expiry likewise extends encryption capability
  // up to the new primary lifetime.
  let extended = key.set_expiry(7200)
  assert_false(extended.is_expired(now + 3601))
  assert_true(extended.can_encrypt(now + 3601))
  assert_true(extended.is_expired(now + 7201))
  assert_false(extended.can_encrypt(now + 7201))
  // An explicit subkey expiry still applies independently, and a later
  // set_expiry on the primary does not overwrite the subkey binding.
  let sub_id = key.to_public().subkeys[0].key.key_id()
  let sub = key.set_subkey_expiry(sub_id.exact_view(), 1800)
  assert_eq(sub.subkeys[0].binding.key_expiration_time(), 1800)
  let sub_renewed = sub.set_expiry(7200)
  assert_eq(sub_renewed.subkeys[0].binding.key_expiration_time(), 1800)
  assert_false(sub_renewed.is_expired(now + 1801))
  assert_true(sub_renewed.can_encrypt(now))
  assert_false(sub_renewed.can_encrypt(now + 1801))
}
