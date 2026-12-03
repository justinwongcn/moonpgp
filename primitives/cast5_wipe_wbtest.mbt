///|
/// B1.4 regression: `wipe` looped over `km` (32 words) while writing the
/// same index into `kr` (16 words), so the first scrub of a CAST5 state
/// aborted at i = 16 before clearing anything. Both halves must end up zero
/// and the call must return normally.
test "cast5 wipe clears both schedule halves" {
  let key = from_hex("0123456712345678234567893456789A")
  let st = cast5_schedule(key.exact_view())
  assert_eq(st.km.length(), 32)
  assert_eq(st.kr.length(), 16)
  // Sanity: the schedule is not already zero before the scrub.
  let mut nonzero = false
  for i in 0..<32 {
    if st.km[i] != 0U {
      nonzero = true
    }
  }
  assert_true(nonzero)
  BlockCipher::wipe(st)
  for i in 0..<32 {
    assert_eq(st.km[i], 0U)
  }
  for i in 0..<16 {
    assert_eq(st.kr[i], 0U)
  }
}
