# 安全修复轮方案 — 2026-12（六处已拍板 2026-12-02；代码尚未改动）

审计对象：工作树 HEAD `619b3cd`（源码目录与 HEAD 一致；13 个 `scripts/`·`example/`·`README` 文件有未提交改动，均不在本轮修复面内）。
审计方式：6 路并行静态审查（packet / cipher+primitives / api / s2k·armor·mail·mime·compress / 脚本与供应链 / 历史修复闭环）+ 关键结论回源码逐条复核；报告内所有 `文件:行号` 已人工校验。**未运行 `moon test`**。
严重级别与打分：本轮 31 条发现全部经 JEV 实弹打分（Noul 单题，模型 `jev/NeoHorse-Jev-4B`）。平台端点 `tokenrhythm.studio` 对 `.env` 内密钥返回 `HTTP 401 UNAUTHORIZED`（`trace_88ad3229-…`），改走本机网关 `http://127.0.0.1:11434/v1/systemone` 跑通。首发 31 条中位 **0.968**，9 条低于 0.90 经复议，最终 **29 条 ≥0.90 确认**、1 条复议后 0.890 未达阈值（B3.8）、1 条两轮均判不成立（B4.4）。阈值沿用 11-12 轮：≥0.90 确认、0.70–0.90 复议、<0.70 不修。逐发请求/响应归档在 `C:\tmp\jev2026-12\`（首发 `r*.json`、复议 `x*.json`、汇总 `results.json`）。网关 `extensions` 自述 `confidence_source: local_delivery_formula_not_verified_as_typesafe_equivalent`，故分数作方向性证据，不等同平台口径。
审计全文：会话内《moonpgp 安全审查报告 2026-12-02》。本方案取代该报告"修复优先级"一节。

## 总原则

- 与前三轮一致：优先落私有函数/包内改动，**公开 API（`.mbti`）零变动为验收基线**。本轮预期只有 B3.7（`BlockCipher` 改可 raise）会产生 `.mbti` diff；B1.1、B2.1、B4.1 是行为变更，B3.2 是收严，均不改公开签名，详见「决策结果」。
- 每项修复配 ≥1 个**失败模式差分测试**（修复前必失败），禁止用 `moon test --update` 掩盖语义变化；B1.1 涉及的既有断言必须显式改写并在提交说明中点名。
- 严格性收紧项（B3、B4.2、B4.4）逐项过 `interop/` gpg 互通夹具，防止误伤合法输入。
- P1 优先：B1 全部完成后先发一版安全补丁，再推进 B2–B6。

## JEV 打分（2026-12-02，本机网关）

首发 31 条中位 0.968；低于 0.90 的 9 条进入复议，复议把复合断言拆成单一代码事实重问。

| # | 首发 | 复议 | 判定 |
|---|---|---|---|
| B1.1 | 0.888 | 0.976 | 确认（首发问的是"回滚影响"，复议问的是覆盖与选取规则，两者都成立） |
| B1.2 | 0.963 | — | 确认 |
| B1.3 | 0.985 | — | 确认 |
| B1.4 | 0.979 | — | 确认 |
| B2.1 | 0.972 | — | 确认 |
| B2.2 | 0.931 | — | 确认 |
| B2.3 | 0.430 | 0.951 | 代码事实确认；首发的"身份冒充+验签失败"是复合断言，未单独成立，方案里按"优先取未认证 issuer"陈述 |
| B2.4 | 0.887 | 0.979 | 确认 |
| B2.5 | 0.997 | — | 确认 |
| B3.1 | 0.938 | — | 确认 |
| B3.2 | 0.968 | — | 确认 |
| B3.3 | 0.996 | — | 确认 |
| B3.4 | 0.962 | — | 确认 |
| B3.5 | 0.789 | 0.971 | 确认（拆成"默认帽是否为 2 GiB"） |
| B3.6 | 0.942 | — | 确认 |
| B3.7 | 0.972 | — | 确认 |
| B3.8 | 0.815 | 0.890 | 未达阈值 → 降为 P3 可选加固，不进 B3 必做项 |
| B4.1 | 0.747 | 0.952 | 确认（拆成算术事实：4×255 > 768） |
| B4.2 | 0.988 | — | 确认 |
| B4.3 | 0.815 | 0.959 | 确认 |
| B4.4 | 0.669 | 0.190 | 不成立 → 移出本轮；`contains()` 判型记为代码卫生项，不按漏洞处理 |
| B5.1 | 0.979 | — | 确认 |
| B5.2 | 0.847 | 0.971 | 确认（拆成 IMAP 空行循环） |
| B5.3 | 0.999 | — | 确认 |
| B5.4 | 0.984 | — | 确认 |
| B5.5 | 0.941 | — | 确认 |
| B5.6 | 0.990 | — | 确认 |
| B5.7 | 0.999 | — | 确认 |
| B5.8 | 0.996 | — | 确认 |
| B6.1 | 0.991 | — | 确认 |
| B6.2 | 0.989 | — | 确认 |

汇总：29 条确认、1 条未达阈值（B3.8）、1 条不成立（B4.4）。B2.3 的分数差异说明首发题问的是"后果"、复议问的是"代码路径"，方案正文按后者陈述，后果仅作推论。

## B1 立即修（P1，第一批）

| # | 发现 | 修法 | 验收 |
|---|------|------|------|
| B1.1 | 自签名「后到者覆盖」可回放旧自签名回滚 Key Expiration / Key Flags（`api/key_codec.mbt:302`，`api/key.mbt:115`） | `parse_transferable` 对同一 UID/直接签名按 `creation_time` 取**最新**认证（同级再按包序）；`self_signature()` 返回"最新自签名"而非 `user_ids[0]`；`direct_signature` 同规则。revocation 附着逻辑不变 | 新测试：[现行自签名 + 更旧自签名] → 生效仍是现行（过期时间/flags 取新）；[仅旧签名] → 旧值生效；`security_round_wbtest.mbt:363` 的 last-wins 断言改写为「最新者胜」并断言 50k 线性性质不回归 |
| B1.2 | 解密前的 MIME 解析无部件数/总字节上限，每 part 两份全量拷贝（`mime/walk.mbt:41`、`:54`、`:75`；`mime/decrypt.mbt:71-75` 在 `:375-376` 之前执行） | `parse_part` 增 `MimeBudget`（会话级 part 计数 + 累计 span 字节，具名常量，默认对齐 IMAP literal 64 MiB 的 4×）；`raw` 改存父级 `BytesView` 切片而非 `to_owned`；超限 `raise malformed` | 白盒：`--a\n` × 20 万 → 预算内正常、超限 raise 非 OOM；1 MiB 合法邮件解析结果与旧实现逐字节相同（防回归）；`walk_test.mbt:97` 深度用例保持 |
| B1.3 | 发布链 workflow 级 `contents: write` + 未校验的远程安装脚本（`curl` 管道 `bash`，`.github/workflows/release.yml:15-16`、`:27`；`.github/actions/setup-moonbit/action.yml:10`） | `permissions` 下沉：`gate: contents: read`，仅 `publish: contents: write`；两处 checkout 加 `persist-credentials: false`（`publish` 里按需单步 `git remote set-url`）；安装器改为下载固定版本 + sha256 校验后执行；actions 统一 pin 到 commit SHA | 用 `act`/PR 干跑：`gate` 无写权限（构造一次 push 必败）；`publish` 仍可打 tag；安装器校验失败即 fail |
| B1.4 | `Cast5State::wipe()` 写越界：`km` 32 项、`kr` 16 项（`primitives/cast5.mbt:333-335`） | 两个数组各自按自身长度清零 | 新 wbtest：`new_cast5(key).wipe()` 不崩且两数组全零；DES/AES 的 wipe 用例同步补齐 |

## B2 密钥与签名门禁（P2，第二批）

| # | 发现 | 修法 | 验收 |
|---|------|------|------|
| B2.1 | 导入把第三方认证当自签名，验签失败即整把拒（`api/key_codec.mbt:279-307` + `:432`） | 认证包先按 issuer 判定：非主钥签发的 0x10-0x13 只作为无关认证保存（不覆盖、不参与 `validate_key_signatures`）；主钥签发者走 B1.1 的最新者规则 | 夹具：带一条他人签名的证书导入成功且生效自签名不变；仅他人签名的 UID 仍 fail-closed；现有 gpg 夹具全绿 |
| B2.2 | 算法用途不校验：Sign-Only 可加密、Encrypt-Only 可签名（`api/lifecycle.mbt:236`、`api/pubkey.mbt:43`、`api/sign.mbt:96`、`api/key_signing.mbt:162`） | 抽一张「算法 → 允许用途」真值表，四个入口共用：`create_pkesk` 只收 `RsaEncryptOrSign/RsaEncryptOnly`（及 X25519/ECDH），`signing_packet` 只收 `RsaEncryptOrSign/RsaSignOnly`（及 Ed25519/EdDSA），其余 raise | 八元组逐算法负例：Sign-Only→encrypt raise、Encrypt-Only→sign raise；自洽往返测试保持绿（说明旧路径不再被内部闭环掩盖） |
| B2.3 | v6 签名优先取未认证区的 Issuer Key ID（`packet/sig.mbt:674`，消费点 `api/sign.mbt:606`） | `version >= 6` 时只认 **hashed** 区的 Issuer Fingerprint，忽略 type 16；v4 维持 hashed 优先、unhashed 兜底 | 新测试：v6 签名在 unhashed 区插入伪造 keyid → `issuer_key_id()` 仍返回指纹对应值，验签结果不变；v4 既有用例全绿 |
| B2.4 | 验签路径不检查组件 Key Flags，与 `can_verify`/`KeyRing` 口径矛盾（`api/sign.mbt:714`） | `lifecycle_status` 在 `comp=Some(c)` 时补 `component_usable(..., FLAG_SIGN, now)`；`comp=None` 时对主钥与 `self_signature()` 同判 | 新测试：只有加密位的子钥（含合法 cross-certification）签名 → `Failed`，与 `can_verify` 一致；正常签名钥不受影响 |
| B2.5 | v6 私钥弱哈希 S2K 未拒（C2-G1 只做了 SKESK 侧，参照 `api/password.mbt:821`；`api/lock.mbt` 无检查） | `unlock_secret_key` 与 `PrivateKey::unlock` 入口对 v6 私钥的 S2K 加与 SKESK 同款 `uses_weak_hash` 闸（v4 维持现状，legacy 互通） | 新测试：v6 私钥以 MD5/SHA-1 S2K 构造 → unlock raise；gpg v6 夹具（SHA-256/Argon2）全绿 |

## B3 解析器与 API 边界（P2，第三批）

| # | 发现 | 修法 | 验收 |
|---|------|------|------|
| B3.1 | 五字节长度高位置位被误判为 partial length（`packet/tag.mbt:209`、`:267`） | `read_new_length` 返回带标签结果 `Final(n)/Partial(k)`；五字节形式按无符号解读并显式拒 ≥2^31（RFC 9580 §4.2.2 上限） | 新测试：`FF FF FF FF FF`、`FF 80 00 00 00` 均 malformed；既有 partial/五字节正向用例绿；gpg 大夹具绿 |
| B3.2 | MPI 接受非最小编码，指纹哈希 `to_body()` 而非线上字节（`packet/buf.mbt:106`、`packet/key.mbt:262`）。决策 3A：差异只存在于非最小编码，拒收即闭合 | `read_mpi` 校验声明位数与首字节最高位一致（非最小即 malformed）；**`fingerprint()`/`key_id()` 保持不变**（规范输入下 `to_body()` 与线上字节逐字节等价），不加 raw 字段 | 新测试：前导零 MPI 拒收；`packet/packet_test.mbt:52` 的写侧用例保持；既有指纹断言预期零 diff |
| B3.3 | OnePassSig 解析缺 exact-consumption 守卫（`packet/sig.mbt:888`） | v3/v6 两分支末尾各加 `guard r.remaining() == 0` | 新测试：OPS 带尾随字节 → malformed；正常 OPS（含 v6 salt/指纹）绿 |
| B3.4 | 每 2 字节输入产生一个 `RawPacket`，无包数/累计 body 上限（`packet/tag.mbt:243`） | `parse_packets` 增会话级包数 + 累计 body 字节预算（具名常量，默认值按 4 MiB 邮件载荷留 4× 余量） | 白盒：`CB 00` × 100 万 → 超限 raise 非 OOM；正常多包邮件（含密钥环）全绿 |
| B3.5 | `argon2id` 默认内存帽 2 GiB；`tag_len` 无上限、`out_len+31` Int32 回绕（`primitives/argon2.mbt:728`、`:632`、`:555`） | 默认值改 `DEFAULT_ARGON2_MAX_MEMORY_KIB`（64 MiB），2 GiB 必须显式传；`guard tag_len <= 1024`；`r` 用 Int64 计算 | 新测试：不传 cap 时 2^21 KiB spec 被拒；`tag_len=0x7FFFFFFF` 立即 raise 不分配；`api/argon2_test` 显式 2 GiB 用例保持 |
| B3.6 | `hash_repetition` 的 `reps` 无上限，回退分支 capacity Int32 回绕（`primitives/hash.mbt:197`、`:212`） | 用 Int64 算总字节并设硬上限（对齐 iterated S2K 的 65 011 712 口径），超限 raise | 新测试：`reps = 2^30` raise；S2K 路径既有向量绿 |
| B3.7 | 公共 `BlockCipher` 块长非法时 `abort()` 而非 raise（`primitives/des.mbt:172`、`primitives/cast5.mbt:282`、`primitives/aes_adapter.mbt:23,31`） | trait 方法改可 raise（或返回 `Result`），至少越界前 raise；`.mbti` diff 逐条评审 | 新测试：短块调用捕获到错误而非 abort；cipher/ 全量测试绿 |
| B3.8 | `seipd_v2` 未校验 `key_len`；`aes_key_unwrap` 无长度上限（`cipher/seipd_v2.mbt:38-40`、`cipher/keywrap.mbt:87`）。JEV 0.815 → 复议 0.890，**未达 0.90 阈值** | 降为 P3 可选加固：`key_len` 限定在 `algo.key_size()` 允许集；unwrap 密文加上限（255 字节，与 PKESK 一致） | 可选：负/超大 `key_len`、超大 wrapped key 均 raise；RFC 3394 向量绿 |

## B4 KDF 与格式层（P2，第四批）

| # | 发现 | 修法 | 验收 |
|---|------|------|------|
| B4.1 | `S2K_BUDGET_UNITS=768` 与「约六次 gpg 默认成本」自述不符，≥5 个口令收件人解不开（`api/password.mbt:323`、`:378`、`:421`）。决策 4B | 只把 `charge_iterated` 的钳位上界从 255 降到 128（`charge_argon2` 与 `S2K_BUDGET_UNITS` 不动，满配 Argon2 仍 3 次）；判空改显式「本次必放行、超限拒下一条」；注释改为「约六次 gpg 默认 iterated / 三次满配 Argon2」 | 新测试：5 条 gpg 默认成本 SKESK 全部尝试且第 5 条可解；6 条满配 Argon2 仍在第 4 条前被拒（防 DoS 面回退）；4 条假 SKESK 后真 SKESK 仍被尝试；既有 2 条 SKESK 用例绿 |
| B4.2 | `require_ascii` 放过 DEL(0x7F)（`mail/headers.mbt:25`） | 上界改 `v > 126`（下界仍是 `v < 32`），`is_ascii_printable` 同步排除 0x7F | 新测试：filename 含 0x7F 被拒；CRLF 注入用例保持 |
| B4.3 | armor 缺空行时头扫描吞掉正文首行（`armor/armor.mbt:202`） | 头扫描只接受 `key: value` 形态，遇首个非头行回退游标按正文处理 | 新测试：`BEGIN` 后无空行的块，载荷完整解码；CRC 缺失时不再静默截断；armor 夹具全绿 |
| B4.4 | MIME 用子串判型（`mime/mime.mbt:179`、`:216`）。JEV 首发 0.669 → 复议 0.190，**两轮均判不成立** | 移出本轮漏洞清单，仅作代码卫生项（可选）：改用 `parse_content_type` 的 `main_type == "multipart" && sub_type == "encrypted"/"signed"` | 无安全验收；若改，正常 PGP/MIME 夹具必须保持绿 |

## B5 example / 脚本 / 供应链（P2，第五批）

| # | 发现 | 修法 | 验收 |
|---|------|------|------|
| B5.1 | mailreader 先落盘后判签名；附件可覆盖 `--out` 内点文件（`example/mailreader/main.mbt:526-553`） | 先算 `delivery_failure`，仅在干净（或未请求校验）时写 `.eml` 与附件；附件写入固定子目录，拒绝覆盖已存在文件与点文件 | 新 wbtest：签名失败时 `--out` 零新增文件；附件名 `.mailreader-uidvalidity.txt` 被拒；路径穿越用例保持 |
| B5.2 | IMAP 空行风暴不计数不扣预算 → 死循环；SMTP 回复只限行数不限字节（`example/netmail/imap.mbt:90`、`imap_syntax.mbt:63`、`smtp.mbt:65`） | 每次迭代无条件扣 ≥1 字节预算并计行数（含空行）；SMTP 回复加累计字节上限 | 假流：空行风暴在预算内终止并 raise；1000×1 MiB 续行 raise；既有 imap/smtp 用例绿 |
| B5.3 | `--smtp-tls auto` 在非 465/587 静默明文（`example/mailer/main.mbt:275`） | `auto` 仅对 465/587 启用，其余端口报错要求显式 `--smtp-tls none` 或 `starttls` | 新单测：端口 2525 + auto → 报错；465/587 行为不变 |
| B5.4 | e2e 默认 143 明文 + `--allow-insecure`，明发 163 授权码（`example/mailreader/e2e.sh:72`、`:105`） | 默认走 `E2E_TUNNEL=1`（stunnel→993），明文需 `E2E_INSECURE=1` 显式开启；`--passwordeval` 改 `--password-file` 或加引号 | 脚本干跑（`E2E_DRY=1`）打印的 argv 不含口令/不含明文开关；README 更新 |
| B5.5 | `tee /tmp/acceptance_check.txt` 可预测路径 + 缺 `pipefail`（`scripts/acceptance.sh:16`） | `mktemp` + `trap` 清理，`set -euo pipefail` 或直接 `moon check > "$log"` | 注入失败 `moon check` → 脚本非零退出（构造假 `moon` 桩验证） |
| B5.6 | 口令字面量入库、口令走 argv（`scripts/interop_check.sh:24-25`、`scripts/interop_aead_gpg.sh:30`） | 运行时 `openssl rand` 生成；`moonpgp` 侧统一 `--pass-env`，`gpg` 侧 `--passphrase-file`/fd | 脚本 grep 不再出现字面量；`ps` 干跑检查无口令 |
| B5.7 | `.githooks/pre-commit` 只跑 `moon check` 且当前未生效（`:3`） | 加密钥/大文件扫描（gitleaks 或内置正则）与 1 MiB 上限；README 如实描述；`scripts/install-hooks.sh` 或文档给出 `git config core.hooksPath .githooks` | 构造含假密钥的暂存 → 钩子拒绝；超大文件拒绝 |
| B5.8 | `.gitignore` 无密钥模式；actions 未 pin SHA（`.github/workflows/ci.yml:16` 权限已正确） | 补 `*.pem`/`*.key`/`.env`/`*pass*`；workflow 的 `uses:` 全部 pin SHA（Dependabot 托管升级） | `git check-ignore` 抽样验证；workflow lint 通过 |

## B6 文档与回归用例修复（P3，与各批合并提交）

| # | 发现 | 修法 | 验收 |
|---|------|------|------|
| B6.1 | `eddsa_secret_parts`/`ecdh_secret_parts` 的 `guard r.remaining() == 2` 让合法形态变死码（`api/key_signing.mbt:83`、`api/ecdh.mbt:20`） | 把 `0 => ()` 分支改为可达：`remaining()==2` 走校验和、`remaining()==1` 走无校验和，其余报错；补「unlock 后无校验和」用例 | 新测试：gpg 导出的 v4 Ed25519/cv25519 解锁后签名/解密成功；现有带校验和路径绿 |
| B6.2 | F27 literal 上限回归用例空转 + CHANGELOG 自相矛盾（`example/netmail/imap_syntax.mbt:117` vs `imap_syntax_wbtest.mbt:35`） | 用例改为构造 >64 MiB 的假 literal 头；CHANGELOG 统一口径并加迁移说明 | 删掉上限后该用例必须失败（反向验证）；CHANGELOG 单一口径 |
| B6.3 | SECURITY.md 无残余风险章节 | 把 README:128-139 的取舍迁一份到 SECURITY.md（RSA 非常量时间、Argon2 64 MiB、KDF 预算、`allow_unlocked`、非原生目标无时钟、v2 无填充） | 文档评审；中英同步 |
| B6.4 | 计划文件承诺删除却留存（`plan-security-fix-round-2026-11-10.md`） | 归档到 `docs/archive/` 或在文件头标注「已执行、仅存档」 | 目录整洁；引用链不断 |

## 执行顺序与提交切分

1. **B1**（约 1 天）→ 单提交 `安全:B1 P1 闭环（自签名取最新/MIME 预算/发布链/CAST5 wipe）`，B1.1 的行为变更在提交说明与 CHANGELOG 双写
2. **B2**（约 1 天）→ 单提交 `安全:B2 密钥与签名门禁`
3. **B3**（约 1 天）→ 单提交 `健壮性:B3 解析器与 API 边界`
4. **B4**（半天）→ 单提交 `健壮性:B4 KDF 与格式层`
5. **B5**（半天）→ 单提交 `安全:B5 example/脚本/供应链`
6. **B6** 随对应批次 amend，不单独成提交
7. 每批完成即跑全量门禁；B1 完成后单独发一版安全补丁（0.4.x 线），B2–B4 随下个 minor

## 全轮验收标准

- `moon test` 三靶（native/wasm/js）全绿；新增失败模式测试 ≥ 20 个，且每条在修复前可复现失败
- `moon fmt --check`、`moon check --target all --deny-warn` 过
- `.mbti` 预期 diff 仅 B3.7（`BlockCipher` 可 raise）；B3.2 按决策 3A 不加 raw 字段、指纹不变，其余零 diff，按实际 diff 逐条评审
- `interop/` gpg 互通夹具全绿（B3.1/B3.2/B4.3 严格性收紧的重点回归面）
- `scripts/ci_smoke.sh` PASS；B1.4、B5.5 的负例探针复跑通过
- README 中英 + CHANGELOG `[Unreleased]` 同步（B1.1 行为变更、B2.1 导入规则、B4.1 预算口径各一条迁移说明）

## 决策结果（2026-12-02 用户拍板：六项全部按推荐）

| # | 决策 | 落地要点 |
|---|------|-----------|
| 1 → A | 自签名按最新选取 | `parse_transferable` 同一 UID 的认证按 `creation_time` 取最新（同秒按包序），`direct_signature` 同规则；`self_signature()` 改取「Primary UID 的绑定」，与 `primary_user_id_of` 同口径；改写 `security_round_wbtest.mbt:363` 的 last-wins 断言并保留 50k 线性性质 |
| 2 → A | 第三方认证丢弃 | 0x10-0x13 先按 issuer 分流：主钥签发的才进自签名候选；其余不覆盖、不参与 `validate_key_signatures`、不使导入失败；`UserIdBinding` 结构不动（`.mbti` 零 diff） |
| 3 → A | 拒非最小 MPI | 只加解析守卫（声明位数与首字节最高位一致），`fingerprint()`/`key_id()` 保持哈希 `to_body()` 不变；既有指纹断言预期零 diff |
| 4 → B | iterated 计费 128 | `S2K_MAX_CHARGE`（Argon2 用）不动，`charge_iterated` 钳位上界改 128，`S2K_BUDGET_UNITS` 仍 768；注释与 README 改为「约六次 gpg 默认 iterated / 三次满配 Argon2」 |
| 5 → A | 拆权限 + pin | `release.yml` 按 job 拆 `permissions`（gate 只读）；两处 checkout 加 `persist-credentials: false`；`setup-moonbit` 安装器改固定版本 + sha256；actions pin SHA。不引入 Environment 审批 |
| 6 → A | 方案入库 + 旧档存档 | 本文件随修复提交；`plan-security-fix-round-2026-11-10.md`、`plan-security-fix-round-2026-11-12.md` 移入 `docs/archive/`，文件头标注「已执行、仅存档」（即 B6.4） |

执行顺序不变，从 B1 起；第 1、5 项解锁 B1.1 与 B1.3，第 2 项解锁 B2.1，第 3 项解锁 B3.2，第 4 项解锁 B4.1。

## 不在本轮范围（已核实、留档）

- 上游 `moonbit-community/flate` 的 Int32 位游标（本库包装层已 Int64 且 512 MiB 帽内不触发）
- js/wasm 目标 `unix_now() = 0` 导致过期检查关闭（`primitives/clock.mbt:20`）：已文档化取舍，非缺陷
- `cipher/cipher.mbt:100` 的 tag-9 SED 无完整性 helper：api 层未接该分支，仅需 docstring 标注「legacy/只读」
- RSA 非常量时间与无盲化、v2 SEIPD 无填充：既有 README 声明的替换缝
- `testdata/` 下无口令测试私钥：非真实凭据，已在 THIRD-PARTY-NOTICES 说明；建议加「仅测试勿复用」注释

## 遗留任务

1. 本轮为静态审查，B1.2/B1.4/B3.4 的放大系数未实测；实现后补一次内存基准（构造 64 MiB 输入，记录 RSS 峰值）。
2. `scan_registry.py` 的终端转义注入（`scan_registry.py:38` 原样打印 registry 字段）未列入本方案，属维护工具卫生，建议单开小 PR。
3. 每消息 KDF 工作量的真实客户端放大（1 KB 邮件 → 数十秒派生）需要一次端到端计时，决定 B4.1 最终数值。
4. **JEV 通道**：平台端点 `tokenrhythm.studio` 对 `.env` 内密钥返回 401（2026-12-02，`trace_88ad3229-…`），本轮改走本机网关 `http://127.0.0.1:11434/v1/systemone` 完成 31 题打分；该网关 `extensions` 自述概率来源未被验证为 TypeSafe 等价。若要平台口径，刷新密钥后用同一批请求体（`C:\tmp\jev2026-12\*.request.json`）复跑，差异过大以平台为准。

## 执行记录（2026-12-03，B1 完成）

| 项 | 改动 | 验证 |
|---|---|---|
| 环境前置 | 工作树 1614 个 `._*`（含 `.mooncakes/` 939 个）与 `.git` 内 443 个移到 `C:\tmp\moonpgp-appledouble{,-git}\`——它们是 macOS 附带文件，被 `moonc` 当源码读取报 invalid UTF-8，并使 `git` 每次报 non-monotonic index | 移动后 `moon check` 0 error、`moon fmt` 可用；移动而非删除，可原样搬回 |
| B1.4 | `primitives/cast5.mbt`：`km`(32)/`kr`(16) 各自按自身长度清零 | 新增 `cast5_wipe_wbtest.mbt`；primitives native/js/wasm 均 40/40 |
| B1.1 | `api/key_codec.mbt`：`certification_is_newer` 按 creation_time 取最新，缺失时间戳保留先见者；`api/key.mbt`：`self_signature()` 改取 Primary UID 的绑定（新增 `key_level_self_signature`） | 改写 50k 用例断言（首个胜）+ 新增"追加更旧自签名不能回滚过期"用例；api 包 native 262/262 |
| B1.2 | `mime/walk.mbt`：`MimeBudget`（100k 部件 / 256 MiB span）入口建、递归透传、切分阶段先拦 | 新增 12 万分隔符洪泛用例；mime native/js/wasm 均 63/63 |
| B1.3 | `.github/workflows/release.yml`：workflow 级只读、写权限只给 publish、两处 checkout `persist-credentials: false`、打标签单步显式 token；`setup-moonbit/action.yml`：下载 + sha256 校验后执行；`actions/checkout`/`cache` pin 到 commit SHA | 本地无 `act`，仅静态检视；由 CI 实际验证 |

与方案的偏差（如实记录）：

1. **B1.2 的拷贝消除未做**：把 `raw`/`body_raw` 改成复用父级 `BytesView` 会改动公开结构体，违反"`.mbti` 只有 B3.7 有 diff"的验收线；本轮只做预算，拷贝消除留 P3。
2. **B1.3 未 pin 工具链版本**：只 pin 了安装脚本的 sha256（`46495f8c…`）。版本固定会与现有的工具链升级节奏冲突，需单独决策，故留给下一轮。
3. **api 包只在 native 上跑过**：262 条全绿；js/wasm 两个靶仅验证了 primitives 与 mime（各 40/40、63/63），api 在 js/wasm 上的全量测试尚未跑。
4. **CHANGELOG**：四条修复已写入 `[Unreleased] → Fixed`，并注明 B1.1 是行为变更。

B2 已完成；B3–B6 尚未开始。

## 执行记录（2026-12-03，B2 完成）

| 项 | 改动 | 验证 |
|---|---|---|
| B2.1 | `api/key_codec.mbt`：认证进入 UID 绑定前按 issuer 过滤；v4 用 hashed fingerprint 或 legacy key id，v6 只认 hashed fingerprint；第三方认证不覆盖、不参与验签、不使导入失败 | `security_round_wbtest.mbt` 19/19（F5 5 万壳补主钥 issuer；新增"更新的第三方认证被忽略"回归） |
| B2.2 | `api/key_signing.mbt` 私有版本感知用途谓词；PKESK 生成/解包、签名生成/验签、`encryption_packet_at`、`encryption_key`、KeyRing 可用性统一接表 | 新增 `algo_usage_wbtest.mbt` 6/6：RSA Sign-Only/Encrypt-Only、v4 X25519、v6 ECDH、DSA/ECDSA/Unknown、接收侧 |
| B2.3 | `packet/sig.mbt`：v6 `issuer_key_id()` 只认 hashed 区长度 33、版本字节 6 的 Issuer Fingerprint；`api/sign.mbt`：v6 无 authenticated issuer 直接 `Failed` | packet `sig_v6_test.mbt` 2/2；api `sign_v6_test.mbt` 8/8（unhashed 伪造 keyid 不影响验签） |
| B2.4 | `api/sign.mbt::lifecycle_status`：按实际签发组件检查 `FLAG_SIGN`；cross-certification 不授予签名能力 | `subkey_binding_wbtest.mbt` 10/10（加密子钥+合法 cross-cert → Failed；cert-only 主钥 → Failed） |
| B2.5 | `api/lock.mbt::unlock_secret_key`：v6 私钥在派生/解密前拒绝 MD5/SHA-1/RIPEMD-160 S2K；v4 维持 legacy | `lock_wbtest.mbt` + `legacy_lock_wbtest.mbt` 4/4（3 哈希 × 253/254；v4 CAST5/SHA-1 对照） |

统一验证：

- `moon fmt` / `moon fmt --check`：通过
- `moon check --target all`：0 error（23 个既有 warning）
- `moon test -p justinwongcn/moonpgp/packet`：52/52
- `moon test --target js|wasm -p justinwongcn/moonpgp/primitives`：各 40/40
- `moon test --target js|wasm -p justinwongcn/moonpgp/mime`：各 63/63
- `moon test -p justinwongcn/moonpgp/api`：273/273（native 全量，含 B2 新增回归）

接口与范围：

- 本轮全部为包内私有谓词/守卫，**无 `.mbti` 变更**。
- B2.1 的“直接忽略第三方认证”按决策 2A 执行；不保存 keysigning 数据。
- B2.2 同步收紧了接收侧，避免“生成侧拒绝、接收侧仍接受”的口径分裂。
- B2.3 只确认代码路径；未把首轮低分的复合后果描述当作既定结论。
- B2.4 未扩大处理主钥 self-signature 自身过期、embedded cross-cert 自身过期等独立遗留项。
- B3–B6 尚未开始。
