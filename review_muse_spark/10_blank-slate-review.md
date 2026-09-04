# 10 白紙再審査（prior結論の棚上げ→一次資料からの再導出）

方法: `00-09` を読み返さず、`PROJECT_SEED.md`→`README.md:121-194`→`X64_FRESH_PROOF_RUNBOOK.md:1-94,290-349`→`adapter.cpp`→`common.cpp`→`LiveAudioRunner/Program.cs`→`vcxproj/props`→`src/reference` の順に一次資料だけを読んだ。以下は再導出の結果であり、prior との照合は末尾で行う。

## 再導出で確認した事項

- Goal/完了条件は不変（2 Cable・4 endpoint・48k/16/2・A/B分離・18 trial・HVCI・既定不変・復元）。
- C2-T3 の固定 target は runbook の package/tool hash（INF `731F…`・SYS `EE8C…`・CAT `EAF3…`、DevGen `AD37…`・Inf2Cat `B594…`・SignTool `010B…`）であり、`src/reference/x64-proof-pins.mjs:102-111` の同値と一致する。JS↔runbook の consistency は成立。
- attested 経路は selector 4-field（runId・導出deviceInstanceId・publishedInf、最大2 KiB stdin）、ContainerId 可読必須・target container exactly 4 かつ全Active、connected line/microphone subtype・flow・名・policy・format・音量の照合、notification bracket＋root bracket＋HMAC baseline 2-probe 一致＋18 trial 全一致を要求する（`README.md:131-137`）。runtime 照合が package bytes や Name GUID 自体を証明しないことは明記されている（DriverInfPath は identity の一部、Name GUID は receipt 側で bind）。誠実な限定であり、設計として正しい。
- `verify` の exclusive は aligned PCM 完全一致、shared は相関/gain/SNR＋10秒window＋lag変動2 frame 以内、両Cableの無音復帰・反対Cable無音、両clock elapsed・frame/window完全一致・sleep-gapなし・retained上限（`README.md:141`）。要求は厳しいが明示的である。
- 登録順序は render→capture（`adapter.cpp:899-905`）、同一 DeviceObject のため container 分割の懸念は成立しない（後述の撤回）。
- 電源遷移は `PowerChangeState` で D0 以外へ利用不能化（`common.cpp:1546-1553`）、`Cleanup` で利用不能化のみ行い破棄はデストラクタ（`:2365-2374`/`620-645`）。wake 後の stale buffer（最大250ms）は残るが、proof 上は sleep-gap 検出で fail-closed になるため無害。製品品質上の軽微メモに留める。
- `VerifyOptions` は重複拒否・`--case all`＋selector 拒否・seconds 3-1800・selectorなし verify は diagnostic のみ（`Program.cs:405-469,367-369`）。例外本文の秘匿（`:38-42`）あり。良好。
- playback は NAudio `WasapiOut` event-driven 20ms（`LiveAudioRunner.cs:560`）。packet 制約（2ms）・event-driven 対応（INF=1）と整合する。
- readiness は `targetCertificateSelectorKnown=false` 固定（`Get-WvacV1Readiness.ps1:723`）で一意 selector の不在を正直に維持し、`installReadinessAsserted=false` 不変。過剰主張なし。

## 新所見

- **N1 [Medium] Spectre mitigation が vcxproj に固定されていない。** `Directory.Build.props`・`VirtualAudioCable.vcxproj` に `SpectreMitigation` 指定なし。`/Qspectre` は当該 toolchain の既定値に依存した観測事実（`PROJECT_SEED.md:131`）であり、toolchain 更新で黙って無効化され得る。推奨: `<SpectreMitigation>Spectre</SpectreMitigation>` を `ClCompile` に明示＋契約テストで固定する。変更後は package hash 再pin＋再review＋新承認が必要（C2-T3 のコストとして明示する）。
- **N2 [Medium] `Inf2Cat /uselocaltime` と CAT hash pin の緊張。** `README.md:149` の固定工程は `/uselocaltime` を含むが、runbook は CAT `EAF3…` を固定する。local-time 依存の生成物が時刻・TZ をまたいで同一 hash になる保証は自明でない。V2 record が reproducible build を主張しないことは明記済み（`README.md:55-57`）だが、C2-T3 の package closure では build host TZ・時刻の扱いを固定するか、flag を見直す必要がある。
- **N3 [Medium] exclusive 完全一致と 250ms jitter 予算。** 30分 trial で OS 側の 250ms 超のstall（overflow→最古破棄）が一度でも起きれば exclusive は完全一致を失う。shared も lag 変動2 frame 条件に響き得る。対策は現状でも存在する（idle machine 運用＋sleep-gap検出＋duration完全一致の fail-closed）。不足は「jitter 予算=250ms」の明文化だけであり、コード変更は不要。live 前の前提条件リストへ1行追加すべき。
- **N4 [Low] clamp 時の時刻欠落と両端lag。** `ComputeFrameAdvance` の clamp は carry=0 で超過時刻を捨てるため、stall 毎に position が実時刻へ遅れる。render/capture 独立のため差動lagが蓄積し得る。実務上は N3 と同じ guard（sleep-gap・duration一致）で fail-closed になる。設計メモに留める。
- **N5 [Low] wake 後の stale 再送（最大250ms）。** N3/N4 と同じく proof 上は無害。製品版の既知制約への1行追加候補。

## prior との照合

- R1（DRM-gated render生成）: **維持**。`04` の精密化（同時2本は到達不能、DRM NULL が核）も再導出と一致する。
- R2（exact名+Active限定）: **維持**。container 分割の副仮説は **撤回** する（同一PDO→同一containerのため）。
- R3（音量・排他gate）: **維持**。attested 経路の unmute/99% 要求（`README.md:133`）でも再確認した。
- R4（先頭無音）: **撤回済み（`06`）を再確認**。guard 100ms/lead 250ms の設計は一次資料（`StreamingSignalAnalysis.cs:1148-1151`、`LiveAudioRunner.cs:126-139`）から再導出できた。
- R5（Wave側EPキー）: **維持**（判定条件つき）。分類確定後の対応という順序も不変。
- R6（capture の block 汚染）: **維持**。
- fork/所有順序の健全判定（`05/07/09`）: 再導出と一致し、追加の反証は見つからなかった。

## 白紙走査の未到達（明示）

`hw.cpp`・`kshelper`・`mintopo`・`basetopo`・`AudioModuleHelper`・`NewDelete`・`Package.vcxproj`・`THIRD_PARTY_NOTICES.md` 本文・`docs/WVAC_OWNER_TRUST_STRATEGY_V2.md`・TPM 3 docs・`EndpointAttestation.cs` 内部・`tools/Verify-WvacX64ProofPins.mjs` 内部・ChappyJoin observer（外部repo）。Owner trust（V4/ManagedLocal）の設計審査は戦略文書の精読後に行うべきであり、本資料では範囲外とする。承認前の必読リストへ加えること。
