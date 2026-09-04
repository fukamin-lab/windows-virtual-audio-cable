# 08 18-trial 実現可能性と process risk

## 所要時間（固定値からの算出）

runbook（`X64_FRESH_PROOF_RUNBOOK.md:304-308`）の固定表より:

| stage | trial | payload/trial | observer/trial | payload計 | observer計 |
|---|---|---|---|---|---|
| short 1-6 | 10s | 60,000ms | 60s | 6分 | - |
| five-minute 7-12 | 300s | 360,000ms | 30分 | 36分 | - |
| thirty-minute 13-18 | 1800s | 2,100,000ms | 3時間 | 3時間30分 | - |
| 合計 | 18 | - | - | **3時間31分** | **4時間12分** |

observer は trial ごとに別 process・別 UUID で READY→final を要求し、stage 通しの単一 observer は禁止（同 `:354`）。install（device作成・package導入・2 probe・analyzer）・事前 snapshot・事後 rollback・security 復元・final restoration を加えると、**1 live run の壁時間は約5〜6時間**になる。reboot・Secure Boot 物理操作・BitLocker 復旧を含む一括承認 scope（正本の `BitLocker -> ... -> rollback -> restoration` 一貫所有）と合わせ、Owner は半日拘束される前提で計画すべき。

## single-shot no-retry の確率的 cost

- 最初の hard failure で残り trial を停止し rollback（正本 `PROJECT_SEED.md:58`、runbook `:431`）。修正値での forward retry 不可（receipt guard）。
- trial 13-18 の1本失敗が5時間分の無効化になり得る。stage 順序（short→5分→30分）は早期 abort に有利だが、後段失敗の期待損失は大きい。
- 緩和案（matrix 不変）: stage 2 終了時点で Owner が継続/中断を判断できる明示 checkpoint を置く。driver を入れたまま中断するのは residue window を延ばす tradeoff があるため、判断は Owner が行う。state machine の一時停止対応の要否は未調査（本資料では提案に留める）。

## 失敗の帰属 flowchart（live 当日用）

1. `InspectVisibility` が exact+Active 4件でない → R2 系（driver 欠陥と呼ばない）。MediaCategories/表示名/状態を記録し rollback。
2. playback 単独 open が `STATUS_INVALID_DEVICE_STATE` → R1 系（DRM Port なし）。記録し rollback。
3. 単独 `a`/`b` が PASS だが `simultaneous` のみ FAIL → engine/model 外要因を疑う（`06`）。driver 修正に直行しない。
4. 音量/排他 gate 落ち → 前提条件未達として記録する（音の欠陥に計上しない）。
5. 上記のいずれでもなく `verify_pass` に届かない → 初の fail 境界として記録し、残り trial を止めて rollback。推測修正しない。

## C# 実行時間の所見（本セッション）

- `test:core` 149件は約60秒で安定完走する。
- 既存 Release の `LiveAudio selftest` は完走（pure fixture の quadrature 4800-phase 証明を含むため重いが有限）。
- `ProtectedReceipts` は120秒枠で打切りも600秒枠で完走PASS、`ProofOperator` は600秒枠で打切りも1800秒枠で完走PASS（子process生成多数の重いsuite）。フル `test:csharp`（restore+build+3 selftest）の300秒timeoutは環境低速によるもので、source失敗ではない。
- 前回 timeout の副産物として孤児 MSBuild worker（`nodeReuse:true` の待機）と当日付 `obj/.../apphost.exe` 更新・`%TEMP%/wvac-csharp-verification-*` 残置を確認した。いずれも repo tracked 外であり、repo 汚染はない。temp 残置の掃除は手動判断に委ね、自動削除しない。
