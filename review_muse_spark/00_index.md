# WVAC 反証レビュー（Muse Spark）— 目次

> 復元メモ（2026-09-04）: 本資料は commit `a7b5a7b` 時点の検証に基づき作成し、`review_muse_spark/` に置いた19ファイルが reset checkpoint（`b2b522f`）の隔離で移動されたため、Owner指示により同内容を復元したものである。復元時HEADは `b2b522f`。`file:line` 引用は `a7b5a7b` 時点で有効であり、reset差分（SEED+13・README+8・RELAY+15・RUNBOOK+11行等）による行ずれがあり得る。内容自体の改訂はしていない。

日付: 2026-09-04（UTC+9 前提のOwner睡眠中の自律作業・6時間掘り継続分を含む）
対象: `C:\dev\fukamin\development\windows-virtual-audio-cable`（commit `a7b5a7b` 時点、`main...origin/main` clean、tracked差分なし）
書込み範囲: 本フォルダ `review_muse_spark` のみ。他フォルダは読取り専用・無改変。
検証許可: 非管理者 build/test まで。管理者 read-only・install・署名・BCD/BitLocker/Secure Boot/reboot・既定audio変更は未実施。

## 結論（First Sound最優先・精密化後も不変）

transport核（frame整列・250ms ring・oldest-frame破棄・underrun zero-fill・A/B分離・3層配線・所有順序）は source-level では健全。First Soundを止める最短経路は核ではなく次である。

1. **DRM-gatedなrender stream生成** — `m_pDrmPort==NULL` 構成では render open が1本も成功しない（`01` R1、`04` 精密化）。同時2本問題は pin 上限1本により到達不能と訂正。
2. **endpoint名のexact一致とActive限定** — Windowsが複合名・Disabled/NotPresent/Unpluggedで出した場合、`FindAndValidate` は見つからない。countだけでは帰属できない（`01` R2、`05`）。

この2点を live で切り分ける前に INF推測変更・topology書換え・trial matrix変更を重ねないこと。

## ファイル

- `01_first-sound-refutation.md` — 反証リスト（深刻度付き）と根拠・再現条件
- `02_design-alternatives.md` — INF/トポロジ/transport/ハーネスの最小代替案
- `03_verification-plan-and-results.md` — 実行した検証と NOT_PROVEN 境界（6時間分の完走を反映）
- `04_drm-stream-lifecycle-audit.md` — R1精密化（instance上限・close・capture汚染・欠落テスト）
- `05_endpoint-inf-topology-audit.md` — R2/R3/R5確定（配線3層・INF対応表・gate受入条件）
- `06_liveaudio-engine-audit.md` — R4訂正（先頭無音は許容・100ms guard/250ms lead）・同時モデル範囲・有界性
- `07_fork-diff-audit.md` — fork file-by-file判定
- `08_18trial-and-process-risk.md` — 所要約5〜6時間・single-shot risk・当日flowchart・C#時間所見
- `09_fork-remainder-and-lifetime.md` — 07残件の確定（carry拡幅・所有順序UAFなし）
- `10_blank-slate-review.md` — 白紙再審査（prior棚上げ→再導出・R4/副仮説の撤回・N1-N5新所見・未到達の明示）
- `evidence/` — 検証出力の要約（機微なし）。`protected-selftest-pass.txt`・`operator-selftest-pass.txt` が3 binary完走を証明

## 正本との対応

- Goal: `PROJECT_SEED.md:7-30`（2 Cable/4 endpoint/48kHz16bit stereo/A-B分離）、完了条件 `PROJECT_SEED.md:86-100`
- 現gate: `RELAY_IMPLEMENTATION_PLAN.md:1-22`（C2-T2完了/C2-T3 next、R4凍結、First Sound source-validationが次）
- 既知の未証明: 実endpoint・実音声・5分/30分・install・Owner承認はすべて `NOT_EXECUTED`/`NOT_PROVEN`（本資料も同じ境界を維持）
