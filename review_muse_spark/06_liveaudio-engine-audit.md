# 06 LiveAudio解析エンジン監査（R4 訂正含む）

## R4 訂正: 先頭無音は設計どおり許容される

`01` のR4懸念（capture先行250msが先頭欠落扱い）は精査の結果 **無罪**。`StreamingSignalAnalysis` は leading を測定・要求する設計である:

- `_leadingFrames`/`_leadingSilence` を保持（`StreamingSignalAnalysis.cs:652-653`）、アライメントで先頭オフセットを確定（`:841`）。
- ガード条件は先頭・末尾とも `minimumGuardFrames = SampleRate/10` = 4800 frames = 100ms 以上（`:1148-1151`）。`LiveAudioRunner` の前後250ms（`:126-139`）は十分に満たす。
- `DurationEvidence.Assess`（`:35-48`）は `processedFrames == expectedFrames` の完全一致を要求するが、これはアライメント後の処理済みcountであり、余分な lead/tail は除外される。先頭250ms無音がそのまま失敗にはならない。

残る注意は `RUN/STOP` 境界の `Reset`（`minwavertstream.cpp:1081-1084,1180-1185`）が開始直前の僅かなbufferを消す点だが、capture先行+playback遅延の順序では消えるのは無音区間のみであり、実音への影響はない。順序変更は不要。`short-shared-a` 固定でよい。

## simultaneous モデルの適用範囲（誠実な限定）

- `simultaneous` は quadrature-tone の joint-LS で real static 2x2・全channel共通delay・bounded int16 変換モデル、Frobenius UCB 閾値 `MaximumOppositeFrobeniusNorm = 0.0001`（`StreamingSignalAnalysis.cs:200`）。非線形周波数変換・per-channel/周波数選択FIRは保証外（runbook `X64_FRESH_PROOF_RUNBOOK.md:348` も明記）。
- 前提: 両端 48k/16/2 厳密一致（driver が `Init` で強制、`minwavertstream.cpp:249-256`）、音量1.0（gate）、APOなし（SysVAD sample の APO は不取込み）。共有モードの engine 内部処理が線形・等遅延であることを暗に仮定する。排他モードは engine を迂回するため仮定が弱い。
- risk: 共有モードで OS 側が resample/effect を噛ませた場合、周波数変換として検出され `isolation FAIL` になる。これは driver 無罪の環境要因である。切り分けは `a`/`b` 単独 trial の `independent_stereo` 結果を見る: 単独が PASS で simultaneous のみ FAIL なら、漏洩ではなく engine 処理かモデル外要因を疑う。

## 長時間 trial の有界性

- `retained_pcm_limit_bytes=33554432`（32MiB）に対し、30分 trial の生素材は 1800s×192000B/s = 約345MB/cable。streaming engine（bounded・zeroized・drain）が保持上限を守る設計であり、full-retain しない。runbook の要求（全 trial で retained/configured 上限以下、`X64_FRESH_PROOF_RUNBOOK.md:346`）と整合する。
- duration 要求は system-monotonic と unbiased の両 elapsed が trial 秒以上、`sleep_gap_detected=false`、expected/processed の frame/window 完全一致、playback/capture frame 一致（同 `:346`）。仮想時間・短縮は受理されない。30分×6本の実時間は必須であり、次ファイル `08` の所要見積りにつながる。
