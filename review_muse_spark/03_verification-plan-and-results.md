# 検証計画と結果（2026-09-04 自律分・6時間掘り継続後）

## 実行範囲の宣言

- 実行: 非管理者の読取り・`npm run test:core`・`npm run test:native`・既存 Release binary 3本の `selftest`（すべて完走）。いずれも tracked file 無改変。
- 未実行: 管理者 read-only・install/testsigning・BCD/BitLocker/Secure Boot/reboot・既定audio変更・実endpoint/実音声・WDK driver build・C#フルrestore+build（経緯は下記）。
- git状態: 開始時・終了時とも `main...origin/main` clean（tracked差分は `review_muse_spark/` の untracked 追加のみ）。`out/`・`tests/live/**/bin|obj`・`packages/` は ignore のため、生成物は追跡対象外。

## 結果要約

| 検証 | 結果 | 備考 |
|---|---|---|
| `npm run test:core` | PASS 149/149 | 約60秒。four-role・transport・provenance・receipt・plan・runbookのsource契約 |
| `npm run test:native` | PASS 3/3 | `cable_ring_core`・`virtual_cable_transport`（kernel shim）・`wavert_transport_core`。出力先 `out/native`（ignore） |
| LiveAudio既存binary selftest | PASS（exit 0、`selftest_pass`） | `tests/live/Wvac.LiveAudio/bin/Release/.../Wvac.LiveAudio.exe selftest`。streaming/tone/attestation/smokeのpure項目 |
| ProtectedReceipts既存binary selftest | PASS（exit 0、`selftest_pass`） | 120秒枠では打切りも600秒枠で完走。重いだけ。`evidence/protected-selftest-pass.txt` |
| ProofOperator既存binary selftest | PASS（exit 0、`selftest_pass`） | 600秒枠でも打切りも1800秒枠で完走。子process多数の重いsuite。`evidence/operator-selftest-pass.txt` |
| C#フル `npm run test:csharp` | TIMEOUT（300秒で打切り、NOT_PROVEN） | restore+buildが時間内に終わらず。機械的retryはせず1回で停止（HOUGAの2回失敗で別手段の原則）。既存binary 3本完走で代替 |
| WDK driver build | NOT_EXECUTED | 今回未実行。歴史的証拠（`PROJECT_SEED.md:131` のDebug/Release warning 0等）は current-run 証拠に昇格しない |
| live install/endpoint/実音声/18 trial | NOT_EXECUTED/NOT_PROVEN | Owner exact-scope承認が必要。実行していない |

## test:core の読み方（何を証明し何を証明しないか）

- 証明する: 4 role関係・format/容量・ring/overflow/underrun/reset・A/B分離・provenance allowlist・MS-PL hash・fork差分の方向性・INF 4 endpoint/never-default・DMA失敗時fail-closed・attestation selector・receipt/plan/runbookのshapeと禁止事項（`00` の149件）。
- 証明しない: 実driver load・実endpoint Active・実音声・5分/30分・HVCI実機・既定不変・復元。`build成功=実音声` とは扱わない（正本の完了扱い禁止 `PROJECT_SEED.md:95-100` どおり）。

## native の読み方

- `tests/native/kernel_shim/ntddk.h` 上で actual `driver/transport/VirtualCableTransport.cpp` を実行し、`Get(A/B)`・別lock/storage・block reason・status mapping・A/B独立counterを固定（C2-T1のsource gate）。kernel IRQL・実DMA・実PnPの代替ではない。

## LiveAudio selftest の読み方

- 既存binary（2026-08-23 build）の `selftest` は pure fixture のみで PASS。endpoint列挙・実送受信は含まない。`defaults_unchanged:false` は selftest固定値であり、実機既定の証拠ではない。
- フル `test:csharp` のtimeoutは環境 slowness（restore/network待ち）を示唆するが断定しない。次回は `OfflineRestore` 前提（`.nuget/packages` に `naudio.core/wasapi 2.3.0` 存在確認）か、既存binaryの個別実行に分けて時間枠を確保する。`bin/obj` は触らない方針でも、既存 `obj/.../apphost.exe` が本日付で更新されていた（timeout runの副産物、ignore領域）。trackedへの影響なし。

## フォーク差分の確認（read-only）

- `third_party/sysvad` 27-file vs `driver/sysvad`: EndpointsCommon以外は `basetopo.*`/`hw.*`/`kshelper.*` 等 SAME、差分は `adapter.cpp`（sample除去）・`common.cpp/h`（CableId/role/GetCable）・`sysvad.h`（未使用global除去）。EndpointsCommonは `minwavert.*`/`minwavertstream.*`/`MiniportAudioEngineNode.cpp` 等が DIFF、他 SAME。新規は `cabletoptable.h`/`cablewavetable.h`/`minipairs.h` のみ。方針（sampleのSaveData/tone/APO/sideband不取込み）と一致。
- `--stat` のみ取得し、全文diffの保存はしていない（大容量・非必須のため）。

## 次の検証（自律でできる順）

1. C#個別 selftest（非管理者・既存binary・1本ずつ・短枠）: ProtectedReceipts→ProofOperatorの順に完走させ、public markerのみ記録する。
2. `Get-WvacV1Readiness` 等の管理者read-onlyは Owner 睡眠中のため実行しない。起床後に exact command 提示→承認後に実行。
3. WDK build再実行は、Ownerが「次の自律gateはruntime pin captureと独立review」（`README.md:69`）を求める場合に、非管理者で `msbuild /p:Configuration=Release /p:Platform=x64 /warnaserror` 相当を1回だけ行う。署名はOffのまま、installはしない。
4. liveの最初は `InspectVisibility` 分類 + `defaults` 安定の2点のみ。R1/R2の切り分けがつくまで trial に進まない。

## 再実行条件

- 本資料の PASS は commit `a7b5a7b`・上記binary・同toolchainに bind される。source変更・binary差替え・reboot・audio device増減があれば再実行する。count一致のみでの帰属はしない。
