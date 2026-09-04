# 07 SysVAD fork差分監査（file-by-file 判定）

比較: `third_party/sysvad`（27-file allowlist、`third_party/sysvad-provenance.json`）vs `driver/sysvad`。hash 照合は `03/evidence/git-and-fork.txt` のとおり。

## SAME（上流無改変・良好）

`basetopo.cpp/h`、`hw.cpp/h`、`kshelper.cpp/h`、`ContosoKeywordDetector.h`、`ihvprivatepropertyset.h`、`SysVadShared.h`、`UnittestData.h`、`EndpointsCommon/AudioModuleHelper.*`、`EndpointsCommon/mintopo.*`、`EndpointsCommon/NewDelete.*`、`EndpointsCommon/simple.h`。基盤・topology基底・HW・module helper に手を入れていないのは正しい。保守性が高い。

## DIFF（意図的・妥当。内容は下記）

- `adapter.cpp`（186行減）: sample endpoint 群の除去。4 cable miniport の登録のみ残す方向。`g_RenderEndpoints/g_CaptureEndpoints`（`minipairs.h:173-187`）が 2+2 のみであることと整合する。
- `common.h`（+23/-1）: `VirtualCableTransport.h` include、`eCableA/BPlayback/RecordingDevice` 追加、`CABLE_ENDPOINT_ROLE` 追加、`ENDPOINT_MINIPAIR` に `CableId`/`CableEndpointRole` 追加、`IAdapterCommon::GetCable` 追加。いずれも汎用配線であり製品固有 protocol を含まない。良好。
- `common.cpp`（+56/-13）: transport 所有・`GetCable` 実装・endpoint 登録の cable 対応。`GetCable` は初期化前/cleanup中 NULL（`common.cpp:750-762`）で fail-closed。良好。
- `sysvad.h`（-3）: 未使用 global（`g_DoNotCreateDataFiles`、`g_RegistryPath`）除去。`DriverEntry` の除去済み registry 依存がないことは契約テスト（`DriverEntry has no dependency...` PASS）で固定済み。良好。
- `EndpointsCommon/MiniportAudioEngineNode.cpp`（DIFF）: `SetLoopbackProtection` から `CableBlockReason::LoopbackProtection` への接続（`:1158`）。方向は正しい（MUTE で block）。
- `EndpointsCommon/MiniportStreamAudioEngineNode.cpp`（DIFF）: 要再読だが、stream-audio-engine node 経路の cable 対応とみられる。次回精読対象に残す（本資料では未判定と明示する）。
- `EndpointsCommon/minwavert.cpp`（+108/-87）: cable 取得・role 検査（`Init:400-405`）、`StreamCreated/Closed` の DRM 連動、`UpdateDrmRights` の block 駆動。配線は正しいが、`04` のとおり DRM と存在管理の分離が残課題。
- `EndpointsCommon/minwavert.h`（DIFF）: `m_pCable`/`m_pMiniportPair` 保持、`GetCable`、`IsCablePlayback/RecordingEndpoint`、`IsRenderDevice` に cable device 追加、max-stream 上限の pin 記述子由来化。いずれも妥当。
- `EndpointsCommon/minwavertstream.cpp`（+163/-335）:335行減は sample の tone generator・save-data・不要 sideband 経路の除去とみられる（方針どおり）。残差分は cable `Init` 検査・`TransferCableBytes`・`Reset` 配線・`SetContentId` fail-closed。`SetContentId` の capture block 汚染（`04`）だけが残課題。
- `EndpointsCommon/minwavertstream.h`（DIFF）: 宣言側の対応。実害なしとみるが、次回精読で確定する。

## NEW（3 table のみ・良好）

`cabletoptable.h`（LINE_CONNECTOR/MICROPHONE+custom GUID）、`cablewavetable.h`（48k/16/2+packet制約は `minipairs.h:45-74`）、`minipairs.h`（4 minipair + 2+2 endpoint配列）。製品固有 routing・browser 自動化を含まない。正本（`PROJECT_SEED.md:30`）どおり。

## 未判定の残件（次回）

- `MiniportStreamAudioEngineNode.cpp` と `minwavertstream.h` の差分行単位の確定。
- `adapter.cpp` 除去行が sample のみで cable 必須行を含まないことの行単位確認（現状は stat+契約テストからの推定であり、行証拠にしない）。
