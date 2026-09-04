# 09 追補: 未判定差分の確定と所有順序（07の残件解消）

`07` で未判定とした2件を確定する。いずれも行証拠を取得済み。

## MiniportStreamAudioEngineNode.cpp（14行・妥当）

- `shared/WaveRtTransportCore.h` の include 追加と、`SetCurrentWritePositionInternal` の上限検査を `IsValidWritePosition(position, dmaSize, kFrameBytes)` へ置換（frame整列まで検査）。従来の `> dmaSize` だけの検査より厳密で正しい。
- `SetLoopbackProtection`（stream側）の tone-generator MUTE から miniport への委譲へ変更（`m_ToneGenerator.SetMute` 除去）。sample 残滓の除去であり正しい。

## minwavertstream.h（33行・妥当）

- `savedata.h`/`tonegenerator.h` 除去、`CSaveData`/`ToneGenerator`/tone設定群除去、`WriteBytes/ReadBytes`→`TransferCableBytes` 一本化、`ReadRegistrySettings` 除去。追加は `m_pCable` と `m_ullTransferGlitches` のみ。
- `m_byteDisplacementCarryForward` が `ULONG`→`ULONGLONG` に拡幅。上限4GB（約6.2時間相当の累積変位）から実質無限へ。30分×6本の連続 run での桁あふれ耐性に直結する修正であり、長時間 trial の前提として正しい。portable helper（`WaveRtTransportCore.h:23-63`）の carry が `unsigned long long` であることと整合する。

## minwavert.h（31行・妥当）

- `m_pCable` 追加、构造で adapter `AddRef` 後に `GetCable(MiniportPair->CableId)` 取得、`GetCable`/`IsCablePlayback/RecordingEndpoint` 追加、`IsRenderDevice` に A/B playback 追加。いずれも配線に必須で、製品固有要素なし。

## 所有順序（UAFなしと判定・前提付き）

- transport は `CAdapterCommon` の直接メンバ（`common.cpp:80`）。`Init` で `Initialize`→`SetAdapterAvailable(TRUE)`（`:863-869`）、デストラクタで `SetAdapterAvailable(FALSE)`→`Destroy`（`:640-645`）。miniport 构造は adapter を `AddRef` して cable を解決する（`minwavert.h:305-316`）ため、miniport 生存中は adapter=transport が生存する。
- stream の `m_pCable` は miniport 経由の raw pointer である。adapter 破棄前に全 stream が閉じられること（PortCls の PnP 順序）と、`Destroy` 前の利用不能化が前提である。これは `VirtualCableTransport.h:87-88` のコメント（rundown完了後に Destroy）および README の lifecycle 記述と一致する。前提が崩れた場合の防御（dangling 検出）はないが、標準 PnP 順序のもとでは到達しない。live で PnP stop/remove 時の順序異常が出た場合の再訪事項とする。

## MiniportAudioEngineNode.cpp（再掲・確定）

- sideband 参照の `#if` ガード化と `SetLoopbackProtection` の Cable block 化（`04` 参照）。loopback pin 自体が存在しない（`ENDPOINT_NO_FLAGS`）ため旧 fan-out は無意味であり、置換は正しい。
