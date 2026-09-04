# 05 endpoint/INF/トポロジ監査（R2・R3・R5 の確定）

## ピン上限とrole配線は正しい

- `CableRenderWavePins[0]` = system sink `{1,1,0}` + streaming range、`[1]` = bridge (`cablewavetable.h:172-200`)。capture は逆配置 (`cablewavetable.h:229-257`)。render node `KSNODETYPE_DAC`、capture node `KSNODETYPE_ADC` で接続記述も対称。`04` のとおり上限1本。
- `CMiniportWaveRTStream::Init`（`minwavertstream.cpp:238-256`）は cable NULL・role不一致（renderなのに非playback等）・format不一致を拒否する。cross-cable・cross-role の stream 混入はここで止まる。A/B配線（`MiniportPair->CableId`→`GetCable`、`minwavert.h:305-316`）と合わせ、分離は3層（transport storage / miniport pair / stream role）で冗長化されている。良好。
- `IsRenderDevice`（`minwavert.h:584-597`）に A/B playback が含まれ、recording は含まれない。正しい。

## トポロジ種別の選択は合理的（凍結維持）

- playback 出力pin `KSNODETYPE_LINE_CONNECTOR` + custom Name GUID（`cabletoptable.h:64-76`）、recording 入力pin `KSNODETYPE_MICROPHONE` + custom Name GUID（`cabletoptable.h:99-111`）。playback を `SPEAKER` にすると Windows が表示名を `Speakers` に固定する問題を避ける意図（`PROJECT_SEED.md:54`）。recording の `MICROPHONE` は capture の慣例どおり。
- risk として `LINE_CONNECTOR` が既定UIで目立たない・無効扱いの可能性は残るが、これは live の `InspectVisibility` 分類で判定する。推測変更はしない。

## INF の EP キーは Topology 側のみ（R5 の判定条件）

- `driver/Package/VirtualAudioCable.inx:93-159`: `EP\0 Association=KSNODETYPE_ANY`、`NeverSetAsDefault=0x00000307`、`Supports_EventDriven_Mode=1` は 4 Topology interface のみ。Wave interface は CLSID+FriendlyName のみ。
- SysVAD で audio endpoint が Topology filter の bridge pin から派生するなら正しい。Wave 派生なら Association 欠落等の別 endpoint が出る。判定は live で候補の `InterfaceFriendlyName`（`WVAC Topology ...` 一致の有無）を見る。`EndpointSet.cs:208-215` の期待値と `MatchRole`（`EndpointSet.cs:402-432`）の4段階（device-desc/interface/friendly/composite）で切り分け可能。コード変更は分類確定後。

## ハーネス gate の3点（R3 の再掲・受入条件化）

1. `FindAndValidate` は Active+exact のみ（`EndpointSet.cs:251-306`）。`InspectVisibility`（All-state・4段階分類）との2段階運用を live 手順に明記する。
2. `SupportsContractFormat` は Shared+Exclusive 両対応を要求（`EndpointSet.cs:462-475`）。exclusive trial は endpoint idle を事前条件にする。
3. `IsVolumeReady` は unmute かつ >=0.99（`EndpointSet.cs:477-488`）。正規化は Owner承認 step とし、ハーネスの自動変更にしない。

## INF 文字列の対応（監査済み）

- `MediaCategories\<GUID>=Name` 4件（`VirtualAudioCable.inx:44-47`）の GUID は `cabletoptable.h:18-28` の 4 GUID と一致する。`KSNAME_*`（`VirtualAudioCable.inx:169-176`）は `minipairs.h:149-168` の `WaveName/TopologyName` と一致する。FriendlyName（`VirtualAudioCable.inx:199-206`）はハーネスの `InterfaceFriendlyNames`（`EndpointSet.cs:208-215`、Topology 側）と一致する。c2-t2 契約テスト（149件中の該当分PASS）がこの関係を固定している。
