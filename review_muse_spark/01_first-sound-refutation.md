# First Sound 反証リスト（深刻度順）

> 読み方: 各Rは「主張→反証仮説→根拠file:line→liveでの切り分け→推奨」を1単位とする。source推測修正は禁止（`RELAY_IMPLEMENTATION_PLAN.md:71-80`）。R1/R2を潰す前のINF・topology・matrix変更は不採用。

## R1 [Critical] render stream生成がDRM成功に依存している

主張: 「通常PCMのplayback openはDRMと無関係に成功する」。
反証: 失敗し得る。`driver/sysvad/EndpointsCommon/minwavert.cpp:1288-1311` の `StreamCreated` は System/Offload render pin生成後に `UpdateDrmRights()` を呼び、失敗時は確保済みstreamを外してその status を返す。`UpdateDrmRights`（`minwavert.cpp:2402-2491`）は入口で `ContentProtection=TRUE` に倒した後、`contentCount != 1 || m_pDrmPort == NULL`（`minwavert.cpp:2448`）で `STATUS_INVALID_DEVICE_STATE` を返す。`m_pDrmPort` は `Init` の `QueryInterface(IID_IDrmPort2)` が失敗すると NULL のまま（`minwavert.cpp:613-616`）。
帰結:
- もし実Portが `IDrmPort2` を渡さない構成なら、render openは1本も成功しない。playback endpoint自体が使えず、First Sound以前に止まる。
- PortがDRMを渡す場合も、同Cable playbackへの同時render 2本（共有+排他の重なり、複数アプリ、OSの二重open）は `contentCount != 1` で2本目が必ず失敗する。
- `StreamClosed`（`minwavert.cpp:1385-1393`）も `UpdateDrmRights` 失敗をそのまま返す。closeがDRMで失敗する設計は異常で、close失敗が上位のcleanupを乱す risk がある。
- capture生成は `UpdateDrmRights` を呼ばない（render pinのみ）。unblock（`NoRenderStream=FALSE`）はrender側のDRM成功経路（`minwavert.cpp:2486`）でのみ起きる。つまり「録音だけ開いても永遠に無音」は仕様だが、「再生を開いたのにDRM理由でunblockされない」は欠陥である。
切り分け（live・Owner承認後にexact scopeで）:
1. playback単独openの成否と失敗 status を見る。`STATUS_INVALID_DEVICE_STATE` で落ちるなら本Rが濃厚。
2. `m_pDrmPort` 有無をコードではなく実機のopen成否で判定する（sourceにlog追加はしない。既存の失敗 status と `InspectVisibility` で十分）。
3. 同時2本目のopenを試す前に、まず単独1本の First Sound を通す。順序を混ぜない。
推奨（最小）: `NoRenderStream`（stream存在）と `ContentProtection`（DRM権利）を分離する。stream数の増減は `StreamCreated/StreamClosed` で無条件に `NoRenderStream` へ反映し、DRMは `ContentProtection` だけを駆動する。close失敗は成功扱い（cleanup優先）へ変える。いずれも再現 failure 固定後の最小修正とし、本資料ではコード変更しない。

## R2 [Critical] exact名+Active限定が「存在するのに見つからない」を生む

主張: 「4 endpointは `Virtual Cable A/B Playback/Recording` の完全一致名でActive列挙される」。
反証: Windowsは表示名を合成・別状態で出すことがある。`tests/live/Wvac.LiveAudio/EndpointSet.cs:251-306` の `FindAndValidate` は `DeviceState.Active` のみを列挙し、`FriendlyName` の `Ordinal` 完全一致のみを採用する。`IsComplete` は exactNames+exactFlows+format+volume+duplicateFree を要求する（`EndpointSet.cs:235-236`）。一方 `InspectVisibility`（`EndpointSet.cs:308-400`）は All-state を走査し、`exact_identity / exact_friendly_name / composite_friendly_name / mixed / none` に分類する。過去のliveは「PnP install/start成功だがActive完全一致契約を満たさずrollback」（`PROJECT_SEED.md:132`）。これは R1と並ぶ第一容疑者で、driver load成功≠endpoint Active一致である。
切り分け:
1. 次回live直前・直後は `InspectVisibility` の分類を見る。`composite`/`mixed` または Disabled/NotPresent/Unplugged に候補がいるなら、driver欠陥ではなく名前・状態問題である。
2. count vectorの2回一致だけをdriver帰属証拠にしない（正本も同じ注意: `PROJECT_SEED.md:132`）。`defaults-digest` と全inventory digest の一致も併せて見る。
3. `InterfaceFriendlyName`（`WVAC Topology ...`）と `DeviceDesc` の一致状況で、INFの `MediaCategories` 映射が効いているかを見る。
推奨: INF・topologyを触る前に、まず分類を確定する。`LINE_CONNECTOR` 維持判断（`PROJECT_SEED.md:54`）の見直しは分類確定後。合成名ならハーネスの採用条件（exact維持かcomposite許容か）を Owner 判断で決める。driver側を変える場合は `MediaCategories`・`EP\0`・FriendlyName のどれが効いたかを1変数ずつにする。

## R3 [High] 音量・排他gateが「音が出ない」に化ける

主張: 「`IsComplete==true` は音声可否と等価」。
反証: `SupportsContractFormat`（`EndpointSet.cs:462-475`）は Shared+Exclusive の両対応を要求し、`IsVolumeReady`（`EndpointSet.cs:477-488`）は unmute かつ `>=0.99` を要求する。新規endpointの既定音量が1.0でない、ミュートされている、他プロセスが排他保持しているだけで gate が落ち、transport無罪でも trial に進めない。
推奨: trial前の音量・排他状態を独立した前提条件として記録する。音量正規化は Owner承認の明示 step にする（ハーネス側の自動変更にしない）。排他 trial は endpoint idle 保証を事前条件に明記する。

## R4 [Medium] capture先行+RUN/STOP Resetが先頭を捨てる

主張: 「`LiveAudioRunner` の順序（capture→250ms→playback→250ms→stop）は先頭欠落を生まない」。
反証の余地: `LiveAudioRunner.cs:126-139` は capture先行である。初期は `NoRenderStream` ブロックまたは空bufferのため先頭250msは無音が正しい。`SetState RUN`（`minwavertstream.cpp:1178-1185`）と `STOP`（`minwavertstream.cpp:1081-1084`）は `ShouldResetCableOnRun/Stop` で `m_pCable->Reset()` する。開始境界前のqueue再送防止には正しいが、captureが先にRUNしている状態でplaybackがRUNすると、その瞬間の Reset が playback直前の僅かなbufferを消す。解析側が先頭無音を許容するか、frame-exactを要求するかで合否が変わる。selftestのstreaming engineは堅牢（chunk split・late window・欠落検出など、`03` のselftest要約参照）だが、lead-silence許容の明示は確認できていない。
推奨: 解析の先頭許容をテスト名レベルで固定する（例: 先頭N ms無音許容の明示）。または順序を「playback RUN安定後にcapture RUN」へ変える。どちらも trial matrix を変えず、最初は `short-shared-a`（`RELAY_IMPLEMENTATION_PLAN.md:110-112`）の1件で固定する。

## R5 [Medium] Wave側にEPキーがない

主張: 「endpoint公開はTopology側で足りる」。
反証の余地: `driver/Package/VirtualAudioCable.inx:93-159` で `EP\0`（Association/NeverDefault/EventDriven）は Topology interface のみにあり、Wave interface は CLSID+FriendlyName のみ。SysVADでendpointがTopology経由で公開されるなら正しいが、Wave経由で派生する場合は Association 欠落・既定化防止欠落・event-driven欠落の endpoint が出る。liveの「別表示名・Disabled/Unplugged」症状と区別がつかない。
推奨: R2の分類確定時に、候補の `InterfaceFriendlyName` が Wave由来かTopology由来かを見る。推測でWave側へEPキーを追加しない。

## R6 [Medium] 同時renderとloopback/protectionの相互作用

`UpdateDrmRights` の `contentCount != 1` 失敗（R1）と、`SetLoopbackProtection`（`MiniportAudioEngineNode.cpp:1143-1162`）・`SetContentId`（`minwavertstream.cpp:1440-1474`、captureは早期に ContentProtection=TRUEで `INVALID_PARAMETER`）のfail-closedは方向としては正しい。ただし `SetContentId` の capture早期失敗が `ContentProtection=TRUE` を残すため、capture側の誤ったDRM呼び出しがCable全体をblockし得る。captureはDRM対象外なので、capture起因でCable blockを変えないことをテスト名レベルで固定すべき。

## 健全と判断した点（source-level）

- `shared/CableRingCore.h:43-137` frame整列・容量整列検査、容量超過時は最新のみ保持、overflowは `m_readOffset` 前進で最古frame破棄、カウンタ飽和（`AddCounter:234-239`）、`Reset:168-179`/`SetCopyProtected:181-193` で消去+generation更新。spec（`README.md:34-39`）と一致。
- `driver/transport/VirtualCableTransport.h:79-101` + `.cpp:144-203` A/B別 `CableRing`・別lock/storage/core、`Get(A/B)` 初期化前は nullptr、`SetAdapterAvailable` は両Cableへ反映。`minwavert.h:286-316` で `MiniportPair->CableId` から `GetCable` 取得、role判定は `CableEndpointRole`（`minwavert.h:452-464`）。配線は正しい。
- `driver/sysvad/minipairs.h:145-188` 2 render+2 capture、`g_MaxMiniports=8`。`cablewavetable.h:18-23` 48k/16bit/stereo、`cabletoptable.h:48-142` playback=`LINE_CONNECTOR`、recording=`MICROPHONE`。format/pin記述は4 roleで対称。
- fork最小性: `third_party` 27-fileに対する `driver/sysvad` の差分は `adapter.cpp`（sample endpoint除去・186行減）、`common.cpp/h`（CableId/role/`GetCable`追加）、`sysvad.h`（未使用global除去）、`minwavert.*`/`minwavertstream.*`（cable配線・block・Reset・DMA転送）+新規3 tableに限定。`EndpointsCommon` の他fileは SAME。方針（`README.md:63`）と一致。
- `CableRing::Initialize`（`VirtualCableTransport.cpp:33-61`）は `NoRenderStream` で開始し `CopyProtected=true`。`SetBlockReason`（`109-128`）は変化時のみ `SetCopyProtected` 反映。`TransferCableBytes`（`minwavertstream.cpp:1372-1413`）は capture Read失敗を無音化、render Write失敗を無視（void）。fail-closed方向は正しい。
- ハーネスのprivacy: `InspectVisibility` は件数・分類のみ公開、`EndpointSet.cs:33-40,75-87,163-188`。`snapshot-digest`・HMAC・DPAPI分離は正本の主張どおり。今回の検証出力にendpoint ID・実名・pathは含めない（本資料も同様）。

## 軽微な所見（First Sound後に回す）

- `CableRingCore::Write` の oversized pathで `BytesAccepted` に破棄分も加算する（`CableRingCore.h:135`）。呼び出し側会計としては妥当だが、統計の二重計上に見える。命名・定義を固定するなら `BytesAccepted`（caller bytes）と `BytesDropped` の関係を1行で明記。
- `ComputeDmaSegments`（`WaveRtTransportCore.h:65-85`）は `byteDisplacement > dmaBufferBytes` で全ゼロを返し、呼び出し側は無音skipする。長時間DPC遅延時のclamp方針を固定（現状は暗黙drop）。
- `StreamClosed` のDRM失敗返却（R1に含む）はcleanup優先へ。
