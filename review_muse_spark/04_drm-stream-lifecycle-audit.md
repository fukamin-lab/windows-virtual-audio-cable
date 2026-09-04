# 04 DRM/ストリームライフサイクル精密監査（R1の訂正と残る核）

`01` のR1に対する精密化である。結論: **同時2本問題は到達不能（instance上限が抑止）。DRM NULL問題だけが残る。**

## インスタンス上限が同時openを抑止する

- Wave pin記述子は render sink・capture source とも `MaxFilterInstanceCount=1, MaxGlobalInstanceCount=1`（`driver/sysvad/cablewavetable.h:173-200,229-257` の `{1,1,0,...}`）。
- `CMiniportWaveRT` 构造で RENDER3 系は `m_ulMaxSystemStreams = Pins[KSPIN_WAVE_RENDER3_SINK_SYSTEM].MaxFilterInstanceCount`（`minwavert.h:343`）。よって System render は最大1本。capture 同様に最大1本。
- 共有モードの複数アプリは audio engine 内でmixされ、miniport には単一 System stream として到達する。したがって `UpdateDrmRights` の `contentCount`（System+Offloadを走査、`minwavert.cpp:2418-2433`）は render 側で 0/1 のみを取り、`contentCount != 1` による2本目失敗は到達不能である。Offload は `ENDPOINT_NO_FLAGS`（`minipairs.h:110,139`）で不対応のため常に0本。
- 訂正: `01` R1の「同時render 2本で2本目が必ず失敗」は、現 pin 上限のもとでは起きない。ただし上限自体を将来緩めた場合は復活する。

## 残る核: `m_pDrmPort == NULL` なら全滅

- `StreamCreated`（System/Offload render、`minwavert.cpp:1288-1312`）は stream を仮登録してから `UpdateDrmRights()` し、失敗時は登録を外して status を返す。
- `UpdateDrmRights`（`minwavert.cpp:2402-2491`）は `contentCount != 1 || m_pDrmPort == NULL`（`minwavert.cpp:2448`）で `STATUS_INVALID_DEVICE_STATE`。`m_pDrmPort` は `Init` の `QueryInterface(IID_IDrmPort2)` 失敗で NULL（`minwavert.cpp:613-616`）。
- ゆえに **DRM Port を渡さない構成では render open が1本も成功しない**。playback endpoint が開けず、unblock（`NoRenderStream=FALSE`、`minwavert.cpp:2486`）にも到達しない。First Sound 以前に止まる。これは live の単独open成否で一発判定できる（`STATUS_INVALID_DEVICE_STATE` で落ちれば本件）。
- PortWaveRT が通常 `IDrmPort2` を供給するかは環境依存であり、source からは断定しない。live で確認する。

## close がDRMで失敗する異常

- `StreamClosed`（`minwavert.cpp:1385-1393`）は `UpdateDrmRights` 失敗をそのまま返す。close 時の count==0 経路は成功する（`minwavert.cpp:2435-2446` で `NoRenderStream=TRUE` + `ContentProtection=FALSE`）ため、通常は問題にならない。ただし `m_pDrmPort==NULL` 構成では close 時に `contentCount==0` の早期枝に入る前に `contentCount != 1` 判定…ではなく、0本枝が先に評価される（`if (contentCount == 0)` が `if (contentCount != 1 ...)` より前）ため成功する。順序は正しい。なお close 失敗を返す設計自体は cleanup 優先の原則に反するので、D1（常に成功）への変更を推奨する。

## capture 起因の block 汚染（R6 の確定）

- `SetContentId`（`minwavertstream.cpp:1417-1474`）は capture（`m_bCapture==true`）・NULL rights・NULL cable のいずれかで `ContentProtection=TRUE` を残して `STATUS_INVALID_PARAMETER`。capture 側の誤 DRM 呼び出しが Cable 全体を block する。capture は `StreamCreated` で DRM を呼ばないのに、`SetContentId` だけが例外的に block へ触る非対称がある。
- 推奨: capture からの `SetBlockReason` 呼び出しを除去し、capture 起因で Cable block を変えないことを契約テストで固定する（下記）。

## 欠落している契約テスト（source-only で追加可能・コード変更なし）

現 `tests/source-contract.test.mjs`・`tests/c2-t2-four-role-contract.test.mjs` は次を検査していない:

1. Wave pin の `MaxFilterInstanceCount/MaxGlobalInstanceCount == 1`（render sink・capture source）。
2. `StreamCreated` が render pin のみに DRM 連動し、capture pin では呼ばないこと。
3. `Init` の format 厳密一致（48k/16/2、`minwavertstream.cpp:249-256`）が 4 role で同一であること（format 自体は検査済み、適用箇所の検査がない）。
4. `SetContentId` の capture 早期失敗が block を変えないこと（将来の修正の受入条件）。

いずれも静的正規表現テストで書ける。D1 修正と対にして test-first で追加すべき。
