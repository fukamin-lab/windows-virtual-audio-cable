# 設計代替案（First Sound用・最小差分順）

> 原則: 1変数ずつ、再現 failure 固定後の最小修正。trial matrix・18件・順序・閾値の緩和はしない。R4（TPM）はcritical path外のまま凍結（`RELAY_IMPLEMENTATION_PLAN.md:33-36`）。

## D1: DRMと存在管理の分離（R1対応・最優先候補）

現状:
- `NoRenderStream` と `ContentProtection` が `UpdateDrmRights` 1関数に絡む（`minwavert.cpp:2402-2491`）。
- `StreamCreated/Closed` がその成否に連動（`minwavert.cpp:1288-1312,1385-1393`）。
案:
- `StreamCreated`（System/Offload render）では stream数だけで `NoRenderStream=FALSE` へ（DRM成否と独立）。
- `StreamClosed` で0本になったら `NoRenderStream=TRUE` へ（DRM成否と独立、closeは常に成功）。
- `UpdateDrmRights` は `ContentProtection` のみを駆動し、失敗時は `ContentProtection=TRUE` のまま残す（現状どおりfail-closed）が、stream生成の成否に波及させない。
- `m_pDrmPort==NULL` 環境では「DRM不明→保護扱い（無音）」か「DRMなし→非保護」のどちらかを Owner 仕様として1行で固定する。推奨は前者（fail-closed）を維持し、liveで単独openが無音ならDRMなし環境と判定できるようにする。
検証: 単独render open成否→単独 First Sound（`short-shared-a`）→同時2本目のopen成否、の順に3段階で見る。2本目失敗は仕様か欠陥かをここで初めて判断する。

## D2: endpoint同定の2段階化（R2対応・コード変更なし）

現状: `FindAndValidate`（Active+exact）の1段。
案（運用で足りる）:
- 段階1 `InspectVisibility` で分類（exact/composite/mixed/none × Active/Disabled/NotPresent/Unplugged）を確定する。
- 段階2 分類に応じた分岐を Owner が事前固定する:
  - exact+Active 4件 → そのまま trial へ。
  - compositeのみ → INF変更かハーネス許容かを判断する（現場判断にしない）。
  - Disabled → 有効化は Owner承認の明示 step（ハーネスの自動有効化はしない）。
  - NotPresent/Unplugged → driver/配線問題として扱い、INF推測を重ねない。
- count一致は必要条件に留め、十分条件にしない（defaults/inventory digest併用は正本どおり）。

## D3: INFは分類確定まで凍結（R2/R5対応）

現状 `VirtualAudioCable.inx:44-47,106-159`:
- `MediaCategories\<GUID>=Name` 4件、`EP\0 Association=KSNODETYPE_ANY`、`NeverSetAsDefault=0x00000307`、`Supports_EventDriven_Mode=1`（Topologyのみ）。
案:
- 分類確定まで追加変更しない（正本 `PROJECT_SEED.md:54` の判断を維持）。
- もし composite なら、変更候補は1変数ずつ: (a) FriendlyName側の表記ゆれ吸収をやめINF名を正にするか、(b) `LINE_CONNECTOR` を `SPEAKER` に戻して「Speakers」化を受け入れるか。両方同時はやらない。(b)は既定化防止（`NeverSetAsDefault`）と表示名のトレードオフになるため Owner 判断。
- Wave側へのEPキー追加は、Wave由来endpointと確定した場合のみ。

## D4: trial前提の明示化（R3/R4対応・matrix不変）

- 音量: `IsVolumeReady`（unmute+>=0.99）の前提を trial開始条件として記録する。正規化が必要なら Owner承認 step にする。
- 排他: exclusive trial は endpoint idle を事前条件にする。共有リソース競合を「音の欠陥」に计上しない。
- 順序: `short-shared-a` 固定（`RELAY_IMPLEMENTATION_PLAN.md:110-112`）。先頭250ms無音を解析がどう扱うかをテスト名で固定する。順序変更（playback先行など）は matrix を変えず、1件の実行順序の明確化として扱う。
- Reset语义は維持（開始境界の再送防止）。Resetを弱める案は不採用（自己増幅・残響の risk）。

## 非推奨（今回は採らない）

- R4再開（define/increment/undefineのretry・別index・manual cleanup）。凍結維持。
- 18 trial の短縮・仮想時間・`--case all`・receipt再利用。runbookの禁止どおり。
- ChappyJoin固有名・protocolのdriver混入。`PROJECT_SEED.md:7,30` の分離を維持。
- 署名・配布・Public化・release。別承認が必要（正本の制約どおり）。
