# WVAC First Soundリレー実装計画 V5

> 2026-10-06 continuation: 最新のOwner指示「全部許可だすからそのまま進めろ」を引継ぎ元から受領。
> 下記の「準備後に別承認」という待ち条件はこの最新指示で更新された。同じroutine承認を聞き直さず、
> 対象・baseline・risk・復旧を具体化して現在のWVAC Goalを継続する。無関係な削除・課金・公開・共有、
> guard/sandbox変更へ広げない。復旧手段への実アクセスと安全な現状態は許可から推定しない。
> 現在の接続graphと未実装edgeは docs/WVAC_WITNESSED_CONNECTION_GRAPH.md を参照。


> **Status (2026-10-09 V5): `D1_SOURCE_IMPLEMENTED / LIVE_BLOCKED / FIRST SOUND NOT_PROVEN`**
>
> この計画は現在のWVAC実行正本である。2026-10-09の本人継続指示によりD1 source実装へ進んだ。
> 既存runner発行結果のconsumeと専用historical保存を接続し、次の機能実装はD2とする。旧V3、C2-T3、
> 18 trial proof、TPM NV、Owner Trustは履歴として保持するが、この計画から再開しない。
> 固定temp fixtureのsource／synthetic検証は完了。実測開始要求はtoolのプロセス作成前に拒否され、
> native実行はNOT_EXECUTED。原因不明の拒否を迂回しない。固定4 product assemblyのpath/name/MVIDと保持fileの
> 対応付け、および同じsessionを借用するnative準備／readのsourceとsynthetic検証を追加した。
> child停止後の保持済みreaderに限定した読取継続をsource実装した。実行試行の永久消費、新規取得拒否、
> 実行前後の成功確認と同じ停止判定、最終再検証、競合時の失効／資源保持を契約化した。
> 同じactual session・run・初期cardの不変payloadへ事前bindした通常音声二重観測のrecord-only保存／restart読取を
> source実装した。別store間は非atomicで、部分保存とcommit後failureは保持する。再試行・置換・自動削除をしない。
> restart記録から現在custody・origin・署名・承認・実行権限を再生成しない。native security／recovery-access collector、
> production card生成、loaded image bytes・source/build全体の証明、署名と実機acceptanceは未完成。
> 2026-10-08には取得中だけ拡張する保持manifest候補graphと、同じleaseのapp／machine config bytesを
> 有界解析する不変構文観測をsource実装した。custody V3へ両digestを結合する。構文位置や候補一致から
> 有効policy／実ロード／NI適合性を作らず、publisher・host override・provider・actual child／origin edgeを残す。
> 同日のpolicy sliceではsingle-linked publisher policy専用parserと取得中だけの固定GAC観測を追加した。
> 同じ保持directory内configのmetadata hashとXML構文を照合し、候補・host未取得義務をcustody V4へbindする。
> 全policy適用、host/AppDomain入力取得、実ロード／NI適合性／native collectorの証明は行わない。

- V5 source-review input branch: `codex/wvac-product-hardening`
- V5 source-review input commit: `926ed9afa7fdccb881024de17ecf98127ce7aa0d`
- V5 source-review input tree: `6010a1190fa6a949d197336c85096174394a21f8`
- Historical V4 input: `main` / `7391c206bbd23a7919a345036fe75cef18b89ed1` /
  tree `e80cccc21c8783f801e8b22fdbf5a4de1f57025d`
- Canonical repository: `fukamin-lab/windows-virtual-audio-cable` (`PRIVATE`)
- Product target: OwnerのWindows 11 x64、2 Cable／4 endpoint
- Current live verdict: `NOT_PROVEN`
- Gate S0 artifact source: `d00cef917eb16c1c248002acaf58c623255f7795` / tree
  `4bbfbec0be7328f2d1e8eac138001f889bfbc735`
- Gate S0 manifest SHA-256: `4067934ffadb44966728fec22664f81797ba9f787b311f5fd7d6dabbd2e14d22`
- Historical V3: [`RELAY_IMPLEMENTATION_PLAN_V3.md`](RELAY_IMPLEMENTATION_PLAN_V3.md)
- Reset checkpoint: [`WVAC_RESET_CHECKPOINT.md`](WVAC_RESET_CHECKPOINT.md)
- Source-review input: [`review_muse_spark/`](review_muse_spark/)

## 1. 結論と最短経路

### 2026-10-08 V5 再計画

**結論:** 全体を一つのBLOCKEDにせず、今進めるsource接続D1〜D3と、実機へ進むためのG-liveを分ける。
直前の有限12操作表は保持する。追加のCLR／GAC／AppDomain／native-image／provider inventoryを
既定の次単位にしない。既存codeを実call siteへ接続し、受入可能な一回のFirst Soundと完全復元へ収束させる。

| 根拠／決定の種類 | V5での扱い |
| --- | --- |
| 本人の現在指示 | 再計画後の継続指示によりD1 sourceを実装。定義済み節目で監査済みprivate push・handoffしD2へ継続 |
| 引継ぎ済みOwner許可 | 2026-10-06の本人立会い方式と継続許可を維持。同じroutine承認を聞き直さず、対象・risk・復旧を具体化する |
| 読了した外部相談 | GPT-6 Proの初回回答と、現sourceを示した一回の訂正回答を読了。相談は独立分析であってbuild／実機証拠ではない |
| 採用する進め方 | source結果結合、信号契約、有限adapter接続の3単位。source完了とlive readinessと実音声成功を別々に報告 |
| 未採用の保護差 | kernel／loader／PowerShell／CLR／providerを信頼基盤に置くbounded live案。現同一user差替え等の保護差を明示して判断するまで既存falseを維持 |
| 未取得の実事実 | affected native capability、current loaded/build provenance、fresh privileged security/audio、現復旧material access、4端点、実音声、完全復元 |

#### D1 — runnerからcollectorへの同一child結果結合（最初の実装単位）

対象は`tests/live/Wvac.ProofOperator/FixedProcessRunner.cs`の既存`RunWithBindingAsync`／
`RunBoundCoreAsync`と、S2の`SecurityGetterSourceContract`、`WitnessedSecurityCustodySession`、
`SoftwareSecurityObservationCollector`周辺の固定接続である。必要な専用型と既存selftestだけを追加し、
二つ目のlauncher、public汎用command、一般proof engine、closure inventoryは増やさない。

1. childをresumeする前に固定request・保持source/helper/sessionをbindする。実際のprocess handleとJobを
   保持するrunnerだけが、自分で取得したstdout/stderr bytes・status・時刻・stream drain・Job emptyを
   private opaque associationとして発行する。callerが作る`ProcessExecutionResult`や
   `Invocation.ConfirmBefore/After`、PID／GUID／JSON内hashは発行元の代わりにならない。
2. 二回の採取はそれぞれ別invocation／別associationとし、同じ保持custodyで順次照合する。
   pair attempt、invocation、associationのconsume／revocation／freshnessを区別し、再利用を拒否する。
   descendantを含む停止・drain不明はquarantineし、sample2／再実行／新reader取得へ進めない。
3. strict DATA_V1、BCD absentとexplicit off、五分freshnessを維持する。record-only保存へ接続する場合は
   専用固定security storeを既存DPAPI／Owner+SYSTEM ACL／CreateNew／write-through／read-backで構成する。
   ordinary storeのexact-one-file directoryへ混在させず、部分保存を保持し、retry／replaceしない。
   restart読取はhistorical専用で、origin／admissible baseline／recovery access／approval／card／tokenを作らない。

**D1受入:** runner→issuer→collectorの実call siteをfake child/Jobで通すpositive testと、fake／foreign result、
wrong invocation/request、replay、revocation／stale、binding-before/after failure、timeout／非0／stderr／
malformed data、hash/length不一致、descendant生存、drain unknown／Job nonempty、Dispose競合の拒否を確認する。
実装範囲に応じPO selftestと`tests/run-first-sound-gate-s2-tests.ps1`、getter契約変更時だけ
`tests/run-security-getter-source-tests.ps1`を実施し、native opt-inは使わない。
独立review、blocking finding解消、文書同期、監査済みpush、clean checkpointを出口とする。
opaque objectは信頼された親codeの取り違えを防ぐ型であり、同process／同user攻撃者やOS改変への安全境界とは主張しない。

**2026-10-09 source実装:** `FixedSecurityObservation`が既存runnerのresume前／stop後／post-bindingから
exact child・Job・request・custody・resultをprivate registryへ結合する。`RunnerSecurityReadbackPort`は
同じcustodyの一度きりpair borrowを使い、二回の個別ticketをconsumeする。source限定factoryはfake child／Jobを
既存runnerへ注入し、native factoryは追加しない。collector Disposeはrunner cancellationへ伝播し、
stop不明はborrowを隔離保持する。`SecurityObservationRecordStore`は専用DPAPI／ACL履歴で、
exact発行pair以外と再保存を拒否し、部分保存／commit後failureを保持する。restartはauthorityを再発行しない。
独立Astra reviewのDispose伝播P1は親が修正し、開始前のresume拒否／開始後の自動停止／停止待ちのborrow保持を
決定的fake試験で確認した。reviewerはread-onlyで、build／実機実行を行っていない。
Release build（警告0／error0）、対象`selftest-security-readbacks`、PO `selftest`、修正後のS2 full wrapperはPASS。
getter契約は不変で、native opt-in／getter／PrepareCurrent／実音声／OS変更は未実行である。

#### D2 — witnessed専用の音量・送信PCM・解析・復元を一つの契約にする

四WVAC role unity/unmuted＋固定低振幅PCMを候補とする。scalarと実gainの比例は仮定しない。
setterだけでなくcard desired／validator／journal／readback、固定child、generator/reference、analyzer、
元scalar/muteへのrestoreを同時に整合させる。旧proofとその閾値は保持する。実際の音量変更はG-live後だけである。

Proは初回の「Amplitude>=20002が必要」と「LS参照を変更すべき」を、現source提示後に明示撤回した。
現実装は送信と同じ量子化short lookupの四列LSを既に使う。式は
`b = 2/(Amplitude-sqrt(2))`、`upper = (observed+conversion)/(1-b)`、`T = 0.0001`であり、
`0 <= b < 1`では`observed+conversion <= T*(1-b)`を調べる。`b <= T`という条件ではない。
候補8191の`b ~= 0.0002442126`をTと直接比較して不合格とした旧説明を撤回する。
`T*(1-b) ~= 0.00009997558`だが、実conversion／condition／coherence／phase／residualを未計算なので
8191を採用済み・PASSとはしない。

**D2受入:** 既存lookup→`GetDesignSample`四列→Gram/inverse→opposite四係数norm→conversion→bias→
modelValid/upperを追跡し、A/B全許容phaseの有限certificateと量子化・丸め・残差・判定marginを保存する。
observed=0でもconversionが`T*(1-b)`を超える候補は、そのcertificateで認定できない。
独立ground truthのclean／gain／mix／swap／mute-zero／sign／clip／gap／tailを検査し、cleanを受理できることも示す。
数個のphase試験を全phase保証、全model-invalidを混線検出力の証明にしない。保守的boundが閾値直下を
常にPASSさせることは要求しない。閾値緩和、capture gain正規化、根拠のないLS再設計、無制限振幅探索はしない。
最初の固定候補が認定不能なら最小原因と有限の代案をreviewし、別inventory作業へ逃げない。

#### D3 — 有限12操作と逆操作のwitnessed adapterを実接続する

[`connection graphの有限表`](docs/WVAC_WITNESSED_CONNECTION_GRAPH.md#next-acceptance-unit)を既存の唯一の接続表とする。
準備／materializer→security/reboot→certificate/signed staging→install/4role→target audio/First Sound→
exact inverse/final restorationの順に、依存の閉じた小単位で接続する。全12操作を一括diff・一括system変更にしない。
各小単位は固定native sourceへの実call siteとtyped journal/readbackのpositive／failure injection、
必要suite、独立review、監査済みpush、clean checkpointまでを受入単位とする。抽象fakeの通過だけをsource接続済みとせず、
実call siteを照合する。fakeによる接続検証を実機実行済みとは報告しない。

mutation前durable intentと所有selector、unsigned原本とsigned stagingの分離、各forward/inverse一度限りを維持する。
部分mutation→receipt前crashも試験する。unknown outcomeはforwardを閉じるが、既存exact scope内で
readonly reconciliationにより一意なrun-owned selectorを得られる場合の固定inverseまで一律禁止しない。
所有が曖昧なら名前から削除・再install・再署名せずincidentへ保持する。
final restorationは`AddWitnessedRestorationSample`を使うtyped fresh二重標本とordinary useであり、旧payloadを偽造しない。
ordinary/defaultの保全は間接副作用も含む実before/afterで確認し、第三者変更を無条件に上書きして戻さない。

#### G-live — source実装とは別の、実機開始前のgate

- 過去のshell/process作成前OS error5は拒否元／原因UNKNOWN。保存済み・公式のread-only情報だけを有限に調べ、
  取得不能なら`UNKNOWN_FROM_RETAINED_EVIDENCE / AFFECTED_CAPABILITY_NOT_ESTABLISHED`として診断を閉じる。
  「過去原因の解明」を全source作業の永久前提にしない。現在のaffected capabilityは別の未取得事実として残す。
  現行STOP下でfixture/getter/PrepareCurrent/native/audioを再試行せず、launcher／path／tool／別taskやguard変更で迂回しない。
  新しいlive試行に進むには、正規経路で現在のaffected capabilityを確認できる条件を先に固定・reviewする。
- OS-trusting live案は未採用である。採用を検討するなら信頼対象、守る取り違え／replay／wrong endpoint保護、
  同user／OS改変に対する非保証、必要な実行物provenanceを明示したpolicy差分を判断する。
  本人立会いや今回の再計画だけで保護差を受容したことにせず、historical recordも昇格しない。
- read-only getterは、それ自身が採るbaselineを起動前提に要求しない。security／ordinary audio／6defaultと
  current復旧material accessはinstall/security mutation前に取得する。新規4WVAC roleのscalar/mute baselineは
  install後のstrong role binding成立後、最初のtarget audio mutation前に取得する。
- fresh privileged security二重標本、configured/runtime区別、boot／pending reboot、current artifact/source/build、
  現復旧access、既存residue所有権、exact scope/risk/rollbackが揃うまでlive materializer／card／actionは閉じる。
  現許可と一致するroutine stepを再承認待ちにしない。scope拡大・通常device影響・新仮説・復旧不能等は既存停止条件に従う。
- current clean buildはsource gate中にも実施できる。実機用artifact bindingとG-liveを揃えた後だけ、
  一回のinstall→A→B→simultaneous各300秒→
  exact cleanup/security復元→fresh二重最終標本とordinary useへ進む。実際の各結果を取得するまでNOT_PROVENを維持する。
  ChappyJoin連携、旧18 trial、A1／L0 activationや凍結probeを自動再開しない。

source接続完了、live gate成立、実First Sound／完全復元の三つを独立に報告する。
V5は直前の「collector実装も実行拒否解明まで停止」というsource順序を更新し、native STOPと未証明claimは更新しない。

### V4以前の完了範囲・判断の履歴

2026-10-04の製品改善依頼を受け、WaveRTのpacket通知／EOS／capture時刻とFirst Sound PASS証拠を修正した。
Release／Debug warning 0、core 189件、native 4件、C# 3 project、S2のsoftware検証と未署名package検査を完了。
詳細と証拠の上限は[`docs/WVAC_SOFTWARE_VALIDATION_20261002.md`](docs/WVAC_SOFTWARE_VALIDATION_20261002.md)の現行更新を正本とする。
旧S0 artifact pinは履歴・既存bindingとして保持し、今回の候補へ黙って置換しない。
ChappyJoinから独立してFirst Soundを優先する。実機導入・通音・復旧は未実行で、A1／L0 disabledを維持する。

現在は9月11日のV2観測により残存鍵の全allowlist属性と公開鍵digestを取得済みである。
回収は[`docs/WVAC_SIGNER_RESIDUAL_RECOVERY.md`](docs/WVAC_SIGNER_RESIDUAL_RECOVERY.md)の
現在対象1個・同handle再照合・一回削除・別process不在確認へ限定する。新規署名試験は増やさない。
2026-10-06にOwnerが本人立会い方式を選び、接続実装とソフト検証を指示した。
coordinatorのdurable開始状態から固定First Sound child portへ接続し、PASS／FAILの保護証拠と
再起動後の再実行禁止をsynthetic検証した。結果JSONの検証前に、同じ保持Job／process handleで終了・drainを
確認した証拠を保護保存し、fresh再開時も同じrun／source／artifact／approval／process pin／取得済みdriver selectorへ
照合する。音声結果はunknownのまま停止義務だけを閉じ、他の復旧義務と2安定標本を維持する。
証拠欠落・drain不明・曖昧な開始状態はBLOCKEDで、PID／名前検索や新sessionの起動で補わない。
2026-10-07にはunsigned candidateと区別したwitnessed recovery payload／cardとrecovery-only materializer、
4 role各音量・muteのdurable attempt、owned selectorを照合する復旧証拠、fresh二重最終標本を実装し、
途中失敗／別process再開／old sample replay／同一boot拒否をsynthetic検証した。
現行process catalog/sessionと独立native 4-role所有権readerをsource実装した。
S2の読取専用接続はnative自己取得の二重preparation、通常inventory・6既定・active音量照合、
永久失効とDispose直列化までsource実装した。取得間の一致であり連続不変保証ではない。
同じ停止・drain観測と成功した実行前後確認の後だけ保持済みreaderを読める。実行中は借用を拒否し、
借用中の実行試行は起動前に消費・失効する。再実行、新規preparation／reader取得は許可しない。
結果JSON不正／FAIL／contained timeout後の読取も、保護停止証拠の保存・音声PASS・復旧完了を意味しない。
署名・S2 module provenance・durable preparation binding・privileged preparation・固定primitive／live admissionは未完成。
25%調整と旧First Soundの99%以上・PCM gain条件は別の未解決edgeとして維持する。
namespace失効時のWin32完了／未検証出力を初回コピーし、candidate／session解放前に診断へ残すsourceを追加した。
収集後も既存custody確認を要求する。失効は永久で、診断値・再試行PASSをadmissionへ変換しない。
旧A1／L0 disabledを維持し、最新のOwner許可を聞き直さず、未確定の実機baseline・復旧アクセスを確定する。

最初の到達点は、配布や長時間proofではなく、Ownerの実機で4 roleを安全に識別し、
shared modeの実PCMをCable A、Cable B、同時の順に通す`First Sound`である。

順序は次に固定する。

1. current sourceからfresh WDK x64 Releaseをbuildし、必要なcore／native／C# testとpackage検査を通す。
2. 4 endpoint候補をflow、state、package帰属、DeviceDescription、InterfaceFriendlyNameから一意に分類する。
3. 既存LiveAudioで足りない場合だけ、順序固定・再試行なしの薄いFirst Sound coordinatorを追加する。
4. Owner承認の直前に、exact artifact、実機baseline、操作、risk、rollbackを1 packetへ固定する。
5. 同じtaskがinstallからtest、rollback、security/audio復元まで所有する。
6. ChappyJoinの過去の接続調査は履歴として保持する。今回のFirst Sound・製品完成の前提にはせず、変更・real E2Eは別承認とする。
7. その後、実用時の署名／security postureをOwnerが選び、`OWNER_MACHINE_OPERATIONAL_PASS`を判定する。

build、mock、driver load、endpoint列挙だけを実音声PASSへ昇格しない。旧binaryのPASSは
current sourceの証拠に使わない。

## 2. Authority、履歴、非クリティカル項目

現在の優先順位はOwnerの2026-10-04製品改善依頼に従う。次はFirst Soundの前提にしない。

- 旧C2-T3 Current Release provenance closureの再開
- exact FriendlyName
- exclusive mode
- 30分試験
- shared／exclusive × A／B／simultaneousの18 trial
- TPM NV、Owner Trust、proof receipt、signed V4 grant
- installer、公開diagnostics、Microsoft signing、EV certificate、Partner Center、release／配布

旧V3にあった「R4 PASSをproduction proof全体の前提にした依存は廃止」した判断は維持する。
`RecordAssetInvariantAbort`を含むproof operatorのsourceは削除しないが、新しいFirst Soundの
admissionやrunnerとして流用しない。旧authorityを部分的に緩める実装もしない。

`review_muse_spark`はsource監査証拠でありlive PASSではない。特に次を仮説として扱う。

- transport／coreと4-role source contractには、First Soundを直ちに否定する確定欠陥はない。
- shared playback openが`STATUS_INVALID_DEVICE_STATE`相当で失敗した場合、render側
  `UpdateDrmRights`とNULL DRM portの関係が第一source仮説になる。
- exact FriendlyName不一致は、4 roleを一意かつ安全に識別できる限り単独blockerではない。
- topology／INF／250 ms transport guard／capture content-idは、live再現なしに変更しない。

## 3. V4入力時のbaselineと証拠上限（履歴）

計画作成時のread-only startup baselineは次のとおりである。次taskはlive read-backで再確認する。

- canonical `main`、local HEAD、direct remote `main`はplan input commitで一致し、worktreeはclean。
- canonical repositoryはprivate。CIは従来どおり`NOT_CONFIGURED`として扱う。
- Visual Studio Build Tools、MSBuild、Node、.NET SDKは存在する。
- pinned WDK／SDK NuGet packageはresetでmaterializeされておらず、current-source buildは未実行。
- non-elevated readinessではWVAC device／driver package／service／legacy certificate residueは0。
- runtime TESTSIGNINGはread取可能範囲でOff、HVCI/KMCIはconfigured/runningかつstrict。
- Secure Boot、BCD configured state、BitLocker、recovery protectorは非昇格readのため`NOT_PROVEN`。
- Core Audioの匿名countと6 default roleは2 snapshot間で安定した。raw endpoint ID／実名は保存していない。
- current package、4 WVAC endpoint、shared open、実PCM、rollbackは`NOT_EXECUTED`／`NOT_PROVEN`。

過去のWDK build、149 core tests、3 native tests、3 C# selftestsは回帰情報であり、Gate S0の
current-source PASSを代替しない。

### 3.1 2026-09-04 Gate S0／S1 checkpoint

- Gate S0は上記commitからfresh `Release|x64` Rebuild warning 0／error 0、core 149件、
  native 3件、C# 3 project、NuGet署名、INF／catalog／3-file package検査をすべてPASSした。
- 導入候補はINF `e5b5d5974a845c7bfb6dde036d2d48b79656e54d14b3e3cad26a909d80ef0b75`、
  CAT `d14457099d7aa1edab8c59bdb719ff51f528fe81e72d3efe721ab7a03cb2a07d`、
  SYS `26d969b2dbb8cadbe0c2f5e1343a6371d4d59e6a82eb9a60f4ca54c11b38f5fa`である。
- Gate S1は、この文書を含むcurrent sourceでexact／composite FriendlyNameに依存しない
  strong-name role resolverと固定First Sound
  coordinatorを実装し、core 156件、native 3件、C# 3 projectをPASSした。
- S1で変更したのはuser-mode harness／test／docsだけで、driver sourceとS0導入候補3 fileは
  変更していない。S2はsource checkpointとS0 artifactを別々のexact SHA／tree／hashとしてbindする。
- driver install、endpoint作成、shared open、実PCM、5分、rollbackは実行していない。
  `FUNCTIONAL_ALPHA_PASS`とlive verdictは引き続き`NOT_PROVEN`である。

## 4. Gate S0 — Current-source build and package

### 目的

live操作の前に、実際に導入候補となるcurrent commitのsource、test、packageを固定する。
C2-T3の2-snapshot provenance ceremonyは再開しない。

### 実行

1. incoming taskがworkspace identity、private remote、branch、local／remote HEAD、clean worktreeを読む。
2. `packages.config`と`Directory.Build.props`のexact pinに従い、必要なWDK／SDK packageを
   Project-localへ取得・署名確認する。repositoryへpackageやbinaryを追加しない。
3. fresh outputで`driver/VirtualAudioCable.sln`を`Release|x64`、restore無効でRebuildする。
4. current sourceからcore、native、C# selftestsの3系統をすべて実行する。
5. INF／SYS／CATの存在、x64 target、INF検査、catalog内容、4 role、never-default policy、
   source/license/provenance allowlist、unexpected payload不在を検査する。
6. 導入候補3 fileと関連toolのSHA-256をprivacy-safeなmanifestへ固定する。

### PASS

- warning／errorを含むbuild結果を明示し、core、native、C# selftestsとpackage検査がすべてPASSする。
- artifactはcurrent commitからfreshに生成され、旧binaryやreset前outputを参照しない。
- repoにgenerated binary、raw log、machine固有値、certificate、private keyを残さない。

3 test系統の`SKIP`／`NOT_EXECUTED`／FAIL、build失敗、package検査不成立のいずれかはGate S0
`NOT_PROVEN`またはFAILであり、S1のpositive判定、S2、L0へ進めない。FAIL時はsource／testの
最小修正、review、再buildまで自律継続できるが、実機mutationへは進まない。

## 5. Gate S1 — First Sound source-validation

### 5.1 既存機能の反証先行

まず現在の`Wvac.LiveAudio`が次を既に満たすか読む。満たすならcoordinatorを新設しない。

- 4 roleをexact FriendlyName以外のstrong evidenceでもbindできる。
- candidate列挙、shared single-open、A短時間、B短時間、同時短時間、5分同時を固定順で実行できる。
- missing／duplicate／ambiguous／wrong flow／wrong stateでaudio open前にfail closedする。
- raw endpoint ID、実名、path、private audioをstdout、repository、通常logへ出さない。

### 5.2 role resolver

不足がある場合は、proof-grade selectorを弱めず、First Sound専用の小さなresolverを追加する。

各roleは次のtupleで判定する。

| Role | Flow | Required state | Strong identity evidence |
|---|---|---|---|
| Cable A Playback | Render | Active | WVAC package帰属 + A Playbackを示すDeviceDescriptionまたはInterfaceFriendlyName |
| Cable A Recording | Capture | Active | WVAC package帰属 + A Recordingを示すDeviceDescriptionまたはInterfaceFriendlyName |
| Cable B Playback | Render | Active | WVAC package帰属 + B Playbackを示すDeviceDescriptionまたはInterfaceFriendlyName |
| Cable B Recording | Capture | Active | WVAC package帰属 + B Recordingを示すDeviceDescriptionまたはInterfaceFriendlyName |

exact FriendlyNameはrequiredにしない。一方、composite FriendlyNameだけ、count差だけ、順番だけ、
部分一致だけではpositive bindしない。各roleがexactly oneでない場合、候補がrole間で重複する場合、
flow／state／package帰属が違う場合はaudio open 0回で停止する。

synthetic testは少なくともall-four、missing、duplicate、ambiguous、wrong-flow、wrong-state、
cross-role reuse、friendly-name-onlyを含める。positive fixtureと各negative fixtureを別々に検査する。

### 5.3 thin First Sound coordinator

既存LiveAudioだけで固定順とprivacy-safeな判定を保証できない場合だけ追加する。

- generic command runner、任意selector、任意duration、retry、install／uninstall、BCD／certificate操作を持たない。
- 実行順は`resolve four roles → shared-open A once → close → shared-open B once → close →
  short A → short B → short simultaneous → five-minute simultaneous → stop/residual check`に固定する。
  shortは既存harnessと同じ10 real monotonic seconds、five-minuteは300 real monotonic secondsとする。
- shared-open probeはPCMを送らず、各Playbackをsharedで1回だけopen／closeする。
- 音声段階は既存LiveAudioのbounded engine、monotonic timer、分析、child containmentを再利用する。
- A/Bには識別可能な異なる固定PCMを用い、対応capture、反対Cableへのleakage、gain growth、
  feedback／self-loop、停止後residualを同じ観測から判定する。
- resultはstep、elapsed、frames、PASS/FAIL、固定reason codeだけとし、生identityや音声を出さない。
- 最初のhard failureで残りaudio stepを実行しない。自動retryやfix-and-runをしない。
- role bind後に対象WVAC endpointのvolume／muteをread-only確認する。自動unmute、自動音量変更、
  既存の通常audio endpointやdefault roleの変更を行わない。

### 5.4 private recovery card

旧proof grant／Owner Trust／receiptをFirst Soundへ戻さない。一方、installやsecurity変更を含むrunは、
reboot／process中断後も同じtaskがrollbackできる最小のprivate recovery cardを必要とする。

- cardはrepository外のlocal fixed storageに置き、Owner+SYSTEMだけが読めるDACL、reparse拒否、
  write-through atomic replaceを使う。raw selectorはCurrentUser DPAPIで保護し、stdoutへ出さない。
- exact run ID、source commit／tree、artifact hashes、pre-security／audio baseline、ordered mutation、
  exact inverse、各stepの`not_started`／`started`／`completed`／`outcome_unknown`、取得済みselector、
  unresolved rollback obligationだけを保持する。Owner承認やPASSの証明には使わない。
- external mutation前に`started`とinverse intentをdurable read-backし、直後にresult／selectorを記録する。
  `started`のまま中断したstepはforward retryせず、fresh OS read-backだけで結果を一意に再構成する。
- forward stepをfresh reconciliationした時点、またはrecoveryを開始した時点でforward laneを永続的に閉じる。
  per-run排他とrevision照合で並行／stale writerを拒否し、早期rollback時は未実行forward tailを残せる。
- selectorやresultを一意に再構成できなければ対象を推測削除しない。既知のsecurity/audio復元を続け、
  unresolved residueと`OUTCOME_UNKNOWN`をblockerとしてcardを保存する。
- typed private payload／step evidenceをrun、source commit／tree、artifact manifest、approval、operationへbindし、
  planned selectorだけをdestructive recovery readinessに昇格しない。
- unresolved obligationがあればfinal restorationを開始せず、同一の2-sample read-back後だけ完了／cleanupする。
  途中でtaskをhandoffしない。

S2までに、synthetic temp stateでwrite-before-mutation、fresh-process resume、started-state reconciliation、
unknown outcome、cleanup後read-backをtestし、exact restore cardを人が読める形でも準備する。required reboot後に
同じCodex taskを再開できない、cardをfresh processで読めない、またはrollback selectorを安全に得られない
場合はapproval packetを提示せず停止する。cardが旧proof machineryを必要とすると判明した場合も、新旧
authorityを混ぜず、bounded runbookへ絞るか別設計判断をOwnerへ求める。実run用cardの作成／削除は
approval packetのexact操作に含め、承認後かつ最初のexternal mutation前にだけmaterializeする。

### 5.5 2026-09-04 source-validation result

既存`Wvac.LiveAudio`はproof-grade attestationとbounded音声engineを持つ一方、公開entrypointが
任意case／durationの`verify`で、旧`EndpointSet.FindAndValidate`はActiveかつexact FriendlyNameに
依存していたため、そのままではS1を満たさなかった。次の最小sliceで不足を閉じた。

- package／container／topology attestation済みsnapshotから、DeviceDescriptionまたは
  InterfaceFriendlyNameのexact match、ReferenceString、flow、Active stateを相互照合し、4 roleを
  exactly oneでbindする。missing／duplicate／ambiguous／wrong flow／wrong state／cross-role reuse／
  FriendlyName-onlyはaudio open前に拒否する。
- `first-sound --selector-stdin`だけを固定entrypointとし、role bind、A/B open-only、10秒A、10秒B、
  10秒同時、300秒同時、stop/residualの順を変更できない。最初のFAILで後続stepを呼ばない。
- open-onlyはshared `AudioClient.Initialize`とcloseだけで、Start、render buffer取得、PCM供給を行わない。
- 音声stepは既存bounded engineの両monotonic clock、frame完了、A/B分離、guard／tail residual判定を
  再利用し、公開resultはstep、2種のelapsed、frames、PASS/FAIL、固定reasonだけに射影する。
- synthetic fixtureとcontract test、warning 0のRelease build、full core／native／C# suiteをPASSした。

これは`SOURCE_VALIDATION_PASS`であり、実endpoint、実open、実PCM、5分連続を観測した
`FUNCTIONAL_ALPHA_PASS`ではない。

## 6. Gate S2 — Approval-ready preflight

S0／S1のclean private checkpoint後、管理者read-only preflightを別processで2回行い、field安定性を
確認する。raw machine値は出力・commitしない。確認対象は次である。

- exact commit／tree、artifact manifest／SHA-256、test／review結果
- Windows 11 x64、elevation、Secure Boot On、BitLocker Protection On／FullyEncrypted／Unlocked／100%、
  RecoveryPassword protector exactly 1、configured/runtime TESTSIGNING Off、`nointegritychecks`なし、
  Code Integrity enabled、HVCI/KMCI configured/running/strict/non-audit、pending rebootなし
- usable BitLocker recovery materialへ現在accessできるというOwner再確認。protectorの存在や過去の確認は代替しない
- WVAC device／driver package／service／registry／certificate／fixed-family machine private-key residue
- 6 default audio role、全pre-existing Active endpointのread可能なmaster volume／mute、匿名inventoryの安定性
- 対象WVAC endpointのvolume／muteを自動変更しないこと。変更が必要なら、4 roleのstrong bind後に
  そのWVAC endpointだけをexact値へ変える条件付き操作として承認packetへ明記すること
- rebootが必要な場合、同じtaskが再開しrollbackまで所有でき、private recovery cardをfresh processで
  読み戻して実施済み／結果不明stepを区別できること
- exact install、test、rollback、security/audio restoration commandとfirst-failure stop

2標本の技術的PASSと現在のOwner recovery access再確認が両方揃った直後だけ、Ownerへ1つのapproval
packetを提示する。どちらかが欠ける場合はpacketを作らない。packetには必ず以下を含める。

1. 現在地と、なぜ実機変更が必要か。
2. exact operation／command、commit／tree、artifact hash、対象device/package/certificate scope。
3. 変更する状態と変更しない状態。
4. 主なrisk、first-failure時の扱い、rollback／復元方法。
5. Codexの推奨案と、実行しない代替案。
6. 承認後に同じtaskが自律継続する範囲。

driver/device/certificate/registry/service/BCD/TESTSIGNING/security/reboot/defaultまたは通常audio設定/
real providerをこの承認より前に変更しない。source／artifactが変わったらpacketは失効し、新しい
承認が必要である。volume／mute変更がpacketにない場合、低音量またはmuteを検出しても変更せず停止する。

## 7. Gate L0 — Owner-approved Functional Alpha run

承認済みtaskはinstall開始からrollback、security/audio復元まで交代しない。最大1 install、
自動retryなし、最初のhard failureでforward stepを止める。

production coordinatorのsource実装は、実run承認とは分離してM1からM4まで段階化する。M1は既存
RecoveryCardだけを読むpure action plannerであり、次のactionを一意に返すだけでcardを更新しない。
M2は注入したfake portだけを使うcard-owning orchestration shell、M3は固定forward portとFirst Sound
connectionのproduction composition（既定disabled）、M4はrollback／restoration／approval readinessと
fresh S2 pairである。M4までは実run card、Run ID、Owner承認、OS／audio mutationを作成・実行しない。

M2はsource-onlyで完了した。`L0Coordinator`は既存lease下でcardをloadし、plannerの1 decisionだけを
既存Begin／Complete／Reconcile／sample／cleanup APIへ渡す。Beginは`started`のdurable save後にだけ
injected portを呼び、port例外はstarted cardを残して次回のreconciliationだけへ委ねる。card規約を
再実装せず、synthetic fake portでforward／reconciliation／unknown／fixed recovery／stable sample／cleanup／
blocked no-opを固定した。公開command、production port／composition、実card／Run ID、Owner承認、OS／audio
mutation、別persistent ledgerは追加していない。

M3はsource-onlyで完了した。`L0FixedForwardPort`は`security_prepare`から
`first_sound_test`までの前進6操作だけを固定enumへ変換して`IFirstSoundConnection`へ渡す。
`L0ProductionComposition`は既定disabledで、coordinatorを生成せず接続を一度も呼ばない。
forward以外の操作は拒否し、recovery／restoration／approval readinessはM4へ残す。公開command、
実card／Run ID、Owner承認、Process.Start、OS API、LiveAudio／ProofOperator接続、実machine操作、
別persistent ledgerは追加していない。

M4はsource-onlyで完了した。M3の6 forward mappingを変えず、6 recovery／restoration操作と
started-state reconciliationを同じ注入connectionへ固定enumで渡す。`final_restoration`だけが
restoration sampleを要求できる。default-disabledのcompositionはapproval-readinessを含めconnectionを
一度も呼ばず、source selftestでだけ有効化した場合も、`technicalPreflightReady`と現在の
recovery-access確認の両方がなければcoordinatorを生成しない。このreadiness seamはOwner承認でも
実行権限でもない。公開command、実card／Run ID、Owner承認、Process.Start、OS API、LiveAudio／
ProofOperator接続、実machine操作、別persistent ledgerは追加していない。

M4後のfresh S2 pairで、技術条件と現在のrecovery-access確認は成立したが、旧runbook／旧
ProofOperatorが承認packetより前に正式なRun IDと署名要求を作る矛盾、およびproduction
First Sound connectionが未接続であることを独立reviewで確認した。このため技術的S2 PASSを
実行承認へ昇格しない。preapproval経路はevidenceだけを返し、Run ID／target scope／署名要求を
作らない。Gate S2の公開CLIからcaller-supplied card操作を外し、production compositionはreadiness
booleanだけで有効化する経路を廃止し、信頼できる承認消費器が完成するまで常にdisabled／no-callと
する。これらは安全境界のsource修正であり、実Run ID、card、claim、Owner承認、OS／audio
mutationを作成しない。次の実行checkpointは、明示承認後に同一packetからRun IDを一度だけdurable
確定するatomic preparationと、fixed L0 connection／rollback portsを実装・reviewすることである。
それまではapproval packetを提示せず、`routeReadiness=NOT_PROVEN`を維持する。

このうちFirst Sound子processの固定境界はsource-onlyで実装した。既存ProofOperatorのpin-bound／
kill-on-close sessionから、内部selectorと32-byte digest keyを使う
`Wvac.LiveAudio first-sound --selector-stdin`だけを一度呼べる。完了・drain・stderr・出力上限と、
exact schema／固定step順／exit code・defaults・verdictの整合をfail-closedで検証し、secret copyを
zeroizeする。新しいapproval、Run ID、card、ledger、公開command、process launcherは持たない。
ただし、これは`IFirstSoundConnection`全体のproduction実装ではなく、L0 compositionから未接続で
ある。残る最小source blockerは、このportと既存の限定operation portを、承認消費後だけ構成される
単一L0 connectionへ接続すること、およびそのauthority／card初期化境界である。

その前の限定実証として、独立した[`First Sound署名機能probe`](docs/WVAC_FIRST_SOUND_SIGNER_PROBE.md)の
承認済み1回は2026-09-06、`p256_support / 0x80090009`で鍵作成前に停止した。
別途exact scope承認後、`--query-p256-once`1回で同provider／P-256のflags=0照会・解放・終了を確認した。
Ownerは画面を観測しておらずUIの有無は不明で、追加回答待ちではない。再照会・再質問は行わない。
元の失敗を保持し、API結果に基づき元の鍵試験の対応照会行だけをflags=0へ修正済み。
修正後のbuildで新しい承認済み実鍵試験を1回実行したが、鍵作成・確定後の
`key_policy_readback_mismatch`で停止し、署名0回、削除1回も`0x80090009`で失敗した。
process終了済み、鍵残留はunknown。今は追加鍵操作・再試行・名前だけによる復旧削除を行わず、
残留状態の安全な解決に必要な対象同定と別scope判断を先にする。既存のproduction blockerを解除しない。

2026-09-07の別承認による固定読取り1回では、現在の同名鍵存在、数値policy一致、公開鍵digest取得、
handle解放とprocess終了を確認した。Algorithm Nameの比較不一致で`Complete=false`、具体名は未記録。
過去の作成時不一致・所有証明不足は解消していない。残留未解決のまま保持し、追加読取り・削除・署名へ
進まない。結果と次の不足は`docs/WVAC_SIGNER_WINDOWS_VALIDATION.md`冒頭に固定する。

A1はその前半のauthorization contractをsource-onlyで固定する。First Sound専用packetはS2／S1／S0の
source、S0 manifestと3 artifact、fresh pair、現在のrecovery-access確認文、対象、12操作と逆操作、
Windows Hello方式、期限、`maxRuns=1`を署名対象に含める。verifierはcaller suppliedの時刻／確認digest／
readiness boolをauthorityにせず、exact packet、P-256署名、system UTC、期限を照合する。synthetic claim storeは
grant IDを`CreateNew`、write-through、flush、ACL、readbackで一度だけ記録し、完全なreadback後までpost-approval
Run IDを返さない。torn／既存／競合claimはapprovalをburnして新UUIDを作らない。production側は本人確認signer、
authoritativeなfresh evidence／exact target内部導出、Codexと同じuser権限から変更できないtrust／replay root、
card初期化、real connectionが未接続なので常にunavailableのままとし、公開commandとpreflight blockerを
解除しない。

### 固定順序

1. 承認bindingとfresh preflightを再照合し、承認済みlocal pathへprivate recovery cardを初期化して
   別processからread backする。これがPASSするまでexternal mutationを開始しない。
2. 承認された場合だけcertificate／security／rebootを実行し、各mutationをcardへstarted記録してから
   行い、直後にOS read-backとresult／selectorを記録する。
3. exact packageを1回だけinstallし、同じ手順で対象driver/deviceをread backする。
4. 4 endpoint候補をS1 resolverで分類する。欠落／重複／曖昧／wrong roleならopen 0回で停止する。
5. 対象WVAC endpointのvolume／muteを読み、変更前値をcardへ保存する。承認packetにexact role-bound
   変更がある場合だけ適用してread backし、なければ変更しない。pre-existing通常endpointは変更しない。
6. shared playbackをCable Aで1回open／closeし、次にCable Bで1回open／closeする。
7. short shared A、short shared B、short shared simultaneousを各1回実行する。
8. A/Bの異なるPCMを同時に5 real monotonic minutes流す。
9. stop後のcaptureをbounded観測し、残留音声がないことを確認する。
10. 変更したWVAC endpoint volume／muteをread-back可能な限り元へ戻した後、uninstall、run-owned
    certificate／asset cleanup、security復元を行い、6 default role、全pre-existing Active endpointの
    volume／mute、匿名inventoryのbaseline一致、通常audio smokeを確認する。

shared-openが`STATUS_INVALID_DEVICE_STATE`相当で再現した場合だけ、DRM source仮説を採用候補にする。
そのlive runではsourceを変更も再導入もしない。rollback後に最小DRM修正、test、review、fresh build、
new approvalへ戻る。INF、Topology、transportを同時に変更しない。

### `FUNCTIONAL_ALPHA_PASS`

次をすべて同じartifactとapproved runで満たし、rollback／復元まで完了した場合だけ宣言する。

- Windows 11 x64で2 Cable／4 endpointが一意かつ安全に識別できる。
- shared A、shared B、shared simultaneousでreal PCMが対応Recordingへ届く。
- opposite Cable leakage、self-loop、feedback、継続的なamplificationがない。
- A/B simultaneousで5 real monotonic minutesを完走する。
- start／stop後に残留audioがない。
- 6 default audio roleと、全pre-existing Active endpointのread可能なvolume／muteが不変である。
- privacy-safeなbounded resultだけを保存する。
- driver/device/certificate/run assetを対象限定でrollbackし、securityと通常audioをbaselineへ復元する。

一項目でも未実行なら`NOT_PROVEN`、実行して失敗なら`FAIL`／blockerとする。

### 7.1 First Soundまでの依存関係の再点検（2026-09-07、比較のみ）

2026-09-11追記: `windows_hello_keycredential_v1`を名乗る現A1はP-256／64-byte署名を固定しているが、
MicrosoftのKeyCredential実装説明はRSA／SHA256-PKCS1であり、そのまま接続できる根拠がない。
CNG UI high-protectionのprobeとHelloを同等視しない。V2で残存鍵の方式名と対象は取得できたが、
この設計不整合、信頼保管、一回消費、実connectionは別の未完成事項である。
そのため本人立会い方式を第一候補としてOwnerへ選択を提示した。選択前は保護条件を変えない。

P-256 probeは実機変更への本人承認候補であり、音声transportでもWindowsへdriverをロードするための
catalog／driver署名でもない。署名probeがPASSしても、次の未実装接続は残る。

| 経路 | 再利用できるもの／残作業 | 安全条件と本人負担 |
| --- | --- | --- |
| 現在の本人確認署名方式 | S0 package検査、S1 resolver／固定音声試験、S2 recovery card、L0固定port、FirstSoundProcessPortは既存。本人確認signer、信頼できる対象・表示の導出、同一userから改変できないtrust／一回消費保管、承認消費からcard初期化、実`IFirstSoundConnection`と復旧portへの接続が未完成 | exact対象・期限・一回性を機械検証する方針を維持。現在のP-256方式はpolicyとcleanup未成立で、本人操作を伴う再試験が必要になる可能性あり |
| 本人が必要なOS操作を直接行う限定試験 | packageと通音ハーネスは再利用可能。ただし現行L0を起動できる手順は未成立。各操作の対象固定、記録、再起動を跨ぐ復旧手順、通音ハーネスへの安全な引渡しを別途具体化する必要あり | 立会い・UACだけでは同一userによるscript差替えや承認使い回しを防がない。保護を同等に保つなら追加境界が必要。運用上の本人確認へ置換するなら保護差をOwnerが明示判断する必要があり、操作回数と復旧負担が増える |

現時点では後者を短い確実な近道とは断定できず、自動採用しない。まず残留確認を閉じ、
policyの実測を得てから現在方式の継続可否を判断する。CLI switchやreadinessを変えて迂回しない。
`FirstSoundOwnerApprovalProductionV1.IsReady=false`、`L0ProductionComposition.IsEnabled=false`は不変。

- **未実装:** 上表の本人確認・信頼保管・一回消費からcard／real connectionへの接続。
- **必要な承認:** 今回の固定鍵読取りは別scope。削除は現在対象の識別後に別判断。
  First Soundにはfresh security pairと現在のrecovery access確認後、対象package・security変更・再起動・
  install・PCM試験・復旧をまとめたexact scopeが必要。本人直接操作へ保護を変える判断も別。
- **必要な実機観測:** 鍵存在／属性、採用する本人承認方式の成立、packageロードと4 role識別、
  shared A／B／同時・5分・混線／残留なし、rollbackとsecurity／通常audio復元。
  従来のsource PASSをこれらの実機PASSにしない。

## 8. Gate C0/C1 — ChappyJoin drop-in route

`FUNCTIONAL_ALPHA_PASS`前はChappyJoinをread-only参照に限定し、既存VB-CABLE A+B V1 backendを
変更しない。PASS後、次のdrop-in routeをsource/specと実際のUI設定で照合する。

2026-09-07にprivate `fukamin-lab/ChappyJoin`のGitHub main
`c3f166d613b368f1b628fc9f8e9a847126c84d0a`をread-only照合した。
ローカル`meeting-copilot`は古い別snapshotであり、以下はremoteのREADME、
`docs/CURRENT_WORKSPACE_JA.md`、`docs/OWNER_LOCAL_QUICK_START_JA.md`と現行C#実行経路に基づく。
動作版、成功package、profile、ログイン、保存設定、音声経路には触れていない。

現在の案内は`Start.cmd → 2`、初期設定は`3`。Edge BetaのChatGPTとChromeのZoom、VB-CABLE A+Bを使用する。
current資料が示す通常package `recovery-candidate-20260906-222300-e1c203`は起動・正常終了確認まで。
実会話と復旧後の会話成功は前の`recovery-candidate-20260906-202107-653825`に属する。
新packageの会話、Windows再ログイン、長時間安定性へ成功範囲を拡張しない。今回の独立実機確認は0回。

| 実際の変更対象（ChappyJoin側、今回は未編集） | 現在の依存とWVAC接続時の要件 |
| --- | --- |
| `eng/owner-local-package/Start.ps1` → `src/dotnet/ChappyJoin.OwnerLocal/Program.cs` → `BetaCandidateWorkflow` | 起動前2標本確認から`GateAAudioBaselineEvaluator`を通り、`FindCableB(baseline)`を実際に使用。選択したCable構成をこの一連の入口へ一貫して渡す必要がある |
| `BetaCandidateAudio.FindCableB`／`Update` | Active renderの`CABLE-B Input (VB-Audio Virtual Cable B)`完全一致1件を選び、専用Betaの3つのapp出力roleへ保存・read back。WVAC B Playbackへの安全な選択と保存済み出力の再照合が必要 |
| `BetaCandidateSessions` | 検証済みBeta親子processだけを扱い、現在sessionの同じVB名称と出力policyを満たさなければmute。WVAC対応は出力先検出とこの解除条件を同時に整合させる。単純文字列置換や名称偽装は禁止 |
| `OwnerLocalPolicy`／`GateAAudioBaselineEvaluator`／`VbCableRoleResolver` | A/B各render/captureをVB名称で初期候補化し、flow、Active、distinct endpoint、instance/container lineage、freshness、6 default非重複を再照合する。WVACのdriver/device帰属を根拠とする4 roleの一意な候補化が必要 |
| `BetaCandidateWorkflow`の終了・復旧と操作案内 | 出力先は専用Betaに保持される。通常終了／異常後の再起動で選択構成と現在endpointを再照合し、旧VB設定や古いWVAC IDへ戻さない。案内と保存結果も選択構成に合わせる |

再利用できるのは4 roleの意味、freshな二重readback、既定不変、process所有の検証、
出力設定後の再照合、fail-muted、終了・復旧処理の考え方。ChappyJoin固有処理をWVAC driverへ移植しない。
VB-CABLEとWVACの併存時は利用構成を明示固定し、同名・重複・欠落・wrong flow・帰属不明なら
送信をmuteしたまま停止する。名前だけで混ぜ合わせたり自動fallbackしたりしない。

1. Zoom output → WVAC A Playback
2. WVAC A Recording → ChatGPT input
3. ChatGPT output → WVAC B Playback
4. WVAC B Recording → Zoom input

今回の照合でChappyJoinのsource/spec変更が必要と分かった。このrepositoryからは実装せず、
単体合格後にChappyJoinの変更・検証用build・実機接続を別途扱う。
接続時の受入は、併存環境で選択した4 roleのみを使うこと、app出力と入力のreadback、
mute／解除が選択経路と所有processだけに作用すること、双方向会話で混線／loop／停止後音残りがないこと、
正常終了・再起動・異常後復旧で保存先を再検証すること、通常／既定音声と従来構成へ戻せること。
exact WVAC artifactとroute、外部送信範囲、meeting/account、mute、rollbackをまとめた
別のOwner承認後に、real ChatGPT Voice + Zoomでshort、次に5 real monotonic minutesを各1回実行する。
結果はWVAC Functional Alphaと分離し、provider成立、両方向、混線／loop／残留、rollbackを報告する。

## 9. Gate O0 — Owner machine operational acceptance

Functional Alpha後に、実用時の署名とsecurity postureを事実どおり提示する。

- test-signingを残す必要がある場合、通常の安全状態と同等とは表現しない。
- Ownerがriskとrollbackを理解してそのmachineでの常用を明示受入し、必要な再導入とread-backを
  別承認scopeで完了した場合だけ`OWNER_MACHINE_OPERATIONAL_PASS`とする。
- test-signingを残さない選択なら、Microsoft signing等の成立までoperational PASSを保留する。
- Microsoft signing、EV certificate、Partner Center、public distributionは別Project／別承認である。

`FUNCTIONAL_ALPHA_PASS`は一時的なtest環境での機能証明、`OWNER_MACHINE_OPERATIONAL_PASS`は
Ownerが受け入れた署名/security postureで日常利用できる状態であり、同じ判定ではない。

## 10. Relay checkpoint contract

意味のある受入単位ごとに、次を満たしてから新taskへ交代する。

- implementationまたはdocsが受入条件に一致する。
- targeted test、必要なfull suite、独立review、blocking finding解消が完了する。
- canonical docsを同期し、local commit、監査済みの許可対象private repositoryへのpush、remote HEAD
  read-backを行う。L0 M1からM4のsource relayで使った`codex/wvac-l0-coordinator-source-only`は完了済み
  phaseの履歴であり、M4 checkpoint後にfast-forwardで`main`へ統合する。
- `main`を最新の検証済み正本とする。source作業branchが必要な場合も同時保持は原則1本までとし、
  clean checkpoint、test、review、push、remote read-back後にfast-forwardで`main`へ統合して削除する。
  task rotationだけを理由に永続branchを増やさない。
- worktreeがcleanで、active install／rollback／reboot／一時security/audio状態がない。
- outgoing taskがcommit固定した共通handoff手順の簡潔なpacketを渡し、incoming taskがlive remoteとsafe baselineを照合する。

active mutation中はhandoffしない。L0はinstallから完全復元まで1 taskが所有する。C1とO0の新しい
system mutationも、それぞれ開始からrollbackまたはaccepted steady stateまで1 taskが所有する。

各handoff packetは最低限、repository visibility、branch、local／remote HEAD/tree、clean/dirty、
current gate、next acceptance、未証明事項、OS/security/audio baseline、artifact hashes、実施済みtrial、
再試行禁止事項、next exact action、Owner承認境界を含める。secret、raw endpoint ID、machine固有値、
certificate/private key、private audioは含めない。

## 11. このcheckpoint後のnext exact action

**2026-10-09 D1後の次作業:** outgoingはD1をtest・review・文書同期・private push・read-backし、clean checkpointと
local-onlyの短いhandoff packetを作る。新taskを一つ作成した時点でwriterを放棄し、それ以降edit／commit／push／
system変更を行わない。incomingはCreate and continueとして、packetと現在正本、既存worktree、Git common dir、
private canonical remote／branch／exact SHA、権限posture、safe machine baselineをread-only照合し、continuity成立後にD2へ進む。
canonical checkoutの無関係dirtyは保全する。権限の不一致をtask作成で解消したとは見なさず、guard／設定を変更しない。

次の機能実装は§1 D2である。既存送信lookupと四列LS、card desired／validator／journal／readback／restoreを読み、
低振幅候補の有限certificateとwitnessed専用契約を先に具体化する。8191は未採用・未認定である。
計画を理由に実機fixture、getter、PrepareCurrent、音声、OS変更を起動しない。
D1〜D3の各定義済み節目では§10とProjectのrotation条件を満たして同じGoalを次taskへ引き継ぐ。
2026-10-06の継続許可は維持し、現在baseline／復旧accessの不足を「未承認」と混同しない。

**以下の2026-10-06以前の次作業は履歴であり、V5の着手順・許可境界を上書きしない。**

**以下は2026-09-11の次作業と旧M4手順の履歴:** 回収candidateのreview・固定は完了した。
当時は現在対象1個の不可逆削除scopeを本人と確認し、対応可能な時間に固定runnerを1回実行する計画だった。
First Soundの方式選択も当時は未決だった。
鍵残留と実行方式を解決する前に、以下の旧M4次手順から
S2 pairや署名試験を自動再開しない。

M4のclean checkpointとM1からM4までの履歴はprivate canonical `main`へfast-forward統合済みである。
次はcleanかつpushedな`main`からfresh Gate S2 pairをrunbookどおり実行する。

1. workspace／Project／Git continuity、private repository、`main`のlocal／remote HEAD/tree、clean
   worktreeをread-only再照合する。
2. Gate S2 pairを実行する前に、source／artifact／tool／boot／security／audio／remote changeがM4後に
   freshnessを失わせていないことを確認する。runbookのpairはread-onlyだが、技術的PASSをOwner承認や
   real runへ昇格しない。
3. このcheckpointは実card、実Run ID、approval、実machine値を作成していない。公開command、Process.Start、
   OS API、Wvac.LiveAudio／ProofOperatorの実行接続、driver／device／certificate／registry／service／BCD／
   TESTSIGNING／BitLocker／Secure Boot／HVCI/KMCI／reboot／defaultまたは通常audio／real provider操作、
   別の永続ledgerを追加しない。`realOperationsPerformed=false`を維持する。

M4はdriver install、certificate／security／BCD／TESTSIGNING／reboot／defaultまたは通常audio／real providerを
変更していない。task rotationは実行契約として維持するが、それだけを理由にsource branchを残さない。

各taskの終了報告は、実行した操作を`executed=true/false`で分け、未実行または観測できない項目を
`NOT_PROVEN`のまま残す。live到達後の総括は`FUNCTIONAL_ALPHA_PASS`、
`OWNER_MACHINE_OPERATIONAL_PASS`、または最初のexact blockerのいずれかを先頭に置く。

### 11.1 Gate S2 materialization

Gate S2のsource実体は、S1 sourceとS0 artifactを別々に固定するbinder、6 default roleと全Active
endpointのmaster volume／muteを匿名比較するread-only collector、fixed-family orphan machine key検査、
旧proof authorityへ依存しないtyped private recovery card、保護したexact prepared copyを1回のelevation内で
別process 2回実行するpair runnerである。synthetic recovery testだけでは実run card、実install、実audio、
復元を証明しない。clean private `main`上のpair runnerが固定baselineと全field stableを示すことは
`technicalPreflightReady`であり、現在のOwner recovery access再確認、承認後のRun ID／card生成経路、
実First Sound接続がすべてproduction-readyな`approvalReady`とは分離する。全条件が揃った
task checkpointだけがapproval packet提示へ進める。
詳細契約は[`docs/WVAC_FIRST_SOUND_GATE_S2_RUNBOOK.md`](docs/WVAC_FIRST_SOUND_GATE_S2_RUNBOOK.md)を正とする。

### 11.2 Gate L0 M1 materialization

M1のsource実体は、既存RecoveryCardの公開済み内部stateだけを読み、`BeginForward`、
`ReconcileStarted`、`BeginRecovery`、`CollectRestorationSample`、`Cleanup`、`Blocked`のいずれか1つを
返すpure `L0ActionPlanner`である。cardのvalidation、固定operation順、forward-close、reconciliation、
stable-sample cleanup規約を再実装せず利用する。plannerはcardを更新せず、公開command、永続state、
external port、production compositionを持たない。synthetic testのPASSは実machine、実driver、実endpoint、
実audio、rollbackを証明せず、`routeReadiness=NOT_PROVEN`、`realOperationsPerformed=false`を維持する。

### 11.3 Gate L0 M2 materialization

M2のsource実体は、internal `L0Coordinator`と注入可能なinternal port contractである。shellは既存
`RecoveryCardStore`のlease下で既存cardをloadし、plannerが返すactionを一度に1件だけ処理する。forward／recoveryの
Beginはcardを`started`でsaveしてread-backしてからportを呼び、portの例外はcardをstartedのまま残す。次のfresh shellは
`ReconcileStarted`だけをportへ送り、`outcome_unknown`後はforwardを再試行しない。sampleとcleanupも既存card APIだけを
使い、Blockedはport呼出しもcard更新もしない。fake portだけのfresh temp-store selftestは0/1/2 stable sample、known
failure後のrecovery、unresolved obligation、public projectionの識別子非露出を固定する。M2はpublic command、production
adapter／composition、実card／Run ID、approval、OS／audio操作、別persistent stateを持たず、`routeReadiness=NOT_PROVEN`、
`realOperationsPerformed=false`を維持する。

### 11.4 Gate L0 M3 materialization

M3のsource実体は、前進6操作だけを固定enumへ変換する`L0FixedForwardPort`、将来の実装を注入する
`IFirstSoundConnection`、および既定disabledの`L0ProductionComposition`である。compositionは
disabled時に`L0Coordinator`を生成せず、First Sound接続を呼ばない。forward以外のoperationは拒否し、
rollback／restorationのportとenablementはM4以降へ残す。synthetic fake connectionで固定mappingと
disabled no-callを検査する。M3は公開command、実card／Run ID、approval、Process.Start、OS API、
LiveAudio／ProofOperator接続、実machine操作、別persistent ledgerを持たず、`routeReadiness=NOT_PROVEN`、
`systemMutated=false`、`realOperationsPerformed=false`を維持する。

### 11.5 Gate L0 M4 materialization

M4はM2のcard-owning shellへ、固定6 recovery operation、forward/recoveryのstarted-state reconciliation、
`final_restoration`だけのrestoration sampleを注入connectionで接続する。M1 planner、M2 shell、
RecoveryCardのvalidation、固定順、forward-close、reconciliation、stable-sample cleanup規約は再実装しない。
`L0ProductionComposition`は既定disabledのままであり、disabled時はapproval readinessを含むconnectionを呼ばず
coordinatorも作らない。source selftestでのみ有効化した場合も、technical preflightと現在のOwner recovery
access確認が両方trueでなければcoordinatorを作らない。このチェックはOwner approvalでもreal-run authorityでもない。
fake connectionだけで全12 operation mapping、reconciliation、final-restoration sample、disabled no-call、
readiness blockを検査する。M4は公開command、実card／Run ID、approval、Process.Start、OS API、LiveAudio／
ProofOperator接続、実machine操作、別persistent ledgerを持たず、`routeReadiness=NOT_PROVEN`、
`systemMutated=false`、`realOperationsPerformed=false`を維持する。

### 11.6 Fixed First Sound child port materialization

ProofOperator内の`FirstSoundProcessPort`は、既存production process bindingへ
`LiveAudioFirstSound`を追加し、固定argv、canonical selector stdin、audited 32-byte secret channel、
固定timeout／出力上限をpin-bound childとして一度だけ実行する。戻り値はexact public schema、固定順
step、producer-consistentなexit／defaults／verdict、完全終了・drain・空stderrを要求し、失敗stepを
保持する。port自身はapproval、Run ID、RecoveryCard、ledger、public CLI、process launcherを持たない。
2026-10-02のsource候補では、PASSの10秒／300秒、48 kHzでのexact frame数、両clockの差1秒以内、
bind／openのframe 0、stop-residualと直前の5分結果のframe一致を追加照合する。FAILのpartial結果は保持する。
10月2日時点は実行環境の権限制約で未検証だったが、10月5日に現行候補のC# Release build／selftestを完了した。
106の追加異常・境界入力を含めPASSした。詳細はsoftware検証記録の更新冒頭を参照する。
L0の`IFirstSoundConnection`と既定disabled compositionには未接続なので、source/selftest PASSは
real First Soundを実行した証拠ではなく、`routeReadiness=NOT_PROVEN`、
`realOperationsPerformed=false`を維持する。

> このtaskを引き継いだ親エージェントも、次の定義済み節目へ到達したら、同じhandoff skillを使用して新しいtaskを作成し、Goalを継続すること。
