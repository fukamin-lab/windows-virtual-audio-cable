# Windows Virtual Audio Cable — Project Seed

> 2026-10-06 continuation: 最新のOwner指示「全部許可だすからそのまま進めろ」を引継ぎ元から受領。
> 下記の「準備後に別承認」という待ち条件はこの最新指示で更新された。同じroutine承認を聞き直さず、
> 対象・baseline・risk・復旧を具体化して現在のWVAC Goalを継続する。無関係な削除・課金・公開・共有、
> guard/sandbox変更へ広げない。復旧手段への実アクセスと安全な現状態は許可から推定しない。
> 現在の接続graphと未実装edgeは docs/WVAC_WITNESSED_CONNECTION_GRAPH.md を参照。


> **現在の実行状態 (2026-10-09 V5): `D1_SOURCE_IMPLEMENTED / LIVE_BLOCKED / FIRST SOUND NOT_PROVEN`**
>
> 本人の計画練り直し・新task引継ぎ依頼に従い、取得して読んだGPT-6 Proの回答と訂正をV5へ反映した。
> D1の既存runnerからcollectorへの同一child結果結合と専用historical保存をsource実装した。
> 次はD2: witnessed音量／信号契約、D3: 有限12操作と逆操作の実call site接続の順とする。
> source編集・build・fake試験と実機実行を別gateにする。
> 過去の実行拒否の原因UNKNOWNはsource実装を止める理由にしない。native STOPとA1／L0 disabledは維持する。
> OSを信頼基盤とするlive保護差は提案であり未採用。falseのclaim、現物baseline、復旧accessを作らない。
> 詳細と次gateはRELAY_IMPLEMENTATION_PLAN.md「2026-10-08 V5 再計画」を正本とする。
>
> 現在の実行順、acceptance、承認境界は
> [`RELAY_IMPLEMENTATION_PLAN.md`](RELAY_IMPLEMENTATION_PLAN.md) V5を正本とする。
> [`WVAC_RESET_CHECKPOINT.md`](WVAC_RESET_CHECKPOINT.md)と旧V3は履歴であり、
> C2-T3、18 trial proof、TPM NV、Owner Trustをそこから自動再開してはならない。
>
> Ownerの最新許可を引き継ぎ、対象・baseline・risk・復旧の具体化を進める。固定音声child接続と、
> 同じ保持Job／process handleから得た停止・drain証拠の
> 保護保存／unknown停止義務照合はsource実装・synthetic検証済み。証拠欠落・drain不明はBLOCKEDのまま。
> 現行unsigned candidateと独立したwitnessed recovery payload／card、4 roleの各音量・mute変更前の
> durable記録、exact所有物の復旧証拠、fresh二重最終標本はsource／synthetic検証済み。
> 現行First Sound専用catalog／読取prepare factoryと全session保持・停止不明時の隔離はsource実装済み。
> 実行tokenはsynthetic temp store専用。ordinary audioのstrict private読取primitiveも追加した。
> 2026-10-08: 保持fileのPE manifest参照候補を取得中だけ拡張する有界graphをsource実装した。
> Framework64／GACのname/version/culture/token一致候補を物理file別に保持し、欠落・曖昧・未対応を分ける。
> helperのMVID／hashとsource／builder hashは同じcustodyの観測であり、build provenanceではない。
> CLR binding policy／実ロード／NGen適合性／native collectorは引き続き未証明・未接続である。
> 同日のloader-input sliceで、同じ保持leaseのapp／machine config bytesを取得中だけ解析する不変観測を追加した。
> XML構造と属性／本文hash、重複・未知要素・外部参照記載を有界保持し、構文位置と有効policyを区別する。
> DTD／外部resolver／section実行／参照先探索は行わず、custody V3へconfig観測digestをbindする。
> publisher policy入力／host override入力／policy適用・実ロード選択・NI適合性は固定falseのままである。
> 同日のpolicy sliceで、保持manifestの中立strong-name候補から固定GAC policy familyを取得中だけ観測する。
> 独立parserが単一のFile／ManifestResource linkと同じ保持directory内configのhash／有界構文を照合し、
> immutable inventoryをcustody V4へbindする。既存single-module parserは緩和しない。
> これは限定候補の観測であり、有効publisher policy全入力・host/AppDomain overrideは未取得のままである。
> LiveAudio内に独立したnative 4-role所有権・変更前scalar/mute読取leaseをsource実装した。
> 現物4端点・6既定・普通音声inventoryの非重複と保持identityを照合し、setterや署名証明を返さない。
> S2にはnative自己取得の二重preparationと読取専用facadeを接続し、通常inventory・6既定・active音量を
> 対象4端点の読取前後で照合するsourceを追加した。snapshot一致であり連続不変の保証ではない。
> S2／in-process LiveAudio／ProofOperator／ProtectedReceiptsの固定4 assemblyを同じS2 outputの保持fileへ
> path・名前・MVIDで対応付け、native preparation／所有権readを同じprocess sessionへbindするsourceを追加した。
> 読取中のDispose／breakでは結果を棄却し、借用終了まで資源を保持する。実機取得は未実行。
> 同じchildの停止・drainと成功した実行前後確認、最終custody再検証の後だけ、保持済みreaderの読取を残す。
> 実行試行は永久消費し、実行中の読取、読取中の起動、再実行／再arm、新しいpreparation／reader取得を拒否する。
> 読取成功は停止証拠の保護保存、音声PASS、復旧完了ではない。不明生存／drainは隔離し、失効を修復しない。
> 通常音声の二重準備観測を、同じactual session・初期cardの不変payload・runへ事前bindして一度保存する
> 独立DPAPI／Owner+SYSTEM ACL storeをsource実装した。freshness・custodyをcommit前とread-back後に確認する。
> 再起動後の読取はhistorical record専用。現在custody・native origin・署名・承認・live admissionを再生成しない。
> cardとrecordの保存は別々で非atomic。部分保存／commit後failureは保持し、自動再試行・削除・置換をしない。
> 専用security getter用のstrictデータ形式と、synthetic限定の二回採取・停止／失効契約をsource実装した。
> BCDの要素なしと明示OFFを保持し、未知／重複field、読取不成功、型不一致を拒否する。危険状態はデータとしてのみ扱う。
> Native origin／復旧access／承認を生成せず、FirstSound sessionを再利用・緩和しない。Native collectorは未接続。
> 広い既存PrivateSecurityReadbackとは別に、boot／DeviceGuard／system volumeの読取専用CIMと固定BCD読取、
> CLR4 x64事前ビルドhelperによる固定CI／SecureBoot読取を持つ専用getterのsourceを追加した。
> helperのビルドと偽入力での型・失敗・BCD解析／wire互換性は検証済み。getterとnative APIは未実行。
> 新しい固定要求は既存production sessionへ接続せず、依存先の宣言を保持済みclosureとは扱わない。
> 独立security catalogと実行不可のcustody sessionをsource実装し、偽入力で保持・失効・借用・逆順解放を検証した。
> 固定source／host／configと5 GAC familyのfile、選択namespaceを同じleaseで保持する部分範囲である。
> 大きなWindows namespaceはsecurity専用の上限付きdomainを使い、FirstSoundの既存domainは変更しない。
> CLR4／GAC／native-image／MI／BCD providerの全closure、actual child loaded helper対応付け、
> native-origin issuerが引き続き未完成。実機prepareとgetterは未実行である。
> 2026-10-09 D1: 既存runnerのresume前と同じchild／Job停止・drain、実行後binding確認のcall siteから
> private associationを発行し、同じcustodyの二回を順次consumeするsource接続を追加した。
> caller作成result／別owner／改変／再利用を拒否する。Disposeはrunnerへ失効を伝え、
> 停止不明は借用を隔離保持する。専用DPAPI／Owner+SYSTEM ACL storeは一度だけ保存し、
> partial／commit後failureを保持する。restartはhistorical専用で、baseline／origin／card／権限へ昇格しない。
> fake child／Jobで実runner経路を検証したsource限定factoryであり、native factoryは追加していない。
> loaded image bytes／source-build全体のprovenance、署名検証、native security／recovery-access collectorと
> production card生成、privileged preparationと実機action／live admissionは未完成。既存証拠型へ変換しない。
> S2調整25%と旧First Soundの99%以上／PCM gain条件は未整合で、別の未解決edgeである。
> 保持失効の診断は最初のWin32完了情報をコピーし、解放前に固定分類の出力へ残すsourceを追加した。
> 全分類で失効を維持し、診断から実行許可を作らない。原因・actor・連続安定性は未証明である。
> 固定8ケースの明示opt-in一時フォルダー診断と、子終了確認・所有物検証後だけの通常削除をsource実装した。
> default selftestはfake leaseだけを使う。終了／drain不明は正常観測へ変換せず、installed runtimeを再試行しない。
> 固定fixtureの実測開始要求はtoolのプロセス作成時にアクセス拒否された。native実行はNOT_EXECUTED。
> 拒否元／原因は不明で、後続read-only commandは成功した。guard変更や別経路での再実行は行わない。
> 実機baselineと復旧materialへのアクセスは未確定。A1／L0 disabled、旧pinと凍結probeを維持する。

このファイルは、汎用Windows OSS Virtual Audio Cableの目的、完了条件、書込み範囲、制約、検証方法を歴史的に保持する。

## Idea Summary

Windows 11 x64へ、互いに完全に独立した2本の仮想オーディオCableを提供する。各Cableは、再生endpointへ書かれたPCM音声を対応する録音endpointから読み出せる、汎用のローカル音声transportである。ChappyJoin固有機能はdriverへ入れない。

## Why It Might Matter

ブラウザ会議、音声アシスタント、配信、録音など複数アプリ間の音声を、物理ケーブルや製品固有driverへ依存せず再現可能に接続できる。ChappyJoin Windows V1では、Zoom→ChatGPTとChatGPT→Zoomを別経路にして自己ループを防ぐ基盤になる。

## Target User

- Windows 11 x64上で2アプリ間の音声を双方向に橋渡ししたい利用者
- 汎用的で監査可能なOSS driverを必要とする開発者・検証担当者

## Observed Pain

- 既存OSS候補は、2本の独立Cable、現行Windows 11、HVCI、保守可能なsource provenanceを同時に満たす確証がない。
- 1本のloopbackや共有bufferでは、双方向接続時に自己ループ、混線、ハウリングを起こしやすい。
- ChappyJoin本体はGPL-3.0-onlyであり、MS-PLのWindows sample sourceを同じ製品sourceへ混在させられない。

## Proposed Solution

- Microsoft SysVADの限定sourceを、exact upstream snapshotとMS-PL noticeを保持して土台として参照・採用する。
- `Virtual Cable A Playback` → `Virtual Cable A Recording` と、`Virtual Cable B Playback` → `Virtual Cable B Recording` の4 endpointを提供する。
- Cable A/Bはbuffer、lock、position、generation、format、counterを共有しない。
- V1 transportは48 kHz、16-bit、stereo PCMを基準にし、overflowは古い完全frameから破棄、underrunは無音、resetはbufferを消去してgenerationを更新する。
- 製品固有routingやbrowser自動化をdriverへ入れず、通常のWindows audio endpointとして公開する。

## Current Assumptions

- V1対象はWindows 11 x64。ARM64と旧Windowsは完了条件に含めない。
- x64検証端末には公式Visual Studio WDK Build Tools componentとMSVC x64/x86 Spectre-mitigated librariesの導入履歴がある。2026-09-04のcurrent readではMSBuild 17.14.51.32402、Node 22.14.0、.NET SDK 10.0.400を確認した。
- Microsoft WDK／SDK NuGet 10.0.26100.6584はexact pinを保持し、Gate S0でProject-localにmaterializeしたcurrent取得物のMicrosoft署名とNuGet.org連署、fresh Release packageを再検査済みである。packageとbinaryはGit管理していない。
- driver install、test signing設定、HVCI設定変更、再起動は、source実装やbuildとは別の外部作用である。
- 実機PoC直前のProject-local toolはread-only readiness確認だけに限定する。Secure Boot、BitLocker、BCD/TESTSIGNING、HVCI/KMCI、WVAC残存物、既定audio baselineを含むread-only確認は、管理者権限が必要でも本人承認なしで実行できる。test signing、対象限定install／rollback、BCD、BitLocker、Secure Boot、HVCI、再起動、既定audioの変更は自動化せず、exact scopeをまとめた本人承認後だけ行う。
- 2026-08-22のapproved preliminary reboot後のx64管理者read-backは別process 2回でfield-stableだった。Secure Boot On、TESTSIGNING／`nointegritychecks`要素なし、runtime TESTSIGNING Off、HVCI configured/running、KMCI enabled/strict/non-audit、対象residueとbounded legacy certificate familyは0である。C:はFullyEncrypted／Unlocked／100%／Protection On、RecoveryPassword protectorは1件で、Ownerはusable recovery materialへ実際にaccessできることをkey／protector ID非開示で明示確認した。pending renameは0、`pendingReboot=false`で、production receipt root、RunId、active HMAC／run-owned recovery／certificate key materialは存在しない。
- x64検証端末へ.NET 10.0.400 SDKを導入済みで、test-only WASAPIハーネスをbuildできる。

## Decisions

- License: `MS-PL`。第三者sourceのlicenseとprovenanceを同梱する。
- SysVAD upstream repository commit: `717778a20ba4dd2440fe609f69153a1f8a64f597`
- SysVAD subtree reference commit: `1fd430c78971c31b624b0773bbea825d8b480d55`
- SysVAD subtree tree: `6fa502f5bfb3de1395a6c9ffe71e322fd9e28926`
- WIL commit: `3c00e7f1d8cf9930bbb8e5be3ef0df65c84e8928`
- SysVADは`third_party/sysvad-provenance.json`の27-file allowlistだけをraw Git blobとして保持する。WIL、APO、sideband、SaveData、tone generator、sample endpoint／package fileは取り込まない。
- ChappyJoinとは別Project・別repository・別licenseで保守する。
- private evidence保存、公開診断UI、installer高度化は実音声PoCより先に行わない。
- `NAudio.Wasapi`／`NAudio.Core` 2.3.0は、locked restoreするx64実音声ハーネスだけの限定依存とする。kernel driver、配布package、ChappyJoin本体へ入れない。
- Playback bridge pinはcustom Name GUIDを維持した`KSNODETYPE_LINE_CONNECTOR`とする。`KSNODETYPE_SPEAKER`のendpoint名はWindowsが`Speakers`へ固定する一方、`LINE_CONNECTOR`は既定無効化対象ではない。INFの`EP\0`、`PKEY_AudioEndpoint_Association=KSNODETYPE_ANY`、device software key配下の`MediaCategories`はpinned SysVADおよびMicrosoft仕様と整合するため、次の実機試験前に追加変更を重ねない。
- 2026-08-21のdriver／PnP hard-pointでは、tools無効・機微情報なしでexact `claude-opus-5`へ限定相談した。source auditと名称非依存診断を先行する勧告を採用し、pinned SysVADと競合するINF推測は不採用とした。最終判断と検証責任はCodex側に置く。
- 現在のacceptance gateへ向け、Owner承認不要なread-only調査、source／test／build／review、local commit、監査済みprivate canonical push、CI確認、次blocker解析は中間報告で止めず自律継続する。通常pushのstanding authorizationはexact private canonical repository `fukamin-lab/windows-virtual-audio-cable`だけに限定する。
- production rollbackのTESTSIGNING／Secure Boot／BitLocker gate、BitLocker Protection On required readback後のfinal restoration記録、rollback-abort lifecycleのsealはsource-onlyで実装済みとする。authenticated selectorはmanifest／target scope／source-package／baselineとexact BCD／Secure Boot値または匿名化volume identity digestへbindし、attempt-before-mutation、fixed BCDedit／`Resume-BitLocker C:` argv、hash-pinned BitLocker module、commit-before-throw時のno-retry、physical Secure Boot待ち、fresh二重security readbackとboot transitionを必須にする。final restorationは全rollback obligationが閉じたfresh authenticated stateだけから、freshな`bitlocker-on`二重readbackと別のpin-bound sessionによるbaseline一致audio snapshot pair／ordinary smoke／observer／pin pairを収集し、commit後例外はfresh replayのexact postconditionだけで受理する。abort sealもfresh authenticated dispatcherが`Seal`を選んだ場合だけ記録し、commit後例外はexact sealed-abort postconditionだけで受理する。実BCD／BitLocker／Secure Boot／reboot／audioはOwnerのexact-scope承認前に実行しない。次の未実装production actionは現在のdispatcherからfreshに再特定する。
- Owner承認はその時点でclean commitとfresh pinに固定されたexact single-run／exact 1 installだけに有効とする。source変更後、最初のfailure後、または別execution targetによるinstall／real-machine re-runは別の明示承認まで実行しない。最初のhard failureで残りtrialを停止してexact rollbackへ入り、source fix／test／review／commit／fresh pinまでは進めても自動的なfix-and-run cycleへ移らない。Zoom／Voice AIの実account、実meeting、外部音声送信はWVAC承認に含めず、初回E2E前に別のOwner立会いまたはOwner-verifiable承認を得る。
- 親taskは、意味のある受入単位完了、material blocker／phase変更、または長大／圧縮済みtaskから大きな一括system mutationへ入る前のsafe checkpointで交代し、一括scopeを完全復元した後もrotation候補とする。前回handoff後の自動context compressionが2回以上なら次のclean checkpointで必ず交代する。checkpointには該当する実装・targeted/full test・独立review・blocking finding解消・正本同期に加え、commit・exact private canonical push・remote HEAD read-back・clean worktreeが必要である。dirty／unreviewed／unpushed状態またはactiveなsystem mutation／rollback／一時security/audio状態では交代せず、承認済みWindows mutationから完全復元までを1 taskが所有する。outgoingはcompleteかつ簡潔なhandoff packetをcommit固定した共通handoff手順とexisting task-creation機構で渡してwriterを放棄し、incomingはlive remoteとprivacy-safe実機baselineをread-only照合後だけ唯一のwriterとなり、同じGoalと同じ親modelを継続し、task変更だけを理由にmodel品質を下げない。このrotationはstanding-authorizedであり、既存Owner境界を変えない。
- `main`を最新の検証済み正本とする。source作業branchが必要な場合も同時保持は原則1本までとし、clean checkpoint、test、review、push、remote read-back後にfast-forwardで`main`へ統合して安全に削除する。task rotationだけを理由に永続branchを増やさない。
- 2026-09-04からFirst Soundをcritical pathとする。current-source WDK Release build、必要test、package検査の後、4 roleをflow／state／package帰属／DeviceDescription／InterfaceFriendlyNameで一意に識別し、shared A、shared B、shared simultaneous、5 real monotonic minutesを検証する。exact FriendlyName、exclusive、30分、18 trial、TPM NV、Owner Trust、公開署名は後続laneへ分離する。
- First Sound用sourceは既存LiveAudioの不足を反証してから最小追加する。旧proof operatorのauthorityを弱めて流用せず、generic selector／retry／mutation surfaceを持たない固定順coordinatorだけを候補とする。live shared-open failureが再現するまでDRM／INF／Topology／transportを推測変更しない。
- Gate S0はcommit `d00cef917eb16c1c248002acaf58c623255f7795`からwarning 0のfresh `Release|x64` package、core 149件、native 3件、C# 3 project、署名／INF／catalog検査をPASSした。Gate S1はproof-grade selectorを弱めず、strong propertyで4 roleをbindする専用resolver、固定順・最初のFAIL停止の`first-sound --selector-stdin`、PCMを送らないshared open-only、既存bounded engineへの固定10秒／300秒接続を追加し、core 156件、native 3件、C# 3 projectをPASSした。これはsource-levelであり実open／実PCM／5分は`NOT_EXECUTED`／`NOT_PROVEN`である。
- Gate S2は旧proof grant／Owner Trust／receiptを再利用せず、S1 sourceとS0 artifactを別authorityとして固定するbinder、全Active endpointのvolume／muteを含む匿名read-only snapshot、fixed-family orphan machine CNG key検査、固定security baseline、Owner+SYSTEM／DPAPI／write-through atomic replaceを使う最小private recovery cardを独立追加する。cardはtyped private selectorをrun／source／tree／artifact／approval／operationへbindし、永続的なforward-close、per-run排他、revision照合、早期rollback、未解決obligationのfinal復元拒否、2 stable sample後だけのcleanupを行う。実run cardはOwner承認後かつ最初のexternal mutation前だけ作る。S2 selftestはOS tempだけを使い、clean/pushed commitの管理者2標本結果はraw machine値をGitへ保存せずtask checkpointで固定する。技術的2標本PASSと、usable BitLocker recovery materialへ現在accessできるというOwner再確認を分離し、後者がない限りapproval packetを提示しない。
- Gate L0 M1は既存RecoveryCardだけを読むpure `L0ActionPlanner`を追加する。cardのvalidationと固定順を再利用して次のactionを一意に決め、started／unknownを再実行せず、forward-close後はrecoveryへ進み、未解決obligationをfinal restoration前でblockする。公開command、production composition、実run card、承認、別の永続state、OS／audio操作は追加しない。
- Gate L0 M2は、M1 decisionを既存RecoveryCardのBegin／Complete／Reconcile／sample／cleanupへ接続するtest-internal `L0Coordinator`を追加する。cardを唯一の永続stateとして既存lease下でloadし、Beginのdurable save後に注入portを呼ぶ。port例外後はstarted cardを残しreconciliationだけへ戻し、`outcome_unknown`後のforward retry、unresolved obligationを残すfinal restoration、0/1 stable sampleでのcleanupを許可しない。portはsynthetic fakeだけで、公開command、production composition、実run card、Run ID、approval、OS／audio操作、別ledgerを追加しない。
- Gate L0 M3は、M2 contractを再実装せず、前進6操作だけをenumへ固定する`L0FixedForwardPort`と将来注入する`IFirstSoundConnection`を追加した。Gate L0 M4は、6 recovery operation、forward/recovery reconciliation、`final_restoration`だけのrestoration sampleを同じconnectionへ固定enumで追加した。`L0ProductionComposition`は既定disabledでcoordinatorを生成せず、approval readinessを含むconnectionを呼ばない。source selftestでのみ有効化しても、technical preflightと現在のrecovery access確認の両方がなければcoordinatorを作らない。これはOwner approvalでも実行権限でもない。公開command、実run card、Run ID、approval、LiveAudio／ProofOperator接続、OS API、実machine操作、別ledgerは追加していない。
- Gate L0 A1は、Owner本人の確認操作を伴う署名方式を採用し、旧ProofOperatorへ接続しないFirst Sound専用のsource-only contractを追加する。署名対象packetはS2／S1／S0 source、S0 manifestと3 artifact、fresh pair、現在のrecovery-access確認文、対象、12操作と逆操作、Windows Hello方式、`maxRuns=1`をcanonicalに固定する。verifierはcaller時刻や任意confirmation digestを受けず、署名・期限・exact packetを照合する。synthetic claimは`CreateNew`／write-through／flush／readback前にRun IDを外へ返さず、既存・torn・競合を再使用禁止にする。これはcontract testであり、同一user ACLだけをproduction replay rootと見なさない。本人確認signer、保護trust／replay root、card初期化、real connectionは未接続で、production readinessと公開commandは無効のままである。

## Open Questions

- current package導入後、実endpoint上のstrong identity evidenceで4 roleを一意に分類できるか。
- shared playback openとA／B／simultaneousのreal PCMが成立するか。失敗時のfirst reproduced boundaryはどこか。
- Functional Alpha後の常用署名／security postureをOwnerがどこまで受け入れるか。
- Microsoft signingへ進む場合の主体、費用、公開範囲。

## Research Needed

- 実L0 approval packetを提示する前に、clean/pushed sourceとartifactへ固定した管理者read-only
  preflightを別process 2回実行し、全fieldのstable性と固定security baselineを確認する。技術的PASS後も
  現在のOwner recovery access再確認がなければapproval packetを提示しない。
- x64実機でshared A／B／simultaneous、5分連続、Cable分離、停止後残留、既定device不変を実測する。
- Windows Driver Verifier、CodeQL/静的解析、必要なHLK項目の範囲を確定する。

## Current Suggested Next Mode

2026-10-08の現行指示はV5への計画練り直しと新taskへの引継ぎである。新taskはまず
同じ既存worktree、private remote／exact SHA、権限設定、safe machine baselineをread-only照合する。
最初の実装単位はV5 D1のrunner-owned結果結合であり、新しいclosure inventoryではない。
今回の引継ぎ開始はCreate and orientとし、理解・continuity・D1の着手条件を報告するまでである。
既存Owner許可を聞き直す待ち条件は作らない。実機へ進む前にはV5の現在事実・保護境界・復旧gateを満たす。
以下の9月11日の診断とA1の次手順は履歴であり、本人立会い方式の実行権限には使わない。

### 2026-09-11診断と旧A1経路の履歴

2026-09-11に診断V2を実機で1回実行し、方式名は`ECDSA`、12 byteと判明した。
数値policy一致、公開鍵digest取得、両handle解放、process終了を確認し、読取りは`Complete=true`。
鍵は存在する。現在対象を新しく固定した一回限りの回収を
[`docs/WVAC_SIGNER_RESIDUAL_RECOVERY.md`](docs/WVAC_SIGNER_RESIDUAL_RECOVERY.md)へ具体化し、検証・review・実行物固定を完了した。実機削除は未実行。
新規署名試験は進めない。現行A1のHello KeyCredential表記とP-256限定の不整合を確認したため、
2026-10-06にOwnerが本人立会いの限定First Soundを選び、接続実装とソフト検証を指示した。
既存productionは無効のままであり、実機の変更内容と復旧手順への別承認が必要である。
以下はそれ以前の失敗・V1読取りの経緯で、V2の完了した読取りを未実施へ戻すものではない。

独立診断`Wvac.FirstSoundSignerProbe`の承認済み1回は、2026-09-06に
`p256_support / 0x80090009`で鍵作成前に停止した。次は
[`docs/WVAC_FIRST_SOUND_SIGNER_PROBE.md`](docs/WVAC_FIRST_SOUND_SIGNER_PROBE.md)の
別途承認された`--query-p256-once`1回でflags=0のP-256対応照会・handle解放・終了を確認した。
Ownerは画面を観測しておらずUIの有無は不明で、追加回答待ちではない。
API結果に基づき対応照会行だけをflags=0へ修正したbuildで、新しい承認済み実鍵試験を1回実行した。
鍵作成・確定後、`key_policy_readback_mismatch`で停止。署名0回、元handleの削除も
`0x80090009`で失敗し、鍵残留はunknown、processは終了済みである。
今は新たな署名試験より残留状態の安全な解決を優先する。追加鍵操作・再試行・名前だけによる復旧削除は行わない。
2026-09-07の指示でPR #1と既存Windows検証を再利用し、診断改善と固定鍵の読取り候補を準備した。
削除flags=0は保留してSilentを維持する。新候補のbuild・selftest72件・関連test14件はPASS、
その後の新しい承認で固定読取りを1回実行し、現在の鍵存在・数値policy一致・公開鍵digest取得・
handle解放・process終了を確認した。Algorithm Nameのbyte比較は不一致で具体値は未記録、
`Complete=false`、残留未解決。追加読取り・削除・署名は未承認。対象と実結果は
[`docs/WVAC_SIGNER_WINDOWS_VALIDATION.md`](docs/WVAC_SIGNER_WINDOWS_VALIDATION.md)へ固定する。
First Soundの二方式比較とChappyJoin read-only接続調査は現行RELAYへ集約し、
本人確認／一回消費保護の変更や、動作版ChappyJoinの変更・実行を自動採用しない。
詳細と継続／方式変更の判断条件は上記試験文書に固定し、新しい実機条件は別承認とする。
既存S2／L0は無効、本人確認、trust/replay、本番authorityは未証明のまま維持する。

Gate L0 A1はOwner本人確認署名のpacket／grant／verification／一回消費contractをsource-onlyで固定する。
次の実行は、Windows Helloの本人確認UI、authoritativeなfresh evidence／exact target内部導出、およびCodexと
同じuser権限では差替え・削除できないtrust／replay rootの最小成立性確認である。成立後だけ、
verified+durably-consumed grantからprivate recovery cardを直接初期化し、
fixed real connectionを内部構築する。現在は公開command、実鍵、trust root、実claim、実card、実Run ID、
driver／device／certificate／registry／service／BCD／TESTSIGNING／security／reboot／通常audio／real provider操作を
追加・実行しておらず、`approvalReady=false`と`routeReadiness=NOT_PROVEN`を維持する。

## Acceptance ladder

### `FUNCTIONAL_ALPHA_PASS`

- Windows 11 x64で4 endpointが列挙され、2 Cable／4 roleを一意かつ安全に識別できる。
- shared A、shared B、shared simultaneousでreal PCMが対応Recordingへ届く。
- 反対Cableへの漏洩、自己ループ、feedback、継続的増幅がない。
- A/B simultaneousで5 real monotonic minutesを完走し、start／stop後に残留audioがない。
- 6 default audio roleが不変で、privacy-safeなbounded resultだけを保存する。
- 対象driver/device/certificate/run assetをrollbackし、securityと通常audioをbaselineへ復元する。

### `OWNER_MACHINE_OPERATIONAL_PASS`

- `FUNCTIONAL_ALPHA_PASS`済みのartifactを、Ownerが明示受入した署名／security postureで再導入する。
- test-signingを残す場合はそのriskとrollbackをOwnerが明示受入し、状態を通常署名相当と表現しない。
- 実用状態とrollback手順をread backできる。Microsoft signing／公開配布はこのPASSに含めない。

### Deferred extended validation

exact FriendlyName、exclusive、30分、shared／exclusive × A／B／simultaneousの18 trial、Driver
Verifier／HLK、public signingはFunctional Alpha後の別laneである。履歴上の完了条件は削除せず
旧V3に保存するが、First SoundまたはFunctional Alphaの前提にしない。

完了と見なさないもの:

- user-mode mockだけ、build成功だけ、endpoint列挙だけ
- 1本のCableだけ、Cable A/Bが内部状態を共有する実装
- ChappyJoin専用名・専用protocolへ密結合したdriver
- sourceを伴わないbinary、未確認の署名・HVCI・実音声経路

## 実行方法

- Execution mode: `agent-skills`
- 共通手順: private GitHub `fukamin-lab/agent-skills` のmainをcommitへ固定し、本Projectの変更に必要なpolicy・Skillだけを読む。HOUGAは2026-09-07に運用上退役済みで、authorityやfallbackにしない。

## 対象と変更範囲

- 主対象Project: `C:\dev\fukamin\development\windows-virtual-audio-cable`
- read-only参照可: ChappyJoinの音声要件、Microsoft公式資料、pinned upstream source
- 初期write scope: このProject内のsource、test、docs、license、build metadata
- 触らないもの: ChappyJoin本体のruntime、他Project、既定audio設定、registry、driver store、署名設定

## 制約

- private audio、endpoint ID、会議内容をrepositoryや公開logへ保存しない。
- 削除、移動、既存driverの置換、署名設定変更、driver install/uninstall、再起動は、対象と影響を示した本人承認後だけ行う。
- exact private canonical repository `fukamin-lab/windows-virtual-audio-cable`への監査済み通常pushだけはstanding authorizationに含む。force push、history rewrite、repository/branch削除、Public化、release/tag/package/Pages公開、third-party共有、移管、新規external remote、secret登録、証明書取得、課金GitHub設定は含めない。
- upstream sourceはexact pin、allowlist、hash、license noticeを必須にし、勝手に最新版へ追随しない。

## Local endpoint

- Classification: `notApplicable`

このProject自身はTCP/HTTP listenerを持たず、Windows audio endpointを提供するため、全社Local Endpoint採番の対象外である。

## 検証計画

- 自動検査: provenance/hash、license境界、format/ring buffer、A/B isolation、overflow/underrun/reset、source boundary、build、静的解析
- UI・実機確認: x64 endpoint列挙、録音/再生、双方向連続伝送、HVCI、既定device不変、uninstall復元
- 現在のbuild証拠: commit `d79c12d`をWindows 11 x64上でWDK／SDK NuGet 10.0.26100.6584、Visual Studio Build Tools 17.14.39、MSVC 14.44.35207を使ってbuildした。Spectre対策有効・warning 0のDebug／Release、AMD64、INF検証、catalog生成、未署名を確認済み。このbuild成功だけをdriver loadや実音声の証拠とは扱わない。
- 現在の実音声ハーネス証拠: Windows 11 x64／.NET SDK 10.0.400でlocked restore、warning 0 build、pure `selftest`成功を確認した。driver未導入状態では`probe`／`verify`が既定audioを変えずexit 4で停止する。test-signed driverはHVCI有効のままPnP install／startまで成功したが、現行のActiveかつ完全一致名のendpoint契約を満たさず実音声前にrollbackした。visibility診断は名称一致前の全MMDeviceをflow／state別に集計し、固定候補件数も併記する。次回の導入直前・直後は各側のcount vectorが2回連続一致し、window間に他のaudio device変化がないことを確認してから比較し、条件を満たさなければ判定を中止する。endpoint ID・実名・pathを出さずにrender未公開、未知名Active、Disabled／NotPresent／Unpluggedの主要仮説を切り分けるが、count差だけをdriverへの一意な帰属証拠とは扱わない。実endpoint、shared／exclusive伝送、5分／30分連続は未確認として扱う。
- 現在のx64 fresh proof境界: 既存live harnessへ、同じcaptureから既定6 role、全MMDevice inventory、flow／state count vectorをprivacy-safe HMAC化する`snapshot-digest`を追加した。`verify`は3-1,800秒を同じbounded streaming engineで扱い、system monotonic／unbiased clock、frame/window完了、sleep gap、retained-memory上限を固定receiptへ返す。simultaneousは全100 ms blockのquantized quadrature-tone joint-LSで、real static 2×2／全channel共通delay／bounded int16 conversion modelのFrobenius UCBを検査し、nonlinear frequency conversionとper-channel／frequency-selective FIRは保証外とする。stdin-onlyのexact selectorからCfgMgr32 root、all-state MMDevice、connected filter／subtype、固定4 roleを照合して同じheld deviceでone-case audioを実行するattestorは、pure fixtures、contract test、warning 0 buildとtarget不在のread-only `root_not_found` smokeまで完了し、生identityを公開しなかった。installed targetでのattestation PASSはまだ実施していない。pure proof plan／lifecycle schema v3は`protectedReceipts`を含む8 tool pinへbumpし、固定target、最大1回のinstall、各mutationのinverse、short 10秒→5分300秒→30分1,800秒 × shared／exclusive × a／b／simultaneousの18 trial、trial別observer／receipt digest、同じsource／pin／default baseline、post-install 2 probeと全18 trialのattestation HMAC完全一致、仮想時間禁止、第二仮説禁止を検査する。JS/C#は同一18-trial planをfull deep-equalし、固定digest `a833d181e91146d1bffc1d6ee879f85b8aabdfcd68864178bced8a626cd39814`でcross-bindする。`tests/live/Wvac.ProtectedReceipts` V2はCurrentUser DPAPI、Owner+SYSTEM DACL、pre-write reparse拒否、strict run-asset allowlist、単一writer、write-through atomic rename、canonical HMAC/full-record hash chain、260 KiBの共通record read/write上限、forward別strict rollback selector、global single-use trial receipt、semantic評価前の永久`append-intent`／exact `append-commit`とterminal-intent abort、各inverse一度限りの`rollback-attempt`／`rollback-result`／`rollback-unavailable`、cleanup failureを保持した独立security rollback／final restoration／receipt indexを実装した。外部mutation後の`mutation-complete`はfull private selectorをprotected intentへexact bindし、commit前I/O failureでもselector回収→abort→exact rollbackへ進める。commit `.tmp` tailはno-repair journal-invalidとしてprotected runをincident handoffへ保持する。fixed success chainは最大177 recordでhard limit 256を下回る。pre-intent storage failureはrollback-only／no-retry、missing／ambiguous selectorは対象cleanupとfinal PASSだけをblockし、既知baselineのTESTSIGNING→Secure Boot→BitLocker復元を継続する。public helper CLIはread-only `selftest`／`root-absent`だけで、durable authorityはfriend assemblyの`ReceiptOperatorFacade`に一本化した。Operatorはatomic native child handle／Job containment、cancel/resume線形化、exact 32-byte privacy-key pipe、pin-bound fixed process closureを保持し、caller-supplied generic test stdoutをproduction evidenceとして受けない。source変更後のproduction preflight／workflow wiring、protected signing workspaceと全phaseのjournal-driven実行を閉じるまで`BLOCKED`で、production initializeは未実行である。完了後は新frameworkを増やさず、clean private-main push、fresh pin、独立reviewと別Owner承認を経てexact single-runへ進む。
- 2026-08-28のpre-approval composition sliceでは、production Programへ既存のjournal dispatcherとprocess-local safety stateを接続した。Owner承認grantのproduction issuerと外部作用を担うproduction step executorは明示的にunavailableのままであり、production initialize、driver／audio／security mutation、実endpoint／実音声はすべて`NOT_EXECUTED`／`NOT_PROVEN`である。このsliceは残るsource gateや後続のOwner承認を代替しない。
- 2026-08-28のjournal-only abort sliceでは、既存failure、install-window中断、trial中断をfresh journal dispatcherが選んだ場合だけ、固定`guard-failure` abort receiptでRollback phaseへ閉じる3 actionをproduction compositionへ接続した。append intentだけがdurableになったfailureはfresh replayのexact abortに限って受理し、到達不能なaction／state組合せは拒否する。このslice時点ではcertificate／signed assets／security／install／trial／外部rollback actionとOwner承認grant issuerはunavailableであり、production initialize、OS／driver／audio mutation、実endpoint／実音声は`NOT_EXECUTED`／`NOT_PROVEN`のままであった。
- 2026-08-28のprotected signed-assets rollback sliceでは、fresh dispatcherが`RollbackSignedAssets`を選んだ場合だけ、exact selector-bound attempt、protected run-owned package削除、fresh authenticated absent/pending readback、rollback resultをproduction compositionへ接続した。削除途中またはresult記録前後の中断は、次のprocessで削除を再試行せず`rollback-unavailable`の`attempt-outcome-ambiguous`に閉じる。部分削除のtombstone保持とresult commit-before-throwもproduction driver integration fixtureで固定した。このsliceはreceipt store内の固定packageだけを削除し、certificate store、driver／device、security、audio、registry／serviceを変更しない。Owner承認grant issuer、signed assets作成、certificate／security／install／trialおよびその他のrollback actionは引き続きunavailableであり、production initialize、実機mutation、実endpoint／実音声は`NOT_EXECUTED`／`NOT_PROVEN`のままである。
- 2026-08-28のordinary rollback reconciliation sliceでは、root device／driver package／certificateのexact inverse attemptがすでにdurableな状態をfresh dispatcherが選んだ場合だけ、`rollback-unavailable`の`attempt-outcome-ambiguous`へ閉じる3 actionをproduction compositionへ接続した。通常appendとcommit-before-throwのfresh replayをintegration fixtureで固定し、同じ削除を再実行せず、後続の独立rollbackを続けても未解決mutationがfinal restoration／PASSを通らない既存契約を維持する。このsliceはprotected journal以外のchild process、driver／device、certificate store、security、audio、registry／serviceを変更しない。Owner承認grant issuer、実際のcertificate／device／package rollback、forward作成、security／install／trialは引き続きunavailableであり、production initialize、実機mutation、実endpoint／実音声は`NOT_EXECUTED`／`NOT_PROVEN`のままである。
- 2026-08-28のroot-device rollback port sliceでは、fresh dispatcherが`RollbackRootDevice`を選ぶ場合だけ、authenticated exact selector、durable attempt、in-process SetupAPI/NewDev `DiUninstallDevice`最大1回、fresh exact-instance readback、result commitをproduction compositionへ接続した。raw device instance IDをargv／env／public outputへ出さず、固定Hardware IDをmutation直前に再照合し、`HDEVINFO`はSafeHandleで閉じる。reboot要求なしのfresh absenceだけを`reconciled`とし、`NeedReboot`、native failure、selector mismatch、残存、readback不明は`unresolved`としてactive mutationを保持しつつ後続の独立rollbackへ進む。attempt／resultのpre-write failureとcommit-before-throw、fresh-process no-retry、production wiringのexact port、fake native orchestrationをpure integration fixtureで固定した。runbookのraw argv `pnputil /remove-device`手順はこのprivacy契約へ同期した。このsliceでは実機device、driver package、certificate、security、audio、registry／serviceを変更しておらず、実機rollback、driver load、4 Active endpoint、shared／exclusive音声、5分／30分、Owner承認は`NOT_EXECUTED`／`NOT_PROVEN`である。Owner承認grant issuer、driver package／certificate／security rollback、forward作成、install／trialは引き続きunavailableである。
- 2026-08-28のdriver-package rollback port sliceでは、root device通常rollback後にfresh dispatcherが選ぶ`RollbackDriverPackage`だけをproduction compositionへ接続した。authenticated selectorのlowercase published INF、provider／original INF、installed-INF SHA-256を検証し、attemptをdurable化した後、fresh two-sample pin-bound sessionと既存suspended-process／kill-on-close Job runnerでexact `/delete-driver`＋published INFの2 argvだけを最大1回実行する。`/uninstall`、`/force`、`/reboot`はrequest shapeとして拒否し、実行直前のinstalled INF hashと実行後のexact INF、device／package／service／service key／DriverStore folder／legacy binary readbackを要求する。exit 0、reboot不要、全不在だけを`reconciled`とし、3010、process／containment不明、selector mismatch、部分残存、readback不明は`unresolved`としてpackage mutationとfailureを保持しつつcertificate／security rollbackへ進み、final restoration PASSを阻止する。attempt／resultのpre-write failure、commit-before-throw、fresh-process no-retry、malformed port result、exact production wiring、fake process／readbackをsource-only testで固定した。実PnPUtil、driver package／device／certificate／security／audio／registry／service mutationは`NOT_EXECUTED`、driver load、4 Active endpoint、shared／exclusive音声、5分／30分、Owner承認は`NOT_PROVEN`のままである。Owner承認grant issuer、certificate／security rollback、forward作成、install／trialは引き続きunavailableである。
- 2026-08-28のcertificate rollback port sliceでは、package通常rollback後にfresh dispatcherが選ぶ`RollbackCertificate`だけをproduction compositionへ接続した。authenticated full／partial selectorをprocess内で検証し、run-bound key name、thumbprint＋DER hash、canonical LocalMachine 3-store＋machine CNG key scope、partial ownership flagへbindする。attemptをdurable化した後だけtyped in-process `X509Store`／`CngKey` portへ進み、`TrustedPublisher`→`Root`→`My`→`CngKey`の固定順で、各artifactをmutation直前にexact再照合して最大1回削除する。certificate public key、`My`にlinkしたprivate key、standalone CNG keyの公開blob SHA-256もprocess内で一致させ、full selectorでcertificate copyが全消失している場合は同名同属性のkeyだけを削除しない。family-name scan、shell／generic CLI、argv／env selectorは使わない。fresh selector-bound readbackですべて不在かつAPI uncertaintyなしだけを`reconciled`とし、duplicate、DER／key mismatch、unowned residue、partial failure、unknownは`unresolved`としてcertificate mutationとfailureを保持しつつsigned-assets／security rollbackへ進み、final restoration PASSを阻止する。attempt／resultのpre-write failure、commit-before-throw、fresh-process no-retry、malformed observation、full／key-only partial selector、partial completion、exact production wiringをfake nativeだけのsource-only testで固定した。実certificate／private key／store、driver／device／security／audio／registry／service mutationは`NOT_EXECUTED`、driver load、4 Active endpoint、shared／exclusive音声、5分／30分、Owner承認は`NOT_PROVEN`のままである。Owner承認grant issuer、certificate forward作成、security rollback、install／trialは引き続きunavailableである。
- 2026-08-28のBitLocker rollback port sliceでは、TESTSIGNING／Secure Boot required readback後にfresh dispatcherが選ぶ`RollbackBitLocker`、`ReconcilePendingBitLockerRollback`、`VerifyRequiredBitLockerRestoration`をproduction compositionへ接続した。authenticated `suspend-bitlocker` selectorはrun／manifest／target scope／source-package／baseline digest、Protection On baseline、volume identity SHA-256へ再bindする。private readinessはraw `Win32_EncryptableVolume.DeviceID`を出力せず固定domainのdigestだけを返す。rollback attemptをdurable化した後、同一pin-bound sessionの2 sampleが同じvolume、TESTSIGNING baseline/runtime Off、`nointegritychecks` baseline、Secure Boot On、HVCI／KMCI不変、BitLocker Offを示す場合だけ、固定Windows PowerShell 5.1とhash-pinned BitLocker module closureからexact `Resume-BitLocker -MountPoint 'C:'`を最大1回実行する。Protection OnならOS portを呼ばず、どちらのpathも後続fresh二重readbackがFullyEncrypted／Unlocked／100%／Protection Onを示すまでactive mutationを消費しない。attempt commit-before-throw、selector／volume drift、mixed／unknown readback、process uncertaintyは同process再試行せず閉じる。fake process／readbackだけのsource-only selftestであり、実BitLocker／BCD／Secure Boot／reboot／driver／device／certificate／audio mutationは`NOT_EXECUTED`、driver load、4 Active endpoint、実音声、5分／30分、Owner承認は`NOT_PROVEN`である。
- 2026-08-28のfinal restoration port sliceでは、successful required `bitlocker-on` readback後にfresh dispatcherが選ぶ`RecordFinalRestoration`をproduction compositionへ接続した。active mutation、pending rollback attempt、required security readback、rollback evidence failureがすべて閉じたauthenticated stateだけを入口とし、既存security portでfreshな`bitlocker-on`二重readbackを再取得してmanifest baseline、same-boot transition、final residueへ再bindする。続く別のfresh pin-bound sessionはsource pin pairを保持し、original privacy keyを使うsnapshot before、keyなしordinary smoke、snapshot after、observerを順に1回ずつ実行する。同じ2 snapshotがcanonical一致かつaudio baseline一致し、ordinary evidenceとそのhashが一致する場合だけfinal payloadをappendする。append commit-before-throwはfresh authenticated replayのexact final-restoration postconditionだけを成功として受理し、unknown／failureはrecordを増やさず後のfresh processから再収集可能なfail-closed境界に留める。fake process／temp journalだけのsource-only selftestであり、実BitLocker／BCD／Secure Boot／reboot／driver／device／certificate／audio mutationは`NOT_EXECUTED`、driver load、4 Active endpoint、実音声、5分／30分、Owner承認は`NOT_PROVEN`である。当時はreceipt index／seal、forward mutation、approval issuerがunavailableであった。
- 2026-08-28のabort seal sliceでは、rollback-abort lifecycleでfinal restorationが正常に記録されたfresh authenticated stateからdispatcherが選ぶ`Seal`をproduction compositionへ接続した。executorはfresh replayでexact actionを再確認して既存protected journal sealだけを記録し、atomic rename後の例外は別のfresh replayがexact sealed-abort postconditionを示す場合だけ成功として受理する。同じprocessで再sealせず、wrong action／invalid state／未commitはfail-closedに留める。fake／temp journalだけのsource-only selftestであり、実BitLocker／BCD／Secure Boot／reboot／driver／device／certificate／audio mutationは`NOT_EXECUTED`、driver load、4 Active endpoint、実音声、5分／30分、Owner承認は`NOT_PROVEN`である。successful trial lifecycleのreceipt index、forward mutation、approval issuerは引き続きunavailableであり、pass sealへはproductionから到達不能である。
- 2026-08-28のreceipt-index sliceでは、successful 18-trial lifecycleのfinal restoration直後にfresh dispatcherが選ぶ`RecordReceiptIndex`をproduction compositionへ接続した。外部callerがcountやlistを渡すsurfaceを作らず、authenticated journal state自身が既存のexact `TrialMatrix.All` order、18組のverify／observer receipt hash、common proof bindingからpayloadを構成し、既存`ApplyReceiptIndex` strict validatorがtrial ID／order／hash一致と全36 hashの一意性を再検証してから1 recordだけをappendする。wrong actionと書込み前failureはrecord不変でfail-closed、atomic rename後の例外はfresh replayのexact receipt-index postconditionだけを成功として受理し、同じprocessで再記録しない。index後は既存`Seal`がpass sealを記録して`End`へ到達する。fake／temp journalだけのsource-only selftestであり、実BitLocker／BCD／Secure Boot／reboot／driver／device／certificate／audio mutationは`NOT_EXECUTED`、driver load、4 Active endpoint、実音声、5分／30分、Owner承認は`NOT_PROVEN`である。forward mutationとapproval issuerは引き続きunavailableである。
- 2026-08-28のcertificate forward port sliceでは、fresh initialized authenticated stateからdispatcherが選ぶ`CreateTestCertificate`と、durable start後の`ReconcileStartedTestCertificate`をproduction compositionへ接続した。facadeはrun-bound subject／friendly nameとdeterministic machine CNG key name、canonical LocalMachine 3-store scopeを内部導出し、executorはOS操作前に`mutation-started`をdurable化する。typed in-process portはMicrosoft Software KSPのnon-exportable RSA-3072 signing machine key、SHA-256／DigitalSignature／code-signing EKU／exact 2-day certificateを`My`へ最大1回作り、同じpublic DERを`Root`、`TrustedPublisher`へ固定順で追加してfresh exact readbackする。full realizationだけを既存strict full selectorで成功記録し、native failure、journal failure、process中断は観測済みpartial selectorまたはstarted stateへ閉じる。fresh-process reconciliationはread-backだけで、作成や同process appendを再試行しない。shell／generic CLI／argv／env selector／self-test approval authorityを使わず、production approval issuerも追加していない。fake native／temp journalだけのsource-only selftestであり、実certificate／private key／store、driver／device／security／audio／registry／service mutationは`NOT_EXECUTED`、driver load、4 Active endpoint、shared／exclusive音声、5分／30分、Owner承認は`NOT_PROVEN`である。signed-assets以降のforward mutationとapproval issuerは引き続きunavailableである。

- 2026-08-28のsigned-assets forward port sliceでは、certificate full selectorをcommitしたfresh authenticated stateからdispatcherが選ぶ`CreateSignedAssets`と、durable start後の`ReconcileStartedSignedAssets`をproduction compositionへ接続した。executorはcanonical source readや外部tool前に`mutation-started`をdurable化する。typed portはauthenticated certificate selectorをrun／target／source-package／uppercase thumbprint／public DER／key container／store scopeへ再bindし、manifest-pinned canonical INF／SYS／CATを固定Windows file identityで前後2回読む。既存protected `assets\package`だけを作り、fresh pin-bound suspended-process／kill-on-close Job sessionでSYS署名→run-copy CAT削除→固定Inf2Cat再生成→CAT protected DACL再適用→CAT署名→SYS/CAT署名検証→SYS/INF catalog membership検証をexact順で最大1回実行する。全exit 0、process停止／drain確定、固定layout／INF不変、canonical source不変だけを既存strict full selectorへcommitする。partialは既存partial selectorとfailureへ閉じ、process／drain不明はstarted stateを保持する。fresh reconcileはtool／copy／署名を再試行せず、認証済みrun-owned package realizationをpartialとしてrollbackへ送る。generic command/path/list、argv／env selector、self-test authority、production approval issuerを追加していない。fake process／temp journal／temp sourceだけのsource-only selftestであり、実package copy／署名、certificate／private key／store、driver／device／security／audio／registry／service mutationは`NOT_EXECUTED`、driver load、4 Active endpoint、shared／exclusive音声、5分／30分、Owner承認は`NOT_PROVEN`である。security以降のforward mutationとapproval issuerは引き続きunavailableである。

- 2026-08-28のsigned-assets receipt sliceでは、full signed-assets selectorをcommitしたfresh authenticated stateからdispatcherが選ぶ`RecordSignedAssets`だけをproduction compositionへ接続した。executorはprotected journalが所有するmanifest／certificate selector／signed-assets selector、deny-write/delete custody中の固定3-file package、復号検査済みCurrentUser DPAPI envelopeから既存strict payloadを内部構成し、caller-supplied path／hash／selector／receipt／pass値なしで1回だけappendする。書込み前failureは`SignedAssetsReceipt`に留まり、append commit後の例外はfresh authenticated replayがexact `PreSecurityReadback` postconditionを示す場合だけ成功として受理し、fresh processは同receiptを再記録しない。fake／temp journalとfake signing portだけのsource-only selftestであり、実package copy／署名、certificate／private key／store、driver／device／security／audio／registry／service mutationは`NOT_EXECUTED`、driver load、4 Active endpoint、shared／exclusive音声、5分／30分、Owner承認は`NOT_PROVEN`である。現在の次の未実装production actionは`ReadPreSecurityBaseline`で、production approval issuerも引き続きunavailableである。

- 2026-08-28のpre-security readback sliceでは、signed-assets receipt後のfresh authenticated stateからdispatcherが選ぶ`ReadPreSecurityBaseline`だけをproduction compositionへ接続した。既存fixed pin-bound process sessionでprivate security collectorを2回実行し、pin set、boot identity、匿名化BitLocker volume identity、完全なreadiness sampleを相互照合して、manifest baselineへ一致する既存strict `pre-security` payloadだけを内部構成する。caller-supplied phase／command／path／argv／env selector／readiness／pass値／approval surfaceはない。evidence mismatchと書込み前failureは`PreSecurityReadback`のstate／recordを不変に保ち、fresh processはread-only収集を再開できる。append commit後の例外はfresh authenticated replayがexact `BitLockerStarted` postconditionを示す場合だけ成功として受理し、同じprocessで収集またはappendを再試行しない。fake process／temp journal／temp sourceだけのsource-only selftestであり、実private security readback、BitLocker／BCD／Secure Boot／reboot、package copy／署名、certificate／private key／store、driver／device／audio／registry／service mutationは`NOT_EXECUTED`、driver load、4 Active endpoint、shared／exclusive音声、5分／30分、Owner承認は`NOT_PROVEN`である。現在の次の未実装production actionは`SuspendBitLocker`で、production approval issuerも引き続きunavailableである。

- 2026-08-28のBitLocker suspension forward sliceでは、successful `pre-security` receipt後のfresh authenticated stateからdispatcherが選ぶ`SuspendBitLocker`と、durable start後の`ReconcileStartedBitLockerSuspension`をproduction compositionへ接続した。executorはactionとrun／manifest／target scope／source-package／baseline／匿名化volume identity bindingを実行直前に再照合する。同一fixed pin-bound sessionのprivate security collector 2 sampleが同一pin／boot／volumeとProtection Onの完全な`pre-security` baselineを示す場合だけ、そのsessionをone-use capabilityとして保持する。`mutation-started`を先にdurable化し、hash-pinned Windows PowerShell 5.1／BitLocker module closureから固定`Suspend-BitLocker -MountPoint 'C:' -RebootCount 0 -Confirm:$false`を最大1回実行して、stable exitと内部構成したexact selectorだけをcompleteへ記録する。pre-write failureはmutation前停止、started／process ambiguityはsame-process no-retry、fresh reconciliationはread-only二重sampleだけでProtection Offを成功、Onをfirst failure、mixed／drift／unknownを未解決として扱う。completion commit-before-throwはfresh exact postconditionだけを成功として受理する。generic command／path／list、argv／env selector、self-test authority、production approval issuerは追加していない。fake process／temp journalだけのsource-only selftestであり、実BitLocker／BCD／Secure Boot／reboot、driver／device／audio／certificate／registry／service mutationは`NOT_EXECUTED`、driver load、4 Active endpoint、shared／exclusive音声、5分／30分、Owner承認と実機acceptanceは`NOT_PROVEN`である。

- 2026-08-28のBitLocker suspended readback sliceでは、successful BitLocker `mutation-complete`後のfresh authenticated stateからdispatcherが選ぶ`ReadBitLockerSuspended`だけをproduction compositionへ接続した。既存exact Windows security portはfresh pin-bound sessionでprivate collectorをexact 2回実行し、同一pin／boot／匿名化volume identity／完全なmanifest baselineとProtection Offを示すstrict `bitlocker-suspended` payloadだけを内部構成する。protected journalは`pre-security`からのsame-boot／same-volume transitionとforward専用postconditionを再検証し、成功時だけ`SecureBootStarted`へ進める。wrong action、baseline／boot／volume drift、unknown、書込み前failureはphase／recordを進めず、fresh processだけが再収集できる。atomic commit後の例外はexact fresh postconditionだけを成功として受理し、同processでcollector／appendを再試行しない。Programは`UnavailableApprovalAuthority`のままで、fake process／temp journalだけのsource-only selftestであり、実private collector、BitLocker／Secure Boot／BCD／reboot、driver／device／audio／certificate／registry／service mutationは`NOT_EXECUTED`、Owner承認と実機acceptanceは`NOT_PROVEN`である。次actionはcurrent dispatcherから再特定し、Owner-only physical actionが唯一ならexact scopeの承認境界で停止する。

- 2026-08-28のSecure Boot disable request sliceでは、successful `bitlocker-suspended` receipt後のfresh authenticated stateからdispatcherが選ぶ`RequestSecureBootDisable`だけをproduction compositionへ接続した。executorはactionを実行直前に再照合し、authenticated run／approved pin／baselineへdomain-separatedにbindした固定evidenceで`disable-secure-boot`の`mutation-started`を先にdurable化して`PhysicalActionRequired`で停止する。OS command／firmware API、caller-supplied command／path／selector／approval surfaceはなく、書込み前failureは`SecureBootStarted`を不変に保つ。atomic commit後の例外はfresh authenticated replayがexact `SecureBootCompleted` postconditionを示す場合だけ成功として受理し、fresh processはrequestを再記録せず`ReconcileStartedSecureBootDisable`を選ぶ。Programは`UnavailableApprovalAuthority`のままで、fake／temp journalだけのsource-only selftestであり、実Secure Boot／BitLocker／BCD／reboot、driver／device／audio／certificate／registry／service mutationは`NOT_EXECUTED`、Owner承認と実機acceptanceは`NOT_PROVEN`である。physical firmware actionとrebootは引き続き別のOwner exact-scope承認が必要である。

- 2026-08-28のSecure Boot disable reconciliation sliceでは、successful request後のfresh authenticated stateからdispatcherが選ぶ`ReconcileStartedSecureBootDisable`だけをproduction compositionへ接続した。既存fixed pin-bound Windows security portは`secure-boot-off`のprivate readbackをexact 2 sample取得し、executorはdurable write前に現在stateへ固定baseline-bound `secure-boot` completion selectorと同じreadbackをmemory内だけで順に適用する。approved pin／manifest baseline／匿名化BitLocker volume identity／HVCI・KMCI等の不変条件／Secure Boot Off／BitLocker Protection Off／baseline BCD／target residueと、直前`bitlocker-suspended`からのboot transitionを既存state machineがすべて受理した場合だけ、canonical readback SHA-256をevidenceにした`mutation-complete`をappendして`SecureBootOffReadback`へ進める。unknownはfail-closed、validでもOffまたはboot transition未証明ならrecordを増やさず`PhysicalActionRequired`に留める。書込み前failureはfresh processのread-only再収集を許し、atomic commit後例外はexact postconditionだけを受理する。Programは`UnavailableApprovalAuthority`のままで、fake process／temp journalだけのsource-only selftestであり、実private security readback、Secure Boot／BitLocker／BCD／reboot、driver／device／audio／certificate／registry／service mutationは`NOT_EXECUTED`、Owner承認と実機acceptanceは`NOT_PROVEN`である。required readbackは別のfresh actionで記録する。

- 2026-08-29のSecure Boot disabled readback sliceでは、successful reconciliation後のfresh authenticated stateからdispatcherが選ぶ`ReadSecureBootDisabled`だけをproduction compositionへ接続した。前段reconcile payloadを流用せず、既存fixed pin-bound Windows security portで`secure-boot-off` private readbackをexact 2 sample再収集する。専用postconditionはapproved pin、manifest baseline、匿名化BitLocker volume identity、Secure Boot Off、BitLocker Protection Off、baseline BCD、HVCI／KMCI等の不変条件、target residueとreboot前`bitlocker-suspended`からのboot transitionを既存state machineで再検証し、active mutation／required security readback／pending rollbackを変えず`TestSigningStarted`へ進める。invalid、unknown、Secure Boot On、reboot前と同じbootはrecord不変の`AppendFailureNoRetry`、書込み前failureはfresh processの再収集、atomic commit後例外はfresh replayのexact postconditionだけを受理し、重複appendしない。Programは`UnavailableApprovalAuthority`のままで、fake process／temp journalだけのsource-only selftestである。実private collector、TESTSIGNING／BCD／Secure Boot／BitLocker／reboot、driver／device／audio／certificate／registry／service mutationは`NOT_EXECUTED`、Owner承認と実機acceptanceは`NOT_PROVEN`である。次の未実装production actionは`EnableTestSigning`である。

- 2026-08-29のTESTSIGNING enable sliceでは、上記readback後のfresh authenticated fixtureでdispatcherが選ぶ`EnableTestSigning`をfirst-failとして再現し、このactionとstarted-stateの`ReconcileStartedTestSigningEnable`だけをproduction compositionへ接続した。executorはactionとauthenticated run／manifest／target／source-package／baseline／匿名化volume／直前boot identityを実行直前に再照合し、同じfixed pin-bound sessionで`secure-boot-off` private readbackをexact 2 sample再収集する。その一回限りのprepared capabilityを保持したまま`enable-testsigning`の`mutation-started`を先にdurable化し、固定`bcdedit /set {current} testsigning on`を最大1回だけ実行する。generic command／path／argv／environment selector、caller-supplied evidence／pass／approval surfaceはない。stable exit 0はcompletionを推測せず`RebootRequired`で停止し、fresh processだけが`testsigning-on`をexact 2 sample再収集する。same-bootでBCDだけOn・runtime Offならrecord不変の`RebootRequired`、baselineのままならfirst failure、unknown／driftは`AppendFailureNoRetry`、fresh bootで完全なTESTSIGNING Onと不変条件を証明した場合だけ`mutation-complete`をappendして`TestSigningOnReadback`へ進む。書込み前failureはOS commandを呼ばずfresh processで再開でき、started後やprocess outcome不明ではcommandを再実行しない。atomic commit後例外はexact fresh postconditionだけを受理し、重複action／collectorを起動前に拒否する。Programは`UnavailableApprovalAuthority`のままで、fake port／temp journalだけのsource-only selftestである。実private collector、BCD／TESTSIGNING、reboot、Secure Boot／BitLocker、driver／device／audio／certificate／registry／service mutationは`NOT_EXECUTED`、Owner承認と実機acceptanceは`NOT_PROVEN`である。次の未実装production actionは`ReadTestSigningEnabled`である。

- 2026-08-29のTESTSIGNING enabled readback sliceでは、successful reconciliation後のfresh authenticated fixtureでdispatcherが選ぶ`ReadTestSigningEnabled`をproduction compositionへ接続した。前段reconciliation payloadを流用せず、既存fixed pin-bound Windows security portで`testsigning-on` private readbackをexact 2 sample再収集する。専用postconditionはapproved pin、manifest baseline、匿名化BitLocker volume identity、configured/runtime TESTSIGNING On、Secure Boot Off、BitLocker Protection Off、BCD／HVCI／KMCI等の不変条件、target residueと直前`secure-boot-off`からのboot transitionを再検証し、active mutation／required security readback／pending rollbackを変えず`InstallWindowStart`へ進める。invalid、unknown、未適用、same-boot、driftはrecord不変の`AppendFailureNoRetry`、書込み前failureはfresh processの再収集、atomic commit後例外はfresh replayのexact postconditionだけを受理し、duplicate actionはcollector起動前に拒否する。Programは`UnavailableApprovalAuthority`のままで、fake port／temp journalだけのsource-only selftestである。実private collector、BCD／TESTSIGNING／reboot、Secure Boot／BitLocker、driver／device／audio／certificate／registry／service mutationは`NOT_EXECUTED`、Owner承認と実機acceptanceは`NOT_PROVEN`である。現在の次の未実装production actionは`RunInstallWindow`である。

- 2026-08-29のinstall-window production source sliceでは、fresh authenticated `InstallWindowStart`からdispatcherが選ぶ`RunInstallWindow`をproduction compositionへ接続した。one-use typed sessionは同じpin-bound suspended child／kill-on-close Job／binding内で600秒observerをREADYからfinal PASS／exit 0まで保持し、その間にstable pre snapshot 2回、durableなroot／package attempt-before-mutation、固定DevGen root add、protected signed-package leaseからの固定PnPUtil add、run-bound rootとinstalled published INFのfresh readback、protected endpoint selector、attested post probe 2回、diagnostic probe 2回、analyzer selftestをexact順で実行する。executorだけが各journal境界とselector／rollback判断を所有し、generic command／path／argv／environment selector、caller-supplied evidence／pass／approval surfaceは追加していない。pre-write failureではOS processを起動せず、started後のduplicateはspawn前に拒否し、commit-before-throwはfresh exact replayだけを受理する。root／packageのunknown・partial、observer／probe不成立、例外／cancelは同一invocationでabortしてRollbackへ閉じる。package selectorを回収できない場合はforwardを再試行せず、root rollback後に固定順が到達した時点でOS childを起動せず`selector-not-recoverable`を一度だけ記録する。fake typed session／temp protected journalだけのsource-only selftestでsuccess、root failure、package selector欠落を固定した。Programは`UnavailableApprovalAuthority`のままで、実DevGen／PnPUtil／observer／private collector、driver／device／audio／certificate／security mutationは`NOT_EXECUTED`、4 Active endpoint、shared／exclusive音声、5分／30分、Owner承認と実機acceptanceは`NOT_PROVEN`である。fresh successful fixtureの次の未実装production actionは`RunOneTrial`である。

- 同sliceの独立review後補強では、package custodyをINF／SYS／CATの3 hashでlease preflight→解放→durable start→再取得照合し、PnPUtil後はrun固有root devnodeのactual instance ID、単一Hardware ID、matching ID、service、provider、DriverInfPath、started／problemをCfgMgr32で2回完全一致させ、同じpublished INFのWindows INF copy hashがprotected package INF hashと一致する場合だけ`Exact`とする。全process evidenceは`ProcessMayHaveRun=true`を必須とする。Programとexecutorは同一のprocess-local safety stateをidentityで共有し、observer cancel後にJob空／exit drainを証明できなければそのprocessをpoisonして、後続actionをrollback port／child起動前に拒否する。source-only testでcustody preflight failureはpackage mutation-start前、drain不確実は後続root rollback未実行、root-to-INF mismatchとprocess未実行はsuccess拒否を固定した。これは実機readbackのPASSではなく、live状態は引き続き`NOT_EXECUTED`／`NOT_PROVEN`である。

- 2026-08-29のtrial production source sliceでは、fresh successful install fixtureの`Trials` step 0からdispatcherが選ぶ`RunOneTrial`をproduction compositionへ接続した。typed one-use factoryはcaller引数ではなくauthenticated `TrialIndex`からcanonical 18-trial matrixのexact 1件を選び、protected endpoint selectorとdigest keyを内部取得する。同じpin-bound suspended child／kill-on-close Job／binding sessionを保持したまま、trial固有observerをREADYからfinalまで1回だけ動かし、その間に固定`verify --selector-stdin --mode <matrix> --case <matrix> --seconds <matrix>`を1回だけ実行する。executorだけがREADY→verify→observer finalのjournal境界を所有し、commit-before-throwは各境界のfresh exact replayだけを受理する。内側FAIL、例外、cancel、observer/drain不確実は同じinvocationでfixed abortへ閉じ、TrialStep 1/2からcorrected trialを再実行しない。drain不確実は共有process-local safety stateをpoisonし、後続childを起動前に拒否する。generic trial／command／path／list、argv／env selector、caller-supplied result／pass／approval、public write CLIは追加していない。fake typed session／temp protected journalだけでsuccess、verify failure、interrupted abort、drain poison、3 recordすべてのcommit-before-throwを固定した。Programは`UnavailableApprovalAuthority`のままで、実observer／LiveAudio、実endpoint、実音声、driver／device／security mutation、5分／30分、Owner承認とlive acceptanceは`NOT_EXECUTED`／`NOT_PROVEN`である。次のsource gateは現在の正本とdispatcherから再特定する。

- 2026-08-29のpreapproval safety-contract sliceでは、production root作成前・Owner承認依頼前に使う固定`preapproval-readiness --request-stdin`を追加した。callerが渡せるのはstrict schemaとexpected pin digestだけで、同じpin-bound sessionがsource pin pair、root absent前後、elevated readiness 2 sample、同じfresh 32-byte memory keyによるsnapshot-digest 2 sample、selector-free target-absent probe 2 sampleをexact順で取得する。ordinary-audio-smoke、audio start/frame、default変更、UAC起動、RunId、approval、receipt作成は経路に含めず、keyは出力せずzeroizeする。privacy-safe resultはWVAC／observer commit・tree、pin、fixed proof-operation、preapproval evidence digestだけを返し、`forwardAllowed=false`／`systemMutated=false`を維持する。別にstrict V3のdetached Owner-signed grant verifierとtamper／binding／expiry／in-process consume pure testを追加したが、issuer、private-key creation、production trust key、durable cross-process replay guardは追加していないためproduction Programは`UnavailableApprovalAuthority`のままである。RunbookにはOperator unavailable時のexact-process停止確認、journal／selector不明ならtargetを触らない、authenticated TESTSIGNING→reboot／Secure Boot On→fresh 2 sample→BitLockerの復元順、Protection OnならResumeしない、元privacy key不在ならdefault equality `NOT_PROVEN`、protected evidence保持を固定した。このsliceはsource／test／docsのみで、実collector、UAC、driver／device／certificate／BCD／BitLocker／Secure Boot／audio／reboot等は`NOT_EXECUTED`、Owner承認とlive acceptanceは`NOT_PROVEN`、CIは`NOT_CONFIGURED`である。

- 2026-08-29のOwner approval trust-contract sliceでは、process-localだったV3 seamをfallbackなしのV4へ置換した。grantは従来のexact source／observer commit・tree、pin、preapproval evidence、fixed proof operations、scope、grant ID、issued／expiry、`maxRuns=1`に加え、signed exact RunIdと内部導出target-scope digestへbindし、verification keyをnamed NIST P-256 curve OIDまで固定する。Owner-controlled trust rootは固定LocalAppDataのlocal fixed NTFS／ReFS、no-reparse、Owner+SYSTEM-only ACL文書としてpublic SPKI／key digest／trust UUID／positive revision／validity／active-or-revoked／revoke-before／bounded sorted revoked grant IDsだけを保持する。consumerはtrust fileをdeny-write/deleteでpinし、そのlease内でexact `grantId.claim.json`を`FileMode.CreateNew`＋write-throughで不可逆にburnし、canonical claim digestとverifier-minted source／observer commit・tree、pin／preapproval／proof bindingも固定する。fresh wall UTCとverification時のmonotonic baselineから得たfloorの大きい方で期限を再検証し、同じleaseをprotected journal initializeだけのone-use callback完了まで保持する。authorization linearizationはtest hook後のfinal fresh trust/time check直後に同期protected-journal initialization callを開始する境界で、committer型はexternal OS mutation selectorを受け取らない。続くsource-only adapterはverifier-minted source／observer commit・tree、pin／preapproval／proof bindingをfresh validated preflightへ再照合し、V2 selftest grantへ変換せず、signed exact RunIdと再導出target scopeで既存protected journal initializationだけを呼ぶ。型面にworkflow executor、command、path、selector、external OS mutation portを持たない。claim後のjournal初期化crash／I/O failureには、final rootより先にgrant ID付きprotected sibling stagingを作り、V4専用CurrentUser-DPAPI intentをprotected temp flush→no-replace write-through renameで確定してから、staging全体を同一volumeのno-replace write-through renameでrootへpromoteする。intentはgrant／RunId／target／claim／trust／source-tree／pin／proof／manifest digestを自己hash付きでbindする。stagingのempty／root-lock-only／temp／final-intent中断はdirectory名のgrant IDからself-hashed claimとexact RunId／bindingを認証して固定leafだけを除去する。root promote後はdurable claim、intent、validated manifestの完全一致後だけ、既存journal規則でrecoverするか、torn manifest／digest temp／record-zero tempまででatomic final recordが存在しないincomplete layoutをgrant ID付き専用tombstoneからcleanupする。final record zeroはcleanupせず、intentは最後に削除し、空tombstoneもpathのgrant IDとclaimを再認証してから除去する。途中crashはfresh processが同じ契約を再開し、V2 cleanupはV4 intentを拒否し、consumed claimは削除しない。別OS processでのrecover／cleanup、staging／intent／manifest／record tempの各crash境界、tombstone rename／run deletion／intent deletion後の再開、intent改変、claim自己hash改変、再hashした別binding claimの拒否をpure testで固定したため、従来のV4 incomplete-initialization blockerはsource contract上は閉じた。atomic trust updaterはwriter lock、exact current digest、revision+1、protected temp flush、write-through replaceとreadbackを要求し、active lease中は`BlockedByActiveLease`として再読取り待ちへ戻る。production signing command、public trust-root provisioning、key creation／selection、authority-to-preflight wiringと最終wiring reviewは追加しておらず、V4 pathはproduction preflightへ未接続である。Programの明示factoryはtrust fileの有無に関係なく`UnavailableApprovalAuthority`だけを返す。実trust root／grant／claim作成、production initialize、driver／device／certificate／BCD／BitLocker／Secure Boot／audio／rebootは`NOT_EXECUTED`、Owner承認とlive acceptanceは`NOT_PROVEN`である。

- 2026-08-30のV4 production authority wiring sliceでは、preapproval成功時にfresh lowercase UUIDv4をsource内で生成し、current preapproval evidence、source／observer commit・tree、pin、fixed proof operations、fixed scopeとderived target scopeへbindしたcanonical signing requestをpublic resultへ追加した。production `preflight --request-stdin`はそのrequestと一致するbounded strict V4 signed envelopeだけを受理し、fresh validated preflightから再導出できるbindingを照合する。fixed production public trust rootのstrict load／P-256 verification後、同じdeny-write/delete trust lease内でirreversible `CreateNew` claim、final trust/time check、V4 protected initializationまたはauthenticated V4 recoveryだけを実行する。signed preapproval evidence digestとfresh full preflight manifest digestは別の証拠としてV4 intentへ独立にbindし、V2 grant変換、V2 initialize／cleanup fallback、trust-file auto-enable、caller boolean、generic selector、workflow advance、OS mutationは追加していない。temp root／fixture key／synthetic grant・claim・journalだけのsource-only検証であり、実public trust root／private key／signed grant／RunId／claim、production initialize、driver／device／service／registry／certificate／BCD／TESTSIGNING／Secure Boot／BitLocker／HVCI/KMCI／reboot／audio mutationは`NOT_EXECUTED`、production readinessとlive acceptanceは`NOT_PROVEN`である。

## Gitと納品

- local commit: 論理単位ごとにtestと独立レビュー後に行う。
- push: exact private canonical repositoryへの通常pushは、repository/branch、全diff、secret、certificate/private key、machine固有情報、raw log、generated binary、signed package、unrelated file、test、worktreeを確認後に実行し、remote HEADとCIをread-backする。
- 公開: repository Public化、release、package、binary配布は別の明示承認なしに行わない。
- 最終報告: 実在するCable、実機で通った音声方向、通常環境への影響、未確認の署名・配布条件を分ける。

- 2026-08-30のTPM-backed Owner trust administration candidateでは、readinessへ`Win32_Tpm.SpecVersion`とread-only NCrypt provider/P-256 capabilityを追加し、unknownをfalseへ昇格しない。fixed CurrentUser `Microsoft Platform Crypto Provider`、`ECDSA_P256`、non-exportable、signing-only、non-machine key policyと、そのexact keyだけをopenしてpublic SPKI digestをtrustへ再照合するproduction signer sourceを追加した。production inspect／prepare／dry-runはfixed trust／claim／manual／residue／key stateをread-onlyで読み、完全なfuture mutation planを返すが、CLI mutation surfaceは持たない。injected coordinatorはinitial provisionおよびkey-loss destroy-and-reprovisionを、exclusive lease下のexact recheck、exact requestを結ぶPREPARED ledger、TPM monotonic epoch advance、RETIRING、old trust retire、old key destroy、new key／trust、readback、COMPLETEの順へ固定した。PREPARED直後とTPM増加直後を含む全mutation境界のcrash-resume、lease取得時のclaim／trust digest／epoch drift拒否、live SPKI再計算、old trust＋old key＋file ledger restore拒否をsynthetic providerでtestする。TPM NV production anchor／mutation portとexisting V4 authority admissionの接続は未実装であり、file-only fallbackは禁止する。実key／trust／grant／claim／RunId／production root、driver／device／security／audio mutationは`NOT_EXECUTED`、live authority／acceptanceは`NOT_PROVEN`である。詳細は`OWNER_TRUST_PROVISIONING_V1.md`を正本補助として読む。

- 2026-08-31のR1 anchor-admission interlock sliceでは、production V4 authorityへ`IOwnerTrustAdmissionSourceV1`の共有leaseを必須注入し、fixed trustでのgrant検証後かつrecovery調査／不可逆claim前にfresh snapshotをstrict照合する。TPM anchor／COMPLETE ledger／pending不在／epoch／active non-retired root／trust document digest／live P-256 SPKI digest／provisioning request digestをloaded trustへbindし、共有leaseを新規claimまたはauthenticated recoveryからprotected-journal処理完了まで保持する。provisioning mutation portは同じsource契約のexclusive側を実装するため、共有lease中は`PREPARED`／epoch advance／`RETIRING`を開始できない。production anchor readerは未実装なのでProgramは明示的Unavailable sourceへ固定し、trust-file-only、V2、caller boolean、file-only fallbackを持たない。temp trust／synthetic anchor／temp journalだけのsource-only testであり、実TPM／key／trust／grant／claim／RunId／production root、driver／device／service／registry／certificate／BCD／TESTSIGNING／Secure Boot／BitLocker／HVCI/KMCI／reboot／audio mutationは`NOT_EXECUTED`、production readinessとlive acceptanceは`NOT_PROVEN`である。

- 2026-08-31のR3 disposable TPM NV probe sliceでは、production indexと分離したfixed index `0x018ECDB7`に対するread-only inspect／prepareと、公開CLIへ接続しないinternal execute／cleanup compositionを追加した。fresh absence、source commit／tree、state／plan digestへexact bindし、最大define 1、increment 2（opaque baseline初期化1＋exact baseline+1検査1）、undefine 1を固定する。protected run-owned append-only ledger、ledger外のnever-delete operation-claim、global exclusive lease、operation-specific one-use capabilityをTPM submit直前に消費し、各mutation前のdurable started record、first-failure stop、crash後のread-back-only reconciliation、undefine no-retry、old rollback-candidate rejection、absenceまたはResidualIncidentをsource testで固定した。Programのproduction authority、production index `0x01B3D20F`、key／trust／grant／claimはUnavailable／未接続のままである。実TPM、Owner auth、key／trust、driver／device／service／registry／certificate／BCD／TESTSIGNING／Secure Boot／BitLocker／HVCI/KMCI／reboot／audio mutationは`NOT_EXECUTED`、live permission／cleanup／production readiness／acceptanceは`NOT_PROVEN`。Owner判断packetは`docs/WVAC_TPM_NV_DISPOSABLE_PROBE_DECISION_V1.md`で、largest counter historyが完全にはrollbackできないriskとR4の別承認境界を正本化した。
- 2026-09-01のR4 approval-packet hardening sliceでは、review済みbuildへ埋め込んだsource commit／tree、内部生成UUIDv4 `runId`、runId-salted machine／executor digest、internal one-use capability contract、fresh exact-index stateをrequest／state／plan／protected ledgerへ必須bindした。read-only `prepare-disposable-tpm-nv-probe-approval`だけを公開し、packet pathからinternal execute／cleanupへ到達させない。packet生成はread-only `NV_ReadPublic`と条件付き`NV_Read`をTBSへsubmitし得るが、TPM mutation submitは0である。raw `MachineGuid`／machine name／Windows user SIDは出力せず、packet前後のstable read、execute開始時のstable read、各mutation submit直前のfresh readを要求する。stale state、wrong machine／executor／source／capability、unstable identity、reused runId、submit直前driftはfake channelでfail-closedにし、pre-ledger mismatchはrecord 0／TPM mutation submit 0、submit直前driftは`SubmitAttempted=false`を検査する。embedded source pairは監査済みbuild-supplied pinであってbinary単独のGit provenance証明ではなく、machine bindingも同じWindows install identityの証拠であってphysical TPM identityではない。production authorityは`Unavailable`、実TPM mutation／R4 probe／key／trust／grant／claim／driver／device／security／audio mutationは`NOT_EXECUTED`、live permission／cleanup／production readiness／acceptanceは`NOT_PROVEN`のままである。
- 同日のR4 failure-telemetry sliceでは、旧failure V1が複数の`approval_required`分岐を区別できなかったため、V2へstage、privacy-safe observed state、fixed TPM status、TBS／TPM code、identity mismatch component、返却済み`SubmitAttempted`に基づくread-only submit件数を追加した。packet preparation専用のwrapperはread methodだけをforwardし、mutation methodを常にsubmit前拒否する。raw machine／executor identityとそのbinding digestをfailureへ出さず、TBS result回収前のinspect中断だけはmay-have-submittedを保守的に維持する。synthetic test／review済みbuildからのOwner承認済みsingle read-only packet生成までは別gateであり、実TPM mutation、R4 execute／cleanup、key／trust／grant／claim、driver／device／security／audio mutationは引き続き`NOT_EXECUTED`、production readiness／acceptanceは`NOT_PROVEN`とする。
- 同日のTPM HANDLE disambiguation sliceでは、実packet failureで観測したbare `TPM_RC_HANDLE` `0x0000008B`を直接不在へ昇格しない。`0x8B`またはhandle-1 `0x0000018B`のexact error時だけ、fixed indexを開始property、count 1とするread-only `GetCapability(TPM_CAP_HANDLES)`を1回submitし、空一覧または次のNV indexだけなら`Absent`、exact index列挙なら`IndexConflict`、malformed／lower／wrong capabilityはfail-closedとする。これは既存indexがdisabled hierarchyに隠れる場合を不在と誤認しないためで、ReadPublic成功や別errorではcapability queryを送らない。Ownerはindependently reviewed・private-pushed・remote-readback済みの新revisionごとに、fresh pinned buildからread-only packet commandを最大1回生成するstanding authorizationを付与した。同revision retry、R4 execute／cleanup、define／increment／undefine、production index、TPM／Windows／driver／audio／ChappyJoin変更は含まれず、成功packetまでR4 execute承認を求めない。
- HANDLE fixの最初のreview済みrevision `438d3530`ではread-only Packet state判定自体は`absent`まで到達したが、成功JSONの実送信一覧が条件付き`GetCapability`を開示せず、未送信の条件付き`NV_Read`を載せていたためR4判断へ流用せず無効扱いとした。同revisionは再実行していない。成功packetは実際に送信したexact `NV_ReadPublic`と`GetCapability`だけ、submit count 2、TPM mutation submit 0を出すようtest-firstで修正し、新しいreview済みrevisionだけを次のsingle generation対象とする。
- 同日のR4 exact execute-host repairでは、OwnerのR4本実行承認後のpreflightで承認済みrevisionにpublic execute commandが存在しないことを確認した。internal coordinatorをreflection／friend assembly／臨時harnessで呼ぶ回避はreview済み境界外なので実行せず、TPM mutation submit／ledger作成／cleanup 0件のままsource修正へ戻った。exact `execute-disposable-tpm-nv-probe-approved --approval-packet-stdin`だけを追加し、成功packet全体のstrict field set、source／tree、runId、request／state／plan／machine／executor／capability binding、fixed index、actual read-only command一覧、mutation上限1/2/1、ordered operations、failure／residual policyをrunner開始前に検証する。Windows管理者確認もproduction ledger／TPM channelより前に行い、非昇格は`elevation_required`／`NOT_EXECUTED`とする。fixed production factoryから既存coordinatorだけを呼び、standalone cleanup、generic command／index／path、retryは追加しない。terminal evidenceはexclusive lease内でfull historyをsnapshotしてからlease解放し、actual mutation submit 1/2/1とabsence確認が揃う場合だけPASSとする。cleaned failure／residual／outcome unknownを分離し、PASS受理にはexit code 0とexact 1件のcomplete canonical result JSONを必須とする。missing／partial／malformed／multiple stdoutまたは非0 exitは`OUTCOME_UNKNOWN`、再実行禁止、incidentとし、output failure後に同じstreamへ別JSONを追記しない。sourceとcapability contractが変わるため旧packet／承認bindingは流用せず、independent review、private push、remote read-back、clean pinned build後にcurrent packetをstanding authorizationで1回だけ生成し、そのexact bindingの最終確認前に実行しない。実TPM mutationは引き続き`NOT_EXECUTED`、live permission／cleanup／production readiness／acceptanceは`NOT_PROVEN`である。
- 2026-09-01のR4 live runは、define前のexact absence、define submit 1、同invocation read-backでのindex存在、increment／undefine submit 0を観測した一方、defineのTBS／TPM responseとclassificationをdurable保存できず、run ownershipを証明できない`RESIDUAL_INCIDENT`になった。retry、追加TPM inspect、manual cleanup、undefineを禁止し、現在indexを隔離継続する。将来sourceでownershipを遡及証明したと扱わない。同日strategy V2ではR4をWVAC core critical pathから外し、Programからpacket／execute dispatchを削除した。managed-local、raw-NV research、Unavailableを別security profileとして固定し、全profileをproduction disabledに維持する。future raw-NV V2はmutation intent／outcome、`ExplicitRejected`／`OutcomeUnknown`、run固有ownership proof、read-only reconciliation、one-use approved recovery surfaceをactual TPMへ未接続のpure modelとfault injectionで固定した。実TPM／current ledger／key／trust／grant／claim、Windows Security、driver／device／audioへの追加操作は`NOT_EXECUTED`、production readiness／acceptanceは`NOT_PROVEN`である。
- 2026-09-01のC1 invariant-abort source gateでは、dispatcherが既に選択していた`RecordAssetInvariantAbort`をproduction executorへ専用接続した。fresh authenticated replayでactionを再照合し、未完了mutationがない場合は固定payloadのabortをdurable化する。certificate、signed assets、BitLocker、Secure Boot、TESTSIGNINGの部分mutationでは既存typed readback／facadeだけを使い、selectorを伴う`pass=false` completionと`FailureRecorded`を記録する。続く既存`RecordFailureAbort`後もselectorを保持し、既定順rollbackへ進む。unknown／invalid readbackはrecord不変の`AppendFailureNoRetry`、atomic commit後例外はfresh exact postconditionだけを受理して再appendしない。fake port／temp protected journalだけのsource-only selftestであり、実TPM／current ledger／key／trust／grant／claim、Windows Security、driver／device／audio操作は`NOT_EXECUTED`、production readiness／live acceptanceは`NOT_PROVEN`である。次のWVAC core laneはC2 First Sound source-validationである。
- 2026-09-02のC2-T1 transport contract closureでは、actual kernel wrapperをhost-side kernel shimで実行し、`Get(A/B)`、per-cable lock/storage、block reason、status mapping、A/B独立counterを固定した。WaveRT frame advance、fractional carry、clamp、DMA wrap、paired RUN／STOP resetとgenerationをproduction streamが使うportable helperで実行test化した。non-frame-aligned EOS/write positionを拒否しないgapだけをfirst-failから最小修正した。x64 Release packageはwarning 0／error 0、full suiteはcore 145/145、native 3/3、C# Release selftest 3/3でPASSした。driver install、device、endpoint、audio、TPM、Windows Security、rebootは`NOT_EXECUTED`、live acceptanceは`NOT_PROVEN`、CIは`NOT_CONFIGURED`である。次のWVAC core laneはC2-T2 Four-role topology and LiveAudio contract closureである。
- 2026-09-02のC2-T2 four-role topology／LiveAudio contract closureでは、`minipairs.h`、topology／wave table、INF、`EndpointSet.cs`を1つのrelational contractとして読み、exact 4 role、Cable A/B、48 kHz／16-bit／stereo、flow、GUID／name、各role 5 interface、never-defaultを固定した。role／GUID／flow／format／default policyの片側driftをmutation testで拒否する。README／runbookはanonymous binary digest-key pipeだけへ同期し、target-absent exit 4をdiagnosticとしてendpoint／audio PASSから分離し、最初のtrialを`short-shared-a`（shared／Cable A／10秒／observer 60秒）へ固定した。capture analysisへcooperative cancellationを通し、fixed native childのready signal後にcancelしてstdout／stderr drainとouter Job空を確認する。inheritable sentinelはnamed eventのobject identityで照合し、handle数値の再利用を漏えいと誤判定しない。x64 Release packageはwarning 0／error 0、full suiteはcore 149/149、native 3/3、C# Release selftest 3/3でPASSした。driver install、device、endpoint、audio、TPM、Windows Security、rebootは`NOT_EXECUTED`、live acceptanceは`NOT_PROVEN`である。次のWVAC core laneはC2-T3 Current Release package and provenance closureである。
- 2026-09-06のfixed First Sound child port source sliceでは、既存ProofOperatorのpin-bound／kill-on-close process sessionへ`LiveAudioFirstSound`を追加し、内部selectorとaudited 32-byte digest keyから固定`Wvac.LiveAudio first-sound --selector-stdin` requestだけを一度構成できるようにした。strict public result、固定step順、producer-consistentなexit／defaults／verdict、完全終了・drain・空stderrを検証し、owned key／stdin／secretをzeroizeする。新しいapproval、Run ID、card、ledger、public CLI、process launcherは追加していない。L0 `IFirstSoundConnection`と既定disabled compositionには未接続のため、実child、driver／device／audio／Windows Security操作は`NOT_EXECUTED`、`routeReadiness=NOT_PROVEN`、live acceptanceは`NOT_PROVEN`である。
