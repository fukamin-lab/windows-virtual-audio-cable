# Windows Virtual Audio Cable — Project Seed

このファイルは、汎用Windows OSS Virtual Audio Cableの目的、完了条件、書込み範囲、制約、検証方法を保持する正本である。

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
- x64検証端末へ公式Visual Studio WDK Build Tools componentとMSVC x64/x86 Spectre-mitigated librariesを導入済みである。
- Microsoft WDK／SDK NuGet 10.0.26100.6584は本人確認後に取得し、3 packageの署名を検証済みである。
- x64検証端末のtoolchainはVisual Studio Build Tools 17.14.39、MSVC 14.44.35207である。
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
- 親taskは、意味のある受入単位完了、material blocker／phase変更、または長大／圧縮済みtaskから大きな一括system mutationへ入る前のsafe checkpointで交代し、一括scopeを完全復元した後もrotation候補とする。前回handoff後の自動context compressionが2回以上なら次のclean checkpointで必ず交代する。checkpointには該当する実装・targeted/full test・独立review・blocking finding解消・正本同期に加え、commit・exact private canonical push・remote HEAD read-back・clean worktreeが必要である。dirty／unreviewed／unpushed状態またはactiveなsystem mutation／rollback／一時security/audio状態では交代せず、承認済みWindows mutationから完全復元までを1 taskが所有する。outgoingはcompleteかつ簡潔なHOUGA Task Packetをexisting handoff／task-creation機構で渡してwriterを放棄し、incomingはlive remoteとprivacy-safe実機baselineをread-only照合後だけ唯一のwriterとなり、同じGoalと同じ親modelを継続し、task変更だけを理由にmodel品質を下げない。このrotationはstanding-authorizedであり、既存Owner境界を変えない。

## Open Questions

- x64実機での4 endpoint状態・表示名、実音声結果
- test signingから配布用署名へ進む場合の主体、費用、公開範囲

## Research Needed

- pinned SysVAD sourceの依存closure、build構成、HVCI制約をsource単位で確認する。
- x64実機でendpoint列挙、5分/30分連続伝送、Cable A/B分離、overflow/underrun/reset、既定device不変を実測する。
- Windows Driver Verifier、CodeQL/静的解析、必要なHLK項目の範囲を確定する。

## Suggested Next Mode

HOUGAで、provenance固定→user-mode transport/isolation test→driver source/buildに加え、以前の本人承認下でHVCI有効のx64実機におけるtest signing／PnP install／driver startまで確認した。bounded 30分streaming verifier、privacy-safeなexact endpoint/root/runtime-published-INF attestor、ProtectedReceipts V2、journal-only durable authority、privacy-key pipe、fixed child containmentとBitLocker／preliminary reboot prerequisiteはsource／pure test／warning 0 build／target不在のread-only smokeまで進んだが、installed targetのattestation PASSは未実施である。現在は既知のOperator／ProtectedReceipts hard gateだけを閉じ、Release／full test／integration／independent review／正本同期後にclean private-main checkpointとfresh pinを作る。source変更前のOwner承認は新しい実行対象へ流用せず、fresh pinとexact mutation／rollback deltaを提示した別の明示承認後だけproduction preflightとsingle installへ進む。新しいproof frameworkや実failureに無関係なgeneralizationを実機run前の必須条件へ増やさず、実音声成立前にUI高度化へ戻らない。

## 完了条件

- Windows 11 x64で4 endpointが列挙され、Cable A/Bを独立して選択できる。
- 各Playbackへ入力した既知PCMが対応Recordingから一致して得られ、反対Cableへ漏れない。
- shared／exclusive × Cable A／Cable B／simultaneousを、short 10秒→5分300秒→30分1,800秒の順で各1回、合計18のcase別real-device trialとして通し、reset、underrun、overflowで停止・破損・自己増幅しない。
- HVCI有効環境でdriver loadが拒否されず、少なくとも対象の静的検査と実機smokeを通る。
- install前後で既定speaker/microphoneを勝手に変更せず、uninstall後に通常音声環境を復元できる。
- README、license、third-party notices、exact provenance、build/test手順、既知の制約が揃う。

完了と見なさないもの:

- user-mode mockだけ、build成功だけ、endpoint列挙だけ
- 1本のCableだけ、Cable A/Bが内部状態を共有する実装
- ChappyJoin専用名・専用protocolへ密結合したdriver
- sourceを伴わないbinary、未確認の署名・HVCI・実音声経路

## 実行方法

- Execution mode: `houga`
- HOUGA: `C:\dev\fukamin\company\operations\houga\AGENTS.md` の実行・検証契約を使う。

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

## Gitと納品

- local commit: 論理単位ごとにtestと独立レビュー後に行う。
- push: exact private canonical repositoryへの通常pushは、repository/branch、全diff、secret、certificate/private key、machine固有情報、raw log、generated binary、signed package、unrelated file、test、worktreeを確認後に実行し、remote HEADとCIをread-backする。
- 公開: repository Public化、release、package、binary配布は別の明示承認なしに行わない。
- 最終報告: 実在するCable、実機で通った音声方向、通常環境への影響、未確認の署名・配布条件を分ける。
