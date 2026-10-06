# Windows Virtual Audio Cable

> **現在の状態 (2026-10-06): `WITNESSED AUDIO CONNECTION SOFTWARE VALIDATED / FIRST SOUND NOT_PROVEN`**
>
> **OwnerのWindows 11で使えることは、まだ確認できていません。通常導入用の署名済み配布物はありません。**
> WaveRTの早すぎるpacket通知、EOS後の余分な転送、capture時刻を修正し、現行sourceの
> Release／Debug、core 189件、native 4件、C# 3 project、S2のsoftware検証を完了しました。
> 実機への導入、4 Active endpoint、shared open、A/B実PCM、5分、復旧は未実行です。
>
> 9月11日に同定した残存試験鍵は回収未実行で、今回その現在の存在を再読取りしていません。
> [回収正本](docs/WVAC_SIGNER_RESIDUAL_RECOVERY.md)の凍結候補とone-shot記録を維持します。
> Ownerは本人立会い方式を選び、接続実装とソフト検証を指示しました。
> coordinatorから固定First Sound child portへの接続を実装し、synthetic検証を通しました。
> 実機用platform操作・承認後の構築は未接続です。A1／L0はdisabledを維持し、実機操作は別承認です。
> [実行計画](RELAY_IMPLEMENTATION_PLAN.md)、[検証結果](docs/WVAC_SOFTWARE_VALIDATION_20261002.md)、
> [実機操作の準備と承認境界](docs/WVAC_OWNER_HARDWARE_CHECK_REQUEST.md)を参照してください。
> C2-T3、18 trial proof、TPM NV、Owner Trust、停止済み署名probeは自動再開しません。

Windows 11 x64向けの、汎用・独立2系統のOSS Virtual Audio Cableです。

## 提供する経路

| 入力側 | 出力側 | 内部状態 |
|---|---|---|
| `Virtual Cable A Playback` | `Virtual Cable A Recording` | Cable A専用 |
| `Virtual Cable B Playback` | `Virtual Cable B Recording` | Cable B専用 |

Playback endpointへ書かれた48 kHz / 16-bit / stereo PCMを、同じCableのRecording endpointから読み出す設計です。A/Bはbuffer、spin lock、position、generation、counterを共有しません。

## 利用・導入・削除の現在地

対象はWindows 11 x64です。通音確認後は、送信アプリの出力にA Playback、受信アプリの入力に
A Recordingを選びます。Bも同様です。この説明は意図する使い方であり、今回の実機確認結果ではありません。
250 msは各Cableのbuffer容量です。実測遅延ではありません。shared modeでのWindows側の変換と、
driverが直接受理する48 kHz・16-bit・stereoは区別します。

現在の`driver/out/package/Release/Package/`は開発検査用の未署名INF／SYS／CATです。
ダブルクリック導入や通常利用者向けinstallerは提供していません。利用者用packageにSDK／WDK／Nodeや
独自の本人認証基盤を要求する設計にはしません。

導入sourceは`InstallWindowPort`でroot device作成とpackage staging/installを分けています。
`devgen`によるrun固有instanceの作成後、対象INFを`pnputil`で関連付け、read-backします。
packageの追加だけでdevice作成や4 endpointの利用成功とは扱いません。
削除sourceはrun固有root instanceを除去し、帰属確認したpublished INFだけを削除します。
既存の`DriverPackageRollbackPort`等で不明な帰属・使用中・再起動待ちを停止条件として扱い、
force削除や通常device／既定音声の変更は行いません。これらはsource/selftestの確認で、今回の実機削除成功ではありません。

実行は、署名経路・exact package・security/audio baseline・復旧方法を揃えた別承認後です。
困ったときは残りの試験を止め、再installや広い名前一致の削除をせず、
[既存runbook](docs/WVAC_FIRST_SOUND_GATE_S2_RUNBOOK.md)と回収正本へ戻ります。
従来S2 bindingは旧成果物に固定されており、今回のpackageをそのまま受理しません。

通常配布はSecure Boot／HVCIを維持しTESTSIGNING不要の経路を目標とします。
local test signingは限定試験用です。Microsoftの現行資料では新しいkernel driverにはDev Portal署名が必要で、
EVを関連付けたPartner Center、attestationによるテスト配布、HLK／WHCPとWindows Update配布を区別します。
推奨はFirst Sound後に対象Windows版のHLK／WHCP経路を確定することです。EV購入・申請・公開は未実施です。
根拠: [署名方針](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/kernel-mode-code-signing-policy--windows-vista-and-later-)・
[署名要件](https://learn.microsoft.com/en-us/windows-hardware/drivers/dashboard/code-signing-reqs)・
[attestationの用途と制限](https://learn.microsoft.com/en-us/windows-hardware/drivers/dashboard/code-signing-attestation)（2026-10-05確認）。

## Reset前までに記録された技術状態

- Project登録、license、exact upstream pin、27-file SysVAD allowlist import: 完了
- kernel用Cable transportとSysVAD製品fork: WDKでcompile・link確認済み
- 実行可能なtransport semantic reference tests: 実装済み
- 同じportable C++ coreを使うnative test: Visual C++ x64でbuild・実行済み
- 4 endpoint table、既定device化を禁止するINF、x64 build定義: source実装済み
- WDK 10.0.26100.6584での診断用x64 build: Debug／Releaseともwarning 0
- Spectre対策を有効にしたx64 build: Debug／Releaseともwarning 0で確認済み
- x64実音声ハーネス: locked restore、warning 0 build、自己試験、未導入時のfail-closed、状態別visibility診断まで確認済み
- test signing／driver load: HVCI有効のx64実機でPnP install・start成功を確認済み
- 4 endpointの使用可能化、Cable A/B実音声、自己ループなし: 未確認

正規sourceから生成するbuild成果物は未署名のままです。過去には本人承認下で隔離したrun copyだけをtest signingしてx64実機へ一時導入し、HVCIを有効に保ったままdriver startまでは確認しました。4 endpointのActive列挙と実音声はまだ成立しておらず、driver load成功だけを実音声成立とは扱いません。

## Transport規約

- format: 48,000 Hz / signed 16-bit / 2 channels / 4 bytes per frame
- per-cable capacity: 250 ms = 48,000 bytes
- overflow: 最古の完全frameから破棄し、最新音声を保持
- underrun: 不足分をzero-fill
- reset: bufferをzero-fillし、offset/availableを0へ戻し、generationを更新
- copy protection: bufferを即時消去し、Playback書込みを拒否、Recordingは無音
- lifecycle: active read/writeがない状態だけでinitialize/destroyする
- DISPATCH_LEVELで呼ぶ場合、read/write元のbufferはnonpagedかつresidentでなければならない
- miniport統合では、streamがminiportとadapterを参照保持し、timer/DPC停止後に参照を解放する。PnP stop/removeでは先にtransportを利用不能化し、最後のadapter解放時に破棄する

## ローカル検証

Node.js 22または24 LTS、Visual C++ x64 Build Tools、.NET 10 SDKで実行します。

```powershell
npm test
```

このtestはtransport契約、A/B分離、provenance境界に加え、`tests/native/cable_ring_core_test.cpp`をx64 native codeとしてbuild・実行し、`Wvac.LiveAudio`、`Wvac.ProtectedReceipts`、`Wvac.ProofOperator`をRelease buildしてpure `selftest`を実行します。さらに`Wvac.FirstSoundGateS2`を別laneでRelease buildし、OS tempだけを使うDPAPI／Owner+SYSTEM ACL／write-before-mutation／fresh-process resume／unknown outcome／cleanup read-back selftestを実行します。C# laneだけを再実行する場合は`npm run test:csharp`、S2 laneだけなら`npm run test:s2`を使います。native／C# testはWDK build、driver install、実endpoint、実音声の代替ではありません。

全体入口は`tests/run-software-tests.ps1`です。長い継承PATHでnested npmが失敗しないよう、
起動時に見つかったNode／.NET／GitとWindows toolのPATHを子process内だけに設定し、終了時に戻します。
Windows PowerShell 5.1で各laneを順に呼び、最初の失敗で終了します。.NET開発証明書の自動生成を抑止します。
native 4件目は実際のWaveRT method bodyを抽出したhost試験で、OS／DPC／IRQLは模擬です。
別working directoryからは、このscriptの絶対pathを`powershell.exe -File`または`pwsh -File`へ渡せます。
今回PS 5.1、PS 7.6.6で入口fixtureを確認しました。空白・日本語を含むcheckout全体でのWDK／full suiteは未検証です。

driver buildはVS 2022 Build Toolsの**x64 MSBuild**と、Project-localのWDK／SDK `10.0.26100.6584`を使用します。
Nodeは契約検証、.NET 10はuser-mode harness、WDK／SDKはkernel driverとINF／CAT検査に必要です。
既存の`packages.config`の3 pinをrestoreし、NuGet署名を確認してから実行します。

```powershell
# repository root。$msbuild は vswhere で確認した MSBuild/Current/Bin/amd64/MSBuild.exe
& $msbuild driver/VirtualAudioCable.sln /t:Rebuild /p:Configuration=Release /p:Platform=x64 `
  /p:RestorePackages=false /p:Restore=false /p:SignMode=Off /p:ImportToStore=false `
  /p:InstallMode=None /p:EnableVerifier=false /m:1 /nr:false
# Debug確認は /p:Configuration=Debug に変更する
```

buildは導入・署名・store importを行いません。INF／SYS／CATは`driver/out/package/<Configuration>/Package/`、
今回の検査ログ・hash・source対応は`out/product-hardening-20261004/`に保存します。
build失敗はMSBuild log、検証失敗は最初に失敗したlaneを確認し、security設定変更で回避しません。

Gitのwhitespace検査は新規の製品sourceへ適用します。byte単位で固定するMS-PL本文とSysVAD raw blob、および上流との差分を読みやすく保つSysVAD由来のproduct forkだけは、`.gitattributes`の固定pathで行末空白検査から除外します。新規Cable table、transport、INF、testは例外に含めません。raw snapshotはSHA-256検査でも保護します。

### Source-artifact provenance V2

`tools/WvacSourceArtifactProvenance.mjs`のV2 recordは、Git commit/treeと固定policy pathのraw Git blobをsource authorityとします。checkoutのLF/CRLF bytesはauthorityへ使いません。fresh A/B snapshotについては、既存のsolutionとC# selftest entrypointを固定adapterから呼び、build前後のtracked working bytesが同一であること、保持artifactのdigest、実行したexact selftest binaryの前後digestだけをprocess evidenceとして記録します。

このrecordはcompilerが実際に読んだ全file、transient mutationの不存在、hermetic/reproducible build、repository外inputの完全closure、external trust、hardware/driver/device/audio、real operation、Private Alpha readinessを証明しません。V1 recordはauthorityとして受理せず、V2へのhash-only変換も行いません。

## Buildと実機検証のgate

現在のgateは、current sourceのfresh WDK x64 Release buildと必要test／package検査、
exact／composite FriendlyNameに依存しない強い4 role分類、
shared A→B→simultaneous→5分同時のFirst Soundです。
以下のC2-T3、18 trial、Owner Trust関連記述は既存sourceと履歴の説明であり、現在の
critical pathや実機操作の実行権限ではありません。

対象toolchainは、Visual Studio 2022用WDK 10.0.26100.6584です。`packages.config`と`Directory.Build.props`でWDK／SDKの3 packageを同じ版へ固定し、復元したNuGet packageのMicrosoft署名とNuGet.org連署を検証しています。生成物の署名は既定で`Off`です。driver install、test signing、HVCI設定変更、再起動は別の明示確認後に実施します。

2026-09-04のGate S0はcommit `d00cef917eb16c1c248002acaf58c623255f7795`からfresh
`Release|x64` package、core 149件、native 3件、C# 3 projectをPASSしました。Gate S1では、
package帰属済みsnapshotのDeviceDescriptionまたはInterfaceFriendlyName、ReferenceString、flow、
Active stateを照合する4-role resolverと、`first-sound --selector-stdin`の固定coordinatorを追加しました。
順序はshared open-only A/B、10秒A/B/同時、300秒同時、stop/residualで固定し、最初のFAILで停止します。
source／contract検証はcore 156件、native 3件、C# 3 projectをPASSしています。open-onlyは
AudioClientをshared初期化して閉じるだけでPCMを送りません。実driver導入、実endpoint、実open、
実PCM、5分連続、rollbackは未実行のため、live verdictは`NOT_PROVEN`のままです。

Gate S2は、S1 source commit/treeとS0 artifact commit/tree/manifest/3-file hashを別々に固定する
`Verify-WvacFirstSoundGateS2Binding.mjs`、匿名inventoryに6 default roleと全Active endpointの
read可能なmaster volume/muteを含めるread-only collector、fixed-family orphan machine CNG key検査、
typed private recovery cardを追加しました。cardは永続的なforward-close、per-run排他、revision照合、
早期rollback、未解決obligationのfinal復元拒否、2 stable sample後だけのcleanupを固定します。
保護したexact prepared copyから管理者Windows PowerShell 5.1を別processで2回起動し、固定security
baselineとfield安定性を判定する入口は
`tools/Invoke-WvacFirstSoundGateS2PreflightPair.ps1`です。詳細は
[`docs/WVAC_FIRST_SOUND_GATE_S2_RUNBOOK.md`](docs/WVAC_FIRST_SOUND_GATE_S2_RUNBOOK.md)を正とします。
machine固有の標本はGitへ保存しません。技術的PASSと現在のOwner recovery access再確認は別条件で、
両方を同じclean/pushed commitへbindしたtask checkpointだけを承認判断へ使います。

Gate L0 M1の`L0ActionPlanner`は、既存RecoveryCardのvalidation、固定operation順、forward-close、
started-state reconciliation、未解決obligation、2 stable sample後だけのcleanup規約を再利用し、
`BeginForward`、`ReconcileStarted`、`BeginRecovery`、`CollectRestorationSample`、`Cleanup`、`Blocked`
のいずれか1つだけを返します。cardを更新せず、公開commandや永続stateを追加しません。

M2の`L0Coordinator`は、既存cardを唯一の永続状態として一度にそのdecision 1件だけを処理します。
Beginはcardを`started`でdurable saveしてから注入portを呼び、port例外後はstarted cardを残して
reconciliationだけへ戻します。`outcome_unknown`後の前進再試行、未解決obligationを残した
final restoration、二標本前のcleanupはcard自身の規約どおり拒否します。port実装はselftestのfakeだけで、
public command、実machine接続、実card／Run ID、別ledgerはありません。

M3では、前進6操作だけを受け付ける`L0FixedForwardPort`と、将来の実装を注入するだけの
`IFirstSoundConnection`を追加しました。M4はこれを拡張し、6 recovery operation、forward/recoveryの
started-state reconciliation、`final_restoration`だけのstable restoration sampleを固定enumで渡します。
`L0ProductionComposition`は既定でdisabledのままで、coordinatorを生成せず、approval readinessを含む
connectionを呼びません。source selftestでのみ有効化しても、技術的preflightと現在の回復手段確認が両方
揃わなければcoordinatorを作りません。これはOwner承認や実行権限ではありません。公開command、
L0からProofOperatorへの接続、OS API、実card／Run ID、approval、実machine操作は追加していません。

次のsource-only sliceでは、ProofOperator内に一度だけ使える固定First Sound子process portを追加しました。
既存pin-bound／kill-on-close sessionから`Wvac.LiveAudio first-sound --selector-stdin`だけを呼び、
strictな公開結果、固定step順、終了／drain、exit code、default endpoint不変性を検証します。これはまだ
L0の`IFirstSoundConnection`実装ではなく、既定disabled compositionから到達できません。実child process、
実endpoint、実音声は`NOT_EXECUTED`で、`routeReadiness=NOT_PROVEN`のままです。

`third_party/sysvad`はbyte単位で固定した上流raw snapshotです。`driver/sysvad`はそこから派生した製品forkで、sampleのSaveData、tone generator、APO、sidebandを含めず、4 endpointとCable transportだけへ接続します。製品forkの変更履歴はGit commitで保持し、raw snapshotのhash正本とは混同しません。

最初の診断では、Microsoftカタログから取得したWDK用MSBuild統合fileをproject内の無視対象領域へ展開し、Spectre対策だけを一時的に無効化してcompile問題を切り分けました。この診断成果物はinstall候補にしません。

2026-08-20にWindows 11 x64検証端末へ公式Visual Studio Build Tools 17.14.39、WDK Build Tools component、MSVC 14.44.35207 x64/x86 Spectre-mitigated librariesを導入しました。commit `d79c12d`を、署名検証済みのWDK／SDK NuGet 10.0.26100.6584だけで復元し、`Driver_SpectreMitigation=false`を指定せず、MSBuild警告をエラー扱いにしてDebug／Releaseを再buildしました。評価値は`Driver_SpectreMitigation=Spectre`、compile commandは`/Qspectre`で、両構成ともwarning 0です。

生成した`.sys`はAMD64、INFは`InfVerif /u`と`InfVerif /w`、packageは`Inf2Cat /os:10_25H2_X64 /uselocaltime`をerrors 0／warnings 0で通過しました。正規packageの`.sys`と`.cat`は未署名です。本人承認下の一時試験ではrun-owned copyとrun固有証明書だけを使い、Secure Bootを試験中だけ無効化、TESTSIGNINGを一時有効化し、HVCIを有効のまま維持してPnP install／driver startまで成功しました。その試験時点の次gateは、endpointがmissing・別表示名・Disabled／Unpluggedのどれかを状態別に確定し、4 endpoint列挙と実音声へ進むことでした。現在はbounded streaming verifier、exact endpoint/root runtime attestor、pre-approval state machine、protected receipt contractとexact pin collector／canonicalizerをsource／testとして固定済みです。final clean private-canonical push後のruntime pin captureと独立reviewが次の自律gateであり、attestorの実target PASSと実音声は未確認です。

### 実機PoC直前のread-only確認

`tools/Get-WvacV1Readiness.ps1`は、固定WDK／SDK toolとx64 build packageのhash、対象device／driver package／service／固定file residueの件数、Secure Boot、BitLocker、current-loader BCD、Device Guard、runtime Code Integrity、再起動待ちを読み取ります。出力はnullableな真偽値・件数・固定statusだけで、device instance ID、audio endpoint ID、BCD全文、registry値、pathを出しません。管理者権限がないqueryは`false`と誤認せず、read-succeeded fieldと`null`で未確定を示します。

旧試験scriptが作った固定family `WVAC Test <RunId>`（`RunId`は小文字UUID v4）については、LocalMachineの`My`、`Root`、`TrustedPublisher`だけをread-onlyで走査します。出力するのはfamily走査全体の成否、3 storeを横断したentry件数、公開DERのSHA-256で重複を除いた件数、private keyを持つentry件数だけです。subject、friendly name、thumbprint、公開DER hash、store pathは出力しません。store query、必要propertyの取得、公開DER hashのいずれかが一部でも失敗した場合は、family走査の成否を`false`、3件数をすべて`null`としてfail-closedにします。

このfamily件数は過去run certificateの一意selectorではありません。0件でもfamily外のcertificateや名称を変更されたcertificateがないとは断定できず、正の件数から削除対象を一意に決めることもできません。そのため、過去run-owned certificateの一意selectorは正本化されていないという境界を維持し、`targetCertificateSelectorKnown=false`、対象件数は`null`のままです。family走査結果をcleanup selector、clean-target判定、署名可否、install-readyの証拠には使いません。既定audioは通常ユーザーcontextの`defaults-digest`と`probe`で別途匿名比較します。このscriptは署名、certificate store、driver store、BCD、BitLocker、Secure Boot、HVCI、再起動、既定audioを変更せず、`installReadinessAsserted=false`を維持します。test signingと対象限定install／rollbackは自動installerにせず、本人承認後に各readbackを確認しながら実行します。

2026-08-21のx64 read-backでは、同じscriptを管理者Windows PowerShell 5.1の別processで2回実行し、2標本がfield-stableであることを確認しました。Secure Boot On、TESTSIGNING／`nointegritychecks`要素なし、runtime TESTSIGNING Off、HVCI configured/running、KMCI enabled/strict/non-audit、対象residueとbounded legacy certificate familyは0です。C:はFullyEncrypted／Unlocked／100%ですがProtection Offで、RecoveryPassword protectorは1件ある一方、usable recovery materialへのOwner accessは未確認です。非WVACのclassified pending renameが1件あり`pendingReboot=true`です。`manualSigningPrechecksPass=false`、`installReadinessAsserted=false`のままで、read-backはsystemを変更していません。

### Fresh x64 run contract

pre-approval gateは独立pin reviewの対象をexact `pinSetSha256`へbindし、別のverified setへのreview結果を取り違えた場合も`BLOCKED`にします。collectorは固定Program Files／SystemDirectoryだけからtoolを解決し、hash処理の前後で両private canonical repositoryの状態一致を要求します。承認済みrunでも各reboot後の新processが同じexpected digestを再captureしてから固定path toolを使い、drift時はforwardを止めてsecurity restorationへ移ります。

`src/reference/x64-run-lifecycle.mjs`は、将来のfresh x64試験runが使うmanifest、初期journal record、最終復元read-backを決定的に検査するpure contractです。source commit／treeとpackage／tool hash、別々に取得して完全一致した2つの匿名audio／security sample、全security queryのread-succeeded、recovery password protectorの件数とprivate HMAC digest、Ownerによるrecovery materialアクセス確認、導入前後で同一のtarget scopeと0 residueをexact shapeでfail-closedに扱います。count vectorだけでは無関係deviceの入替を検出できないため、既定endpoint digestと全audio inventory digestの一致も最終復元に必須とします。

このreference moduleはOS query、file保存、command生成、承認判定、証明書作成、署名、BitLocker／BCD／PnP変更、install／rollbackを実行せず、入力証拠の取得主体を認証もしません。`phase`、digest、read-succeededを含む入力はtrusted observerから渡される前提であり、moduleの`PASS`は与えられた値どうしの整合だけを示し、2回の独立取得や過去のlifecycle実行を証明しません。`tools/Get-WvacV1Readiness.ps1`の`installReadinessAsserted=false`も変更しません。

production Operatorのpre-approval compositionは、pin-bound read-only collector、fixed process runner、ProtectedReceipts facade、journal dispatcher、process-local safety stateを接続しています。production step executorは、fresh journalが既存failure、install-window中断、trial中断を検出した場合の固定`guard-failure` abort receipt、run-bound test certificate作成、protected run-owned signed package、root device、driver package、certificateの通常rollback、およびcertificate作成開始後とroot device／driver package／certificate rollback開始後のfail-closed reconciliationを実装しています。root device rollbackはauthenticated selectorをprocess内だけで保持し、attemptをdurable化した後、exact instanceと固定Hardware IDを再照合してSetupAPI/NewDev `DiUninstallDevice`を最大1回呼び、新しい`HDEVINFO`によるexact-instance readbackを行います。reboot要求なしのfresh absenceだけを`reconciled`としてactive mutationから外し、`NeedReboot`、native failure、selector mismatch、残存またはreadback不明は`unresolved`としてactiveのまま保持します。driver package rollbackもattemptを先にdurable化し、authenticated lowercase `oemN.inf`、provider／original INF、installed-INF hashを再検証します。fresh two-sample pin sessionで固定PnPUtilをsuspended＋kill-on-close Job内から起動し、許可するargvをexact `/delete-driver`とそのpublished INFの2要素だけに限定します。削除後はexact INFをfreshに再読取りし、process停止を確認できた場合だけ同じsessionでfresh readinessを取得します。process生存を否定できない場合は新しいchildを起動せず、INFのread-only確認だけを行ってreadinessを`Unknown`にします。exact INF、target device／package／service／service key／DriverStore folder／legacy binaryがすべて不在、exit 0、reboot不要の場合だけ`reconciled`にします。exit 3010、containment／process不明、selector hash mismatch、部分残存またはreadback不明は`unresolved`としてpackage mutationをactiveのまま保持し、certificate／securityの独立rollbackへ進んでもfinal restoration PASSを通しません。certificate rollbackはauthenticated full／partial selectorをrun-bound key name、uppercase thumbprint、DER hash、canonical LocalMachine `TrustedPublisher`／`Root`／`My`＋machine CNG key scopeへbindし、attemptのdurable化後だけtyped in-process `X509Store`／`CngKey` portを固定`TrustedPublisher`→`Root`→`My`→`CngKey`順で最大1回呼びます。各certificateはthumbprintで選びDERをmutation直前に再照合し、certificate public key、`My`にlinkしたprivate CNG key、standalone machine keyの公開blob SHA-256もprocess内で一致させます。full selectorでcertificate identityを現在のstoreから回収できない場合は、同名同属性の鍵だけを削除せず`unresolved`へ閉じます。family-name scan、shell／generic CLI、argv／env selectorは使いません。partial selectorは記録済みownership flagだけを削除権限にし、独立artifactのbest-effort cleanupとfresh selector-bound readbackを続けます。全対象不在かつAPI uncertaintyなしだけを`reconciled`とし、duplicate、DER／key mismatch、unowned residue、API failure、残存／readback不明は`unresolved`としてcertificate mutationをactiveのまま保持し、signed-assets／security rollbackへ進んでもfinal restoration PASSを通しません。attemptまたはresult記録の中断時はfresh processが同じ削除を再実行せず、commit済みresultだけを受理するか`attempt-outcome-ambiguous`へ閉じます。raw device instance IDはargv／env／public outputへ出さず、published INFとchild outputもpublic result／例外へ出しません。signed-assets rollbackもexact selectorへbindしたattemptを先にdurable化し、DACL／reparse／固定3-file layoutを検査する既存facadeでpackageを削除し、fresh authenticated snapshotが物理的な不在とexact pending attemptを同時に示した場合だけresultを追記します。journal-only abortのcommit前中断も、fresh replayが合成したexact abortだけを受理し、同じactionを再試行しません。certificate forwardはfresh authenticated stateが`CreateTestCertificate`を選んだ場合だけ、run-bound subject／friendly nameとdeterministic machine CNG key nameを内部導出し、`mutation-started`をdurable化してからtyped in-process `CngKey`／`X509Store` portを最大1回呼びます。固定RSA-3072、SHA-256、DigitalSignature、code-signing EKU、non-exportable Microsoft Software KSP machine keyをLocalMachine `My`へ作成し、同じpublic DERだけを`Root`、`TrustedPublisher`の順に追加してfresh exact readbackを行います。失敗または中断後は観測済みfull／partial realizationだけを既存strict selectorへ記録し、fresh processの`ReconcileStartedTestCertificate`はread-backだけを行って作成を再試行しません。shell、generic CLI、argv／env selector、self-test authorityを使いません。Owner承認grantのproduction signing command／public trust provisioningは明示的にunavailableです。production V4 authority source wiringは接続済みですが、同じpublic preflightからsigned assets、security、install、trial、rollbackまたはworkflow advanceを開始しません。今回のsource-only検証はtemp receipt store、fixture key、synthetic grant／claim／journal、fake native、fake process session／readbackだけであり、実trust／grant／claim、production initialize、実機上のcertificate／private key／store作成・削除、device／package、driver／audio／security mutation、実endpoint／実音声は`NOT_EXECUTED`／`NOT_PROVEN`のままです。runbookにある実手順は、clean source／fresh pin／独立reviewだけでは開始できず、public trust provisioning、Owner-held signing、exact scopeの本人承認を別に必要とします。

`src/reference/x64-proof-plan.mjs` schema v3は、その手前で一回限りの手動scopeを固定します。固定target／endpoint identity、fresh certificateとdevice leaf、最大1回のdevice作成・package導入、各mutationとexact inverseに加え、`short` 10秒→`five-minute` 300秒→`thirty-minute` 1,800秒の順で、shared／exclusive × a／b／simultaneousを各1回行う18 trialをdeterministicに生成します。JavaScript planとC# helperは`order`、`id`、`stageOrder`、`stage`、`mode`、`case`、`seconds`、`observerDurationMilliseconds`、`verifyReceiptId`、`observerReceiptId`の同じ10-field normal formとSHA-256 `828c7da9273fca8bbf276c95f7555bd29de85b4ddf127866e80df752f91229b6`を共有し、initialize manifestの`trialMatrixSha256`が一致しなければ拒否します。5分stageのpayloadは合計30分、30分stageは合計3時間で、各trialには別のobserver／final summary／exit／private receipt digestと追加overheadが必要です。同じreview済みsource／package／8 tool pin／default baseline、実monotonic duration、全18 trialのPASSへbindし、`--case all`、短縮／仮想時間／fast selftest、receipt再利用をreal proofとして受理しません。pre-approval gateは`BLOCKED`または`OWNER_APPROVAL_REQUIRED`しか返さず、`READY`／`PASS`／実行権限を生成しません。gateはcallerからRunIdやplanを受け取らず、verified pin setとread-only evidenceだけを評価し、成功時もRunId、target scope、signing request、card、claimを作りません。明示承認後のatomic preparationだけが、同じevidence、source／observer commit・tree、pin、proof operationsへbindしたfresh lowercase UUIDv4、derived target scope、canonical Owner-signing requestを一度だけ生成・耐久化できます。このpost-approval preparationはまだproduction-enabledではありません。pin-bound planの実体化と実行は、Owner承認、Protection On復旧、classified preliminary reboot、post-reboot read-backと同一pin-set再capture後のPhase 1まで行いません。boot/code-integrity、encrypted-volume、BitLocker Protectionを分離し、現在のProtection Offは同じ一括承認で最初にProtection Onへ戻して2回read-backした後だけclassified preliminary rebootへ進めます。実行順・abort・rollbackは[X64_FRESH_PROOF_RUNBOOK.md](X64_FRESH_PROOF_RUNBOOK.md)に固定し、技術gateと一括Owner承認が揃うまで実行しません。

2026-08-29更新: 上記production compositionの旧説明にある`install`と`trial` unavailableは、source sliceとしては解消済みです。fresh `RunInstallWindow`はone-use typed sessionとして、同じ600秒observer child／Job／bindingをREADYからfinalまで保持し、rootとpackageのattemptをOS call前にdurable化した後、固定DevGen／PnPUtil request、fresh selector readback、protected endpoint selector、2回のattested post probe／diagnostic probe、observer final、analyzer selftestを既存journal順で`Trials`まで閉じます。続く`RunOneTrial`はauthenticated `TrialIndex`からcanonical 18-trial matrixの1件だけを内部選択し、同じpin-bound session／Job／bindingでtrial固有observerをREADYからfinalまで保持しながら、exact endpoint selectorとprotected digest keyを使う固定`verify`を1回実行します。READY、verify、observer finalを順にprotected journalへ記録し、1 invocationでtrial boundaryまで閉じます。失敗・例外・cancel・drain不確実は同じinvocationでfixed abortへ閉じ、TrialStep 1/2からのcorrected retryは行いません。selectorを回収できないpackageも再installせず、abort後の固定rollback順で`selector-not-recoverable`へ閉じます。production signing command／Owner-held key provisioningは引き続きunavailableですが、strict V4 verifierとauthority-to-preflight source wiringは接続済みです。この更新はfake typed session／temp protected journalによるsource-only証拠であり、実driver／device／audio／security操作、実endpoint、実音声、5分／30分、Owner承認は`NOT_EXECUTED`／`NOT_PROVEN`のままです。

このinstall source gateは、protected packageのINF／SYS／CAT hashをmutation-start前後の別leaseで一致させ、PnPUtil後にrun固有root devnodeのactual identity、hardware／matching ID、service、provider、DriverInfPath、started stateをCfgMgr32で2回再取得し、同じpublished INFのhashまで一致した場合だけ成功します。childが実行された証拠も必須です。observerのcancel／drain後にJob空を証明できない場合、同じprocessで後続rollback childを起動できないようserviceとexecutorが共有するsafety stateをpoisonします。これらもsource-only contractであり、実機成功への昇格ではありません。

Owner approvalのsource contractはV4へ更新しました。detached grantはexact source／observer commit・tree、pin、preapproval evidence、proof operations、scope、grant ID、期限に加え、signed RunIdとそのderived target scopeへbindし、鍵はnamed NIST P-256 curve OIDまで固定します。public trust rootはpositive revisionを持ち、固定LocalAppData上のlocal fixed NTFS／ReFS、no-reparse、Owner+SYSTEM-only ACLを要求します。consumerはtrust fileをdeny-write/deleteでpinしたままexact claimを`CreateNew`＋write-throughで不可逆にburnし、claim自身のcanonical SHA-256とverifier-minted source／observer commit・tree、pin、preapproval、proof bindingも固定します。fresh wall UTCとmonotonic elapsedの大きい方で期限を再検証し、protected journal initializeだけを行える同期one-use callbackまでleaseを保持します。authorization linearizationは、test hookより後のfinal fresh trust/time check直後にprotected journal initialization callを開始する境界です。source-only adapterはverifierが固定したsource／observer commit・tree、pin、preapproval evidence、proof bindingをfresh validated preflightへ再照合し、signed exact RunIdと再導出target scopeで既存protected journal initializationだけを呼びます。V2 selftest grantへ変換せず、workflow executor、command、path、selector、external OS mutation portを型として持ちません。claim後の初期化にはV4専用のCurrentUser-DPAPI保護intentを追加し、grant／RunId／target／grant binding、claim digest、trust identity、source／observer tree、pin／preapproval／proof、materialized manifest digestを自己hash付きでbindします。final rootを作る前に、grant IDで固定されたprotected sibling stagingへroot lockとintentを耐久化し、同一volumeのno-replace write-through renameでrootへpromoteします。stagingのempty／root-lock-only／fixed-temp／final-intent中断は、directory名から得たgrant IDでself-hashed claimとexact RunId／bindingを認証してから固定leafだけを除去します。root promote後は同じdurable claim、intent、validated manifestを完全一致させ、recoverable digest keyがあれば既存journal規則で初期化を完了し、torn manifest、digest tempまたはrecord-zero tempまでの未認証layoutだけをgrant ID付きV4 tombstoneへ移して削除します。atomic rename済みのfinal record zeroはcleanup対象にせず、intentは最後に削除します。空になったtombstoneもpathのgrant IDとclaimを再認証してから除去します。V2 cleanupはV4 intentを受理せず、claimは削除しません。別OS processでのrecover／cleanup、staging／intent／manifest／record tempの各crash境界、cleanup rename／run deletion／intent deletion後の再開、intent改変、claim自己hash改変、再hashした別binding claimの拒否をpure selftestで固定しています。これにより従来のV4 incomplete-initialization blockerはsource contract上は閉じました。2026-08-30のsource-only sliceではV4 pathをproduction preflightへ接続し、post-approval preparationが将来生成するcanonical signing requestとbounded strict signed envelope ingressを同じbindingへ固定しました。repositoryにはprivate keyを置かず、issuerは外部ECDSA鍵を注入するpure contractだけです。production signing command、public trust-root provisioning、private-key creation／selectionは追加していません。`Program`の明示factoryは常に`ProductionOwnerApprovalAuthorityV4`を構成し、missing／malformed／unsafe／expired／revoked trustまたはenvelopeを`approval_required`へfail closedします。trust fileの存在をmode selectorやauto-enableには使いません。authorityはfresh validated preflightからsource／observer commit・tree、pin、proof operationsとderived target scopeを再導出し、signed preapproval evidence digestは別のprovenance fieldとして保持します。fresh full preflight manifest digestとpreapproval digestを同一視せず、両方をV4 intentへ独立にbindします。verify後は同じtrust lease内でirreversible `CreateNew` claim、final trust/time check、V4 protected initializationまたはauthenticated V4 recoveryだけを行い、V2 grant／V2 initialize／V2 cleanupへfallbackしません。したがって実trust root／grant／claim、production initialize、実機操作は`NOT_EXECUTED`、Owner承認とlive acceptanceは`NOT_PROVEN`です。

`tools/Get-WvacX64ProofPins.ps1`は固定pathを内部だけで解決し、WVAC／ChappyJoinのunarchived/privateなclean `main`、local／tracking／live private-canonical HEAD、package、Node／Windows PowerShell／.NET runtime、4 bounded execution closureと4 direct tool hashをmemory上のpath-free captureへ収集します。collectorはfixed x64 Windows PowerShell host、process-local Node／.NET override不在、registered x64 .NET root一致を検査し、捕捉したNodeをsanitized child environmentで直接起動します。`tools/Verify-WvacX64ProofPins.mjs`は実行中Nodeを自己照合してからexact shape、固定closure allowlist、既知package／WDK hash、runtime closureとrepository一致をpure canonicalizerで検査し、8 tool pinとdomain-separated `pinSetSha256`を1行だけ出力します。collectorとverifierはRunId、authority、command生成、file作成、production root、OS／audio／driver／certificate変更surfaceを持ちません。final clean build／private push後に別processで2回captureし、独立review後のdigestだけをprivate handoffへ残します。PDBは固定outputに存在してよい唯一の非runtime生成物ですがexecution closureには含めません。Windows servicing、runtimeまたはsource driftは自動追随せず、再capture・reviewへ戻します。

`tests/live/Wvac.ProtectedReceipts`はWindows x64専用・third-party package 0のprivate receipt storeです。public CLIはread-onlyの`selftest`と`root-absent`だけを受理し、production initialize／append／verify／sealとasset操作はpin-bound `Wvac.ProofOperator`からfriend-assembly `ReceiptOperatorFacade`を通る場合だけ到達できます。production rootは内部で`%LOCALAPPDATA%\WvacTest\manual\<lowercase UUIDv4>`へ限定し、CurrentUser DPAPI、Owner+SYSTEMだけのprotected DACL、reparse拒否、単一run／no-wait writer lock、canonical UTF-8 JSON、domain-separated HMAC-SHA256とfull-record hash chainを検査します。journalの固定entryに加え、外部run assetはstrict `assets` allowlist（privacy-key envelope、endpoint selector、固定3-file package）だけを許し、各要素のDACL／reparseを再検査します。canonical requestは最大256 KiBで、canonical record wrapper込みの共通read/write上限は260 KiBです。helperはrename前に最終record byte数を検査するため、書けたrecordが次のreadで上限超過になることはありません。固定lifecycleの最大record数は177で、hard limit 256を下回ります。forward-open appendはsemantic評価前にrequest kind、canonical payload SHA-256、domain-separated rejection evidence SHA-256を持つ永久`append-intent`を確定します。一般requestは上限近くでも小型hash-only intentのままですが、`mutation-complete`だけは外部mutation後に得た完全なprivate request／rollback selectorも同じOwner+SYSTEM保護・HMAC chain内のintentへexact bindします。受理時だけ直後の永久`append-commit`がintent full-record SHA-256と完全なrequestを再度exact bindし、matching pairはrequestを1回だけ適用します。terminalのfull `mutation-complete` intentは現在stateでstrict再検証してexact selectorだけを回収した後、forward成功にはせず必ず`receipt-failure` abortになります。ほかのterminal hash-only intentもabortになり、orphan／nested／mismatch commit、intent内full payloadのhash／evidence driftはjournal-invalidです。record renameはno-replace `MoveFileExW(MOVEFILE_WRITE_THROUGH)`です。`run.v1`一枚と検証済みchainからactive／sealedを導出し、corrupt tailをrepair、truncate、skipしません。directory leaf／marker／manifestのRunIdもexact一致させ、whole-directory replayを拒否します。raw RunId、path、selector、thumbprint、receipt内容はargv／env／stdout／errorへ出しません。

helperはreceiptを保存・検証するだけで、child process、approval記録、command生成、audio／driver／certificate store／registry／BitLocker／BCD／Secure Boot操作を持ちません。HMAC chainが認証するのはCurrentUserとhelper内部journal keyで書かれたrecordであり、Ownerの承認や別processの実行主体・provenanceではありません。LiveAudioのprivacy digestにはinitialize前にOwner processが生成してbaseline取得へ使う別keyを用い、initialize後は`assets\digest-key.dpapi`へCurrentUser DPAPI ciphertextだけを保存します。helper内部keyをLiveAudioへ渡しません。production `initialize`は一括Owner承認のPhase 1に含まれる未実行操作です。通常のsource検証では`selftest`だけがfresh OS temp rootを使い、read-only `root-absent`はrootを作らず`not_found`で停止します。

現在のharnessとChappyJoin observerは固定JSONをstdoutへ返しますが、private storeへのcaptureを自動実行しません。承認済みrunではoperatorが各trialのJSON／exitをstdin-only `append` requestへ包み、helperがprivate receipt objectのcanonical SHA-256を再計算して固定trial identityと同じsource／package／8 pin／baselineへbindします。post-install probe envelopeはsnapshotとattestationの完全な固定public JSON／exitを含み、trial envelopeはREADY、verify public result、observer READY＋final summary＋exitを内部trial／observer run-set／外側claimsへexact bindします。helperはinstall selectorとbyte-identicalなpost-install attestation HMAC／inventory／count vectorから共通proof bindingを導出し、`observer-ready`→`verify-complete`→`observer-complete`を18 trialそれぞれexact orderで要求します。observer run-setとREADY／verify／observer hashはglobalにsingle-useです。probe／trial guard rejectionは、semantic評価より先に確定したterminal `append-intent`をreplay時abortへ変換するため、修正値でforward retryできません。`mutation-complete`のcommit前storage failureでも、確定済みfull intentからstrict selectorを回収してabort／exact rollbackを継続できます。ただしcommit `.tmp` tailまで残った場合はno-repair規則によりhelper verifyはjournal-invalidであり、自動promotion／削除はしません。finalized full intentを含むOwner+SYSTEM protected run directoryをincident recovery evidenceとして保持します。intentのtemporary createより前にstorageが失敗した場合だけはsemantic評価もjournal mutationも起きず、helper単独ではdurable closureを残せません。この場合を含む任意のhelper append failureをoperatorは外部のrollback-only境界として扱い、同じrunでappendを修正再試行しません。各mutationの成功／失敗直後に`WVAC_PROTECTED_ROLLBACK_SELECTOR_V1`のforward別exact selectorを保存し、RunId／manifest／target scope／source-package bindingとhelper再計算hashへbindします。各inverseは1回だけ記録できます。mutation開始後のcrashなどでselectorを一意に回収できない場合は`rollback-unavailable`を`selector-not-recoverable`または`selector-ambiguous`として一度だけ記録し、そのtargetを未解決のまま後続の独立security restorationへ進めますが、未解決runはfinal restoration／PASSを通りません。observerのpublic READY／final receipt hashはraw private observer artifactではなく、このcaptureがない実行は`NOT_PROVEN`です。

2026-08-28更新: production rollbackはcertificateの次に、authenticated TESTSIGNING／Secure Boot selectorをmanifest baselineへexact bindし、両attemptをOS操作前にdurable化するgrouped security restorationへ進みます。TESTSIGNINGはpin-bound fixed `bcdedit.exe`へ、baseline absentならexact `/deletevalue {current} testsigning`、baseline explicit Offならexact `/set {current} testsigning off`だけを渡します。安定したexit 0は`reboot-pending`として記録し、Secure Bootはgeneric CLIで変更せず物理操作待ちのpending attemptに保ちます。結果不明またはcommit-before-throwは同じBCD操作を再実行せず`attempt-outcome-ambiguous`へ閉じます。再起動／物理操作後はprivate-mode readinessを別childで2回取得し、同一boot identity、同一pin set、baseline-bound TESTSIGNING／Secure Boot／HVCI／KMCI／BitLocker状態がauthenticated state machineで受理された場合だけBitLocker rollbackへ進みます。BitLocker portはauthenticated selectorのmanifest／scope／source-package／baselineと、raw volume IDを公開しないdomain-separated volume identity digestを再照合し、同一pin sessionのfresh二重readbackがSecure Boot On、BitLocker Protection Off、他のsecurity baseline不変を示す場合だけ、hash-pinned Windows BitLocker moduleから固定`Resume-BitLocker -MountPoint 'C:'`を1回実行します。既にProtection Onならmutationせずreconciled候補とし、どちらも別のfresh二重readbackがProtection Onを証明するまでactive mutationを消費しません。attempt commit-before-throw、selector／volume mismatch、partial／unknown process resultは再実行せずambiguityへ閉じます。BitLocker Protection Onのrequired readback後は、active mutation、pending attempt、required readback、rollback failureがすべて閉じたfresh authenticated stateからだけfinal restorationを収集します。production portはfreshな`bitlocker-on`二重readbackを再取得し、別のfresh pin-bound sessionでbaseline一致するsnapshot before、ordinary audio smoke、snapshot after、observerを順に実行して、同じ2 snapshotとpin pairを`WVAC_PROTECTED_FINAL_RESTORATION_V2`へbindします。append後の例外はfresh authenticated replayがexact postconditionを示す場合だけ成功として受理します。rollback-abort lifecycleでは、final-restorationのfresh replay直後にdispatcherが選ぶ`Seal`もproduction executorへ接続済みです。successful 18-trial lifecycleでは、final-restorationのfresh replay直後にdispatcherが選ぶ`RecordReceiptIndex`をproduction executorへ接続し、外部入力ではなくauthenticated journal state自身からexact 18 trialのID／order、verify／observer receipt hash、common proof bindingを構成して既存strict validatorへ通します。receipt-indexまたはseal書込み後の例外はfresh authenticated replayがexact postconditionを示す場合だけ成功として受理し、同じprocessで再記録しません。receipt index後は既存`Seal`がpass sealを記録して`End`へ到達します。今回のselftestはfake process／fake certificate native API／temp journalだけで、実certificate／private key／store、BCD、BitLocker、Secure Boot、reboot、VAC、device、audioを変更していません。certificate以外のforward mutationとapproval issuerは引き続きunavailableです。

### x64実音声ハーネス

`tests/live/Wvac.LiveAudio`はdriverを変更せず、4 endpointをexplicitに開いてCable A/Bの伝送と分離を測るtest-only .NET consoleです。`net10.0-windows10.0.26100.0`／`win-x64`専用で、`NAudio.Wasapi`と`NAudio.Core` 2.3.0だけを直接参照します。umbrella `NAudio` packageは使いません。

依存はexact versionと`packages.lock.json`で固定し、NuGet.org repository signatureを確認済みです。2026-08-20時点のNuGet vulnerability照会ではdirect／transitiveとも該当なしでした。NAudioはこのPoCだけの限定依存で、kernel driver、配布package、製品runtimeには入りません。

```powershell
dotnet restore tests/live/Wvac.LiveAudio/Wvac.LiveAudio.csproj --locked-mode
dotnet build tests/live/Wvac.LiveAudio/Wvac.LiveAudio.csproj -c Release --no-restore
$liveHarness = '.\tests\live\Wvac.LiveAudio\bin\Release\net10.0-windows10.0.26100.0\win-x64\Wvac.LiveAudio.exe'
& $liveHarness selftest
# selectorなしのprobe／verifyはdiagnostic-onlyで、proof statusを返さない
& $liveHarness probe
# snapshot-digest／attested経路はpin-bound operatorがchildとして起動する
# fresh 32-byte keyは継承read handleだけを示すWVAC_DEFAULT_DIGEST_KEY_PIPE_HANDLEの
# anonymous binary pipeへexact 32 bytes＋EOFで渡し、selectorは別のstdinへ渡す
```

privacy keyをhex文字列へ変換してargv、汎用環境変数、stdinへ貼り付ける代替手順はありません。parent operatorはwrite handleを非継承にし、childへ継承させたread handleだけをcanonical positive-decimalの`WVAC_DEFAULT_DIGEST_KEY_PIPE_HANDLE`で示します。`snapshot-digest`、`probe-attested --selector-stdin`、`verify --selector-stdin --mode <shared|exclusive> --case <a|b|simultaneous> --seconds <3-1800>`は、このkey pipeと、attested経路では別のselector stdinを接続した同じpin-bound child起動契約で実行します。

`selftest`はdeviceを開かず、決定的PCM、alignment、exact hash、相関、gain、SNR、drop／insertを検査します。simultaneous検証は970 Hz／2,110 Hzのquantized quadrature toneを使い、全100 ms blockでownとoppositeのcos／sinをjoint least-squares fitし、opposite 2×2係数matrixのFrobenius upper-confidence boundが0.0001以下であることを要求します。この隔離保証はreal static 2×2 cross matrix、全channel共通delay、bounded int16 conversion errorに限定し、nonlinear frequency conversionとper-channel／frequency-selective FIRは保証外です。

selectorなしの`probe`と`verify`は名称ベースのdiagnostic-only経路で、成功時も`diagnostic_probe_pass`／`diagnostic_verify_pass`しか返さず、実機proof receiptには使えません。`probe-attested --selector-stdin`と`verify --selector-stdin`だけが、exact 4-field schema `WVAC_ENDPOINT_ATTESTATION_SELECTOR_V1`（`runId`、そこから導出した`deviceInstanceId`、installで実取得した`publishedInf`）を最大2 KiBのstdinから読みます。selectorはkey pipeと分離し、selector／keyをargv、追加env、stdout、例外本文へ出さず、stdin buffer、key、HMAC一時byte列をzeroizeします。

attested経路はCfgMgr32でactual root instanceを読み戻し、固定HardwareIds／MatchingDeviceId、MEDIA class、service `wvac`、provider `Fukamin Lab`、exact published INF、DN_STARTED／problem 0、non-empty ContainerIdを要求します。Render／Captureを各1回、全stateで列挙し、ContainerIdが読めないendpointが1件でもあればfail-closed、target containerはexactly 4かつ全Activeでなければ失敗です。各endpointのconnector 0からconnected adapter connectorとfilter IMMDeviceへ辿り、filter InstanceId／ContainerId、KSCATEGORY_AUDIO、4つのexact ReferenceString、connected-side line／microphone subtype、flow、friendly name、never-default/event-driven policy、48 kHz／16-bit／stereo shared/exclusive、mute解除／volume 99%以上を照合します。endpoint InstanceId、DeviceTopology.DeviceId、ControllerDeviceId、InterfaceKeyやfriendly nameだけをroot帰属には使いません。

attested leaseはnotification callbackを列挙前に登録し、actual rootをcapture前後で一致確認して、roleへ割り当てた同じ4つのMMDevice objectを保持します。`verify --selector-stdin`はone-caseだけを受理し、そのobjectで音声を実行してcase前後とfinalにroot／endpoint／filter identityを再取得します。root bracket、HMAC identity、notification epochのどれかが変わればretryせず`endpoint_attestation_failure`です。公開attestation JSONは固定schema／status、boolean、count、fixed failure enum、`evidence_hmac_sha256`だけで、生selector、root／container／endpoint／filter IDを含みません。fresh proofでは同じselector／keyによるpost-install attested probe 2回のfinal HMACをbyte-exact一致させてbaseline化し、18 trialそれぞれのfinal HMACもそのbaselineとbyte-exact一致しなければ、個別processが`attested=true`でもcross-process identity driftとして`NOT_PROVEN`です。固定first trialは`short-shared-a`で、shared／Cable A／10秒、専用observer 60秒です。

このruntime照合の`DriverInfPath == publishedInf`はinstalled package identityの一部であってpackage bytesのhash証明ではありません。MediaCategoriesのName GUID literalもruntimeから直接読めないため、Name GUID／review済みsource commit-tree／INF-SYS-CAT hash／installで返ったpublished INFは別のprotected private receiptでbindします。Name GUIDとの結び付きは、receiptがreview済みsource/package bytesを固定し、runtimeがcompile-timeのreference／flow／connected subtype／friendly name contractを別に照合する間接証拠だけです。attestor単体をpackage-contentまたはName GUID証明と呼びません。名称ベースdiagnostic `probe`は引き続き全state visibilityを匿名集計する切分け専用です。

`snapshot-digest`は`WVAC_DEFAULT_DIGEST_KEY_PIPE_HANDLE`が示す継承済みanonymous binary pipeからfresh 32-byte secretをexact 32 bytes＋EOFで読みます。同じcaptureから、全6 default endpointのHMAC digest、全MMDeviceのflow／state／ID／利用可能な安定identity propertyをcanonical sortしたHMAC digest、`Render`／`Capture` × `Active`／`Disabled`／`NotPresent`／`Unplugged`／`Total`のcount vectorだけを返します。生ID・名称・path・keyは出力せず、開始から終了までのdefault変化、重複ID、unexpected state、query/property failureをfail-closedにします。NotPresent endpointでdevice instanceが既に消えている固定HRESULTだけはunknown identityとしてdigestへ残します。同じsecretを安全に保持した別process 2回の完全一致をstable baselineとし、process開始時にpipe-handle環境変数を解除し、key／一時byte列をzeroizeします。

`verify`は3-1,800秒を同じbounded streaming engineで処理し、Captureを先に開始してPlayback signalの前後に無音区間を置きます。exclusive modeはaligned PCMの完全一致、shared modeは相関・gain・SNRに加え、10秒windowごとの相関／SNRとlag変動2 frame以内を判定します。payload前後の両Cableが無音へ戻ること、片方向時は反対Cableが無音であること、同時時は上記の限定modelで全100 ms blockのopposite 2×2 Frobenius UCBが閾値内であることも必須です。case receiptは`Stopwatch.GetTimestamp`と`QueryUnbiasedInterruptTime`の両elapsed、要求／処理frame・window、playback完了、active Cableごとの供給／capture frame、sleep-gap、retained-memory上限を固定scalarで返し、短時間完了やsleep gapをfail-closedにします。PCMはbounded bufferで処理後zeroizeし、endpoint ID、PCM、例外本文、pathを出力・保存しません。loopback capture、既定endpoint setter、音声file、network APIは使いません。capture pipelineはprocessorへ所有する`CancellationToken`を渡し、stop timeout／dispose時にcancelします。解析の長いloopはtokenを定期確認します。deterministic selftestはcancel後に実`StreamingSignalAnalysis.Process`が`OperationCanceledException`で戻り、手動releaseなしでconsumerとbufferがdrainすることを確認しますが、実device capture中の全loop timingを証明するものではありません。tokenを無視する永久停止でもcallerはboundedに戻り、production child全体はpin-bound fixed runnerのkill-on-close Jobに閉じ込められます。この二段境界で停止したrunはPASSになりません。

開始前、各case後、終了時にRender／Capture × Console／Multimedia／Communicationsの既定endpointをメモリ上で比較します。変化を検出した場合は他の結果より優先してexit 7です。driver未導入時は`probe`と`verify`が既定endpointを変えずexit 4で停止します。固定`target-absent-attestor-smoke`もexit 4、status `endpoint_attestation_failure`、reason `root_not_found`を返します。`defaults_unchanged=true`はdiagnostic結果に限り、endpoint／audio PASSではありません。最初のtest-signed導入ではPnP install／start後も現行のActiveかつ完全一致名の契約を満たさず、実音声へ進む前にrollbackしました。次回は導入直前・直後の各側で`probe`を繰り返し、`visibility.enumerated_endpoints`が2回連続一致し、window間に他のaudio deviceの接続・切断・state変更がないことを確認してから差分を採ります。どちらかを満たさなければ判定を中止します。同時に増えた既知名capture endpointを対照として、render endpointが未公開、未知名Active、Disabled／NotPresent／Unpluggedのどれと整合するかを切り分けます。count差だけをdriverへの一意な帰属証拠とは扱いません。

### Production signed-assets, pre-security, and BitLocker suspension source gates

`CreateSignedAssets`は、certificate full selectorをcommitしたfresh authenticated stateからだけ選ばれます。production executorはcanonical source readや外部toolより先に`mutation-started`をdurable化し、authenticated certificate selectorのrun／target／source-package／uppercase thumbprint／public DER／key container／store scopeを再照合します。manifest-pinned canonical INF／SYS／CATは固定Windows file identityで前後2回読み、既存protected `assets\package`だけへcopyします。

署名工程はfresh pin-bound suspended-process／kill-on-close Job session 1つに限定し、SYS署名、run-copy CAT削除、固定`Inf2Cat /os:10_25H2_X64 /uselocaltime`、CAT protected DACL再適用、CAT署名、SYS／CAT署名検証、SYS／INF catalog membership検証をexact順で最大1回だけ実行します。全exit 0、process停止／drain確定、固定layout／INF不変、canonical source不変だけを既存strict full selectorへcommitします。partialはfailure selectorへ閉じ、process／drain不明はstarted stateを保持します。fresh `ReconcileStartedSignedAssets`はtool／copy／署名を再試行せず、認証済みrun-owned package realizationをpartialとしてrollbackへ送ります。generic command/path/list、argv／env selector、self-test authority、production approval issuerは追加していません。

full selectorのcommit後にfresh dispatcherが`RecordSignedAssets`を選んだ場合、production executorはprotected journal／run assetだけを読み、authenticated certificate selector、deny-write/delete custody中の固定3-file package、CurrentUser DPAPI envelopeを相互照合して既存strict `signed-assets` payloadを1回だけ記録します。callerがhash、selector、path、receipt、pass値を渡すsurfaceはありません。書込み前failureは同phaseに留まり、append commit後の例外はfresh authenticated replayがexact `PreSecurityReadback` postconditionを示す場合だけ成功として受理し、同じreceiptを再記録しません。

fresh replayが続けて`ReadPreSecurityBaseline`を選んだ場合、production executorは既存のfixed pin-bound process sessionからprivate security collectorを2回だけ実行します。2 sampleのpin set、boot identity、匿名化BitLocker volume identity、Secure Boot／BitLocker／BCD／HVCI／KMCI／Code Integrity／pending reboot／target residueをstrict manifest baselineへ再bindし、完全一致する`pre-security` payloadだけをauthenticated journalへ記録します。caller-supplied phase、command、path、argv／env selector、readiness値、pass値、approval surfaceはありません。evidence mismatchと書込み前failureは`PreSecurityReadback`のまま停止し、append commit後の例外はfresh replayがexact `BitLockerStarted` postconditionを示す場合だけ成功として受理します。同じprocessでcollectorまたはappendを再試行しません。

fresh authenticated stateが続けて`SuspendBitLocker`を選ぶ場合、production executorはactionとrun／manifest／target／source-package／baseline／匿名化volume identityのexact bindingを実行直前に再照合します。既存のfixed pin-bound process sessionでprivate security collectorを2回だけ実行し、両sampleが同一pin、boot、volume identityとProtection Onの完全な`pre-security` baselineを示した場合だけ、その同一sessionを一回限りのprepared capabilityとして保持します。`mutation-started`を先にdurable化した後、hash-pinned Windows PowerShell 5.1／BitLocker module closureから固定`Suspend-BitLocker -MountPoint 'C:' -RebootCount 0 -Confirm:$false`を最大1回実行します。安定したexitとexact selectorだけを`mutation-complete`へ記録し、process結果不明、started／complete記録の中断は同processで再試行しません。fresh reconciliationはmutationせずprivate readbackを2回だけ再取得し、Protection Offなら成功、Protection Onならfirst failure、mixed／drift／unknownならstarted stateを保持します。generic command／path／list、argv／env selector、self-test authority、production approval issuerは追加していません。Programのproduction経路には固定V4 authorityがありますが、preflightはjournal initialize／recoveryで戻るため、このmutationへ同じpublic callから到達できません。今回の検証はfake process／temp journalだけで、実BitLocker／BCD／Secure Boot／reboot、driver／device／audio／certificate／registry／service mutationは`NOT_EXECUTED`、実機acceptanceは`NOT_PROVEN`です。

successful BitLocker `mutation-complete`後にfresh dispatcherが`ReadBitLockerSuspended`を選ぶ場合、production executorは既存のexact Windows security readback portをread-onlyで1回だけ呼びます。このportは同一pin-bound sessionでprivate collectorをexact 2回実行し、同一pin／boot／匿名化volume identity／完全なbaselineとProtection Offを示す既存strict `bitlocker-suspended` payloadだけを構成します。authenticated journalは直前の`pre-security`と同一boot／volumeであることを再検証し、成功時だけ`SecureBootStarted`へ進みます。不一致、unknown、書込み前failureはphaseを進めず、commit後例外はfresh authenticated replayのexact postconditionだけを成功として受理し、同processでcollectorやappendを再試行しません。production signing command／public trust provisioningは引き続きunavailableであり、固定V4 authorityを通るpreflightもこのread-only source gateや実BitLocker／Secure Boot／BCD／rebootを開始しません。

fresh authenticated stateが続けて`RequestSecureBootDisable`を選ぶ場合、production executorはそのactionを再照合し、journalが認証したrun／approved pin／baselineへdomain-separatedにbindした固定evidenceで`disable-secure-boot`の`mutation-started`だけを先にdurable化します。OS command、firmware API、caller-supplied path／command／selector／approvalは使わず、記録後は`PhysicalActionRequired`で停止します。書込み前failureは`SecureBootStarted`を不変に保ち、atomic commit後の例外はfresh authenticated replayがexact `SecureBootCompleted` postconditionを示す場合だけ成功として受理します。fresh processはrequestを再記録せず、次の`ReconcileStartedSecureBootDisable`へ進みます。Programは`UnavailableApprovalAuthority`のままであり、実際のSecure Boot無効化とrebootには別のOwner exact-scope承認が必要です。

fresh authenticated stateが`ReconcileStartedSecureBootDisable`を選ぶ場合、production executorは既存のfixed pin-bound Windows security portから`secure-boot-off`用のprivate readbackをexact 2 sampleだけ取得します。journalへ書く前に、現在のauthenticated state上で固定`secure-boot` selectorによる`mutation-complete`と同じpayloadのrequired readbackをmemory内だけで順に適用し、approved pin、manifest baseline、匿名化BitLocker volume identity、HVCI／KMCI等の不変条件、Secure Boot Off、BitLocker Protection Off、BCD baseline、target residue、直前`bitlocker-suspended`とは異なるboot identityを既存state machineで再検証します。readback自体がunknownならfail-closed、validでもOff／boot transitionを証明できなければrecordを増やさず`PhysicalActionRequired`を返します。両方を証明した場合だけ、readbackのcanonical SHA-256をevidenceにしたbaseline-bound selectorの`mutation-complete`をdurable化して`SecureBootOffReadback`へ進みます。書込み前failureはfresh processがread-only収集から再開でき、atomic commit後の例外はexact fresh postconditionだけを成功として受理します。このreconcile action自体はrequired readbackをdurable化せず、TESTSIGNING変更、reboot、Owner承認も代行しません。

続くfresh authenticated stateが`ReadSecureBootDisabled`を選ぶ場合、production executorは前段reconcileのpayloadを流用せず、同じfixed pin-bound Windows security portから`secure-boot-off`をexact 2 sampleだけfreshに再収集します。既存state machineでapproved pin、manifest baseline、匿名化BitLocker volume identity、Secure Boot Off、BitLocker Protection Off、BCD／HVCI／KMCI等の不変条件、target residueとreboot前`bitlocker-suspended`からのboot transitionを再検証し、active mutation、required security readback、pending rollbackを変えずに`TestSigningStarted`へ進む専用postconditionだけを許可します。invalid、unknown、Secure Boot On、reboot前と同じbootはrecord不変の`AppendFailureNoRetry`です。書込み前failure後はfresh processがread-only再収集でき、atomic commit後の例外はfresh authenticated replayがexact `TestSigningStarted` postconditionを示す場合だけ成功として受理し、同じreadbackを重複appendしません。

そのfresh authenticated stateが`EnableTestSigning`を選ぶ場合、production executorはactionとauthenticated run／manifest／target／source-package／baseline／匿名化volume／直前boot identityを再照合し、fixed pin-bound sessionで`secure-boot-off`をexact 2 sample再収集します。同じ一回限りのsession capabilityを保持したまま`mutation-started`を先にdurable化し、固定`bcdedit /set {current} testsigning on`を最大1回だけ実行します。generic command／path／argv／environment selectorやcaller-supplied evidence／pass／approvalは受け付けません。stable exit 0でもcompletionを記録せず`RebootRequired`で停止し、fresh processの`ReconcileStartedTestSigningEnable`だけが`testsigning-on`をexact 2 sample再収集します。same-bootでBCD On・runtime Offならrecordを増やさず再起動待ち、baselineのままならfirst failure、unknown／driftならfail-closed、fresh bootで完全なTESTSIGNING Onと不変条件を証明した場合だけcompletionを記録します。start前のjournal failureではcommandを呼ばず、started後やprocess outcome不明では再実行しません。commit後例外はexact fresh postconditionだけを受理し、duplicate actionはcollector起動前に拒否します。Programは`UnavailableApprovalAuthority`のままです。今回のfake／tempによるsource-only検証では実private collectorやBCD commandを実行せず、TESTSIGNING／BCD／Secure Boot／BitLocker／reboot、driver／device／audioも変更していません。

successful reconciliation後の別のfresh authenticated stateが`ReadTestSigningEnabled`を選ぶ場合、production executorは前段のreconciliation payloadを流用せず、新しいfixed pin-bound sessionから`testsigning-on`をexact 2 sampleだけ再収集します。専用postconditionはapproved pin、manifest baseline、匿名化BitLocker volume identity、TESTSIGNINGのconfigured/runtime On、Secure Boot Off、BitLocker Protection Off、BCD／HVCI／KMCI等の不変条件、target residueと直前`secure-boot-off`からのboot transitionを再検証し、active mutation、required security readback、pending rollbackを変えず`InstallWindowStart`へ進めます。invalid、unknown、TESTSIGNING未適用、same-boot、その他driftはrecord不変の`AppendFailureNoRetry`です。書込み前failure後はfresh processが新しいreadbackを再収集でき、atomic commit後の例外はfresh authenticated replayがexact `InstallWindowStart` postconditionを示す場合だけ成功として受理します。duplicate actionはcollector起動前に拒否します。`RunInstallWindow`と`RunOneTrial`のsource wiringは接続済みですが、このauthority wiringのpublic preflightはjournal initialize／recoveryで必ず戻り、workflow advanceや実driver／device installを開始しません。実機mutationを含むOwner-only境界は引き続き未実行です。

これらのgateの検証はfake process／temp journal／temp sourceだけです。実private security readback、package copy／署名、certificate／private key／store、driver／device／security／audio／registry／service mutationは`NOT_EXECUTED`、driver load、4 Active endpoint、shared／exclusive音声、5分／30分、Owner承認は`NOT_PROVEN`のままです。

### Owner trust strategy V2

R4/raw TPM NVはWVAC製品完成のcritical pathから外しました。2026-09-01のlive probeは、
define前absence、define submit 1、同invocation read-backのindex存在、increment／undefine
submit 0を観測した一方、define応答をdurable保存できずownershipを証明できない
`RESIDUAL_INCIDENT`です。retry、追加TPM inspect、manual cleanup、undefineを行わず、
future sourceから現在indexを遡及adoptしません。V1 packet／execute hostはsourceとsynthetic
testの履歴として残しますが、production `Program`からのdispatchは削除しました。

WVAC V1のOwner approval候補は、strict detached V4 grant、CurrentUser Microsoft Platform
Crypto Providerのnon-exportable P-256 key、irreversible `CreateNew` claim、authenticated
protected journalを要求する`ManagedLocal` profileです。このprofileはfull-volume／image
rollback耐性を主張せず、raw-NV hardeningのsilent fallbackではありません。raw NVは、
durable mutation outcome、`ExplicitRejected`／`OutcomeUnknown`分離、run固有ownership proof、
safe reconciliation、one-use approved recovery surfaceが揃うfuture V2のisolated researchへ
延期します。現時点では全profileがproduction disabledで、Programは明示的Unavailable
admissionへ固定されています。実key／trust／grant／claim／RunId／production root、TPM／
OS／driver／audio追加操作は`NOT_EXECUTED`、live authorityは`NOT_PROVEN`です。3案比較、
security ceiling、現在incidentとの分離、次のWVAC core laneは
[WVAC Owner trust strategy V2](docs/WVAC_OWNER_TRUST_STRATEGY_V2.md)を参照してください。

## License

このProjectはMS-PLです。SysVADを取り込む場合のexact provenanceは[third_party/sysvad-provenance.json](third_party/sysvad-provenance.json)と[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)で管理します。
