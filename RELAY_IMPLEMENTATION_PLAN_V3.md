# WVAC Goal継続リレー実装計画 V3（履歴）

> **Status (2026-09-04): `SUPERSEDED / HISTORICAL REFERENCE / NOT EXECUTION AUTHORITY`**
>
> この計画は履歴参照用であり、現在の実行権限ではない。active implementation phaseは
> `NONE / RESET COMPLETE`で、現在状態の正本は
> [`WVAC_RESET_CHECKPOINT.md`](WVAC_RESET_CHECKPOINT.md)である。C2-T3、後続Gate、
> task作成、handoff、build、test、packageをこの計画から自動再開してはならない。

- Historical plan status at supersession: `OWNER_APPROVED / C2_T2_SOURCE_CHECKPOINT_COMPLETE / C2_T3_NEXT`
- Historical implementation trigger at supersession: `CONSUMED`（Ownerの実装指示を2026-09-02に受領）
- Historical product status at supersession: `C2_T2_FOUR_ROLE_LIVEAUDIO_CONTRACT_CLOSED / C2_T3_RELEASE_PROVENANCE_NEXT / R4_FROZEN_RESIDUAL_INCIDENT / PRODUCTION_AUTHORITY_UNAVAILABLE`
- Baseline branch: `main`
- C2-T2 input commit: `26a8324a01a25dbefeec71e6141124d2bb10f7b6`
- C2-T2 input tree: `9f9fcdb911c492c1f4714c6104cb9aa2612b83e2`
- Primary repository: `fukamin-lab/windows-virtual-audio-cable` (`PRIVATE`)
- Prepared at: `2026-09-02`
- Former canonical authorities: `PROJECT_SEED.md`、`docs/WVAC_OWNER_TRUST_STRATEGY_V2.md`、`X64_FRESH_PROOF_RUNBOOK.md`

この計画は、WVAC製品本体の完成とOwner approvalの追加hardeningを分離する。
旧計画がR4 PASSをproduction proof全体の前提にした依存は廃止する。現在のR4
残留incidentは凍結し、driver、package、rollback、endpoint attestation、LiveAudio、
18 trialの本体Goalを止めない。

Ownerの実装指示後、C2-T0 continuity preflight、C2-T1、C2-T2をcurrent sourceから実行した。
C2-T2をprivate `main`へ固定してcleanにした後、既存handoff機構の
`Create and continue` modeでC2-T3用のユーザー所有taskを1つだけ作る。新taskが継続可能と
read-backできた後、outgoing taskはwriterを放棄する。

## 1. 長期Goalとクリティカルパス

WVAC V1の完了条件は`PROJECT_SEED.md`のとおりである。

- Windows 11 x64で4 endpointを列挙する。
- Cable A/Bを独立させ、既知PCMの対応Recordingへの伝送と反対Cableへの非漏洩を証明する。
- shared／exclusive × A／B／simultaneousを10秒、5分、30分の合計18 trialで証明する。
- HVCI、既定audio不変、対象限定install／rollback、security復元を証明する。
- source、license、provenance、build／test、既知制約を揃える。

raw TPM NVは上記製品条件ではない。raw NVが担当するのは、Owner trust retirement
stateとclaimをvolume／imageごと古い状態へ戻す攻撃に対するhardware monotonic
hardeningである。そのためR4はWVAC製品critical pathから外し、別の研究laneとする。

完了と見なさないもの:

- mock／pure selftest／buildだけ、またはendpoint列挙だけ。
- First Soundの10秒shared Cable Aだけ。これは固定18 trialの第1 trialであり、独立した完了runではない。
- selector-free diagnosticやtarget-absent smokeをWVAC endpoint／audio PASSへ昇格すること。
- managed-local profileをraw TPM NVと同じfull-volume／image rollback耐性と呼ぶこと。

V1はWindows 11 x64専用である。macOS、Darwin、OSX、Apple platform、Linux、ARM64、
旧Windowsはsupport対象ではない。macOS互換維持、CI、package、実装を追加する場合は
Ownerの新しい明示判断を必要とする。`DriverTargetPlatform=Universal`はUniversal Windows
Driverを意味し、cross-OS supportを意味しない。

## 2. 判断、前提、実装裁量

### Ownerが確定した判断

- 次の実装はprivate `main`の上に新しいユーザー所有taskを作り、relay形式で継続する。
- このtaskでは計画だけを作る。「それで実装して」が実装開始と新task作成のtriggerである。
- C2はcurrent source／first-failから始め、再現しないsource defectを推測修正しない。
- Windows 11 x64だけを対象とし、macOS対応を持ち込まない。
- R4 residual incidentは凍結し、retry、追加TPM inspect、manual cleanup、undefine、別index probeを行わない。
- 実key／trust、certificate store、Windows Security、BCD、Secure Boot、BitLocker、reboot、
  driver/device/audio操作は、exact scopeを提示した別のOwner承認まで実行しない。
- live runはexact one install／one runである。最初のhard failureで残りtrialを止め、
  同じtaskがrollbackとsecurity/default restorationまで所有する。retryやsecond installは行わない。

### Planning assumptions

- 次に着手するのはWVAC coreの`C2 First Sound source-validation`であり、managed-local trustやraw NV研究ではない。
- baselineではtransport、4-role topology、LiveAudio、production install/trial compositionは既に存在する。
- 現時点で再現済みdriver defectはない。確定している修正対象はREADMEの古いdigest-key transport説明である。
- C2 source-only checkpointはOwner承認不要であり、C2完了はlive installの承認ではない。
- 1つのtaskが複数の小checkpointを完了してよい。task数を増やすためだけに分割しない。

### Implementation discretion

次taskは同じ受入意味を保つ範囲で、focused test harness、internal helper名、fixture配置、
checkpointのまとめ方を決めてよい。次は裁量に含まれない。

- public generic command/path/selector、fallback、retry surfaceを追加すること。
- driver topology、INF、format、threshold、trial matrixを再現failureなしに変更すること。
- current R4 source／ledger／indexをmigration、fixture、cleanup対象にすること。
- `PASS / FAIL / SKIP / NOT_EXECUTED / NOT_PROVEN / NOT_CONFIGURED`を読み替えること。

### 後段で別に必要なOwner判断

1. managed-local profileの実Platform key／trustを作成するか。
2. provisioning read-backとproduction wiring完了後、real signed grant、security変更、certificate、
   single install、18 trial、rollbackを一つのlive actionとして実行するか。
3. 永続Platform key／trustを将来rotate、destroy、reprovisionするか。
4. release、tag、binary/package配布、repository Public化を行うか。

10秒shared Cable Aだけを独立live runとして正常rollbackして終える案は、現在の18-trial
state machineと異なる要件である。希望する場合は既存runを流用せず、先に計画を改訂する。

## 3. Current baseline

### Gitとverification

- plan作成時、`main`、`origin/main`、direct remoteはbaseline commit／treeで一致し、worktreeはcleanだった。
- C1 `RecordAssetInvariantAbort` source gateはprivate `main`へ統合済みである。
- baselineの`npm test`はcore 143/143、native PASS、C# Release selftest 3/3である。
- C1独立reviewはblocking finding 0である。
- GitHub Actions workflowは0件で、CIは`NOT_CONFIGURED`である。
- 上記はWDK Release package、実driver、実endpoint、実音声のPASSではない。

### 既に存在するsource contract

- `CableRingCore`はframe整列、250 ms ring、oldest-frame overflow、underrun zero-fill、reset/generationを持つ。
- kernel transportはA/Bに別のlock、storage、coreを持ち、mini-pairはA/B Playback/Recordingを別Cableへ固定する。
- topology/wave table/INFは4 role、48 kHz／16-bit／stereo、never-default、package closureを持つ。
- `Wvac.LiveAudio`はtarget-absent smoke、attested probe、selector-bound verify、strict defaults、
  A/B integrity/isolation、10秒から1,800秒のbounded verifierを持つ。
- production `RunInstallWindow`はroot/packageと4 Active endpointを、`RunOneTrial`は
  authenticated `TrialIndex`の1件をREADY→verify→observer finalの順で閉じる。
- `TrialMatrix.All[0]`は`short-shared-a`、shared、Cable A、10秒、observer 60秒である。

### 確認済みgapと未証明事項

- READMEの直接実行例はlegacy `WVAC_DEFAULT_DIGEST_KEY`環境変数を要求するが、現runtimeは
  それを拒否し、`WVAC_DEFAULT_DIGEST_KEY_PIPE_HANDLE`のanonymous binary pipeだけを受理する。
- target-absent smokeのexit 4／`root_not_found`がWVAC PASSではない点をREADMEへ同期する必要がある。
- portable native testはactual kernel wrapperのspinlock、block reason、status mapping、`Get(A/B)`を実行する。
- WaveRT position→frame displacement→DMA wrapとRUN／STOP paired-stream resetをportable helper経由で実行する。
- EOS write positionのframe alignment欠落をfirst-failで再現し、非整列positionをfail closedにした。
- capture analysis processor永久停止時のin-process cancellationとproduction Job containmentの境界は未証明である。
- current candidateのRelease WDK compile／package構造はPASSしたが、final commitへbindした
  provenanceは`NOT_PROVEN`である。旧build証拠は代替にならない。
- build adapterのINF/SYS/CAT存在だけでは不十分で、provenance `generate -> verify -> verify-evidence`が必要である。
- current binaryのtarget-absent smoke、4 Active attestation、never-default runtime、10秒shared Aは未実行である。
- 全security profileは`ProductionEnabled=false`で、Programは
  `UnavailableOwnerTrustAdmissionSourceV1`へ固定されている。Ownerの口頭承認だけでは有効化されない。

## 4. 分離する4 track

### Track I: current residual incident

- 現在のR4 runは`RESIDUAL_INCIDENT`で永久に凍結する。
- retry、追加TPM inspect、manual cleanup、undefine、別indexでの再probeを行わない。
- 将来V2 sourceから現在indexのownershipを遡及証明したと扱わない。
- 現在indexのcleanupは、明示的な残余リスク受容を伴う別のOwner判断であり、
  本計画のsource-only relayにもWVAC core completionにも含めない。

### Track C: WVAC core（現在のcritical path）

driver transport、A/B isolation、endpoint topology、INF/package、provenance、
install-window／rollback、endpoint attestation、LiveAudio verifierを進める。
source defectが再現されない限りdriverを推測修正せず、次の未証明gateである
4 Active endpointと最初の10秒shared Cable Aへ向けたsource candidateを固定する。

### Track M: managed-local Owner approval candidate

Windowsのmanaged keyを使う別profileを、raw NV profileと型・文書で分離する。

- 既存strict detached V4 verifier、one-use `CreateNew` claim、protected journal、
  production signer、exact source／run／scope／preflight bindingを再利用する。
- CurrentUser Microsoft Platform Crypto Providerのnon-exportable P-256 keyとprotected trustを使う。
- managed-local専用admission snapshot／lease／provisioning portを作り、TPM retirement anchor、
  TBS、NV index、current R4 ledgerを型・port・testから参照しない。
- authenticated failureとfail-closed `OutcomeUnknown`を維持する。

このprofileはlocal protected stateの範囲だけを主張し、local administratorによる
full-volume／image rollback耐性を主張しない。silent fallbackではなく別profileである。
`fullVolumeOrImageRollbackResistance=false`をsource／test／public evidenceで固定する。
実key／trust作成とproduction wiringは未実装・未承認のため、現時点のProgramは引き続き
`UnavailableOwnerTrustAdmissionSourceV1`へ固定されている。

### Track H: raw TPM NV hardening research

live commandを製品Programへ公開せず、offline model、fake transport、fault injection、
TCG仕様review、隔離環境だけで継続する。live復帰には次の全条件を要求する。

- mutation intentをsubmit前にdurable化する。
- 返却したTBS result、TPM response code、response digest、classificationを次判断前にdurable化する。
- `ExplicitRejected`と`OutcomeUnknown`を別型にする。
- matching fixed public areaをownershipとみなさず、read-back可能なrun固有ownership proofを要求する。
- reconciliationはread-onlyから開始し、exact ownership proofがなければmutationしない。
- exact operationへbindした一回限りのOwner-approved recovery capabilityをdurable
  `CreateNew`でconsumeし、既消費／結果不明なら凍結する。
- response lost、effect後crash、present-after-fail、foreign index、marker mismatch、
  reconciliation中断、recovery authorization mismatch、pre-submit rejection、
  capability reuse／consume結果不明をfault injectionする。

run固有markerのTPM public-area encodingは未確定であり、source modelの存在をlive安全性へ
昇格しない。

## 5. Relay checkpoints

依存順は次で固定する。

`C2-T0 -> C2-T1 -> C2-T2 -> C2-T3 -> C2-T4 -> M1 -> M2 -> G0-A -> P1 -> M3 -> G0-B -> L1/L2`

H1は別研究laneであり、上記critical pathへ割り込ませない。各source checkpointは、
受入条件を満たしてprivate `main`へpushし、remote read-backとclean worktreeまで揃った時だけ
次taskへrelayする。小さな修正だけなら同じtaskで次checkpointも続けてよいが、未完成差分の
途中ではhandoffしない。

### C0/C1: 完了済みbaseline

- C0はR4 residual incidentを製品critical pathから分離し、security profileを型で分けた。
- C1は`RecordAssetInvariantAbort`をproduction executorへ接続し、unknown read-back、
  commit-after-throw、selector保持、既定順rollbackをsource／testで固定した。
- C1までのOS／driver／audio／TPM／Windows Security実操作は`NOT_EXECUTED`である。

### C2-T0: incoming continuity preflight

次の新taskが最初に行うread-only checkpointであり、独立した完了relayにはしない。

- canonical private repository、`main`、local／origin／direct remoteのHEADとtree、worktree clean、
  workspace／Project identity、secondary authorityをcurrent read-backで照合する。
- `PROJECT_SEED.md`、本plan、Owner trust strategy、x64 runbook、current testsを正本として再読する。
- R4 frozen incident、production authority unavailable、Windows 11 x64 only、no active mutation／
  pending rollback／temporary audio-security stateを確認する。
- baselineにdriftがあれば古い候補を実装せず、current sourceからfirst-failを取り直す。

### C2-T1: Transport contract closure

目的は、実driverを入れる前にA/B transportとWaveRT接続の未証明境界を最小の実行testで
狭めることである。driver sourceを先に書き換えず、失敗するfocused testから始める。

- kernel wrapperの`Get(A/B)`、Cableごとのlock/storage、block reason、status mappingを
  test seamまたはhost-side harnessで実行し、A/B混線とstatus誤変換を検出可能にする。
- WaveRT positionからframe displacement、DMA buffer wrap、RUN／STOP時のpaired-stream reset、
  generation transitionをfocused testで固定する。
- EOS write positionのframe alignment前提をtestで明示する。現行sourceが契約を満たすなら
  sourceは変更せず、失敗が再現した箇所だけ最小修正する。
- portable core/native testsと影響するRelease compileを通し、driver/device/audio live結果は
  `NOT_EXECUTED`のままにする。

受入条件:

- 追加したtestが意図した旧gapを検出し、current candidateでPASSする。
- A/B、format、250 ms ring、oldest-frame overflow、underrun zero-fillのpublic契約を変えない。
- blocking review finding 0、必要なfull suite PASS、private main push/read-back、clean worktree。

2026-09-02実装結果:

- non-frame-aligned EOS/write positionを拒否しないgapをfocused testで再現し、その箇所だけを最小修正した。
- actual `VirtualCableTransport.cpp`をhost-side kernel shimと組み合わせ、A/B分離、per-cable lock、
  block reason、status mapping、capacity/counterを実行testで固定した。
- WaveRT frame advance、fractional carry、clamp、DMA wrap、paired RUN／STOP resetとgenerationを
  production streamが使うportable helperへ抽出し、production wiringを静的契約でも固定した。
- x64 Release packageはwarning 0／error 0、full suiteはcore 145/145、native 3/3、
  C# Release selftest 3/3でPASSした。driver install、device、endpoint、audio、TPM、security、
  rebootは`NOT_EXECUTED`、live acceptanceは`NOT_PROVEN`、GitHub Actionsは`NOT_CONFIGURED`である。

### C2-T2: Four-role topology and LiveAudio contract closure

目的は、4 endpointからfixed first trialまでのsource／test／operator説明を一致させることである。

- topology、wave table、INF、endpoint metadataを4 role、48 kHz／16-bit／stereo、Cable A/B分離、
  never-defaultとしてcontract testで固定し、macOSその他platform条件を追加しない。
- READMEのlegacy `WVAC_DEFAULT_DIGEST_KEY`例を削除し、現行のanonymous binary pipe
  `WVAC_DEFAULT_DIGEST_KEY_PIPE_HANDLE`だけを記載する。
- target-absent smokeのexit 4、`endpoint_attestation_failure`／`root_not_found`、defaults不変を
  diagnostic結果として記載し、endpoint／audio PASSではないことを固定する。
- positive attestationのexact 4 Active endpoint、二つのbyte-identical HMAC、selector-bound verify、
  first trial `short-shared-a`（shared／Cable A／10秒／observer 60秒）をsource／test／runbookで一致させる。
- capture analysisの永久停止時cancellationとouter Job containmentをdeterministic testで確認する。
  再現failureがなければ推測hardeningは追加せず、live境界を`NOT_PROVEN`として残す。

受入条件:

- docsとruntimeにdigest-key transportの矛盾がなく、legacy環境変数は再導入されない。
- target-absent、wrong endpoint count、HMAC mismatch、selector mismatch、defaults mutationが
  fail closedとなるfocused contract testがPASSする。
- blocking review finding 0、必要なfull suite PASS、private main push/read-back、clean worktree。

2026-09-02実装結果:

- `minipairs.h`、topology／wave table、INF、`EndpointSet.cs`を1つのrelational contractとして読み、
  exact 4 role、Cable A/B、48 kHz／16-bit／stereo、flow、GUID／name、5 interface、never-defaultを固定した。
  role／GUID／flow／format／default policyの片側driftをmutation testで拒否する。
- READMEとrunbookをanonymous binary digest-key pipeだけへ同期した。target-absent exit 4は
  `endpoint_attestation_failure`／`root_not_found`のdiagnosticであり、endpoint／audio PASSではない。
  最初のlive trialは`short-shared-a`（shared／Cable A／10秒／observer 60秒）のまま固定した。
- capture analysisへcooperative cancellationを通し、fixed native childのready signal後にcancelして
  stdout／stderr drain、outer Job空を確認する。inheritable sentinelはnamed eventのobject identityで
  照合し、単なるhandle数値の再利用を漏えいと誤判定しない。
- x64 Release packageはwarning 0／error 0、full suiteはcore 149/149、native 3/3、
  C# Release selftest 3/3でPASSした。driver install、device、endpoint、audio、TPM、security、
  rebootは`NOT_EXECUTED`、live acceptanceは`NOT_PROVEN`である。

### C2-T3: Current Release package and provenance closure

目的は、current HEADから作ったunsigned/test candidateがsource treeと再現可能に対応することを
software-onlyで証明することである。旧commitのbuild証拠を流用しない。

- current `main`からx64 Release WDK buildを行い、INF/SYS/CAT、4-role package closure、
  forbidden/unexpected payload、license/source inventoryを検査する。
- clean snapshot Aでprovenanceを`generate -> verify -> verify-evidence`し、別clean snapshot Bで
  独立再計算してtree、source、artifact digest、evidence bindingを比較する。
- build adapterの「fileが存在する」結果だけをpackage PASSとしない。
- generated binary、signed package、machine固有値、raw log、secretをGitへ入れない。
- local WDK/toolchain不足やbuild不能は`NOT_PROVEN`または具体的FAILとして止め、古い証拠で補完しない。

受入条件:

- current exact SHAにbindしたRelease build、package contract、provenance A/B再計算がPASSする。
- 実署名、driver install、endpoint、audio、HVCI acceptanceは`NOT_EXECUTED`のままである。
- blocking review finding 0、private main push/read-back、clean worktree。

### C2-T4: Read-only preapproval boundary

目的は、source candidateを固定し、実key/trustとOS mutationを始めずにOwnerが比較できる
一括action cardを作ることである。

- current exact SHA/package digest、test/build/provenance結果、CI `NOT_CONFIGURED`、残る
  `NOT_PROVEN`をread-backする。
- exact read-onlyで可能ならcurrent binaryのtarget-absent smokeを実行する。exit 4／
  `root_not_found`はexpected diagnosticであり、4 endpoint/audio/HVCI PASSへ昇格しない。
- Secure Boot、BitLocker、configured/runtime TESTSIGNING、HVCI/KMCI、pending reboot、
  target residue、既定Playback/Recordingをmachine固有値を保存せずread-only確認する。
- production authorityが依然 unavailableならlive承認を求めず、先にM1/M2へ進む。
- source、package、runbook、rollback、first-fail、single-install、no-retryを含むlive候補を固定する。

受入条件:

- source candidateとread-only machine baselineが再実行可能な形で要約される。
- active mutation、run-owned key/certificate/package、pending cleanupがない。
- 次のblockerが`production authority unavailable`または具体的なsource/build failureに一意化される。

### M1: Managed-local admission model

first-failを「現行のUnavailable sourceから、TPM非依存のmanaged-local production admissionへ
安全に到達できないgap」に置き、raw TPM NVとは別型のprofileを実装する。

- 既存V4 verifier、trust-root parser、one-use claim、protected journal、production signerを
  再実装せず、現在のfail-closed契約を再利用する。
- 既存`OwnerTrustAdministrationV1`／`OwnerTrustAdmissionV1`はretirement anchorをready条件に
  含むため、managed-localとして流用・条件削除・偽装しない。
- managed-local専用のadmission snapshot、shared lease、trust/live SPKI read-backを作り、
  retirement epoch、TBS、NV index、current R4 ledgerを型・port・fixtureから排除する。
- missing/invalid trust、key mismatch/loss、lease競合、claim/journal corruption、`OutcomeUnknown`を
  fake providerとprotected temp stateで検証する。
- `fullVolumeOrImageRollbackResistance=false`とprotected-local-only ceilingをsource、test、
  privacy-safe public evidenceで固定し、silent fallbackを作らない。
- このcheckpointでは実key、実trust、実grantを作らず、product Programも
  `UnavailableOwnerTrustAdmissionSourceV1`のままにする。

受入条件:

- managed-localのsecurity ceiling、TPM非依存性、failure semanticsがsource、test、docsで一致する。
- fake/selftest PASSをreal key/trust/provider PASSへ昇格しない。
- blocking security review finding 0、full suite PASS、private main push/read-back、clean worktree。

### M2: Disabled managed-local provisioner boundary

Owner承認後にだけ使えるTPM非依存のmanaged-local provisioner、preview、recovery手順を作り、
実key/trustを作る直前で停止する。署名は既存production signerを再利用し、別signerを作らない。

- provisionerはexact profile、key purpose、provider、trust path、expected current trust digest/revision、
  operation/capabilityをpreviewでき、defaultでmutationしない。run/source/package bindingは
  persistent trustへ焼き込まず、既存V4 signerが後段の個別grantへbindする。
- non-exportable `CreateNew` key、protected trust write、live SPKI read-back、trust mismatch、
  partial creation、key loss、commit-after-throwをfake providerで固定する。
- 既存TPM-backed administration port、retirement anchor、current residual ledgerを呼ばないことを
  source-contract testで固定する。
- provision、rotate、destroy、signを別command／capabilityとし、暗黙fallbackや自動retryを禁止する。
- product Programへのproduction enableは行わず、実provider/storeへの呼出しも行わない。

受入条件:

- source-only/fake testとsecurity reviewがPASSし、実操作action cardとrollbackが具体化される。
- trust root、real private key、real signed grantは不在で、`ProductionEnabled=false`を維持する。
- private main push/read-back、clean worktreeでOwner decision boundaryに到達する。

### G0-A: Owner decision for persistent trust provisioning

ここで初めて、managed-localの実Platform P-256 keyとprotected trustを作るかOwnerへ判断を求める。
live proof、grant署名、certificate、driver、security、audioはこの判断に含めない。

action cardはexact command、provider/path、永続化する状態、変更しない状態、partial failure、
read-back、risk、rollback、destroy/reprovisionが別承認であることを含める。承認がなければ
M2 safe checkpointで停止する。

### P1: One approved provisioning operation and read-back

G0-Aでexact scopeが承認された場合だけ、M2の固定provisionerで一度だけ実Platform key／trustを
作成する。同じtaskがpartial failureのclosureとread-backまで所有し、途中handoffしない。

- keyがnon-exportable P-256か、provider/key purpose、trust document、live SPKI、ACL、local fixed
  volume、no-reparse、key/trust一致をread-onlyで再確認する。
- mismatch、partial creation、結果不明では自動retry、alternate key、silent fallbackを行わない。
- real signed grant、consumed claim、production receipt、driver/security/audio mutationを作らない。
- 完了したPlatform key／trustはOwnerの永続trust assetであり、task終了時に削除しない。

### M3: Production managed-local admission wiring

P1のread-back後、現行ProgramのUnavailable固定をmanaged-local production sourceへ置き換える。
このsource checkpointは実key/trustを変更せず、read-only admissionとbuildだけを行う。

- `ProductionOwnerApprovalAuthorityV4`の既存V4 verifier、claim、journal、signerは維持し、
  M1のmanaged-local admission lease/sourceを注入する。
- managed-local profileだけをproduction-enabled candidateにし、raw TPM NV researchはdisabled、
  current R4 index/ledgerは参照不能のままにする。
- trust/key欠落、SPKI/ACL/path mismatch、lease競合、unknown stateではgrant consumeやsystem mutation前に
  fail closedとなることをfocused/integration testで固定する。
- `fullVolumeOrImageRollbackResistance=false`をproduction receipt/evidenceまで保持する。
- current exact sourceでRelease build、full tests、security review、package/provenance A/B再計算、
  pin-set/preapproval source bindingを更新し、private mainへpush/read-backする。
- driver install、certificate、grant署名、consumed claim、audioは`NOT_EXECUTED`のままにする。

受入条件:

- fresh Programがreal managed-local trustをread-only admissionでき、invalid/absent stateでは
  irreversible claim前にfail closedとなる。
- current exact SHA/package/provenance/pinが一致し、blocking security review finding 0、clean worktree。

### G0-B: Owner decision for one contiguous live proof

P1とM3の結果をread-backした後、現実に変わるlive scopeを一つのaction cardとして提示する。

この一括scopeはexact signed V4 grant、run-owned code-signing certificate/key、必要なsecurity変更、
single driver install、4 endpoint attestation、固定18 trial、対象限定rollback、security/default
restoration、見積所要時間を含む。exact command、対象、変更／維持状態、risk、rollback、
first-fail、no-retry、承認後の自律継続範囲を示す。承認がなければM3 safe checkpointで停止する。
口頭承認だけでsource guardを迂回しない。

### L1/L2: One contiguous live proof and restoration

これはOwnerがexact scopeを承認した場合だけ実施する。L1開始からL2 restoration完了までは
同じtaskが所有し、task relay、writer交代、別trial taskへの分割をしない。

- bounded preflight後にexact signed grantを一度だけ発行し、security変更、run-owned certificate、
  driver installを一度だけ行う。
- 4 Active endpoint、byte-identical attestation、never-defaultを確認し、固定matrixの第1 trial
  `short-shared-a`から開始する。
- 第1 trial PASS後は同一install/runで残り17 trialを順に続ける。10秒shared Aだけで正常終了しない。
- 最初のhard failureでは未実行trialを`NOT_EXECUTED`として止め、retry／second installを行わない。
- 成否にかかわらず、private run directory、run-owned HMAC envelopes、signed package copy、
  run-owned RSA-3072 code-signing certificate/private key、対象device/packageを対象限定で削除する。
- managed-local Platform P-256 Owner key/trustとirreversible consumed grant claimは監査／replay
  barrierとして維持し、live rollbackや通常cleanupで削除しない。rotate、destroy、reprovisionは
  別のOwner判断とする。
- 既定audio、TESTSIGNING、HVCI/KMCI、Secure Boot／BitLocker、pending rebootをread-backして
  restorationを証明する。
- restoration不能、通常device影響、不明security状態はincidentとして同taskでfail closedに扱う。

完了条件:

- 18 trialがすべてexact candidateでPASSし、A/B integrity/isolation、HVCI、never-default、
  rollback/security restorationが実機証拠でPASSする。または、first-failと全restorationを
  誤昇格なく記録したclean failure checkpointになる。
- release/tag/publicationは依然別判断であり、自動実行しない。

### H1: Offline raw-NV V2（critical path外）

`FutureTpmNvRecoveryProtocolV2`をactual TBS encoderへ未接続のまま、TCG仕様に基づく
ownership primitive候補、durable record schema、全crash boundaryをreviewする。
current residual ledger／indexをfixture、migration source、recovery targetにしない。

## 6. Verification order

各source relayは変更箇所に近いfirst-failから始める。実行不能をPASSへ読み替えない。

1. focused negative／fault-injection／contract test
2. affected nativeまたはC# selftest
3. relevant Node source-contract tests
4. affected x64 Release compile／WDK build
5. `npm run test:core`と`npm run test:csharp`
6. package/provenance checkpointではclean snapshot A/Bの独立verification
7. auth、untrusted input、crash ordering、driver contract、security claimを対象とする独立review
8. blocking finding修正後の必要なfull `npm test`
9. commit前diff／secret／artifact監査、push後remote HEAD/tree read-back

`PASS / FAIL / SKIP / NOT_EXECUTED / NOT_PROVEN / NOT_CONFIGURED`を区別する。
source-only PASSをTPM、driver、endpoint、audio、HVCI、Owner acceptanceのPASSへ昇格しない。
CI workflow 0件は`NOT_CONFIGURED`であり、CI PASSではない。

## 7. Owner boundaries

次の直前だけexact scopeを提示してOwner承認を求める。

- 実Platform key／trustの作成、rotation、削除、実grant署名
- live TPM command、現在residual indexへのいかなる操作
- certificate／private key／store、Windows Security、BCD、Secure Boot、BitLocker、reboot
- driver install／uninstall、device、通常／既定audioへの作用、実音声trial
- release、tag、package配布、Public化、外部公開

read-only source／Git／docs／machine-state確認、source／test／diagnostic／documentation編集、build、
local commit、監査済みexact private canonical push／read-backは既存standing authorizationで継続する。
ただしC2-T4ではlive承認を求めずM1/M2を先に閉じる。G0-Aは永続trust provisioningだけ、
G0-BはM3完了後の一括live proofだけを対象とする。

## 8. Relay execution contract

- 同じworktreeのwriterは常に1人にする。review agentはread-onlyとする。
- 各relayはtask-owned diff、targeted/full test、必要なbuild、blocking review 0、docs同期、commit、
  exact private canonical push、local／origin／direct remote HEAD/tree一致、clean worktreeを要求する。
- current residual ledger、raw machine identity、private evidence、generated binary、signed package、
  certificate/private keyをcommit／task packetへ入れない。
- active install/uninstall、mutation、rollback、cleanup、reboot、temporary security/audio state、
  run-owned assetがある間はhandoffしない。L1/L2は必ず同一taskで閉じる。
- incoming taskはhandoff proseだけを信じず、live remoteとcanonical filesをread-only再照合する。
- safe checkpoint後は既存handoff skillの`Create and continue` modeで次のユーザー所有taskを
  1つだけ作る。新taskの存在と着手をread-backした後、outgoing writerは放棄する。
- task作成がqueuedだけ、identity不一致、start未確認なら重複作成せず、同じhandoffを検証する。

## 9. Stop conditions

次のいずれかでfail closedに停止し、状態を誤昇格しない。

- canonical repository／branch／SHA／tree／workspace identityが一致しない。
- unrelated dirty/untracked work、複数writer、secret、private raw evidence、generated signed assetを検出した。
- first-failが計画前提と異なり、driver topology、format、trial matrix、security modelの変更を要する。
- current exact SHAのRelease build/provenanceを証明できない。
- 実key/trust、OS/security、driver/device/audio mutationが必要だがexact Owner承認がない。
- current R4 residual incidentへの操作、retry、別index probeが必要になった。
- active live runでhard failure、rollback不明、通常device影響、不明security状態が発生した。
- blocking independent-review findingが残る。

## 10. 次回開始packet

Ownerがこのplanを確認して「それで実装して」と伝えた場合、現在taskは次だけを行う。

1. live `main`、remote、worktree、plan diffを再照合する。
2. Ownerが確認したplanだけがexpected diffならcommitし、private `main`へ通常pushする。
3. push後のlocal／origin／direct remote HEAD/treeとclean worktreeをread-backする。
4. Codex Projectをlive一覧から特定し、Git Projectの`main`から新しいworktree taskを1つ作る。
5. 新taskへ本plan、exact commit/tree、C2-T0 preflight、C2-T1 scope、Windows-only、R4 frozen、
   no live mutation、verification、stop/handoff条件を渡す。
6. 新taskが存在しC2-T0/C2-T1へ着手できたことをread-backする。確認後、このtaskはwriterを放棄する。

このplanning turnでは上記1〜6、product implementation、commit、push、新task作成を実行しない。

> このtaskを引き継いだ親エージェントも、次の定義済み節目へ到達したら、同じhandoff skillを使用して新しいtaskを作成し、Goalを継続すること。
