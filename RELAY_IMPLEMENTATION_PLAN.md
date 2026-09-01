# WVAC Owner Trust → Production Proof リレー実装計画

- Status: `R4_PACKET_PATH_SOURCE_COMPLETE / OWNER_DECISION_REQUIRED / R4_NOT_EXECUTED`
- Rebased at: `2026-08-30`
- Primary repository: `fukamin-lab/windows-virtual-audio-cable` (`PRIVATE`)
- Default branch: `main`
- Planning baseline commit: `ea50d86f63597268ffe32bdb7c2c27a79aaedc12`
- Planning baseline tree: `f1975a19d8abca56fc0db83f056fc36e908bc5b1`
- R4 packet hardening input commit: `a80988bf34eb34efa86fbff483563e6fa09b9d2d`
- R4 packet hardening input tree: `fd9602831c624e6111f5a1576536335af5d78a71`

この文書は、WVACのOwner trustを安全に完成させ、その後の1回限りのproduction proofへ進むための長期Goal、実装順、権限境界、親task間handoffを定める正本である。

本書の更新は計画作成だけであり、product実装、TPM NV操作、key／trust作成、grant署名、claim、production root、driver／device／security／audio操作、commit、push、または次task作成を開始する指示ではない。

## 0. 立て直した理由

旧計画は`09a2844...`をbaselineとし、V4 authority-to-preflight wiringを次の実装対象としていた。しかしcurrent `main`では次がすでに完了している。

- `4fe8293`: V4 production approval authority wiring
- `04d48df`: TPM-backed Owner trust administration source candidate
- `ea50d86`: strict pin collector output validation fix

旧Checkpoint 1–3を残したまま後段だけ追記したため、「計画上の次作業」と「current sourceの次gap」が一致しなくなった。本書は完了済み部分をbaselineへ移し、未実装の`TPM retirement anchor / production mutation port / V4 admission binding`からリレーを再開する。

## 1. Goalと観測可能な完了

### 1.1 長期Goal

Windows 11 x64のreview済みexact source／package／tool pinとfreshなprivacy-safe evidenceに対して、Ownerが保持するTPM-backed P-256 keyから発行された一回限りのV4 grantだけがproduction proofを開始できるようにする。その後、別途承認された1回の実機runで、4 endpoint、Cable A/B分離、18 trial、rollback、security状態、既定audio復元をrunbookどおりに証明する。

### 1.2 直近のsource完了条件

実trustを作る前のsource milestoneは、Ownerが次を確認できる状態である。

- production V4 authorityは、TPM monotonic anchor、COMPLETE transition ledger、active trust document、live TPM-backed key SPKIのexact bindingが揃わなければ常にfail-closedになる。
- volume／imageからold trustとfile ledgerを戻しても、戻らないretirement epochとの差でold rootが再admitされない。
- TPM NV操作は固定requestと固定command shapeだけから行われ、raw TPM command、任意index、任意path、任意auth、caller-supplied PASSを受け取らない。
- initial provisioningとdestroy-and-reprovisionは、crash後も同じexact requestだけが再開でき、二重increment、old-root再有効化、silent software／file-only fallbackを起こさない。
- source／test／docs、targeted test、必要なfull suite／build、強い独立review、private-main push／remote read-back、clean worktreeが揃う。
- 実TPM NV、実key、実trust、実grant、実claim、production initialize、driver／device／security／audioは引き続き`NOT_EXECUTED`、live acceptanceは`NOT_PROVEN`である。

### 1.3 長期Goalの実機完了条件

- exact signed RunId／target bindingと一致するV4 grant以外ではproduction initializeへ進めない。
- 同じgrantの再利用はdurable claimで拒否され、consumed claimは削除されない。
- Windows 11 x64で4 endpointがActiveに列挙され、Cable A/Bを独立選択できる。
- short 10秒、5分、30分の順でshared／exclusive × A／B／simultaneousの18 trialが各1回だけPASSする。
- 最初のhard failureで残りtrialを停止し、trial retry、second install、同じ承認によるfix-and-runを行わない。
- target residue、TESTSIGNING、Secure Boot、BitLocker、既定Playback／Recordingをexact baselineへ復元し、protected receipt indexとsealをread-backできる。

### 1.4 完了と見なさないもの

- build、pure test、software TPM／fake port、read-only readinessだけのPASS
- Platform Crypto ProviderをopenできることをTPM NV permissionの証明とみなすこと
- disposable NV probeのPASSをproduction index、key custody、trust provisioning、real proofのPASSへ昇格すること
- file-only epoch、software KSP、test fixture keyへfallbackすること
- 非管理者またはfailed read-backのunknown／nullを安全なfalseへ変換すること
- 4 endpoint、1 trial、rollbackの一部だけを全体PASSへ昇格すること

## 2. Scope、制約、権限

### 2.1 現在の計画taskで許可されること

- current source／test／docs／Git／GitHubのread-only確認
- 本書だけの更新と読戻し
- plan候補のread-only独立review

現在taskではproduct source、test、他docsを変更せず、test／build、実機TPM query、machine readiness、commit、push、task handoffを実行しない。

### 2.2 後の明示的な実装指示で開始できるsource-only範囲

- このProject内のsource、test、diagnostic、documentation、build metadata
- temp root、synthetic TPM transport、software model、fixture P-256 key、fake grant／clock／processを使うtest
- targeted test、`npm test`、必要なRelease build、強い独立review
- exact pathだけのstage、local commit、監査済みprivate canonical `main`への通常push、remote／CI read-back
- clean checkpointから次のユーザー所有Codex taskを1つだけ作るhandoff

sourceにmutation portや厳密な実行surfaceを実装することは、実機でそのsurfaceを呼ぶ承認ではない。

### 2.3 別のOwner exact-scope承認が必要な作用

次はそれぞれ別checkpoint・別承認とする。

1. disposable TPM NV probe
   - production indexとは別のexact NV indexのdefine／read／increment／undefine
   - probe-owned temporary ledgerによるfile rollback resistance確認
2. initial Owner trust provisioning
   - production TPM NV anchor、protected transition ledger、fixed CurrentUser Platform P-256 key、public trust document
3. exact single production proof
   - real grant／claim／production root、certificate／package、BitLocker、Secure Boot、TESTSIGNING、reboot、driver／device、18 audio trial、rollback／restoration

TPM clear、full reimage、platform hierarchy変更、Owner auth変更、HVCI／KMCI変更、`nointegritychecks`、default audio変更、second install／retryは上記のどの承認にも含めない。

### 2.4 確認済みの決定

- keyはCurrentUserの`Microsoft Platform Crypto Provider`、`ECDSA_P256`、signing-only、non-exportable、non-machine keyとする。
- public trust pathは`%LOCALAPPDATA%\WvacTest\owner-approval-v1\trust-root.json`、local fixed NTFS／ReFS、no-reparse、Owner+SYSTEM-only ACLとする。
- file-only retirement epochへfallbackしない。
- V2 approval、self-issued authority、trust-file auto-enable、caller boolean、generic command／path／selectorを追加しない。
- consumed claimはrollback／cleanupでも削除しない。
- old handoffや外部助言をOwner requirementへ昇格せず、各relayがcurrent sourceのfirst-failから始める。
- real mutation中はhandoffせず、そのtaskがcleanup／安全状態read-backまで所有する。

### 2.5 実装担当の裁量

次は上記境界を満たす範囲でcurrent sourceと公式仕様から決める。

- internal class／interface／file分割とexact command名
- TBS interopとTPM 2.0 command encoder／decoderの責務分割
- fixed NV index allocation policyとauth policyの候補
- focused first-failのtest位置
- source-only checkpointを同じ親taskで連続完了できるか

Microsoft Platform Crypto ProviderはTPM-backed key storageの入口であり、TPM NV lifecycleと同じAPIだと仮定しない。Windows TPM Base Servicesの`Tbsip_Submit_Command`はTPM commandを送れる一方、API成功でもTPM command自体は失敗し得るため、generic raw-command surfaceを公開せず、TPM response codeまで検証する。

### 2.6 後でOwnerが決めること

今は決定不要である。該当checkpointで、exact stateとdry-runを提示してから次を別々に決める。

- disposable probeに使うexact index／auth／最大操作回数／cleanup／残留時の扱いを承認するか
- real production key／trust／anchorのinitial provisioningを承認するか
- fresh pin／grant／RunIdへ固定した1 install／18 trial／rollbackを承認するか

推奨は、disposable probe → source完成 → initial provisioning → exact single runの順で分けることである。どこかで承認しない場合はproduction authorityをUnavailableのまま維持する。

## 3. Current baseline

### 3.1 Gitとrepository

`2026-08-30`の計画再作成時に次をread-backした。

- repository: `fukamin-lab/windows-virtual-audio-cable`, `PRIVATE`, default `main`
- canonical root: `C:\dev\fukamin\development\windows-virtual-audio-cable`
- `HEAD = origin/main = FETCH_HEAD = ea50d86f63597268ffe32bdb7c2c27a79aaedc12`
- `HEAD tree = origin/main tree = f1975a19d8abca56fc0db83f056fc36e908bc5b1`
- attached `main`, upstream `origin/main`, ahead／behind `+0/-0`, plan変更前はclean
- `.gitmodules`なし、gitlink 0
- GitHub Actions workflow 0、対象SHA run 0。CIは`NOT_CONFIGURED`でありPASSではない
- detached／named worktreeが複数残る。削除対象とはみなさず、実装開始時にactive writerを再確認する

本書はtracked fileである。R0でcurrent private `main`へ正本化済みであり、R1は本書の境界に従ってsource-onlyで完了した。次の親はRelay R2だけを開始する。

### 3.2 実装済みsource

- `Program.CreateProductionApprovalAuthority()`は`ProductionOwnerApprovalAuthorityV4.CreateProduction()`を返す。
- production `preflight --request-stdin`はstrict V4 envelope、fixed trust、irreversible `CreateNew` claim、V4 protected initialization／recoveryへ接続済みである。
- `OwnerTrustAdministrationV1.cs`にはfixed key policy、signer source、execution request、injected provisioning coordinator、crash resume、admission predicateがある。
- `OwnerTrustProductionInspectionV1.cs`にはfixed trust／claim／run／residue／keyのread-only inspectとdry-runがある。
- `Get-WvacV1Readiness.ps1`にはnullable TPM 2.0／Platform KSP P-256 capability fieldがある。
- current contract testはproduction CLIにowner-trust execute／provision／destroy／sign surfaceがないことを固定している。

### 3.3 Current gap

- `OwnerTrustAdmissionV1`はcoordinator／selftest側にあり、production V4 authorityがloadしたtrustをTPM anchor／COMPLETE ledger／live keyへbindするproduction admission readerはない。
- `IOwnerTrustRetirementAnchorV1`／`IOwnerTrustMutationPortV1`へのproduction wiringはまだなく、factoryはUnavailableのままである。
- fixed TPM NV transport／anchor contractはsource-onlyで実装済みだが、実TPM permissionとproduction lifecycleへの接続は未証明である。
- disposable probeはfixed request／inspect／prepare、internal execute／cleanup、protected
  ledgerを持つ。現在のpacket pathはsource／tree、runId-salted machine／executor binding、
  capability contractをrequest／state／plan／ledgerへ必須bindする。public surfaceはread-only
  packet生成と、成功packet全体をstdinで検証するexact one-shot execute hostだけである。
  standalone cleanup、generic request、production wiringはない。
- production initial provision／destroy-and-reprovision／signingのpublic command surfaceがない。
- 実TPM NV permission、cleanup、file rollback resistanceは`NOT_PROVEN`である。

### 3.4 証拠の限界

この計画taskはsource test、build、machine readiness、TPM capability queryを再実行していない。前taskの最終報告は引継ぎ情報であり、本書ではcurrent Git/sourceで読み戻した事実以外をcurrent PASSへ昇格しない。

実key、trust、grant、claim、RunId、production root、driver／device／service／registry／certificate、BCD／TESTSIGNING／Secure Boot／BitLocker／HVCI／KMCI、reboot、audioはすべて`NOT_EXECUTED`／`NOT_PROVEN`として開始する。

### 3.5 最小read set

各親taskは全履歴を読まず、現在checkpointに必要な最小集合を読む。

- workspace／governance／development／Project／HOUGA規則
- `PROJECT_SEED.md`
- 本書
- `OWNER_TRUST_PROVISIONING_V1.md`
- `tests/live/Wvac.ProofOperator/OwnerTrustAdministrationV1.cs`
- `tests/live/Wvac.ProofOperator/OwnerTrustProductionInspectionV1.cs`
- `tests/live/Wvac.ProofOperator/OwnerApprovalV4.cs`
- `tests/live/Wvac.ProofOperator/Program.cs`
- `tests/live/Wvac.ProofOperator/CommandLineHost.cs`
- current focused tests
- 実機checkpointだけ`X64_FRESH_PROOF_RUNBOOK.md`

## 4. Relay map

| Relay | Outcome | Authority | Handoff |
|---|---|---|---|
| R0 `COMPLETE` | 本書をcurrent private `main`へ正本化 | 後の実装開始指示 | clean push後にR1 task |
| R1 `COMPLETE` | anchor未接続のV4 authorityを先にfail-closed化 | source-only | clean push後にR2 task |
| R2 `COMPLETE` | fixed TPM NV transport／anchor contractをsource-onlyで完成 | source-only | clean push後にR3 task |
| R3 `COMPLETE` | disposable probe toolとOwner判断packetの基礎を完成、実行しない | source-only | packet binding hardeningへ継続 |
| R4 | exact disposable NV probeを1回実行しindexをundefine／不在確認 | 別Owner承認 | bounded cleanup後にR5 task |
| R5 | production provisioner／signer／admissionをsource-onlyで完成 | source-only | clean push後にR6 task |
| R6 | initial provisioningのfresh read-only判断材料を提示 | read-only | Owner判断で停止 |
| R7 | exact initial provisioningを1回実行 | 別Owner承認 | COMPLETE read-back後にR8判断task |
| R8 | exact single production proofとrestoration | さらに別Owner承認 | 途中handoff禁止 |

1 relayを機械的に1 taskへ固定しない。ただし各行のmeaningful acceptanceを完了したらProjectのrotation契約に従い、次のユーザー所有taskを1つだけ作る。R4、R7、R8はmachine mutation開始からcleanup／restorationまで必ず同じ親taskが所有する。

## 5. Relay checkpoints

### R0 — 計画の正本化

#### Outcome

本書だけをcurrent `main`へ取り込み、次のsource writer開始地点をremoteから一意に読める状態にする。product sourceは変更しない。

#### Steps and verification

1. live fetch、repository identity、branch／HEAD／tree、active task／worktree、dirty ownershipを再確認する。
2. 本書のbaselineをcurrent sourceへ照合し、driftがあれば事実部分だけ修正する。
3. 本書だけをstageし、diff、secret／machine-specific raw value、`git diff --cached --check`を確認する。
4. local commit、監査済みprivate-main push、remote HEAD／tree、CI、clean statusをread-backする。

#### Safe handoff

product差分なし、local／remote一致、worktree cleanでR1の次taskを1つ作る。outgoingは作成後にwriterを放棄する。

### R1 — production V4 authorityのanchor admission interlock

#### Outcome

fixed trust fileが存在し署名が正しくても、authenticated anchor admissionがUnavailable／unknown／mismatchならproduction preflightはclaim作成前にfail-closedになる。

#### First-fail and minimum change

1. current production authorityが`OwnerTrustAdmissionV1`を参照しないことをfocused testで再現する。
2. loaded trustのroot ID、document digest、key digest／live SPKI、retirement epoch、COMPLETE ledgerを再照合するstrict admission seamを追加する。
3. final fresh admission checkを共有admission lease内で行い、そのleaseを不可逆claim burnからprotected-journal initialize／recovery完了まで保持する。provisioning側は同lease中にexclusive mutation leaseを取得できず、`PREPARED`記録やepoch advanceを開始できない。
4. production anchor readerが未実装の間は明示的Unavailableを返す。trust-file presenceだけで有効化しない。
5. claim burn、V4 recovery、workflow advance、OS mutationの既存順序を変えない。

#### Required negative tests

- no anchor、unknown anchor、pending transition、lagging／future ledger、retired root、trust digest drift、key digest drift
- restored old trust＋old ledger、wrong epoch、foreign completion
- admission確認直後、claim直前、TPM increment直後、`RETIRING`直前の競合で、old trustのclaim到達またはmutation同時進行を拒否する
- admission failure前にclaim／run root／external mutationが0
- V2 fallback、caller boolean、generic selector、file-only fallbackがない

#### Safe handoff

targeted C#／Node、必要なfull suite／build、強い独立review、docs同期、private-main push／remote read-back、clean worktreeでR2へhandoffする。

### R2 — fixed TPM NV transportとproduction anchor contract

#### Outcome

TPM NVを扱うsourceが、固定index／auth／command shape、strict TPM response validation、no-retry／crash semanticsを持つ。public mutating commandはまだ作らず、実TPMは触らない。

#### Work

1. Microsoft TBSとcurrent TPM 2.0 primary specificationから、必要なread-only capability、NV define、read、increment、undefineのexact command／auth／response contractを固定する。
2. generic byte bufferやcaller-selected command codeを受け取らないbounded transportを実装する。
3. TBS API successとTPM response successを分離し、unknown／auth failure／index conflict／partial outcomeをfail-closedに分類する。
4. production indexとdisposable probe indexを分離し、既存indexを上書き／再利用しないallocation policyをdocsへ固定する。
5. injected transportでcounter、wrong index、response truncation、TPM error、process crash、double increment、undefine ambiguityをtestする。

#### Stop

fixed CurrentUser／elevated Owner境界で必要なauth modelを仕様から一意に決められない、generic command surfaceが必要、またはcleanup不能riskを限定できない場合はport実装を推測せず停止する。

#### Safe handoff

source-only tests／review／docs／clean private-main checkpointでR3へhandoffする。

#### R2 completion evidence

- input baselineは`adaa24fb2551f0e34223cc7ca24b57ddf89d4f5c`、treeは`951e191cb6b02463eeff801e9a350fd8dc15c463`である。
- production index `0x01B3D20F`とprobe index `0x018ECDB7`をOwner range内の別indexとして固定し、既存indexは上書き／再利用しない。
- fixed typed surfaceだけで`NV_ReadPublic`、`NV_Read`、`NV_DefineSpace`、`NV_Increment`を扱い、production undefineと任意command／index／auth surfaceを公開しない。probe undefineはR3用の固定surfaceだけである。
- production mutationはexact PREPARED request用のexclusive guardを必須とする。probe mutationは一般transportから外し、exact requestとrun-owned protected probe ledgerの両方を証明するguardがなければsubmit前に拒否する。
- TBS resultとTPM response code、response size／tag／parameter／auth area、public area／Nameを分離してstrictに検証する。mutation後のtransport／response不明は`OutcomeUnknown`とし、warningを含め自動retryしない。
- counter初期値は`1`と仮定せずopaque `ulong`としてread-backする。既存のproduction retirement portはsigned `long`前提のため、R2では接続せずUnavailableを維持する。
- source testはwrong index、truncation、TBS success＋TPM error、crash resume、二重increment拒否、undefine ambiguityを含む。Release build、Node core、portable native、C# pure selftestを通した。
- 実TPM NV操作、Owner auth取得可否、elevated TBS command permission、probe cleanup、production wiringは`NOT_EXECUTED`／`NOT_PROVEN`である。index undefine後もcounter historyがTPM内に影響を残し得るため、probe absenceは完全なrollbackを意味しない。

### R3 — disposable NV probe surfaceとOwner判断packet

#### Outcome

production index、key、trustを一切使わず、後でOwnerがexact比較できるprobe dry-runと、承認された場合だけ呼べるbounded execute／cleanup surfaceをsource／testまで完成させる。このrelayでは実行しない。

#### Fixed probe properties

- production indexとは異なるexact disposable index 1件
- maximum one define、bounded increment、read-back、old temporary ledger restore rejection、one undefine
- generic index／auth／command／path／environment overrideなし
- exact state digest、approved plan digest、source commit/tree、expected absenceへbind
- first failureでforward停止し、同taskでexact cleanupとabsence read-backへ移る
- TPM clear、別index探索、retry、production key／trust／grant／claim／run root作成なし

#### Verification and decision packet

- synthetic successful cleanup、define後crash、increment後crash、undefine ambiguity、foreign index、wrong auth、stale plan
- probe PASSが証明する範囲と、production readinessを証明しない範囲
- exact command、対象、変わる状態、変わらない状態、risk、cleanup、残留時のincident手順、代替「Unavailable維持」

候補をclean private-mainへpushした後、Owner判断用taskを1つ作って停止する。承認前にR4を実行しない。

#### R3 completion evidence (2026-08-31)

- exact disposable index `0x018ECDB7`だけを扱うread-only inspect／prepareと、公開CLIへ接続しないinternal execute／cleanup compositionを追加した。Programのproduction authorityとproduction index `0x01B3D20F`はUnavailable／未接続のままである。
- dry-runはfresh absence、source commit／tree、state digest、plan digestへbindし、define 1、increment 2、undefine 1を上限とする。1回目のincrementはopaque baseline初期化、2回目だけをexact baseline+1検査に使う。
- protected run-owned append-only ledger、ledger外のnever-delete operation-claim、global exclusive lease、operation-specific one-use capability、各mutation前のdurable started record、first-failure stop、process crash後のread-back-only reconciliation、undefine no-retry、exact absenceまたはResidualIncidentを固定した。
- synthetic selftestは成功＋不在、define／initialize／advance crash、forward failure、undefine ambiguity、foreign index、authorization denial、stale plan、old rollback-candidate rejection、submit直前のcapability lossを含む。実TPM commandは送信していない。
- Owner判断packetは`docs/WVAC_TPM_NV_DISPOSABLE_PROBE_DECISION_V1.md`。indexをundefineしてもlargest counter historyは戻らず、完全なrollbackではないことを明示した。
- 実TPM／Owner auth／production index／key／trust／grant／claim／driver／device／security／audioは`NOT_EXECUTED`、live permission／cleanup／acceptanceは`NOT_PROVEN`。Ownerのexact別承認前にR4を開始しない。

#### R4 packet-path hardening evidence (2026-09-01)

- read-only `prepare-disposable-tpm-nv-probe-approval` commandだけを追加し、assemblyへ埋め込んだ
  exact source commit／tree、内部生成UUIDv4 `runId`、fresh index inspect、ledger不在を1つの
  JSON packetへ固定する。commandからexecute／cleanupへ到達する経路はない。
- raw `MachineGuid`／machine name／Windows user SIDを出力せず、`runId`でsaltしたmachine／executor
  SHA-256だけをpacketへ載せる。2回のstable readとsubmit直前のfresh readを必須にする。
- request、state digest、plan digest、protected ledger recordへmachine／executor／capability contract
  digestを必須fieldとして追加した。実R4 ledgerは存在しないため、旧real recordのmigrationはない。
- stale state、wrong machine、wrong executor、wrong source、unstable identity、wrong capability contract、
  reused runId、submit直前driftをfake channel／ledgerで拒否し、pre-ledger mismatchはrecord 0／
  TPM mutation submit 0、submit直前driftは`SubmitAttempted=false`となるsource testを追加した。
- packet生成はfresh state用のread-only `NV_ReadPublic`と条件付き`NV_Read`をsubmitし得る。
  embedded source pairは監査済みbuild-supplied pinであり、binary単独のGit provenance証明とは扱わない。
- `NV_ReadPublic`のexact `0x0000008B`／`0x0000018B` HANDLE errorは単独で不在とみなさず、
  fixed `GetCapability(TPM_CAP_HANDLES, exact index, 1)`でexact index非列挙を確認する。空一覧または
  next-higher NV handleだけを`Absent`、exact indexを`IndexConflict`とし、malformed／lower／wrong
  capabilityはfail-closedにする。packet inspectのread-only submit上限は2、mutation submitは0である。
- 2026-09-01のOwner standing authorizationにより、independently reviewed・private-pushed・remote-readback
  済みの新source revisionごとにfresh pinned buildからpacket commandを最大1回実行できる。同revision retry、
  R4 execute／cleanup／mutationは含まず、成功packetまではR4 execute承認を求めない。
- `438d3530`の最初のabsent packetは成功JSONのactual read-only command一覧が不完全だったため無効扱いとし、
  同revisionをretryしていない。valid success packetはsubmit count 2と、実送信したexact `NV_ReadPublic`＋
  fixed `GetCapability`だけを列挙し、failure path限定の`NV_Read`をactual一覧へ混在させない。
- machine bindingはWindows install identityでありphysical TPM identityではない。cloned identityを
  区別する証拠には使わず、必要なら別のTPM hardware binding判断へ戻す。
- production authorityは`Unavailable`、R4 mutationは`NOT_EXECUTED`、live permission／cleanup／
  production readiness／acceptanceは`NOT_PROVEN`のままである。

#### R4 exact execute-host repair evidence (2026-09-01)

- OwnerがR4本実行を承認した後のpreflightで、承認済みrevisionにはpublic execute command自体がなく、
  internal coordinatorをreflection／friend assembly／臨時harnessで呼ぶとreview済み境界を迂回することが
  判明した。回避実行せず停止したため、TPM mutation submit、ledger作成、cleanupは0件である。
- exact `execute-disposable-tpm-nv-probe-approved --approval-packet-stdin`だけをProgramへ接続した。
  hostは成功packet全体のfield、source／tree、runId、request／state／plan／machine／executor／capability
  digest、probe index、actual read-only command一覧、mutation上限、ordered operations、failure／residual
  policyをstrictに照合し、unknown／missing／tampered fieldをrunner開始前に拒否する。
- Windows管理者確認はproduction ledger作成とTPM channel invocationより前に行い、非昇格は
  `elevation_required`／`NOT_EXECUTED`として`approval_required`と区別する。executeはfixed production
  factoryから既存coordinatorだけを呼び、standalone cleanup command、arbitrary index／command／path、
  retryを追加しない。
- terminal JSONはexact success historyとactual TPM submit数を照合して初めて`PASS`とし、
  `FAILED_CLEANED`、`RESIDUAL_INCIDENT`、`OUTCOME_UNKNOWN`をPASSへ昇格しない。全結果でretry false、
  production index unused、production authority Unavailableを維持する。PASS受理にはexit code 0と
  exact 1件のcomplete canonical result JSONを両方要求し、missing／partial／malformed／multiple outputや
  非0 exitは`OUTCOME_UNKNOWN`、再実行禁止、incidentとして扱う。
- source／capability contractが変わったため、execute host不在revisionから生成した旧成功packetとその
  Owner bindingは流用しない。independent review、private push、remote read-back、clean pinned build後に
  standing authorizationでcurrent packetを1回だけ生成し、そのexact bindingの最終確認前に実行しない。
- C# selftestとNode contractはstrict packet acceptance、tamper pre-run rejection、elevation pre-ledger stop、
  cleaned／residual non-PASS、full history＋1/2/1 submitだけのPASSを固定する。実TPM mutationは引き続き
  `NOT_EXECUTED`、live permission／cleanup／production readiness／acceptanceは`NOT_PROVEN`である。

### R4 — 条件付きdisposable NV probe

read-only packet生成は上記standing authorizationで自律実行する。Ownerがfinal clean commit／treeから
対象端末上でfresh生成された成功packetを確認し、exact
`requestSha256`、`runId`、source、machine／executor／capability binding、operation上限、
不可逆riskを別承認した場合だけ開始する。Windows install identityのbindingをphysical TPM
identityとみなさない。

live invocationは成功packet全体をstdinへ渡すexact execute host 1回だけである。管理者precheck後、
同じinvocationがdefine／initialize／advance／old-ledger rejection／undefine／absence read-backまで所有する。
standalone cleanup、second probe、mechanical retryはない。最初のhard failure後はforwardを止め、同じ
run-owned ledgerに基づくcleanupだけを続ける。terminal evidenceが`RESIDUAL_INCIDENT`または
`OUTCOME_UNKNOWN`なら別操作へ拡大せずincidentとして停止する。

1つの親taskがfresh preflightからdefine、increment、temporary old-ledger restore rejection、undefine、absence read-backまで所有する。途中handoff、別index、second define、mechanical retryを行わない。

PASSできるのは、target machineでのexact auth／command permission、expected monotonic behavior、file rollback rejection、exact probe index cleanupだけである。production index、production key／trust、TPM clear／reimage recovery、grant／claim、real proofは`NOT_PROVEN`のままにする。

index残留、undefine outcome不明、unexpected TPM state、auth hierarchy drift、別index影響があればR5へhandoffしない。TPM clearで片付けず、exact evidenceを保持してOwnerへincidentとして戻す。

### R5 — production trust administration vertical slice

#### Preconditions

- R4がexact disposable index absenceまでPASSしている。
- current sourceから同じproduction gapをfocused first-failで再現できる。
- R4 evidenceからproduction auth／response contractを一意に固定できる。

#### Outcome

production TPM NV anchor、protected transition ledger、fixed Platform P-256 key、public trust、strict signer、V4 admissionを1本のfail-closed vertical sliceとしてsource／test／docsへ接続する。実production stateは作らない。

#### Required behavior

1. read-only inspect／prepare／dry-runはexact state／plan digestを返し、mutationしない。
2. executeはstrict `WVAC_OWNER_TRUST_EXECUTION_REQUEST_V1`とcurrent state／plan／epoch／trust bindingが一致した場合だけ開始する。
3. `PREPARED` → TPM epoch advance → `RETIRING` → old trust retire → old key destroy → new key／trust → read-back → `COMPLETE`の順を維持する。
4. initial provisioningではold trust／keyがないこと、reprovisionではexact current trust bindingを要求する。
5. V4 authorityはproduction anchor、COMPLETE ledger、active trust、live key SPKIの一致後だけadmitする。
6. final fresh admission checkからclaim burn／protected-journal initialize完了まで共有admission leaseを保持し、その間provisioning mutationの`PREPARED`／epoch advanceを排他する。
7. signerはfixed keyだけをopenし、canonical signing request以外を署名しない。
8. no software KSP、no file-only epoch、no trust auto-enable、no generic TPM／path／command fallback。

#### Verification

- every mutation boundaryのcrash／exact resume
- increment直後かつRETIRING前、commit-before-throw、double increment、foreign completion
- admission直後／claim直前とprovisioning lease取得／epoch advanceの競合線形化
- old trust＋old key＋old ledger restore rejection
- live SPKI recompute、trust drift、claim／run／active lease／residue veto
- no real TPM／key／trust／grant／claim／run／OS mutation
- targeted tests → `npm run test:core` → `npm run test:csharp` → affected native/build → strong independent review → necessary full `npm test`

docs同期、監査済みprivate-main push、remote read-back、clean worktree後にR6へhandoffする。

### R6 — initial provisioningのOwner判断材料

read-onlyだけでprivate canonical SHA/tree、pin、CI、elevated readiness 2 sample、TPM／provider／P-256／anchor、fixed production index／key／trust／claim／run／residue、active lease／pending transition／cleanup、exact inspect／prepare／dry-runをfreshに確認する。

unknown／null／drift／residueを安全値へ昇格しない。Ownerへ、今決めること、推奨、exact operation、変わる／変わらない状態、不可逆risk、recovery、代替「Unavailable維持」を提示し、R7を実行せず停止する。

### R7 — 条件付きinitial provisioning

OwnerがR6のexact scopeを承認した場合だけ、同じ親taskが開始からCOMPLETE read-backまで所有する。

- production TPM NV anchorとprotected transition ledger
- fixed CurrentUser Platform P-256 non-exportable signing key
- fixed public trust directory／document
- exact signer challengeとadmission read-back

grant、claim、RunId、production run root、driver／device／certificate store、registry／service、BCD／Secure Boot／BitLocker／HVCI／KMCI、reboot、default audioは変えない。

crash後は同じexact requestだけを再開し、second requestを発行しない。epochは減らせない。誤ったnew trustはretireし、keyをdestroyし、さらに高いepochで別承認のreprovisionを行う。pending transition、active lease、unknown key／trust／anchor、claim、run root、residueがある間はhandoffしない。

COMPLETE、anchor／ledger／trust／live key一致、claim 0、run rootなし、cleanupなしをread-backした場合だけ次のOwner判断taskへ移る。

### R8 — 条件付きexact single production proof

fresh pin／preapproval evidence、exact RunId／grant、target、1 install、18 trial、rollback／restorationをまとめた別Owner承認後だけ開始する。claim burnからreceipt sealまで1つの親taskが所有し、途中handoffしない。

- 最初のhard failureで残りtrial停止
- trial retry、second install、別target、同じ承認によるfix-and-runなし
- ambiguous selector／journal／process／security stateでは推測して対象を触らない
- authenticated rollback、TESTSIGNING／Secure Boot／BitLocker、既定audio復元、receipt index／sealまで継続
- Zoom／Voice AIのreal account、meeting、第三者audio送信は対象外

全proofとrestorationが揃った場合だけ長期Goalを評価する。unknownが1つでもあればoverall `NOT_PROVEN`とし、同じtaskで安全に可能なrollback／restorationを継続する。active mutation、pending cleanup、temporary security／audio stateがすべて閉じた場合だけprotected evidenceを保持してincident handoffする。hard session／tool failureで同じtaskによる安全継続が不可能な場合だけ、Project契約の`EMERGENCY_HANDOFF`を使う。

## 6. Verification and review contract

source relayは変更箇所に近いfirst-failから始め、次の順で必要範囲まで広げる。

1. focused first-fail／negative tests
2. affected C# selftests／cross-process fixtures
3. relevant Node contract tests
4. `npm run test:core`
5. `npm run test:csharp`
6. affected native test／Release build
7. auth／untrusted input／TPM／crash orderingを対象とする強いread-only独立review
8. finding修正後のaffected testsと必要なfull `npm test`

結果は`PASS / FAIL / SKIP / NOT_EXECUTED / NOT_PROVEN / NOT_CONFIGURED`を区別する。taskが変わっただけで高コスト証拠を再実行せず、source、assumption、environment、evidence validityが変わった場合だけ再検証する。

## 7. Compact relay execution contract

1. 本書を長期Goal、scope、順序、権限境界の正本とする。current evidenceで近接relayだけを更新できる。
2. 各親taskはcurrent sourceのfirst-failから開始し、meaningful safe checkpointまで実装・検証する。
3. safe checkpoint成立後は`handoff-codex-task`またはhostの専用task機構で次のユーザー所有taskを1つだけ作る。未来taskのqueueを作らない。
4. subagentをuser-owned relay taskの代用にしない。
5. outgoingはhandoff直前まで唯一のwriterとし、次task作成後は編集／commit／push／system mutationを行わない。
6. incomingはworkspace／Project／GitHub identity、live remote、branch／SHA／tree、clean status、machine safe baselineを独立read-back後だけ唯一のwriterになる。
7. handoff packetへ会話全文、本書全文、raw tool output、secret、private evidence、machine-specific raw valueを複製しない。
8. active TPM／key／trust／claim／run／rollback／reboot／cleanup／temporary security/audio stateがある間はhandoffしない。
9. task作成が曖昧に失敗した場合はlist/read-backして重複作成を防ぐ。
10. すべてのhandoff packetを次の意味で終える。

> このtaskを引き継いだ親エージェントも、次の定義済み節目へ到達したら、同じhandoff skillを使用して新しいtaskを作成し、Goalを継続すること。

### Minimum handoff packet

- 目的と利用者が観測できる完了条件
- 本書path、baseline revision、completed relay
- repository／visibility／branch／local HEAD／remote HEAD／tree／status
- completed change、test、build、review、docs、CI outcome
- `PASS / FAIL / SKIP / NOT_EXECUTED / NOT_PROVEN / NOT_CONFIGURED`
- 未確認、棄却hypothesis、再試行禁止事項
- 次のexact action、最小read set、write scope
- sole-writer stateとOwner boundary
- privacy-safe machine evidenceの有効範囲

## 8. Safe checkpoint条件

通常handoffには次をすべて要求する。

- live fetch後のcanonical private repository、branch、HEAD、treeが一致
- task-owned commitがprivate `main`へ通常push済み
- staged／unstaged／untrackedが空
- targeted tests、必要なfull suite／buildがPASSまたは根拠付きSKIP
- 独立reviewのblocking finding 0
- docs／source contract同期済み
- secret、private key、raw machine identity、raw log、generated binary、signed package、unrelated fileの混入なし
- active mutation、run、rollback、cleanup、reboot、proof captureなし
- next action、writer、Owner boundaryが一意

R4、R7、R8はmachine mutation途中にsafe checkpointを作らない。

## 9. Stop conditions

次のいずれかでfail-closedに停止する。

- workspace marker、Project ID、registry、canonical root、Git common dir、GitHub identityの欠落／不一致
- dirty／untrackedの所有者不明、同一fileの混在差分、別writer、branch／worktree競合
- local／remote SHA/tree drift、non-fast-forward、unexpected remote、nested repository状態不明
- current sourceで計画したfirst-failを再現できず、old handoff候補しか根拠がない
- production admissionがanchorなしでも成立する状態を残したままprovisioningへ進もうとしている
- TBS raw command、arbitrary NV index／auth／path、software／file-only fallbackが必要になる
- probe index／auth hierarchy／cleanup／residueの扱いが一意に定まらない
- R4、R7、R8のOwner exact-scope承認がない
- real stateにunknown、drift、residue、pending reboot、active process／lease／transition／runがある
- TPM NV operation後のoutcomeまたはcleanupが不明
- TPM clear／full reimage／platform hierarchy変更が必要になる
- irreversible claim後、journal／selector／process／rollback stateが不明
- 同じ入力／前提で2回失敗し、groundedな別手段なしに3回目を繰り返そうとしている
- secret、private key、private raw evidence、machine-specific identityの保存／外部送信が必要になる

## 10. 後の実装開始指示の解釈

Ownerが後で「この計画で実装して」と指示した場合、R0から開始し、Owner判断が不要なsource-only relayをclean checkpointごとに逐次handoffしてR3まで進めることを意味する。

これはR4 disposable NV probe、R7 initial provisioning、R8 real production proofの承認を意味しない。それぞれ直前のtaskがexact state／command／risk／cleanup／代替を提示し、Ownerの新しいexact-scope指示を待つ。
