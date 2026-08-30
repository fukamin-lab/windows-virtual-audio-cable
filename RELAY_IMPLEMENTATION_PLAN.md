# WVAC Production Proof リレー実装計画

- Status: `IMPLEMENTATION_AUTHORIZED / CHECKPOINT_0_COMPLETE / CHECKPOINT_1_NEXT`
- Baseline checked at: `2026-08-30T01:28:50+09:00`
- Primary repository: `fukamin-lab/windows-virtual-audio-cable` (`PRIVATE`)
- Default branch: `main`
- Planning baseline commit: `09a2844c72acb999e31cb64036104abcb47cea15`
- Planning baseline tree: `4e4ec4623472b0acdaf1772ebda36ab813c5658a`

この文書は、WVAC production proofを複数のユーザー所有Codex親taskで安全に継続するための正本候補である。現在のsourceから再現したgapだけを実装し、source-only作業と実trust／実機runを分離する。

この文書の作成は実装開始、production authorityの有効化、Owner承認、実機操作を意味しない。実装開始にはOwnerからの別の明示指示が必要であり、その指示も本書で定義する実trust、署名、grant、claim、protected root、driver、device、security、reboot、certificate、audio mutationの承認を兼ねない。

## 1. Goalと観測可能な完了

### 1.1 長期Goal

Windows 11 x64のreview済みexact source／package／tool pinとfreshなprivacy-safe preapproval evidenceに対して、Ownerが保持する署名鍵から発行された一回限りのV4 grantだけがproduction proofを開始できるようにする。その後、別途承認された1回の実機runで、4 endpoint、Cable A/B分離、18 trial、rollback、security状態、既定audioの復元をrunbookどおりに証明する。

### 1.2 直近のsource-only完了条件

直近の節目は次の状態である。

- Git continuityをlive remoteから再確認し、attachedかつcleanな唯一のwriter開始地点が確定している。
- current sourceのproduction approval gapをfocused first-failで再現している。
- gapがV4 authority-to-preflight wiringである場合だけ、canonical RunId／signing request、strict signed-envelope ingress、V4 verification、不可逆claim、V4 protected initialization／recoveryを最小vertical sliceとしてproduction compositionへ接続している。
- V2 fallback、caller boolean、generic CLI／environment bypass、trust-file presenceによる自動有効化、repository private keyが存在しない。
- source／test／docsだけでtargeted test、必要なfull suite、build、強い独立reviewを完了し、blocking findingが0である。
- exact private canonical `main`へ監査済み通常pushし、local／remote HEADとtreeが一致し、worktreeがcleanである。
- 実trust、実key、実grant、実claim、production initialize、OS／driver／device／security／certificate／audio mutationは引き続き`NOT_EXECUTED`、live acceptanceは`NOT_PROVEN`である。

### 1.3 長期Goalの利用者観測

長期Goalの完了は、Ownerが次を確認できたときだけである。

- exact signed RunIdとtarget bindingに一致する一回限りのV4 grant以外ではproduction initializeへ進めない。
- 同じgrantの別process再利用はdurable claimにより拒否され、消費済みclaimが削除されない。
- Windows 11 x64で4 endpointがActiveに列挙され、Cable A/Bを独立して選択できる。
- short 10秒、5分、30分の順でshared／exclusive × A／B／simultaneousの18 trialが各1回だけPASSする。
- 最初のhard failureでは残りtrialを停止し、再試行や2回目のinstallを行わずrollbackへ入る。
- target residue、TESTSIGNING、Secure Boot、BitLocker、既定Playback／Recordingをexact baselineへ復元し、protected receipt indexとsealをread-backできる。

### 1.4 完了と見なさないもの

- Gitがclean、build成功、source test PASS、fake port／temp root selftest PASSだけの状態
- V4 verifier、trust loader、claim store、recovery adapterがsourceに存在するだけの状態
- `UnavailableApprovalAuthority`のままproduction preflightからV4へ到達できない状態
- trust fileの存在、自己発行grant、test fixture key、caller supplied booleanをOwner承認とみなすこと
- 非管理者read-backの`null`／unknownを安全な`false`へ変換すること
- driver load、endpoint列挙、1 trial、rollbackのいずれか一部だけを全体PASSへ昇格すること

## 2. Scope、制約、権限

### 2.1 Owner承認なしで実装できる範囲

- workspace／repository／Git／GitHub／source／test／docsのread-only確認
- このProject内のsource、test、diagnostic、documentation、build metadataの変更
- temp root、fixture P-256 key、fake grant、fake clock、fake process／portを使うpure／source-only test
- targeted test、`npm test`、必要なRelease build／selftest、独立review
- exact pathだけのstage、local commit、監査済みprivate canonical `main`への通常push、remote／CI read-back
- clean checkpointから次のユーザー所有親taskを1つだけ作るhandoff

### 2.2 現在のsource-only sliceで禁止する作用

- `%LOCALAPPDATA%\WvacTest`のproduction trust、claim、run、receipt rootの作成・変更・削除
- 実private keyの作成、選択、export、保存、登録、外部送信
- 実public trust document、実signing request、実signed grant、実claim burn、production initialize
- certificate／private key／certificate store、driver／device／package／service／registryのmutation
- BCD、TESTSIGNING、`nointegritychecks`、Secure Boot、BitLocker、HVCI／KMCI、Windows security policyのmutation
- reboot／shutdown、既定または通常audio deviceの変更、実audio stream
- force push、history rewrite、branch／repository削除、Public化、release、tag、package、Pages、third-party共有、課金、secret登録

sourceで不可逆claim semanticsを実装・pure testすることは許可範囲である。実production claimを作成・消費することは許可範囲外である。

### 2.3 確認済みの決定

- canonical repositoryはprivate `fukamin-lab/windows-virtual-audio-cable`、default branchは`main`である。
- old handoffの実装候補を要件へ昇格せず、各親taskがcurrent source／test／正本からgapを再特定する。
- source／test／docs-only sliceに新しいOwner承認を要求しない。
- production authorityは入力やtrustが欠ける場合にfail-closedでUnavailableを維持する。
- V2 approvalへのfallback、self-issued authority、trust-file auto-enable、generic command／path／selector／approval surfaceを追加しない。
- consumed claimはrollbackやcleanupでも削除しない。
- 実機runでは最初のhard failureで停止し、trial retry、second install、同じ承認を使うfix-and-runを行わない。

### 2.4 Planning assumptions

- `09a2844c...`時点の有力仮説は、V4 source seamは存在するがproduction preflightへ未接続であること。ただし実装要件として確定するのはCheckpoint 2のfirst-fail後だけである。
- canonical attached `main`は計画作成時点でcleanかつ`origin/main`と一致する。実装開始時に必ずlive fetchして再確認する。
- 登録済みworktreeが複数存在するため、「別writerがいない」は未証明である。task／worktreeのactive ownershipを実装開始時に確認する。
- 2026-08-29のprivacy-safe machine read-backは参考snapshotであり、実装開始時またはOwner判断時のfresh evidenceではない。

### 2.5 実装担当の裁量

次は固定要件と安全境界を満たす範囲で実装担当がcurrent sourceから決める。

- class／method／command名、内部型、file分割
- focused first-failの正確なtest位置
- signing requestのcanonical public shapeと出力方法
- signed envelopeのstrict ingressを既存preflightへ統合する最小構成
- 同一親taskで複数の小checkpointを完了するか、safe checkpointで交代するか

### 2.6 後でOwnerが決めること

source-only clean checkpoint後にだけ、次を別々に判断する。

1. Public trust provisioningとOwner-held P-256 signing mechanism
   - 実public trust documentをどのexact path／内容で配置するか。
   - Owner-held private keyをどの仕組みで作成・保持・使用するか。
   - repository、prompt、log、handoffへprivate keyを入れない方法。
2. Exact single real-machine run
   - exact clean SHA/tree、package/tool pin、preapproval evidence、RunId、grant、対象machine、1 install、18 trial、rollback、security／audio restorationを1つのscopeとして承認するか。

推奨は、source-only checkpoint、trust provisioning、exact single runの順で分けることである。承認しない場合はproduction authorityをUnavailableのまま保持し、read-only確認だけを継続する。

## 3. Current baseline

### 3.1 Gitとrepository

`2026-08-30T01:28:50+09:00`の計画作成時に次をread-backした。

- Repository identity: `fukamin-lab/windows-virtual-audio-cable`, `PRIVATE`, default `main`
- Remote: `https://github.com/fukamin-lab/windows-virtual-audio-cable.git`
- `HEAD = origin/main = FETCH_HEAD = 09a2844c72acb999e31cb64036104abcb47cea15`
- `HEAD tree = origin/main tree = FETCH_HEAD tree = 4e4ec4623472b0acdaf1772ebda36ab813c5658a`
- canonical root `C:\dev\fukamin\development\windows-virtual-audio-cable`はattached `main`、upstream `origin/main`、ahead/behind `+0/-0`、clean
- 計画作成に使ったCodex worktreeは同じSHA/treeのdetached HEADで、計画書作成前はclean
- `.gitmodules`なし、`git ls-tree -r HEAD`のgitlink 0。`git submodule status`自体はhost PATH問題で実行できなかった
- GitHub Actions workflow 0、対象SHAのrun 0。CIは`NOT_CONFIGURED`でありPASSではない

この計画書を保存した後、このdetached worktreeには本fileだけのtask-owned差分が残る。source実装のwriterとしては使わない。実装開始後の最初の節目でlive current sourceへ再baseした正確なplan内容をcanonical writerへ取り込み、監査済みcommit／private push／read-backで正本化する。

### 3.2 Current source facts

- `Program.CreateProductionApprovalAuthority()`は無条件に`UnavailableApprovalAuthority.Instance`を返す。
- production `ProofOperatorService.PreflightAsync`は`ApprovalGrantV2`／`InitializeV2`経路であり、public `PreflightRequest`は`expectedPinSetSha256`だけを受け取る。
- `OwnerApprovalV4.cs`にはsigned exact RunId、derived target scope、P-256 verification、fixed trust root、durable `CreateNew` claim、trust/time recheck、journal-only V4 initialization、cross-process recovery／cleanup seamが存在する。
- V4 issuerはpure test用のinjected signer contractであり、production signing command、private-key creation／selection、public trust provisioningは存在しない。
- trust loader、durable consumer、V4 recovery adapter、journal-only initializerはproduction preflightから到達不能である。
- dispatcher／executor sourceにはinstall、`RunOneTrial`、rollback、final restoration、receipt index、sealが存在する。次のsource gapを古いdispatcher候補から推測せず、current production entrypointのfirst-failで確定する。
- `node --test tests/source-contract.test.mjs`は同SHAで14/14 PASSし、production approval factoryが無条件Unavailableであることを固定している。このassertionはsource gapを再現するfirst-failへ置換または拡張するまでは現在契約である。

### 3.3 Live stateの証拠境界

直前handoffの非管理者privacy-safe read-backでは、platform readiness true、runtime TESTSIGNING false、HVCI configured/running true、KMCI enabled/strict/non-audit true、pending reboot false、target device／package／service 0、bounded legacy certificate-family 0、production receipt／trust／claim root不在、関連process不在だった。

ただしSecure Boot、BitLocker、BCDは非管理者sampleではunknown／`NOT_PROVEN`であり、これはrunbookが要求するfresh elevated 2 sampleを代替しない。計画作成時にはmachine read-backを再実行していない。実trust、grant、claim、production initialize、driver／device／audio／security mutation、live acceptanceはすべて`NOT_EXECUTED`／`NOT_PROVEN`である。

### 3.4 最小canonical read set

各親taskは全履歴ではなく、現在の目的に必要な最小集合を読む。

- `FUKAMIN_WORKSPACE.json`、workspace／governance／development／Project／HOUGA規則
- `PROJECT_SEED.md`
- 本書 `RELAY_IMPLEMENTATION_PLAN.md`
- `tests/live/Wvac.ProofOperator/Program.cs`
- `tests/live/Wvac.ProofOperator/StateCoordinator.cs`
- `tests/live/Wvac.ProofOperator/Contracts.cs`
- `tests/live/Wvac.ProofOperator/CommandLineHost.cs`
- `tests/live/Wvac.ProofOperator/OwnerApprovalV4.cs`
- `tests/source-contract.test.mjs`
- `README.md`
- `X64_FRESH_PROOF_RUNBOOK.md`

## 4. 親task、子agent、writerの契約

- 「relay」はユーザー所有Codex親task間の逐次handoffである。子agentはrelay先の代用にしない。
- 各親taskがGoal、権限境界、Git continuity、設計判断、検証、commit／push、handoffを所有する。
- 同じworktreeのwriterは常に1人。通常は親だけをwriterとする。
- current-source／first-failの限定調査にread-only childを最大1体、候補差分の独立reviewに実装者とは別のread-only childを最大1体使える。
- 子はcommit、push、user-owned task作成、handoff、Owner承認判断を行わず、証拠またはfindingだけを親へ返す。
- 子へ限定実装を委任する場合だけ、対象fileを明示したsole-writer leaseを渡し、その間は親と他の子が一切編集しない。
- 高riskなauthority wiringは、実装後に強い別context reviewを必須とする。複数の重大な設計案がcurrent sourceから残る場合だけ、最初の書込み前にread-only設計reviewを行う。
- 1 checkpointを機械的に1 taskへ固定しない。同じ親がcontextと安全性を保てるなら複数の小checkpointを完了できる。
- routine test、commit、経過時間、進捗報告だけでは交代しない。meaningful acceptance、phase／blocker変化、またはProjectのcontext rotation条件で交代する。

## 5. Relay checkpoints

### Checkpoint 0 — 計画の正本化とGit再開地点の確定

#### Outcome

本書をlive current `main`へ安全に取り込み、source実装を開始できる唯一のwriter地点を確定する。product sourceは変更しない。

#### 手順

1. workspace identity、Project ID、registry entry、owning unit、canonical root、Git common dirをread-only再確認する。
2. `git fetch origin main`後にGitHubのowner/name、PRIVATE visibility、default branch、remote URL、`origin/main` SHA/treeをread-backする。
3. `git worktree list --porcelain`、canonical attached `main`、現在task一覧、各candidateのbranch／HEAD／staged／unstaged／untrackedを確認し、active writerを1人に固定する。
4. canonical attached `main`がcleanかつlive `origin/main`と一致する場合は、そこをwriter開始地点として優先する。
5. canonical `main`が安全に使えない場合だけ、live `origin/main`由来の名前付き`codex/<purpose>` branch／isolated worktreeを作る。既存worktreeやbranchを削除、reset、stash、force checkoutしない。
6. 本書の内容をcurrent sourceへ照合し、baseline driftがあれば事実部分だけ更新する。
7. 本書だけをexact stageし、diff、secret／machine-specific value、`git diff --cached --check`を確認してlocal commitする。
8. Projectのstanding authorizationに従い、private canonical `main`への通常fast-forward pushを監査し、remote HEAD/tree、CI、clean statusをread-backする。

#### Verification

- local／remote HEADとtree一致
- staged／unstaged／untrackedが空
- 本書がGit管理され、次親がrelative pathだけで読める
- product source差分なし
- CIはworkflowがなければ`NOT_CONFIGURED`

#### Safe handoff

clean private-main checkpointが成立したら、次のユーザー所有親taskを1つだけ作る。outgoingはtask作成後に編集、commit、pushを行わない。incomingがlive fetchとcontinuityを確認するまでwriterは空席とし、確認後にincomingだけがwriterになる。

### Checkpoint 1 — current-source first-fail

#### Outcome

production authorityの現在gapと、変更してはいけないsecurity invariantを証拠で固定する。V4 wiringはこの時点まで仮説である。

#### 手順

1. Checkpoint 0のclean remote baselineから開始し、handoff proseではなく本書、Project正本、current entrypoint、current testを読む。
2. focused source contractまたは最小integration testで次を再現する。
   - public production pathが無条件Unavailableである。
   - public preflightがV2 authority／initializationだけに接続されている。
   - strict V4 signed-envelope ingressとproduction RunId／signing-request ingressが存在しない。
3. dispatcher／executorの現在到達可能actionを再確認し、authority activation以外の先行gapがないか反証する。
4. 再現したgapとinvariantだけを候補vertical sliceとして固定する。

#### 分岐

- 仮説どおりならCheckpoint 2へ進む。
- 既に解消済み、別gap、またはsource／正本が矛盾する場合は旧候補を破棄する。product codeを変更せず、本書のbaseline／次checkpointを更新してclean checkpointを作る。
- deterministic first-failを作れない場合は推測実装せず停止する。

#### Safe state

first-failは同じ親task内で最小実装へ進み、意図的な赤test、未完了差分、未review差分をhandoffしない。安全な別仮説が確定した場合だけ、docs-only clean checkpointで交代できる。

### Checkpoint 2 — conditional source-only V4 authority activation

#### Preconditions

- Checkpoint 1でcurrent production gapが再現済み。
- source／test／docs-onlyで閉じる設計が確定済み。
- 実trust、実key、実grant、実claim、production root、OS mutationを必要としない。

#### Required behavior

1. read-only preapproval evidenceから、fresh lowercase UUIDv4 RunIdとexact source／observer commit/tree、pin、preapproval evidence、proof operations、derived target scopeへbindしたcanonical signing requestを作る。
2. production processはbounded strict schemaのsigned V4 envelopeだけを明示入口から受け取る。generic path、command、environment boolean、caller-supplied pass、V2 grantは受け取らない。
3. fixed production trust rootをstrictにpin／parseし、P-256 key ID、trust identity、revision、validity、revocation、grant signature、expiry、RunId、target、source／pin／proof bindingを再検証する。
4. verification成功後だけexact claimを`CreateNew`＋write-throughで不可逆にburnする。
5. final fresh trust/time check後、同じlease内でV4 protected-journal initializationまたは既存V4 recoveryを同期実行する。
6. V4 pathを`ApprovalGrantV2`へ変換せず、V2 cleanup／initializationへfallbackしない。
7. claim後のcrash／I/O failureではauthenticated V4 recovery／cleanupだけを許可し、consumed claimを削除しない。
8. 入力なし、trustなし、malformed／expired／revoked／replayed／binding mismatch、claim ambiguity、unsafe root、unexpected layoutはすべてfail-closedで`approval_required`または安全な`state_unavailable`へ閉じる。
9. production wiringはprotected journal initializationまでしか権限を与えず、同じpublic callでworkflow advance、driver、device、certificate、security、audio mutationを開始しない。

#### Minimum negative tests

- trust fileの存在だけでは有効化されない
- envelopeなし、unknown property、oversize、wrong schema、wrong P-256 key、bad signature
- wrong source／observer SHA/tree、pin、preapproval、proof operations、RunId、target scope
- expired、not-yet-valid、revoked trust／grant、revision drift
- same-process二重consume、別process競合、torn claim、restart replay
- claim後／initialize前のtrust変更またはexpiry
- V2 fallback、caller boolean、CLI／environment bypass、repository private keyの不存在
- recovery各crash境界と「consumed claimを削除しない」
- initialization success後も外部OS mutationが`NOT_EXECUTED`

#### Likely files, not an exhaustive write list

- `tests/live/Wvac.ProofOperator/Program.cs`
- `tests/live/Wvac.ProofOperator/StateCoordinator.cs`
- `tests/live/Wvac.ProofOperator/Contracts.cs`
- `tests/live/Wvac.ProofOperator/CommandLineHost.cs`
- `tests/live/Wvac.ProofOperator/OwnerApprovalV4.cs`
- corresponding C# selftests／process fixtures
- `tests/source-contract.test.mjs`

実装前にcurrent sourceからより小さい責務分割が判明した場合はそれを優先する。上記fileを機械的に全変更しない。

### Checkpoint 3 — verification、review、docs、clean private-main checkpoint

#### Verification order

1. new focused first-fail／negative tests
2. affected C# selftest groupとcross-process tests
3. `node --test tests/source-contract.test.mjs`
4. `npm run test:core`
5. `npm run test:csharp`
6. `npm run test:native`。source変更と無関係なら既存有効証拠を再利用できるが、skipped理由を残す
7. riskと変更範囲に応じたRelease build／warning確認
8. 最終候補に対する強いread-only独立review
9. finding修正後のaffected testsと必要なfull `npm test`再実行

結果は`PASS / FAIL / SKIP / NOT_EXECUTED / NOT_PROVEN / NOT_CONFIGURED`を区別する。review前のfull-suite結果をreview修正後の最終証拠へ流用しない。

#### Review focus

- public call boundaryとstrict untrusted input parsing
- authorization linearization、trust lease、expiry／revocation race
- verify → irreversible claim → V4 initialize／recoveryの順序
- cross-process replay、commit-before-throw、torn-state recovery
- V2 fallback／self-issued authority／generic selectorの不存在
- claim後も外部mutationを開始しない型・composition境界
- secret、private key、raw machine identity、private evidenceの非混入

#### Documentation

`PROJECT_SEED.md`、`README.md`、`X64_FRESH_PROOF_RUNBOOK.md`、source contractをcurrent behaviorへ同期し、次を明記する。

- source wiring PASSはlive authority proofではない
- 実trust／grant／claim／initializeは`NOT_EXECUTED`
- driver／device／security／audio／rebootは`NOT_EXECUTED`
- live acceptanceは`NOT_PROVEN`
- CIがない場合は`NOT_CONFIGURED`
- 次はOwner判断材料の提示であり、trust provisioningや実機runの自動開始ではない

#### Delivery and safe handoff

- exact pathだけstage
- staged／unstaged／untrackedを分離確認
- `git diff --cached --check`
- secret、certificate／private key、machine-specific values、raw log、generated binary、signed package、unrelated fileを監査
- local commit、live remote drift再確認、private canonical `main`への通常fast-forward push
- remote HEAD/treeとclean statusをread-back
- CI 0なら`NOT_CONFIGURED`

すべて成立して初めてsource-only milestone完了とし、Owner判断準備の次親taskを1つ作る。

### Checkpoint 4 — Owner判断材料のread-only準備

2026-08-30 current delta: `OWNER_TRUST_PROVISIONING_V1.md`のsource candidateは、read-only TPM 2.0／Platform KSP P-256 capability、fixed key policy、production inspect／prepare／dry-run、injected provision／sign／key-loss reprovisionとcrash matrixまでを追加した。restore rollbackを防ぐproduction TPM NV anchor、mutation port、V4 authority admission bindingは未実装である。したがってCheckpoint 4の停止境界を維持し、file-only fallbackや実trust作成へ進まない。

#### Outcome

実trust provisioningを行う前に、Ownerが日常の言葉で比較できるexact選択肢とriskを提示して停止する。

#### 手順

1. source-only checkpointのprivate remote SHA/tree、package/tool pin、CI状態をfresh read-backする。
2. exact commandがread-onlyであることを確認してから、runbookが要求するfresh elevated readiness 2 sample、recovery material access、audio snapshot／probe、observer preflight、target／production root absenceを確認する。
3. unknown／null／drift／residue／pending rebootを安全値へ昇格しない。
4. public trust documentのexact schema／path／ACL／revisionと、Owner-held P-256 signing mechanismの候補を具体化する。
5. real trust provisioningのexact変更、変わらない状態、risk、rollback／revocation、代替「Unavailable維持」を説明する。

#### Stop

このtaskではtrust root、key、grant、claim、run rootを作らない。Owner承認前にtrust provisioning taskを先行作成しない。

### Checkpoint 5 — 条件付きpublic trust provisioning

このcheckpointはOwnerがexact scopeを承認した場合だけ開始する。

#### Scope例

- fixed `%LOCALAPPDATA%\WvacTest\owner-approval-v1`のpublic trust rootと必要なprotected directoryだけを作成
- Owner+SYSTEM-only ACL、local fixed NTFS／ReFS、no-reparse、public SPKI／key digest／trust UUID／revision／validityをread-back
- Owner-held P-256 private keyはrepository、working tree、prompt、log、handoff、run rootへ保存しない
- 実grant、実claim、production initialize、driver／device／security／audio mutationは行わない

#### Safe handoff

trust stateとrevocation／rollback方法がread-backでき、active grant／claim／runがなく、Git clean、pending cleanupなしの場合だけ次のOwner判断へ移る。曖昧なkey custody、trust revision、ACL、path safetyがあれば停止する。

### Checkpoint 6 — 条件付きexact single real-machine run

このcheckpointはfresh evidenceと別のOwner exact-scope承認後だけ開始する。claim burnからrollback、security／audio restoration、receipt sealまで1つの親taskが所有し、途中handoffしない。

#### Fixed rules

- exact clean SHA/tree、pin、preapproval evidence、Owner-signed grant、RunId、target、1 install、18 trialを固定
- grant verify後のclaim burnは不可逆。claimを削除しない
- 最初のhard failureで残りtrial停止
- trial retry、second install、別target、同じ承認によるfix-and-runなし
- journal-driven exact rollbackを続け、target cleanup uncertaintyがあってもauthenticated security restorationを遅らせない
- ambiguous selector／journal／process／security stateでは対象を推測して触らない
- rollback、TESTSIGNING／Secure Boot／BitLocker、既定audio復元、receipt index／sealのread-backまで同じ親taskが所有
- Zoom／Voice AIの実account、実meeting、外部音声送信はこの承認に含めない

#### Completion or incident state

全proofとrestorationが揃えばlong-term Goalを評価する。いずれかがunknownならoverall `NOT_PROVEN`とし、protected evidenceを保持してincident handoffする。cleanupや再試行で不確実性を隠さない。

## 6. Compact relay execution contract

1. 本書を長期Goal、scope、順序、権限境界の正本とする。current source evidenceで近接checkpointだけを更新できる。
2. 各親taskはmeaningful safe checkpointまでだけ実装・検証し、contextが不確かになる前に交代する。
3. outgoingはGit、artifact、verification、machine stateをincomingが独立read-backできる状態にする。
4. 次taskが必要な場合だけ`handoff-codex-task`またはhostの専用task作成機構を使い、次の1 taskだけを作る。未来taskのqueueを作らない。
5. subagentをuser-owned relay taskの代用にしない。
6. outgoingはhandoff直前まで唯一のwriterであり、task作成後は一切書かない。incomingはlive fetch／identity／safe baseline確認後だけ唯一のwriterになる。
7. handoff packetへ会話全文、本書全文、raw tool output、secret、private evidence、無関係なrepository情報を複製しない。
8. taskが変わっただけでは高コストtest／readbackを再実行しない。source、assumption、environment、evidence validityが変わった場合だけ再検証する。
9. active system mutation、rollback、reboot、一時security／audio state、run-owned key／certificate／package、未閉鎖RunIdがある間はhandoffしない。
10. すべてのhandoff packetを次の意味で終える。

> このtaskを引き継いだ親エージェントも、次の定義済み節目へ到達したら、同じhandoff skillを使用して新しいtaskを作成し、Goalを継続すること。

### Minimum handoff packet

- 目的と利用者が観測できる完了条件
- 本書path、baseline revision、current completed checkpoint
- canonical repository／visibility／branch／local HEAD／remote HEAD／tree／status
- completed change、test、build、review、docs、CI outcome
- `PASS / FAIL / SKIP / NOT_EXECUTED / NOT_PROVEN / NOT_CONFIGURED`
- 未確認事項、棄却した仮説、再試行禁止事項
- 次のexact action、最小read set、write scope
- current sole-writer state
- privacy-safe machine baselineの有効範囲
- Owner boundaryと停止条件

## 7. Safe checkpoint条件

通常handoffには次をすべて要求する。

- live fetch後にcanonical private repository、branch、HEAD、treeを確認済み
- task-owned commitがprivate `main`へ通常push済み
- local／remote HEADとtree一致
- staged、unstaged、untrackedが空
- targeted test、必要なfull suite／buildがPASSまたは根拠付きSKIP
- 独立reviewのblocking finding 0
- docs／source contract同期済み
- secret、private key、machine-specific raw value、raw log、generated binary、signed package、unrelated fileの混入なし
- active mutation、run、rollback、cleanup、reboot、proof captureなし
- next action、writer、Owner boundaryが一意

実機run開始後はsafe checkpointを途中に作らず、rollbackと安全状態復元まで同一taskが所有する。

## 8. Stop conditions

次のいずれかでfail-closedに停止する。

- workspace marker、Project ID、registry、canonical root、Git common dir、GitHub identityの欠落／不一致
- detached worktreeのままsource編集を開始しようとしている
- dirty／untrackedの所有者不明、同一fileの混在差分、別writer、branch占有競合
- local／remote SHA/treeのdrift、non-fast-forward、unexpected branch／remote、submodule／nested repositoryの不明状態
- current sourceが計画baselineと異なり、gapをfocused first-failで再現できない
- old handoff候補しか根拠がなく、現在のdispatcher／entrypointが別のgapを示す
- production input／trust／RunId／signing request／claim／recovery sequencingが一意に定まらない
- 実trust前のsigner／key custody／provisioning choiceがない
- real stateにunknown／drift／residue／pending reboot／active process／active runがある
- irreversible claim後、journal／selector／process／rollback stateが不明
- scopeを実trust、key、grant、claim、protected root、driver、device、security、reboot、certificate、audioへ広げるOwner exact-scope承認がない
- task作成機構が使えず、安全なrelayを作れない
- 同じ入力／前提で2回失敗し、groundedな別手段なしに3回目を繰り返そうとしている
- secret、private key、private raw evidence、machine-specific identityの保存／外部送信が必要になる

## 9. 実装開始指示の解釈

Ownerが後で「この計画で実装して」と指示した場合、Checkpoint 0からsource-only clean checkpointまでの開始を意味する。これは次を意味しない。

- public trust provisioningの承認
- Owner-held private keyの作成／選択／使用承認
- real signed grant、claim burn、production initializeの承認
- driver／device／certificate／security／reboot／audio mutationの承認
- exact single real-machine runの承認

source-only checkpoint後はCheckpoint 4で判断材料を提示し、Ownerの新しいexact-scope指示を待つ。
