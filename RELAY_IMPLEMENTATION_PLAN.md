# WVAC Goal継続リレー実装計画 V2

- Status: `C1_SOURCE_GATE_CLOSED / C2_FIRST_SOUND_NEXT / R4_FROZEN_RESIDUAL_INCIDENT / MANAGED_LOCAL_CANDIDATE / RAW_NV_RESEARCH_ONLY`
- Rebased at: `2026-09-01`
- Primary repository: `fukamin-lab/windows-virtual-audio-cable` (`PRIVATE`)
- Strategy authority: `docs/WVAC_OWNER_TRUST_STRATEGY_V2.md`

この計画は、WVAC製品本体の完成とOwner approvalの追加hardeningを分離する。
旧計画がR4 PASSをproduction proof全体の前提にした依存は廃止する。現在のR4
残留incidentは凍結し、driver、package、rollback、endpoint attestation、LiveAudio、
18 trialの本体Goalを止めない。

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

## 2. 分離する4 track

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

- strict detached V4 signed grant
- CurrentUser Microsoft Platform Crypto Providerのnon-exportable P-256 key
- irreversible `CreateNew` one-use claim
- authenticated protected journalとfail-closed `OutcomeUnknown`
- exact source／run／scope／preflight binding

このprofileはlocal protected stateの範囲だけを主張し、local administratorによる
full-volume／image rollback耐性を主張しない。silent fallbackではなく別profileである。
実key／trust作成とproduction enableは未実装・未承認のため、Programは引き続き
`UnavailableOwnerTrustAdmissionSourceV1`へ固定する。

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

## 3. Relay順序

### C0: strategy boundary（このcheckpoint）

- R4のpublic packet／execute dispatchを製品Programから外す。
- `ManagedLocal`、`RawTpmNvResearch`、`Unavailable`を別security profileとして固定する。
- future raw NV V2のpure recovery decision modelとfault injectionを追加する。
- current incident、将来設計、3案比較、security ceiling、Owner境界をdocsへ同期する。
- targeted／full tests、Release build、独立review、private push／read-backを完了する。

### C1: product invariant-abort source gate（完了）

`RecordAssetInvariantAbort`をproduction executorへ専用接続した。fresh authenticated replayで
actionを再照合し、未完了mutationがなければ固定payloadのdurable abortを記録する。certificate、
signed assets、BitLocker、Secure Boot、TESTSIGNINGの部分mutationでは、既存typed readback／
facadeだけを使って`pass=false`のcompletion selectorと`FailureRecorded`をdurable化する。
その後の既存`RecordFailureAbort`を経てもselectorを保持し、既定順rollbackへ進む。

- unknown／invalid readbackはrecordを増やさず`AppendFailureNoRetry`で停止する。
- append commit後の例外はfresh replayがexact postconditionを示す場合だけ受理し、再appendしない。
- fake typed portとtemp protected journalで、6状態、selector保持、既定順rollback、
  unknown readback、commit-after-throwを固定した。
- OS／driver／audio／TPM／Windows Securityの実操作は行っていない。

### C2: First Sound source-validation（次のWVAC本体lane）

1. `shared/CableRingCore.h`と`driver/transport/*`のA/B分離、overflow／underrun／resetを再確認する。
2. `driver/sysvad/*`と`driver/Package/VirtualAudioCable.inx`の4-role topology、
   never-default、package closureを確認する。
3. `Wvac.LiveAudio`のtarget-absent smoke、endpoint attestation、10秒shared Cable Aの
   exact first-live gateをsource／test／runbookで一致させる。
4. core、native、C#、Release package、provenanceを検証し、source defectがなければ
   live install直前で止める。

source-only C1/C2はOwner承認不要である。test signing、certificate作成、Secure Boot／
BitLocker／BCD変更、reboot、driver install、endpoint／audio live検証は別のexact-scope
Owner承認直前まで実行しない。一般利用者向けinstaller完成は現時点で`NOT_PROVEN`であり、
存在するのはdriver packageと対象限定rollback sourceである。

### M1: managed-local admission source

C1/C2と独立して、別型のmanaged admission snapshot、shared lease、trust／live SPKI read-back、
key-loss recovery、security-profile出力をtest-firstで実装する。既存TPM-backed
`OwnerTrustAdmissionV1`のboolean条件を削除・偽装して流用しない。production enable、
実key／trust作成、実grant発行は別checkpoint・別Owner承認である。

### H1: offline raw-NV V2

`FutureTpmNvRecoveryProtocolV2`をactual TBS encoderへ未接続のまま、TCG仕様に基づく
ownership primitive候補、durable record schema、全crash boundaryをreviewする。
current residual ledger／indexをfixture、migration source、recovery targetにしない。

## 4. 検証順序

各source relayは変更箇所に近いfirst-failから始める。

1. focused negative／fault-injection test
2. affected C# selftests
3. relevant Node contract tests
4. `npm run test:core`
5. `npm run test:csharp`
6. affected native／Release build
7. auth、untrusted input、crash ordering、security claimを対象とする独立review
8. blocking finding修正後の必要なfull `npm test`

`PASS / FAIL / SKIP / NOT_EXECUTED / NOT_PROVEN / NOT_CONFIGURED`を区別する。
source-only PASSをTPM、driver、endpoint、audio、Owner acceptanceのPASSへ昇格しない。

## 5. Owner境界

次の直前だけexact scopeを提示してOwner承認を求める。

- 実Platform key／trustの作成、rotation、削除、実grant署名
- live TPM command、現在residual indexへのいかなる操作
- certificate／private key／store、Windows Security、BCD、Secure Boot、BitLocker、reboot
- driver install／uninstall、device、通常／既定audioへの作用、実音声trial
- release、tag、package、Public化、外部公開

read-only source／Git／docs確認、source／test／diagnostic編集、build、local commit、
監査済みexact private canonical push／read-backは既存standing authorizationで継続する。

## 6. Safe checkpointとhandoff

- one writer、clean worktree、targeted/full test、必要なbuild、blocking review 0を要求する。
- task-owned commitをexact private canonical repositoryへ通常pushし、local／remote HEADとtreeを照合する。
- current residual ledger、raw machine identity、private evidence、generated binary、signed packageをcommitしない。
- active mutation、rollback、cleanup、reboot、temporary security/audio stateではhandoffしない。
- safe checkpoint後は既存handoff skillで次のユーザー所有taskを1つ作り、outgoing writerは放棄する。

> このtaskを引き継いだ親エージェントも、次の定義済み節目へ到達したら、同じhandoff skillを使用して新しいtaskを作成し、Goalを継続すること。
