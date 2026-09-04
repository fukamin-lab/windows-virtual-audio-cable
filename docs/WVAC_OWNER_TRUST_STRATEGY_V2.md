# WVAC Owner trust strategy V2

> **Status (2026-09-04): `SUPERSEDED / HISTORICAL REFERENCE / NOT EXECUTION AUTHORITY`**
>
> このstrategyは履歴参照用であり、現在の実行権限ではない。active implementation phaseは
> `NONE / RESET COMPLETE`で、現在状態の正本は
> [`WVAC_RESET_CHECKPOINT.md`](../WVAC_RESET_CHECKPOINT.md)である。R4、C2-T3、
> 後続Gate、TPM操作、実装、build、testをこの文書から自動再開してはならない。

Historical status at supersession: `WVAC_CORE_CONTINUES / R4_FROZEN_RESIDUAL_INCIDENT / NO_LIVE_TPM_ACTION`

## 結論

R4／raw TPM NVはWVAC製品完成のcritical pathではない。R4は、Owner trustの
retirement stateをvolume／imageごと古い状態へ戻す攻撃に対する追加hardeningであり、
4 endpoint、Cable A/B、18 trial、HVCI、rollback、既定audio不変というWVAC本体の
完了条件ではない。

WVAC V1は次の組合せで進める。

1. managed-local Owner approval candidateを明示的なsecurity ceiling付きで本線化する。
2. raw TPM NVは製品Programから外したisolated hardening／research laneへ延期する。
3. 現在の残留indexはどちらの将来設計からも切り離し、別incidentとして隔離する。

production authorityはこのsource checkpointでは`Unavailable`のままである。実key／trust、
grant、claim、production rootを作成せず、実機操作をsource-only成果へ昇格しない。

## Current residual incident

現在のR4 runで確定しているprivacy-safeな事実は次である。

- define送信前、対象probe indexは不在だった。
- defineを1回submitした。
- 同じinvocation内のread-backはindex存在側を返した。
- increment submitは0、undefine submitは0だった。
- defineのTBS result、TPM response code、response digest、parsed classificationが
  durable ledgerに保存されなかった。
- ledgerには`DefinedUninitialized`がなく、run ownershipを証明できない。

このため現在stateは`RESIDUAL_INCIDENT / ownership=NOT_PROVEN`である。source修正、
matching public area、同じrunId、同じfixed indexからownershipを遡及推定しない。

現在indexにはretry、追加inspect、manual cleanup、undefineを行わない。将来protocolの
完成は現在indexのcleanup承認ではない。cleanupを検討する場合は、残余リスク受容、
exact operation、失敗時の残留状態を別のOwner判断として扱う。

## Security objectives

| 目的 | WVAC V1 managed-local | raw NV hardening |
|---|---|---|
| exact source／run／scopeへbindしたOwner grant | 満たす候補 | 満たす候補 |
| private keyのnon-exportability | Platform KSPで満たす候補 | 同左 |
| 同じlive volume上のone-use replay拒否 | durable `CreateNew` claimで満たす候補 | 同左＋epoch候補 |
| protected journal／authenticated recovery | 満たす候補 | 満たす候補 |
| 明示拒否とOutcomeUnknownの分離 | 必須 | 必須 |
| local adminによるfull-volume／image rollback耐性 | 満たさない | hardware monotonic design完成後だけ候補 |
| TPM clear／full reimageからの自動回復 | 満たさない | 満たさない。別bootstrapが必要 |
| 現在residual indexの遡及ownership | 満たさない | 満たさない |

managed-localをraw NVのsilent fallbackと呼ばない。異なる保証を持つ別profileであり、
public evidenceにも`fullVolumeOrImageRollbackResistance=false`相当のceilingを出す。

## 3系統の比較

| 案 | 満たせる目的 | 満たせない目的 | 回復可能性 | 実装・運用risk | WVAC完成への影響 |
|---|---|---|---|---|---|
| A. raw TPM NVをrecoverable V2へ再設計 | hardware monotonic retirement epoch、volume/image rollback後のold root再admit拒否候補 | TPM clear/reimage、現在indexの遡及ownership | exact run ownership proofと承認済みrecovery surfaceがあるfuture runだけ | TBS/firmware差、owner auth、crash window、residue、誤cleanupが最も高risk | critical pathに置くと本体を長期block |
| B. Windows managed cryptoでraw NVを避ける | non-exportable P-256、signed grant、live-volume durable claim、protected journal | monotonic counter、full-image rollback耐性 | key rotation／trust reprovisionをsourceで閉じやすいが、古いimage復元は検出しない | security ceilingを隠すと誤保証になる | 最短で本体proof laneへ戻せる |
| C. R4をisolated hardeningへ延期 | current incidentを悪化させず、offline modelとfault injectionを成熟させる | V1 releaseでhardware monotonic anti-rollbackを証明しない | current indexは隔離継続。researchは別環境／別designのみ | deferralを無言のPASS扱いしない管理が必要 | driver、package、audio、rollbackをblockしない |

推奨はB＋Cである。full-image rollback耐性が将来の必須ship requirementになった場合だけ、
Owner approval subgoalをAまたは外部monotonic authority完成までblockする。WVAC driver／audio
本体を同時にblockしない。

## Windows managed mechanismの位置づけ

- Microsoft Platform Crypto ProviderはCNG経由でTPM-backed/non-exportable keyを扱えるが、
  application journalのmonotonic counterではない。
- DPAPI／DPAPI-NGはlocal stateのconfidentialityとauthorized principal bindingに使えるが、
  anti-rollback primitiveではない。
- Windows Hello／WebAuthnはuser presenceとchallenge署名に適するが、offline local journalの
  monotonic stateを単独で提供しない。
- Device Health Attestation／TPM key attestationはboot healthやkey originをremote verifierへ
  示すための仕組みであり、local one-use claimのvolume rollbackを防がない。

従ってmanaged-local profileは、strict V4 grant、Platform key、CreateNew claim、protected
journalを組み合わせるが、full-image rollback耐性を主張しない。

## Future raw-NV V2 minimum contract

`FutureTpmNvRecoveryProtocolV2`はactual TPM channelへ接続しないpure decision modelである。
live復帰前に次を実装・reviewする。

1. submit前にrun、grant、exact target、run ownership marker、approved recovery surfaceをbindした
   mutation intentをwrite-throughでdurable化する。
2. mutationから返ったTBS result、TPM response code、response digest、classificationを、
   次の判断より前にdurable化する。response受領後かつdurable append前のcrashは
   `OutcomeUnknown`である。
3. `ExplicitRejected`はcleanupを許可しない。`OutcomeUnknown`は別型で保持する。
4. fixed public area一致だけではownershipを認めない。read-back可能なrun固有markerと
   exact target／intent bindingがすべて一致するproofを要求する。
5. reconciliationはread-onlyから開始する。absence、exact run-owned、present-unowned、unknownを
   分離し、present-unowned／unknownは`FrozenResidualIncident`にする。
6. exact run-ownedでも自動cleanupしない。intent、outcome、ownership proof、exact operationへ
   bindしたone-use Owner authorizationを要求し、capability IDのdurable `CreateNew` consumeが
   `CreatedDurably`になった場合だけapproved recovery surfaceを返す。already-consumedまたは
   consume結果不明は`FrozenResidualIncident`にする。
7. actual TPM public-area encoding、auth model、index allocationはTCG仕様reviewまで未確定とする。

fault injectionは少なくともmissing response、explicit rejection、effect後response lost、
present-after-fail、matching public area without marker、marker mismatch、response durable前crash、
reconciliation durable前crash、recovery surface mismatch、pre-submit rejection、capability reuse、
capability consume結果不明、legacy V1 residualを含む。

## Source-only成果とlive boundary

このcheckpointでは次だけを行う。

- R4 packet／execute commandのproduction `Program` dispatchを削除する。
- `Unavailable`、`ManagedLocal`、`RawTpmNvResearch` profileを型で分離し、全profileをproduction disabledに保つ。
- future raw-NV V2 pure recovery modelとfault-injection selftestsを追加する。
- `RecordAssetInvariantAbort`を、部分mutationのexact selectorを保持するproduction
  failure／abort経路へ専用接続する。
- plan、seed、README、旧R4 docsをこの境界へ同期する。

実TPM、current ledger、Windows Security、driver、device、audioへ触れない。実Platform key／
trust作成、production enable、driver install、live endpoint/audio proof、外部公開の直前だけ
Ownerのexact-scope承認を求める。

## Next WVAC core lane

最初のTPM非依存gapだった`RecordAssetInvariantAbort`はsource-onlyで閉じた。未完了mutationが
なければ固定abort、certificate／signed assets／BitLocker／Secure Boot／TESTSIGNINGの部分
mutationでは既存typed readbackとfacadeによりselector付きfailureを記録する。unknown readbackは
record不変で停止し、commit後例外はfresh exact replayだけを受理する。既存のfailure abortを経ても
selectorを保持して既定順rollbackへ進む。fake portとtemp protected journalだけの証明であり、
live状態のPASSではない。

Transport contract closureはsource-onlyで完了した。actual kernel wrapperのA/B分離、lock、
block reason、status mappingと、WaveRTのframe advance、DMA wrap、paired RUN／STOP resetを
portable native testで固定した。EOS/write positionのframe alignment欠落はfirst-failで再現した
箇所だけを修正した。これはdriver、endpoint、audioのlive PASSではない。

Four-role topology and LiveAudio contract closureもsource-onlyで完了した。topology／wave table／
INF／endpoint metadataの4 role、Cable A/B、48 kHz／16-bit／stereo、never-defaultを1つのrelational
contractで固定し、operator docsはanonymous binary digest-key pipeとfixed first trialだけへ同期した。
capture analysisはcooperative cancellationを受け、fixed native runnerはready後cancel、drain、outer Job空、
named sentinel objectの非継承をdeterministic selftestで確認する。これはdriver、endpoint、audioの
live PASSではない。

次はCurrent Release package and provenance closureを続ける。

1. current exact `main`からx64 Release WDK buildを行い、INF／SYS／CATのpackage closureを固定する。
2. source tree、package manifest、toolchain、A/B再計算をexternal canonical provenanceへbindする。
3. clean rebuildとmutation反証でrecord／artifact driftをfail closedにする。
4. 実署名、driver install、endpoint、audio、HVCI acceptanceは`NOT_EXECUTED`のまま分離する。

source defectが再現されなければ推測修正せず、test signing、security change、driver install、
live endpoint/audioのexact scopeを提示する直前で止める。

## Official references

- Microsoft CNG key storage providers: <https://learn.microsoft.com/en-us/windows/win32/seccertenroll/cng-key-storage-providers>
- NCrypt persisted keys: <https://learn.microsoft.com/en-us/windows/win32/api/ncrypt/nf-ncrypt-ncryptcreatepersistedkey>
- DPAPI-NG: <https://learn.microsoft.com/en-us/windows/win32/seccng/cng-dpapi>
- Windows Hello for Business: <https://learn.microsoft.com/en-us/windows/security/identity-protection/hello-for-business/how-it-works>
- WebAuthn APIs: <https://learn.microsoft.com/en-us/windows/security/identity-protection/hello-for-business/webauthn-apis>
- Device Health Attestation CSP: <https://learn.microsoft.com/en-us/windows/client-management/mdm/healthattestation-csp>
- TCG TPM 2.0 Architecture Part 1: <https://trustedcomputinggroup.org/wp-content/uploads/TPM-Rev-2.0-Part-1-Architecture-01.07-2014-03-13.pdf>
