# WVAC disposable TPM NV probe Owner decision v1

Status: `R4_EXACT_EXECUTE_HOST_IMPLEMENTED / CURRENT_PACKET_REQUIRED / NOT_EXECUTED / NOT_PROVEN`

## Decision required

Ownerに決めてほしいことは1点だけである。成功packet生成後にR4 executeとして、対象端末のTPMに対して
下記のexact disposable probeを1回だけ実行してよいかを判断する。2026-09-01にOwnerはR4本実行の
意図を承認したが、その時点で承認対象だったrevisionにはreview済みのpublic execute hostが存在しなかった。
内部compositionをreflectionや臨時harnessで呼ぶ回避は行わず、strict packet-bound hostをsourceへ追加した。
source commit／tree、capability contract、runId、request digestが変わるため、旧packetと旧bindingを
新しいhostへ流用しない。current review済みrevisionから成功packetを1回生成し、そのexact bindingだけを
最終確認してから実行する。ここまでは実TPMへmutation commandを送らない。

review済みrevisionからのread-only packet生成は、後述のstanding authorizationにより
毎回のOwner承認対象ではない。成功packetがない間はR4 execute承認を求めない。

推奨は、現在のproduction authorityを`Unavailable維持`としたまま、対象端末と
実行時刻をOwnerが確認した後に、このprobeだけを別承認することである。
承認しない場合、TPM permissionと実counter動作は`NOT_PROVEN`のままであり、
production provisioningへ進まない。これは安全な代案で、既存状態は変わらない。

## Exact operation scope

対象はdisposable index `0x018ECDB7`だけである。production index
`0x01B3D20F`へのcommandは0件で、production key、trust、grant、claim、
driver、device、service、registry、certificate store、BCD、TESTSIGNING、
Secure Boot、BitLocker、HVCI/KMCI、reboot、既定audioを変更しない。

成功経路の最大TPM mutation回数は次のとおりである。

| Operation | 最大回数 | 現実に起きること |
| --- | ---: | --- |
| define | 1 | exact disposable counter indexを作る |
| increment | 2 | 1回目はTPMが選ぶopaque initial valueへ初期化し、2回目はその値をexact `+1`する |
| undefine | 1 | exact disposable indexを削除する |

実行前は`NV_ReadPublic`に加え、HANDLE error時だけfixed
`GetCapability(TPM_CAP_HANDLES, exact index, 1)`でexact indexが列挙されないことを確認する。
実行中は各mutation直前に
durableな`*_Started` recordを書き、global exclusive leaseとoperation-specificな
one-use capabilityをTPM submit直前に消費する。run ledgerとは別のprotected
never-delete operation-claimも各mutation前に`CreateNew`で消費し、run ledgerだけを古いsuffixへ戻しても
同じoperationを再送しない。最初の失敗でforward operationを止め、
run-owned protected ledgerに結び付くexact indexだけをcleanup候補にする。
`undefine`は曖昧な結果でも再送しない。最後は`NV_ReadPublic`で不在を確認する。

公開のmutating CLIはexact
`execute-disposable-tpm-nv-probe-approved --approval-packet-stdin`の1つだけである。
stdinには`prepare-disposable-tpm-nv-probe-approval`が返した成功packet全体を渡す。
unknown／missing field、digest改変、別schema、別index、別operation上限、partial requestは
ledger作成前・TPM submit前に拒否する。Windows管理者であることもledger作成前・TPM submit前に
必須確認し、非昇格時は`elevation_required`／`NOT_EXECUTED`で停止する。

`prepare-disposable-tpm-nv-probe-approval`はread-only packet生成commandであり、
review済みbuildへ埋め込んだsource commit／tree、内部生成のfresh UUIDv4 `runId`、
exact indexのfresh inspect、run-owned ledger不在を使う。
packet生成はledger lease／record／operation claimを作らず、TPM mutation submitを0件に保つ。
ただしfresh state確認のため、read-only `NV_ReadPublic`と、HANDLE error時だけfixed
`GetCapability(TPM_CAP_HANDLES, exact index, 1)`、exact counterが存在する場合だけ
read-only `NV_Read`をTBS経由でsubmitし得る。1回のinspectは`NV_ReadPublic`に続く
`GetCapability`または`NV_Read`の最大2 submitであり、これらを「TPM command 0件」とは表現しない。
execute hostはfixed production factoryから同じinternal coordinatorだけを呼び、standalone cleanup commandを
持たない。cleanupは最初のhard failure後も同一invocation内でrun-owned exact indexだけに限定して行い、
曖昧なundefineを再送しない。production authorityとproduction indexは引き続き未接続である。

## Read-only packet-generation standing authorization

2026-09-01のOwner指示により、次の全条件を満たすpacket生成は個別のOwner承認を再度求めず
自律実行できる。

- independently reviewed、committed、exact private canonical repositoryへpush済みで、local／remote
  HEADとtreeをread-backした新しいsource revisionである
- worktreeがcleanで、source commit／treeを埋め込んだfresh Release buildである
- `prepare-disposable-tpm-nv-probe-approval`をそのreview済みrevisionにつき最大1回だけ実行する
- TPMへ送信し得るcommandはfixed probe index `0x018ECDB7`へのread-only
  `NV_ReadPublic`、上記条件付き`GetCapability`、上記条件付き`NV_Read`だけである
- ledger lease／record／operation claimを作らず、TPM mutation submitは0件である
- failure時は同じrevisionでmechanical retryせず、failure JSONを保存して原因をsource／testから
  固定する

このstanding authorizationはR4 execute、cleanup、define、increment、undefine、production index、
任意TPM command、retry、TPM／Windows Security／driver／audio／ChappyJoinの変更を含まない。
success packetが生成されるまではR4 executeの承認要求を出さない。

packetとexecution requestは次を必須fieldとして持ち、state digest、plan digest、request
digest、protected ledgerへ同じ値をbindする。

- source commit／tree
- `runId`でsaltしたmachine binding SHA-256
- `runId`でsaltしたexecutor binding SHA-256
- internal operation-specific one-use capability contract SHA-256

machine bindingのraw入力はWindows `MachineGuid`とmachine name、executor bindingのraw入力は
current Windows user SIDである。raw値をpacket、log、repositoryへ出力しない。同じ値をpacket
生成の前後2回で照合し、execute／cleanup開始時にも2回照合する。各TPM mutationのsubmit直前に
さらに1回照合し、driftまたはwrong bindingならcapabilityを消費できず
`SubmitAttempted=false`となる。

このmachine bindingは「同じWindows installとmachine name」の証拠であり、TPM EK等へbindした
physical TPM identityの証明ではない。cloned imageや同じ識別値を意図的に複製した端末を区別できるとは
主張しない。より強いTPM hardware bindingを必須にする場合は別のread-only query、仕様、test、
Owner判断を追加し、このpacketを流用しない。

repositoryはmachine-specific packetを保存しない。cleanなfinal commit／treeをprivate remoteで
read-backした後、そのexact source pinを埋め込んだfresh Release buildから対象端末上で生成した
JSONだけをOwner判断へ提示する。古いbuild、dirty source、別端末、別executor、別runのpacketを
実行へ流用しない。

packet生成前は`git fetch origin main`後に、`HEAD == origin/main`、tree一致、working tree clean、
private canonical remoteをread-backする。そのうえでexact値だけをbuild metadataへ渡す。
embedded source commit／treeは、監査済みbuildが供給するpinであり、binary単独でGit履歴を
cryptographically証明するものではない。commitからtreeを再計算し、build前後のclean status、
assembly metadata、実行したapphost／DLLのSHA-256を外側のread-backで照合する。

```powershell
$wvacCommit = git rev-parse HEAD
$wvacTree = git rev-parse 'HEAD^{tree}'
dotnet build tests/live/Wvac.ProofOperator/Wvac.ProofOperator.csproj `
  -c Release -r win-x64 `
  -p:WvacSourceCommit=$wvacCommit `
  -p:WvacSourceTree=$wvacTree
& tests/live/Wvac.ProofOperator/bin/Release/net10.0-windows10.0.26100.0/win-x64/Wvac.ProofOperator.exe `
  prepare-disposable-tpm-nv-probe-approval
```

このcommandが返すのは成功packetまたは`NOT_EXECUTED`のfailure JSONだけである。failure時や
権限昇格／security confirmationが必要な場合は`Unavailable`として止め、execute／cleanupへ進まない。

成功packetの`readOnlyTpmCommandSubmitCount`は2で、
`readOnlyTpmCommandsSubmitted`は実際の成功経路に一致するexact
`NV_ReadPublic`と`GetCapability(TPM_CAP_HANDLES, exact index, 1)`だけを列挙する。
条件付き`NV_Read`はindex-presentのfailure経路でのみ起こり得るため、成功packetの実送信一覧へ
混在させない。

failure JSONは`WVAC_OWNER_TRUST_NV_PROBE_APPROVAL_PACKET_FAILURE_V2`とし、同じinvocationで
確定した範囲だけをprivacy-safeに返す。`failureStage`、`observedState`、`fixedTpmStatus`、
`tbsResult`、`tpmResponseCode`、`identityMismatchComponent`、
`readOnlyTpmCommandSubmitCount`を含める。machine binding／executor bindingのraw値やdigestは
failureへ出さない。`readOnlyTpmCommandsMayHaveBeenSubmitted`は、返却済みTBS resultが
`SubmitAttempted=true`だった場合、または`Tbsip_Submit_Command`の結果を回収できず
`tpm-inspect`中断となった場合だけtrueにする。旧V1 failureはstageとstatusを保持しないため、
それ単独から実原因を一意化したりR4 execute承認へ進んだりしない。

## Exact execute host and terminal evidence

current successful packetのexact bindingがOwnerに確認され、同じWindows install／executorで
管理者として実行する場合だけ、次の固定commandを1回呼ぶ。

```powershell
Get-Content -Raw -Encoding utf8 $exactApprovalPacket | & `
  tests/live/Wvac.ProofOperator/bin/Release/net10.0-windows10.0.26100.0/win-x64/Wvac.ProofOperator.exe `
  execute-disposable-tpm-nv-probe-approved --approval-packet-stdin
```

成功またはcoordinatorが分類できたterminal failureは
`WVAC_OWNER_TRUST_NV_PROBE_EXECUTION_RESULT_V1`を返す。`PASS`はexact 10-stage ledger、
define submit 1、increment submit 2、undefine submit 1、最後のabsence確認がすべて成立した場合だけである。
forward failure後に不在まで確認できた場合は`FAILED_CLEANED`、残留または安全に不在を確認できない場合は
`RESIDUAL_INCIDENT`、hostがterminal historyを回収できない場合は`OUTCOME_UNKNOWN`であり、いずれもPASSではない。
全結果で`retryAllowed=false`、`separateCleanupCommandAvailable=false`とする。

packet不正、非昇格、unsupported platformなど、coordinator開始前の拒否は
`WVAC_OWNER_TRUST_NV_PROBE_EXECUTION_FAILURE_V1`／`NOT_EXECUTED`である。coordinator開始後の
unexpected exceptionは保守的に`OUTCOME_UNKNOWN`、mutation may have occurred、incident review requiredとし、
同じpacketのmechanical retryや別cleanup commandへ進まない。protected run ledgerとoperation claimは
terminal evidenceとして保持し、R4後に削除しない。

`PASS`として受理するにはprocess exit code 0と、stdout上のexact 1件の完全なcanonical
`WVAC_OWNER_TRUST_NV_PROBE_EXECUTION_RESULT_V1`／`status=PASS`が両方必要である。stdout write failure後に
別のfailure JSONを同じstreamへ追記しない。exit codeが非0、stdoutがmissing／partial／malformed／
non-canonical／複数JSONのいずれかなら、たとえ可視部分に`PASS`が含まれていてもoperator側では
`OUTCOME_UNKNOWN`、再実行禁止、incident reviewとして扱う。run ledgerをread-onlyに保全し、
Ownerの新しい判断なしに同packet再実行、standalone cleanup、second probeへ進まない。

## Irreversible effect and rollback limit

indexのundefineと不在確認は、TPMをprobe前と完全に同じ状態へ戻す操作ではない。
これは完全なrollbackではない。TPMはlargest counter historyを保持し得るため、
将来作成されるcounterのinitial valueへ影響する可能性がある。この履歴効果は、
indexをundefineしても取り消せない。

また、電源断やprocess crashがmutation受付と応答の間に起きた場合、結果は曖昧になり得る。
その場合は同じdefine／increment／undefineを自動retryせず、read-backで結果を分類した後も
forwardを再開せずcleanupだけへ進む。
exact不在を確認できなければ`ResidualIncident`として停止し、TPM clear、別index探索、
再install、二度目のprobeへ自動拡大しない。

operation-claimとrun ledgerの両方がevidenceであり、R4完了後も削除しない。volume全体の
rollbackや両方の喪失までをTPMだけで検出できるとは主張しない。そのcustodyが不明なら、
同じprobeを再実行せず`NOT_PROVEN`へ戻す。

## What a PASS would and would not prove

R4のPASSが証明できるのは、その対象端末、その時点、そのexact Owner authorizationと
command shapeで、disposable indexのdefine、opaque baseline記録、exact `+1`、
古いrollback-candidate ledgerの拒否、undefine、不在確認が1回成立したことだけである。

production index `0x01B3D20F`、production key custody、trust provisioning、
grant／claim、driver実機run、別端末、将来時点は`NOT_PROVEN`のままである。
実行前の現statusは`NOT_EXECUTED`であり、source testやread-only packet生成を実TPM PASSへ昇格しない。

## Approval wording required in R4

R4で承認を求めるpacketは、それだけで判断できるように次を埋める。

- 対象端末と実行者
- machine bindingがWindows install identityでありphysical TPM identityではないという限界
- exact `runId`
- exact source commit／tree
- fresh expected state digestとapproved plan digest
- 上記define 1、increment 2、undefine 1、およびread-backの順序
- first failure stop、no retry、残留時の停止条件
- largest counter historyが戻らないrisk
- production／OS／driver／audioが不変であること

これらが揃わない承認、古いdigest、別端末、別run、別sourceへ承認を流用しない。

承認する場合も、承認対象はpacketのexact `requestSha256`、`runId`、source commit／tree、
machine／executor／capability binding、index `0x018ECDB7`、define最大1、increment最大2、
undefine最大1の1回だけである。production authority、production index、second probe、retry、
driver／device／security／audio操作は承認範囲に含めない。
