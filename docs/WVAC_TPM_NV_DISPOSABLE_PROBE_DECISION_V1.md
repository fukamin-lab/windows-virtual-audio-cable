# WVAC disposable TPM NV probe Owner decision v1

Status: `SOURCE_ONLY / OWNER_DECISION_REQUIRED / NOT_EXECUTED / NOT_PROVEN`

## Decision required

Ownerに決めてほしいことは1点だけである。R4で、対象端末のTPMに対して
下記のexact disposable probeを1回だけ実行してよいかを判断する。
R3はsource、test、判断材料だけを作り、実TPMへcommandを送らない。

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

実行前は`NV_ReadPublic`でexact indexの不在を確認する。実行中は各mutation直前に
durableな`*_Started` recordを書き、global exclusive leaseとoperation-specificな
one-use capabilityをTPM submit直前に消費する。run ledgerとは別のprotected
never-delete operation-claimも各mutation前に`CreateNew`で消費し、run ledgerだけを古いsuffixへ戻しても
同じoperationを再送しない。最初の失敗でforward operationを止め、
run-owned protected ledgerに結び付くexact indexだけをcleanup候補にする。
`undefine`は曖昧な結果でも再送しない。最後は`NV_ReadPublic`で不在を確認する。

R3は公開のmutating CLIを作っていない。inspect、prepare、dry-runはread-onlyで、
execute／cleanup compositionは内部surfaceのままUnavailableである。R4 taskだけが、
新しいread-only inspectで得た`runId`、source commit、source tree、expected state digest、
approved plan digestを含むexact requestをOwner判断へ提示し、Ownerの別承認後に限って
1回の内部compositionを接続できる。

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
実行前の現statusは`NOT_EXECUTED`であり、R3のsource testを実TPM PASSへ昇格しない。

## Approval wording required in R4

R4で承認を求めるpacketは、それだけで判断できるように次を埋める。

- 対象端末と実行者
- exact `runId`
- exact source commit／tree
- fresh expected state digestとapproved plan digest
- 上記define 1、increment 2、undefine 1、およびread-backの順序
- first failure stop、no retry、残留時の停止条件
- largest counter historyが戻らないrisk
- production／OS／driver／audioが不変であること

これらが揃わない承認、古いdigest、別端末、別run、別sourceへ承認を流用しない。
