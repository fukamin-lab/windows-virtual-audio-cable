# Owner trust provisioning candidate V1

> **Status (2026-09-04): `SUPERSEDED / HISTORICAL REFERENCE / NOT EXECUTION AUTHORITY`**
>
> この文書は履歴参照用であり、現在の実行権限ではない。active implementation phaseは
> `NONE / RESET COMPLETE`で、現在状態の正本は
> [`WVAC_RESET_CHECKPOINT.md`](WVAC_RESET_CHECKPOINT.md)である。provisioning、R4、
> C2-T3、実装、test、実機操作をこの文書から自動再開してはならない。

Status: `HISTORICAL_RAW_NV_HARDENING_CANDIDATE / RESEARCH_ONLY / PRODUCTION_DISABLED`

このV1文書はraw TPM NV hardening候補の履歴であり、現在のWVAC critical pathではない。
現在のR4 residual incidentへ適用、再開、cleanup、ownership migrationを行わない。
managed-local候補とraw-NV researchの当時の境界は
`docs/WVAC_OWNER_TRUST_STRATEGY_V2.md`に記録されている。managed-localはこのV1の
TPM条件をbooleanで緩和するfallbackではなく、full-volume／image rollback耐性を
主張しない別security profileである。

## Current boundary

この文書は、Owner approval用の秘密鍵をPlatform providerへ保持し、raw TPM NVを
retirement anchorに使う最初のhardening候補と、鍵喪失時のdestroy-and-reprovisionを
記録する。sourceにはread-only inspect／prepare／dry-run、固定key policy、strict V4 signer、
injected mutation coordinator、V4 authorityの共有admission lease契約がある。ただしR4の
public packet／execute dispatchは現行Programから外され、production CLI、production TPM NV
anchor reader、production mutation portはない。production authorityは明示的Unavailableで、
fixed trust fileがあってもclaim前に停止する。実key、public trust document、grant、claim、
RunId、production run rootの作成・使用は`NOT_EXECUTED`であり、この文書は実行を許可しない。

`tools/Get-WvacV1Readiness.ps1`は、従来のsecurity／residue readbackに加えて次をprivacy-safeなnullable fieldで返します。

- `tpm20ReadSucceeded` / `tpm20Present`
- `platformCryptoProviderReadSucceeded` / `platformCryptoProviderPresent`
- `platformCryptoProviderP256Supported`

このqueryは`Win32_Tpm.SpecVersion`と`NCryptOpenStorageProvider`／`NCryptIsAlgSupported(ECDSA_P256)`だけを使い、keyを列挙・作成・open・署名・削除しません。TPM NV counterを定義・読取り・増加できることは証明しません。

## Fixed key and trust policy

| Item | Fixed value |
|---|---|
| Scope | Current Windows user |
| Provider | `Microsoft Platform Crypto Provider` |
| Algorithm | `ECDSA_P256` / NIST P-256 |
| Key name | `WVAC Owner Approval V1` |
| Usage | signing only |
| Export policy | none / non-exportable |
| Machine-key flag | false |
| Public trust path | `%LOCALAPPDATA%\WvacTest\owner-approval-v1\trust-root.json` |
| Trust ACL/storage | local fixed NTFS/ReFS, no reparse component, protected Owner+SYSTEM only |

production signerはfixed CurrentUser keyだけをopenし、provider、algorithm、key size、export policy、usage、machine flagとpublic SPKI digestをtrust documentへ再照合します。private materialをexportしません。現在はpublic commandへ接続されていません。

## Read-only preparation contract

`ProductionOwnerTrustReadOnlyInspectorV1`は固定trust／claim／run／residue pathとfixed CNG keyをread-onlyで確認します。`ProductionOwnerTrustDryRunV1`はそのsnapshotからinitial provisioningまたはdestroy-and-reprovisionの完全なordered planを返します。結果自身の`MutatesSystem`は常に`false`です。

次のいずれかがあればfuture executeは開始できません。

- elevated sample 2回がfreshかつ一致していない、またはTPM／provider／P-256／stateがunknown
- local fixed storage、no-reparse、Owner+SYSTEM ACLを証明できない
- active approval leaseがある
- consumed claimが1件でもある
- production run rootまたはinitialization／cleanup residueがある
- trust stateがmissing／invalid／ambiguous（reprovision時）、またはkeyとtrustが不一致
- TPM-backed monotonic retirement anchorをread-backできない

## Exact future execution request

source内のmutating coordinatorは次のbounded fieldsだけを受けます。これは型契約の表示であり、production stdin parserや実行commandではありません。ここに実値を作成・記入しても実行権限にはなりません。

```json
{
  "schema": "WVAC_OWNER_TRUST_EXECUTION_REQUEST_V1",
  "operation": "initial-provisioning | destroy-and-reprovision",
  "transitionId": "fresh UUIDv4",
  "newTrustRootId": "fresh UUIDv4",
  "expectedCurrentTrustRootId": "exact current UUIDv4 or null",
  "expectedCurrentTrustDocumentSha256": "exact current digest or null",
  "expectedRetirementEpoch": 0,
  "validFromUtc": "exact UTC",
  "validUntilUtc": "exact UTC, no more than 366 days later",
  "expectedStateSha256": "read-only snapshot digest",
  "approvedPlanSha256": "read-only plan digest"
}
```

`expectedCurrent*`はdestroy-and-reprovisionだけで必須です。exact state／plan digest、epoch、current trust bindingのどれかがdriftした要求は拒否します。

## Ordered mutation and crash behavior

initial provisioning候補の順序は、exclusive trust lease下でのexact state再確認、exact requestとexpected epochを結ぶ`PREPARED` transitionの先行耐久化、TPM retirement epoch増加、`RETIRING`耐久化、CurrentUser Platform P-256 key作成、public trust document耐久化、anchor/key/trust readback、COMPLETE耐久化です。

destroy-and-reprovision候補も、同じ再確認後に`PREPARED`を先に耐久化してからepochを増加し、`RETIRING`を耐久化し、old trustをrevoke＋retireしてからold keyを削除します。その後だけnew keyとnew active trustを作り、readback後にCOMPLETEを記録します。key lossでold keyが既にない場合も、old trustのexact bindingをretireしてから進みます。TPM増加直後かつ`RETIRING`書込み前に停止した場合は、既存`PREPARED`のexact requestだけが増加済みepochを再利用してresumeでき、二重増加しません。

admissionは、TPM anchor epoch、COMPLETE ledger epoch、active trust binding、live key SPKI bytesから再計算したdigestとP-256 parseが全部一致し、current root IDがretired setにない場合だけ成立します。`PREPARED`書込み直後、TPM増加直後を含む各mutation直後のinjected crashと同じexact requestによるresumeをpure testで固定しています。old trust、old key、old file ledgerを一緒にrestoreしてもTPM epochだけは戻らない前提なので、old rootは再admitされません。

ACL保護fileだけのepochではvolume/image restore時にtrustとledgerが一緒に巻き戻るため、この要件を満たしません。TPM NV anchorを使えない場合にfile-onlyへfallbackしてはいけません。TPM clearを伴うfull reimageは別のbootstrap／recovery designが必要です。

## Objects, risks, and rollback if later approved

future executeが作る対象は、fixed CurrentUser Platform CNG key、TPM NV retirement anchor／protected transition ledger、fixed trust directoryとpublic trust documentだけです。grant、claim、RunId、production root、driver/device、certificate store、registry/service、BCD、Secure Boot、BitLocker、HVCI/KMCI、reboot、default audioは変えません。

主なriskは、TPM NV増加後の中断がexact resumeまでapprovalをhard outageにすること、non-exportable key喪失時は既存keyを復元できないこと、TPM NV permissionがCurrentUser/elevated processで利用できない可能性、TPM clear／reimageを通常reprovisionとして扱えないことです。rollbackでepochを減らすことはできません。誤ったnew trustはrevoke／retireし、new keyを削除して、さらに新しいepochで再provisionします。consumed claimは削除しません。

Ownerの現実的な選択肢は次の2つです。

1. TPM NV permissionとrestore耐性を別のread-only／sandbox evidenceで先に証明し、その後production mutation portを実装・reviewしてから、exact one-time provisioning scopeを改めて承認する。
2. production signer／trust provisioningをunavailableのまま維持する。実runは開始できないが、key／trust／NV mutationは起きない。

file-only ledgerは古いroot再有効化を防げないため、推奨選択肢には含めません。

## Production admission interlock

V4 production authorityは、signed grantをfixed trustへ照合した後、recovery調査または不可逆な`CreateNew` claimへ進む前に`IOwnerTrustAdmissionSourceV1`から共有admission leaseと、そのlease取得後に読んだsnapshotを受け取ります。snapshotはTPM anchor readback、COMPLETE ledger、pending transition不在、retirement epoch、active／non-retired root、raw trust document digest、live P-256 SPKIから再計算したkey digest、provisioning request digestを相互にbindします。loaded trustのroot ID／document digest／verification key digestと一致しない状態はfail-closedです。

共有leaseは、新規claimとauthenticated recoveryの両経路でprotected-journal initialize／recoveryが同期完了するまで保持します。将来のproduction mutation portは同じcross-process primitiveのexclusive側を実装しなければならず、共有lease中は`PREPARED`、TPM epoch advance、`RETIRING`を開始できません。source-only testはadmission直後、claim直前、journal initialization中のexclusive開始拒否と、pending／TPM increment後相当／`RETIRING`前相当の状態からclaimへ到達しないことを固定します。

現在のproduction sourceは`UnavailableOwnerTrustAdmissionSourceV1`だけです。TPM NV readerと同一primitiveのshared／exclusive実装が後続checkpointで完成するまで、trust file presence、caller boolean、V2、file-only、generic selectorへfallbackしません。
