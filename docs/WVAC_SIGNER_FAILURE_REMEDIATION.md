# WVAC signer failure: source remediation, not another live trial

状態: **診断改善採用 / 削除flags=0保留 / SOURCE-ONLY / RESIDUAL UNRESOLVED / NO LIVE AUTHORITY**

2026-09-07追記: 指定PR commitのWindows build・C# selftestと、その後の残留確認準備は
[`WVAC_SIGNER_WINDOWS_VALIDATION.md`](WVAC_SIGNER_WINDOWS_VALIDATION.md)に記録する。
下記の「未実施」は2026-09-06のPR作成時点の記録。実機の残留は依然未解決である。

現在の採否: A（設定不一致と主failure・削除・不存在観測の分離）は採用。
B（削除flags=0）は保留し、実装は従来のSilentへ戻した。一般API仕様の0許容と
照会成功だけでは、この鍵の削除成功、UIキャンセル、待機中の安全な終了を証明できない。
元handleを持つ親を強制終了すると回収不明になるため、新たな削除scopeを固める前には採用しない。
これはSilent再試験の許可ではない。以下の3節は元PRの提案履歴であり、現在の実装条件ではない。

## 結論

署名試験の再実行ではなく、原因を隠していた既存コードを修正する。
今回の変更だけで実機の設定不一致、削除、署名、First Soundが成功したとはしない。
既存の試験鍵を含むWindows状態は変更していない。旧実行ファイルも再使用しない。

## 固定した現在地

Remote review base: `a0939845c4a35047d2d070d119297692d518a001`。
失敗した実行コードは `c74013c675f2fac6723cc118daeaecfed0d9731b`。

既存結果を再利用する:

- flags=0のP-256照会、provider解放、process終了は成功済み。
- UIはOwnerが見ていなかったため不明。追加回答待ちではなく、埋めるための再試行は不要。
- 実鍵作成・確定には到達。設定読戻しは `key_policy_readback_mismatch`。署名0回。
- 元作成handleからの削除は1回、`0x80090009` (`NTE_BAD_FLAGS`)。
- `Cleanup=unknown`。現時点の鍵存在・不存在は不明。元handleは閉じられた。
- 作成時の公開鍵digestは未取得。現在見つけた鍵のdigestを、過去の作成証明へ遡及的に流用できない。

Windowsローカルworktree、private out記録、現在の実機状態は今回のremote reviewからは照合していない。
このPRはローカルincidentを安全に完了したhandoffでも、唯一のWindows writerを引き継いだ宣言でもない。
main・ローカル資産・現在のincident ownershipはそのまま保護する。

## ソースから確定した問題と修正

### 1. 設定不一致の原因が消えていた

旧ReadBackは4項目を短絡ORで比較し、項目・期待値・観測値を出さなかった。
順序と期待値 (Export Policy=0, Key Usage=2, Key Type=0, Length=256) を変えず、
最初の不一致を `PropertyFailure` のProperty/Expected/Actualへ保持する。
UI PolicyもVersion=1、Flags=2の厳密比較を維持する。HeaderLengthのExpected=8は最小header長。
API失敗はNativeStatusへそのまま保持し、property名も失わない。値が取れていないときはnull。
公開鍵、private key、PIN、handle、machine identifierは新しい結果フィールドへ含めない。

### 2. 削除失敗が、その後の不存在確認の観測まで消していた

`Cleanup`の保守的な意味は変えず、削除失敗時はunknown/FAILを維持する。
ただし独立した `AbsenceObservation` (not_checked/absent/present/unknown)、
`AbsenceReason`、`AbsenceStatus`を追加し、元の失敗と削除errorのどちらも上書きしない。
観測がabsentでも、削除APIが失敗した試験をPASSに変えない。
これらは診断JSON V1への追加フィールドであり、旧観測の値を補完するものではない。

### 3. 削除のフラグはAPIごとに扱う（元PR提案・現在保留）

`NCryptDeleteKey(_key, Silent)`を、source候補として`NCryptDeleteKey(_key, 0)`へ限定変更。
MicrosoftのAPI仕様は0を許容し、フラグがprovider依存であることを説明している。
この環境のSilent付き削除は実際にNTE_BAD_FLAGSだった。
一方、flags=0での削除成功もUI非表示も未確認。これを実機修復済みとはしない。

**変更後の削除ではUIが出る可能性がある。古い承認・scope・build・manifestは流用不可。**
元の作成成功handleのみ、最大1回、子終了不明時の抑止、失敗時の停止はそのまま。
既存鍵を名前で開き直す回収経路、別flagsへの自動fallback、再試行は追加していない。
署名時のsilent-before/silent-after、鍵open、property read、public exportのSilentは不変。
新しいnative API、provider、algorithm、依存package、実行コマンドは追加していない。

## 検証の範囲

2026-09-06、remote baseの3ソースfileと既存契約testのGit blob SHAを照合して修正。

実施済み:

- Node 22.16.0、新しいsource-contract 9件: PASS。
- 既存query-contractの変更影響部分 (`key preflight`) 1件: PASS。
- native呼出しの個数・順番不変、SignOnce/public export/PInvoke宣言の原文一致を確認。
- diff/変更範囲/機密情報/生成物を点検。

未実施:

- この変更の.NET build、C# selftest、独立した別エージェントのレビュー、Windows実機試験。
- 既存C# selftestへ18件追加したが未実行。旧42件PASSを新60件PASSとは表記しない。
- source-contractはソースの構造検査であり、C#のcompileや実行結果を保証しない。

この理由でmainへ直接統合せずDRAFT PRにする。新しい実行可能build/manifestは作っていない。

## 次は「残留の扱い」であり「もう1個作って署名試験」ではない

承認不要の次作業は、このPRのreview、変更部分のWindows build/selftest、既存local記録の照合。
source変更に無関係なドライバー、audio、S2 full suiteを儀式的にやり直さない。
実機の新規provider/key呼出しは、前の試験承認を再使用せず、現行規則と新scopeで扱う。

残留を実機で確認する必要がある場合の最小候補は、固定provider・現在user・固定鍵名の
既存鍵だけを開く読み取りである。新規作成、署名、削除、全鍵列挙は含めない。
この候補の実行コード、flags、回数、UI/timeout/終了条件を先に確定し、必要な承認を一度にまとめる。
これは実行用指示書でも、その読み取りを今すぐ実行する許可でもない。

読むべき値は、存在、Algorithm、Length、Export Policy、Key Usage、Key Type、UI Policy。
公開鍵digestが得られても「今の対象を以降同一に扱う識別子」であり、過去の作成証明ではない。
現鍵の値も、過去の失敗時に最初に違った項目と無条件に同一視しない。

### 回収の判断を技術的不可能と混同しない

MicrosoftはNCryptOpenKeyで得たhandleからのNCryptDeleteKeyを明示している。
したがって元handleの喪失は「API上削除不能」を意味しない。
一方、現project規則は名前だけの自動削除を禁止し、作成時digestもない。
今回の鍵と過去から同一だという暗号学的な証明は、今の観測で後付けできない。

Ownerが「現在user・指定provider・固定鍵名の現在の対象そのもの」を削除対象として
不確実性込みで新しく指定する回収判断と、今は隔離保持する判断を分ける。
前者を選ぶ際も、対象の読み取り、停止条件、UIの可能性、1回限りの削除、不存在確認、
失敗時は停止、他の鍵を触らない条件を確定してから承認する。現ルールを黙って緩めない。
新たな信頼基盤、過去の所有証明の捏造、別名鍵、TPM初期化で逃げない。

## 継続・方式見直しの判断

まず残留を閉じる。policyの項目・値が分かるまで期待値を都合よく緩めない。
要求する保護policy、無操作署名拒否、後片付けを満たす根拠が得られないなら、
同じ試験を繰り返さず、この署名方式がFirst Soundの必須条件として適切かを再検討する。
Windows Hello PINをOwnerが使用中である事実を否定せず、再登録・TPM故障を推定しない。
ドライバー署名と、この試験の実行承認用署名を混同しない。

## 一次資料

- Key Storage Property Identifiers: https://learn.microsoft.com/en-us/windows/win32/seccng/key-storage-property-identifiers
- NCRYPT_UI_POLICY: https://learn.microsoft.com/en-us/windows/win32/api/ncrypt/ns-ncrypt-ncrypt_ui_policy
- NCryptDeleteKey: https://learn.microsoft.com/en-us/windows/win32/api/ncrypt/nf-ncrypt-ncryptdeletekey
- NCryptOpenKey: https://learn.microsoft.com/en-us/windows/win32/api/ncrypt/nf-ncrypt-ncryptopenkey
- NCryptFreeObject: https://learn.microsoft.com/en-us/windows/win32/api/ncrypt/nf-ncrypt-ncryptfreeobject

一般API仕様の適合は、当該端末のprovider動作やWindows Hello本人証明の成立を保証しない。
