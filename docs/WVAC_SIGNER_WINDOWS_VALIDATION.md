# WVAC署名候補のWindows検証と残留確認の準備

状態: ソース検証済み / 残留未解決 / 新規署名試験禁止。Git統合結果は末尾参照。

## 診断不足の修正（2026-09-11、V2）

Ownerの残留問題解決・不要worktree整理の依頼を受け、方式名の具体値を失う診断だけを修正した。
`Algorithm Name`は最大128文字の終端付きUTF-16として厳密に読む。取得byte長と具体値を残し、
不正長、欠けた終端、埋込みNUL、control文字、不正UTF-16は`invalid_shape`とする。
`ECDSA_P256`以外の正常な識別子は、実際の値を持つ`mismatch`として記録する。
`Complete`は観測・handle解放完了であり、方式適合、過去所有、削除、署名、Helloや実行承認のPASSではない。
公開ECC blobの固定P-256形式検査、数値policyの期待値、読取API・回数は変えていない。

V2のrunnerは`out/signer-residual-inspection-v2`とV2 manifest/result schemaを使い、
旧V1のattempt/resultを変更・削除・再使用しない。現コードからのbuildとrunnerをhash照合し、
新しい診断は固定対象への読取り1回に限定する。鍵作成・署名・削除への自動移行はない。
方式名`ECDSA`の観測を保存できないことを先にsynthetic testで再現し、修正後は81件PASS。
Release buildは警告0・error0、関連source-contract 15件とPowerShell構文検査もPASS。
独立したAstraのread-only reviewで指定5 fileにblocking／major指摘なし。
続けてcurrent source／artifactを固定し、V2実機読取り1回を完了した。方式名は`ECDSA`、12 byte。
数値policy一致、公開鍵digest取得、両handle解放成功、reader／runner exit 0、timeoutなし、終了後probe 0。
`Complete=true`は読取り完了だけを意味し、鍵はまだ存在する。回収scopeは
[`WVAC_SIGNER_RESIDUAL_RECOVERY.md`](WVAC_SIGNER_RESIDUAL_RECOVERY.md)を参照する。

## 承認済み読取り1回の実結果（2026-09-07）

Ownerの「実行してよい」により、source `510ef0a`、資料HEAD `037f085`、下記manifestを
再照合し、固定readerを1回だけ実行した。承認はこの1回で消費済み。再実行・削除は未承認。

- `Presence=present`。固定provider／現在user／固定名の鍵は現在存在する。
- Export Policy=0、Key Usage=2、Key Type=0、Length=256、UI Policy.Version=1、Flags=2。
  今回の数値は期待値と一致したが、過去の作成handleでの不一致を訂正する証拠ではない。
- Algorithm Nameは`unexpected_algorithm`。取得API自体のerrorではなく、
  UTF-16の`ECDSA_P256`＋終端NULとのbyte完全一致を満たさなかった。
  現readerは不一致の文字列・byte長を保存しないため、実際の名前や表現差はこの結果から復元できない。
- `ECCPUBLICBLOB`の72-byte、P-256 ECDSA header、32-byte座標長の検査を通り、現在の公開鍵digestを取得した。
  digestはGit無視のlocal `out/signer-residual-inspection/result.json`にだけ保持する。
  Algorithm Nameの不一致を上書きせず、過去の作成時所有証明にも使わない。
- key/providerのFreeStatusは両方`0x00000000`。timeoutなし、reader exitCode=2、processExited=true、
  終了後の同probe processは0。`Complete=false`を維持する。
- UIの有無はこの結果に記録されていない。process終了をprovider内部UI終了の証明にしない。
- 鍵作成・署名・削除・全鍵列挙・Windows／driver／audio／ChappyJoin変更は0回。

一次仕様ではAlgorithm Nameは終端NUL付きUnicode識別子であり、登録済み識別子も許容される。
したがって不一致だけで「別方式の鍵」「鍵破損」とは断定しない。
[Microsoft Key Storage Property Identifiers](https://learn.microsoft.com/en-us/windows/win32/seccng/key-storage-property-identifiers)

次の不足は、現在のAlgorithm Nameの具体的な値／長さ。再観測する場合は先に既存readerの
この診断不足だけをsource/testで直し、新しい対象固定と別承認が必要である。
現時点で削除条件を確定せず、対象を保持する。署名再試験、flags fallback、既存marker削除は行わない。
元handleは既に失われているがAPI上の再openは可能。一方、現在対象の削除にはOwnerの新しい
対象指定が必要であり、現在digestは過去の所有証明不足を解消しない。

## 現在採用する候補（2026-09-07、incidentを所有する親で照合）

既存PRと検証commit `ffc9c68b374995b91690029e40f3e94bf68bb1d4`を再利用した。
主failure・設定不一致・削除error・存在観測の分離、および固定鍵のread-only readerを採用する。
削除flags=0は別の動作変更として保留し、`NativeKey.DeleteOwnedKey`はSilentに戻した。
これは失敗した削除や署名試験の再実行許可ではない。
runnerは同梱Windows SDK／WinRT DLLを含む6 fileと自身を照合するよう修正した。

この変更後のWindows Release buildは警告0・error0、C# selftest **72/72 PASS**、
関連source-contract **14/14 PASS**。実行引数は`--selftest`だけで、追加provider/key呼出し0。
既存ローカル試験結果を読み戻したが、鍵の実存在は新たに観測していない。
以下の以前の4-file manifestとhashは履歴であり、現在候補へ流用しない。
現在の実行対象はincident worktree `9373/windows-virtual-audio-cable`内のRelease build、
同worktreeの`out/signer-residual-inspection/build-manifest.json`とrunnerで固定する。
manifestはsource commit、6 file、runnerをbindする実体照合用で、Owner承認そのものではない。

## 検証したもの

- Draft PR #1のheadは指定commit `1f6bc480dcac4eca36e6cca376fba1512af14017`。
- baseはローカルmainと同じ`a0939845c4a35047d2d070d119297692d518a001`。
- canonical mainと既存incident worktreeは開始時clean。reset、stash、既存fileの上書きなし。
- 別worktree `wvac-signer-validation-20260907`、branch `codex/wvac-signer-validation-20260907`で検証。
- 添付ZIPの5変更fileは改行をLFへ正規化した全文がPRと一致。ZIPを既存worktreeへ展開していない。
- Windows x64 / .NET SDK 10.0.400 / Node 22.14.0。
- 指定commitそのもの: Release build警告0・error0、C# selftest **60/60 PASS**、source-contract **12/12 PASS**。
- 残留読取り準備追加後: Release build警告0・error0、C# selftest **72/72 PASS**、source-contract **14/14 PASS**。
- 実行したexe引数は`--selftest`のみ。provider/key/UIへの新しい実機呼出しは0。
- driver/audio/S2全体の再build・再試験は変更範囲外で未実施。

独立reviewでは主failure・削除failure・不存在観測の分離、元handle削除1回、child終了不明時の抑止を確認。
旧手順の削除Silent記述が現候補と混同される点を指摘され、履歴として明示した。
残留readerとrunnerを含むcommit `0df6234977bb2628631e07d4582ba97ee9c2b897`の最終独立reviewは、
blocking/major指摘なし。固定対象・read-only API・absence判定・handle解放・入口分離・
hash照合・timeout終了・再試行禁止を確認し、source候補を受入可能と判定した。
PowerShell構文検査と引数なしの案内表示も成功し、実行markerは未作成である。
現在のlaunch contextはWindows/x64/非管理者をread-only確認済み。
最終追記は文書だけであり、上記sourceの検証結果を再利用する。

準備済みbuildの4 fileとrunnerのSHA-256は`out/signer-residual-inspection/build-manifest.json`へ固定し、
全hashの再照合が一致した。manifest SHA-256は
`25B95F7F3CE3BA96AC0242D488CCCBDBC2BFC87C5DCAE43B206A5F3E06BBD760`。
buildは上記source commitに対応する。manifestは実機実行の承認を意味しない。

## 既存ログの再利用

既存incident worktree `9373/windows-virtual-audio-cable`の
`out/first-sound-signer-flags-zero/single-key-result.json`を読み戻した。
sourceは`c74013c675f2fac6723cc118daeaecfed0d9731b`、executionCount=1、signAttempts=0、
exitCode=2、processExited=true、activeProbeProcesses=0、
reason=`key_policy_readback_mismatch`、cleanup=`unknown`、cleanupStatus=`0x80090009`。
これは当時の終了記録で、現在の鍵存在を示す観測ではない。

失敗項目の値と作成時公開鍵digestは記録されていない。新しい読取りで過去の値・所有証明を補完しない。
UI未観測はそのまま保持し、Ownerへの再質問や署名再試験は行わない。

## 今回用意した読取り（未実行）

対象はこのWindows端末の現在user・非管理者process、provider
`Microsoft Platform Crypto Provider`、鍵名`WVAC.FirstSoundSignerProbe.V1`の既存対象1個だけ。

`ResidualInspection.cs`の専用入口`--inspect-residual-once`は次だけを実行する。

1. Windows/x64/非管理者をAPI呼出し前に確認。
2. `NCryptOpenStorageProvider` flags=0を最大1回。
3. `NCryptOpenKey` legacy=0、flags=0x40 (Silent / CurrentUser)を最大1回。
4. `NTE_BAD_KEYSET`だけを不在とする。他error・handle欠落はunknown。
5. 存在時、同じhandleからExport Policy、Key Usage、Key Type、Length、Algorithm Name、UI Policyを各1回、Silentで読む。
   不一致値は保持し、読取errorや不正長も別に残す。UI Policyは数値headerだけを出し、文字列pointerを辿らない。
6. 同じhandleで`ECCPUBLICBLOB`を固定72-byte bufferへ最大1回、Silentで取得し、公開鍵SHA-256だけを出す。
7. 成功openで所有したkey/provider handleを各最大1回解放し、解放statusを独立記録する。

鍵作成・署名・削除・設定変更・全鍵列挙・別provider・別名鍵・raw TPM APIは入口に存在しない。
`Complete=true`は読取りとhandle解放の完了だけで、鍵削除・残留解決・署名方式成功を意味しない。
`HistoricalOwnership=NOT_PROVEN`は固定。現在の公開鍵digestを過去の作成証明にしない。

実行候補は`Invoke-SignerResidualInspection.ps1 -ExecuteReviewedInspection`。
引数なしは定数の案内だけで、実機APIも実行記録作成もない。
現在のrunnerは固定6 build fileと自身のSHA-256をlocal manifestで照合してから固定入口を起動する。
15秒でtimeout、所有するreader processだけを終了し最大5秒の終了確認。出力drainは各最大2秒。
一度実行開始を試みた後は同じrunnerの再実行を拒否する。markerを消して再試行してはならない。
結果はGit無視の`out/signer-residual-inspection/result.json`へ保存する。

## 実機操作の判断と停止条件

推奨はまず**この読取り1回だけ**を新しく承認して対象を確定すること。
今回はcode/build/selftest/review/manifest準備まで。旧承認は使用せず、実機入口は実行しない。

SilentはUI抑止要求だが、この端末での無表示を保証しない。想定外UIが出たら本人は入力せずキャンセルする。
timeout、process終了不明、API error、不正な出力・長さ、公開鍵取得失敗、handle解放失敗では停止し、
unknown/未解決を保持する。flags fallback、再試行、削除への自動移行はない。
readerのprocess終了はOS provider内部の処理やUIの終了証明ではない。
timeout後にUIが残った場合も本人が入力せずキャンセルし、終了不明を成功へ昇格しない。
リスクはprovider内の読取り処理・一時handle・想定外UIまたは待機であり、永続鍵の変更は要求しない。
driver、audio、Windows Hello設定、TPM初期化は操作しない。元の残留状態はこの読取りでは変更しない。

- **absentかつ読取り・解放完了:** 現在不在の証拠として残留状態を更新可能。過去の削除API成功へは書き換えない。
- **presentかつ属性とdigest取得完了:** その現在の対象を新しい削除対象として本人へ提示する。
  将来の回収検討候補は、fresh reopenでprovider/current-user/nameと取得済みdigest・属性を再照合し、
  同じhandleへ`NCryptDeleteKey(..., 0)`を最大1回、続けて固定名の不存在を最大1回確認する操作。
  削除UIが出る可能性があり、秘密鍵は非exportのため削除は取り消せない。
  digestがまだ不明で、削除flags=0も保留中なので、この不可逆操作の承認や実装確定を先取りしない。
- **unknown/一部読取り失敗:** 不在・回収済みにせず、得られた値と不足項目を残して止める。

代替は隔離保持である。ただし残留未解決のままで、完了または安全な引継ぎとは呼ばない。
現在の対象を削除する判断と、過去から同じ鍵であるとの証明は別である。

API上はopenしたhandleから削除でき、元handle喪失を技術的削除不能とは扱わない。
[NCryptDeleteKey](https://learn.microsoft.com/en-us/windows/win32/api/ncrypt/nf-ncrypt-ncryptdeletekey)と
[NCryptOpenKey](https://learn.microsoft.com/en-us/windows/win32/api/ncrypt/nf-ncrypt-ncryptopenkey)を2026-09-07に確認した。

## 最終固定と統合対象

今回採用source commit: `510ef0a`（full SHAはlocal manifest）。このcommitでReleaseを再buildし、
selftest72件PASS。manifest SHA-256:
`704028CFE55302723FC3880C232A246DB1F7806BDC936B82D6E7408589D8FCFD`。
6 fileのhash再照合一致、Windows x64／非管理者、reader process 0、実行marker未作成を確認した。
この後の計画・記録だけの変更で再buildはせず、このsourceに固定した候補を使う。

最終独立reviewはblocking／major指摘なし。PowerShell構文・引数なし案内もPASS。
PR #1のheadから既存検証commitを継承した履歴を、追加修正とともに同PR／private mainへ統合する。
署名／鍵読取り／削除・driver・audio・ChappyJoin実機検証は今回NOT_EXECUTED、CIはworkflow未設定。
First Sound比較・ChappyJoin現行mainの接続差分は`RELAY_IMPLEMENTATION_PLAN.md`7.1節・8節へ集約した。
残留はUNKNOWNであり、Gitのclean／同期をcleanup完了やtask rotation条件にしない。
