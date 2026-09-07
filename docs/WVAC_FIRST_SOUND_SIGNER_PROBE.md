# First Sound署名機能の限定試験

状態: **修正後の承認済み実鍵試験は設定読戻し不一致でFAIL。署名0回。
元handleによる削除1回もNTE_BAD_FLAGSで失敗し、鍵残留はunknown。process終了済み。
追加の鍵操作・再試行・名前だけによる復旧削除は禁止。**

2026-09-07のsource検証と残留確認の準備は
[`WVAC_SIGNER_WINDOWS_VALIDATION.md`](WVAC_SIGNER_WINDOWS_VALIDATION.md)を参照。
PR #1の診断改善は採用し、削除flags=0は保留して元のSilentを維持する。以下の過去の承認を使用できない。
残留の読取り専用入口を準備したが、実機では未実行。鍵残留は引き続き未解決である。

## 修正後の実鍵試験結果と残留の可能性

Ownerの新しい「実行してよい」を受け、資料HEAD `6838f08afe019e50c19ab335630c3794649d0213`、
実行コードsource `c74013c675f2fac6723cc118daeaecfed0d9731b`、既存manifestの6 hashを照合し、
`--run-single-probe`を1回実行した。元の試験・照会の承認は再使用していない。

```json
{"Schema":"WVAC_SIGNER_CAPABILITY_PROBE_V1","CapabilityVerdict":"FAIL","Reason":"key_policy_readback_mismatch","NativeStatus":null,"CreationAttempted":true,"Cleanup":"unknown","CleanupReason":"owned_key_delete","CleanupStatus":"0x80090009","RetryProhibited":true,"SignAttempts":[],"ProductionAuthority":"NOT_PROVEN","HelloIdentity":"NOT_PROVEN","TrustedDisplayAndReplay":"NOT_PROVEN"}
```

exit 2で終了し、後続のprocess確認は0件。sourceの固定順から、preflight（その時点の固定鍵名の不存在を含む）、
鍵作成1回、設定、確定1回を通過し、設定読戻しの比較に到達したと判断できる。
`key_policy_readback_mismatch`はAPI失敗codeではなく、返却値と期待値の比較不一致であり、
`NativeStatus=null`をAPI成功codeへ読み替えない。
Export Policy=0、Key Usage=2、Key Type=0、Length=256のいずれかが期待と異なる。
短絡評価の一括比較で項目名・値を記録していないため、どの項目かは今回の証拠から特定できない。
UI Policyの読戻しと公開鍵digest取得には未到達。署名childは起動せず、署名0回。

後片付けでは今回の作成成功handleから`NCryptDeleteKey(handle, 0x40)`を1回呼び、
`0x80090009`（NTE_BAD_FLAGS）を受けた。その後の不存在確認は実装上試行されるが、
削除失敗時に`Cleanup=unknown`へまとめるため、最終出力からpresent／absentを区別できない。
不存在や削除済みを主張しない。元のhandleは終了処理で解放され、今は元handleからの削除を再開できない。
handle解放・process終了は永続鍵の削除ではない。鍵が残っている可能性を保持する。

[Key Storage Property仕様](https://learn.microsoft.com/en-us/windows/win32/seccng/key-storage-property-identifiers)の
型・flag定義と期待値は整合しているが、現providerが要求した値を維持したかは未証明。
[NCryptDeleteKey仕様](https://learn.microsoft.com/en-us/windows/win32/api/ncrypt/nf-ncrypt-ncryptdeletekey)では
Silentが記載されている一方、flagsはprovider依存でもある。削除でのSilent指定の不一致が仮説で、
照会でflags=0が成功したことを削除成功の保証へ流用しない。

今回は追加の実provider呼出し、鍵open／列挙／削除、flags変更後の再削除、別名鍵、別provider、
raw TPM NV、Windows設定、driver、audio操作を行わない。新しい実鍵試験より残留状態の安全な解決を優先する。
この失敗時点では公開鍵digestも永続化されておらず、将来の同名鍵を今回作った鍵と遡及的に証明できない。
名前だけで回収対象を決めない。回収は対象同定の根拠と不確実性、正確な操作・riskを別に固めた判断が必要。

この方式を続ける根拠は、P-256対応・鍵作成・確定まで到達したことだけである。
要求した保護policyの保持、本人操作署名、無操作署名拒否、確実なcleanupは成立していない。
最小のsource改善候補は、失敗したproperty名と非機密の値、および不存在確認の結果を元errorと別に保持すること。
それを理由に新しい鍵を作って取り直さない。呼出契約の修正で要求policyとcleanupを満たせる根拠が
得られる場合だけ継続し、要求policyを緩和しなければ動かない、または安全なcleanup／silent拒否を
満たせない証拠が得られた場合は、この方式を継続せず別方式の判断へ戻る。
現時点ではP-256非対応、Hello不可、TPM故障を結論にしない。

## 2026-09-06の観測と今回の切り分け

失敗時source: `113768949914f3754e0c399ae403f70dae053931`。
同taskでOwnerがexact scopeを承認し、hash照合済みbuildを1回実行した。
provider openとhardware属性確認の後、
`NCryptIsAlgSupported(provider, "ECDSA_P256", 0x40)`が`0x80090009`を返して停止した。
元の限定結果をここに保持し、新しい比較結果で上書きしない。

```json
{"Schema":"WVAC_SIGNER_CAPABILITY_PROBE_V1","CapabilityVerdict":"NOT_EXECUTED","Reason":"p256_support","NativeStatus":"0x80090009","CreationAttempted":false,"Cleanup":"not_needed","CleanupReason":null,"CleanupStatus":null,"RetryProhibited":true,"SignAttempts":[],"ProductionAuthority":"NOT_PROVEN","HelloIdentity":"NOT_PROVEN","TrustedDisplayAndReplay":"NOT_PROVEN"}
```

provider照会はexecuted=true、鍵作成・確定・署名・削除は0回。process終了確認済み。
同名鍵の不存在確認には未到達なので、この結果から同名鍵の不存在を主張しない。
既存Windows Hello PINの使用はOwner確認済みであり、再登録を求めない。

source照合ではprovider名、`ECDSA_P256`、Silent=0x40、`ncrypt.dll`の呼出先を確認した。
handleはpointer幅の`nint`、文字列はUnicode、flagsは32-bit `uint`、戻り値は
32-bit SECURITY_STATUSのbitを保持する`uint`で、`Check`は返された値をそのまま記録する。
無関係なGetLastErrorを使っていない。別の引数型／戻り値処理の誤りは見つかっていない。
[公式仕様](https://learn.microsoft.com/en-us/windows/win32/api/ncrypt/nf-ncrypt-ncryptisalgsupported)は
flags=0と`NCRYPT_SILENT_FLAG`を許容し、他のerrorがなければ非対応は`NTE_NOT_SUPPORTED`とする。
[0x80090009はNTE_BAD_FLAGS](https://learn.microsoft.com/en-us/windows/win32/com/com-error-codes-4)である。
したがってSilent指定と現providerの不一致が有力仮説だが、P-256非対応、Hello不可、TPM故障、
Windows不具合は確定していない。旧失敗を再取得するための再試行は行わない。

## 2026-09-06のflags=0比較結果

Ownerの別途承認「実行してよい」の後、source `808eceb3e90f2b597bc9269b33627d8828642dcd`と
当該buildの6 fileのSHA-256を照合し、下記照会だけを1回実行した。

```json
{"Schema":"WVAC_P256_QUERY_V1","Verdict":"PASS","Reason":"query_completed","OpenAttempted":true,"QueryAttempted":true,"FreeAttempted":true,"OpenStatus":"0x00000000","QueryStatus":"0x00000000","FreeStatus":"0x00000000","Provider":"Microsoft Platform Crypto Provider","Algorithm":"ECDSA_P256","Flags":0,"RetryProhibited":true,"Scope":"algorithm_query_only","ProductionAuthority":"NOT_PROVEN"}
```

監視結果は`CompletedWithinTimeout=true`、`ProcessExited=true`、exit 0、stderr空。
provider open／対応照会／handle解放は各1回成功。鍵操作は0回、同名鍵の不存在は確認していない。
Ownerは「画面を見ていなかったので分からない」と回答済み。UIの有無は不明で、追加回答待ちではない。
UIの有無を埋めるための再照会や再質問は行わず、API成功・解放・終了の証拠を再利用する。
flags=0ではこの環境・条件のP-256対応が確認でき、旧フラグ指定が失敗に関係したという仮説を支持する。
両試験間の環境を完全には統制せず、照会専用経路ではhardware属性照会も省いたため、唯一の原因とは断定しない。
この承認済み照会は終了済みで、再試行・実鍵試験への自動接続は行わない。

このAPI結果に基づき、元の`NativeKey.Preflight`にある対応照会のflagsだけを0へ修正した。
当時のsourceでは`Check`による非0結果での停止、鍵open／公開鍵export／property read／削除のSilent、
特に署名のsilent-before／silent-afterは維持する。条件変更後の実鍵試験はNOT_EXECUTEDで、
そのbuildとexact scopeを固定した別承認が必要である。UI非表示や実鍵作成の成功を先取りしない。

## 承認済み照会の固定scope（実行済み、再使用禁止）

既存診断の`--query-p256-once`は、`P256Query`だけを呼んで終了する独立入口である。
`Probe.Run`、実鍵試験の途中停止、既存鍵open、hardware属性照会には接続しない。
比較時点では既存鍵試験のpreflightも不変だった。比較後のsourceでは対応照会のflagsだけを0とし、
silent-before／silent-afterのSilentは変更していない。

1. Windows x64／現在user／非管理者を確認。不適合ならAPIを呼ばない。
2. `NCryptOpenStorageProvider(out handle, "Microsoft Platform Crypto Provider", 0)`を最大1回。
3. 成功かつhandleが有効な場合だけ、`NCryptIsAlgSupported(handle, "ECDSA_P256", 0)`を最大1回。
4. open成功で取得した非zero provider handleを`NCryptFreeObject`で最大1回解放して終了する。
   [open失敗時はproviderがunload済み](https://learn.microsoft.com/en-us/windows/win32/api/ncrypt/nf-ncrypt-ncryptopenstorageprovider)
   なので、out値が非zeroでも後続APIを呼ばない。各APIのSECURITY_STATUSを独立に記録し、
   解放失敗で元の照会失敗を上書きしない。process crash／強制終了時は明示解放の成功を主張しない。

鍵作成／確定／署名／削除／列挙／既存鍵openは0回。別provider／algorithm／flagsへのfallbackはない。
certificate／trust／raw TPM NV／driver／device／registry／service／security／audio／reboot操作もない。
照会結果にかかわらず実鍵試験へ進まない。戻り値、固定provider／algorithm／flags、試行有無だけを出力し、
handle値、PIN、秘密鍵、machine identifierを記録しない。

flags=0はSilent要求を外すため、UI非表示を保証しない。Windows画面が出たらOwnerがキャンセルし、
PIN入力、設定変更、再登録は行わない。AIは画面操作を代行しない。UI発生自体を停止事象として記録し、
APIが成功を返しても「UIなしで照会成功」としない。キャンセルで戻らない場合を含め、起動から60秒で
今回起動したprocessだけを終了し、追加10秒で終了を確認する。終了不明なら停止し、再起動も再試行もしない。
診断自身はUIを監視しないため、UIの有無はOwner観測とAPI結果を分ける。

実行前にclean/pushed source SHAと、このbuildのexe/dll/deps/runtimeconfigのSHA-256を固定・照合する。
旧buildのhashとreviewを流用しない。次は承認後にCodexが使う固定の監視手順であり、今は実行しない。
`$queryExe`は当該buildの検証済みexe絶対pathだけとする。確認待ちで別taskを作らず、
照会開始から終了確認まで同じ親taskが所有する。

```powershell
# 別途exact-scope承認・4 fileのhash照合後だけ実行。引数やpathを別試験へ流用しない。
$queryStart = [Diagnostics.ProcessStartInfo]::new($queryExe)
$queryStart.UseShellExecute = $false
$queryStart.CreateNoWindow = $true
$queryStart.RedirectStandardOutput = $true
$queryStart.RedirectStandardError = $true
$queryStart.ArgumentList.Add('--query-p256-once')
$queryChild = [Diagnostics.Process]::new()
$queryChild.StartInfo = $queryStart
$queryStarted = $false
$queryKillAttempted = $false
try {
    if (-not $queryChild.Start()) { throw 'query_not_started' }
    $queryStarted = $true
    $queryOutput = $queryChild.StandardOutput.ReadToEndAsync()
    $queryError = $queryChild.StandardError.ReadToEndAsync()
    $queryCompleted = $queryChild.WaitForExit(60000)
    if (-not $queryCompleted) {
        $queryKillAttempted = $true
        $queryChild.Kill()
        if (-not $queryChild.WaitForExit(10000)) { throw 'query_exit_unknown_no_retry' }
    }
    if (-not [Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]]@($queryOutput, $queryError), 10000)) {
        throw 'query_output_unknown_no_retry'
    }
    [pscustomobject]@{ CompletedWithinTimeout=$queryCompleted; ProcessExited=$true;
        ExitCode=$queryChild.ExitCode; Output=$queryOutput.Result; Error=$queryError.Result } | ConvertTo-Json -Compress
} finally {
    if ($queryStarted -and -not $queryChild.HasExited -and -not $queryKillAttempted) {
        $queryKillAttempted = $true
        $queryChild.Kill()
        if (-not $queryChild.WaitForExit(10000)) { throw 'query_exit_unknown_no_retry' }
    }
    $queryChild.Dispose()
}
```

process未終了、timeout、UI発生、malformed／不足出力、非0 exit、API errorは比較全体の成功にしない。
`P256QueryResult.Verdict=PASS`は3 APIが0を返した範囲だけで、UI観測や署名能力は含まない。
照会0／終了・解放確認／UIなしが揃えば、この条件でのP-256対応を記録する。
旧試験からの環境変化は未統制であり、今回はhardware属性照会も省くため、flagsだけが唯一の原因と断定しない。
今回のAPI結果に基づくsource修正は、元の鍵試験の対応照会行だけに限定した。
`NTE_NOT_SUPPORTED`は非対応結果として、`NTE_BAD_FLAGS`や他errorとは分離する。
どの失敗でもerrorを無視して先へ進まず、自動再試行しない。代替案は比較を見送り未証明を保持すること。
実鍵作成・保護UI・本人署名・cleanup・Hello本人証明・First Sound本番実行は引き続きNOT_PROVEN。

offline検証は同じ照会coreへ渡すAPI引数と順序、guard前停止、open／query／free失敗、
元error保持、一度限り呼出しを記録用fakeで確認する。別のsource契約testで3つだけのnative import、
実adapterの引数転送、CLI終了分岐、鍵試験のSilent維持を確認する。これらは実provider成功証拠ではない。

2026-09-06の当候補offline検証: Release buildはwarning/error 0、`--selftest`は42件PASS
（既存27件＋照会15件）、`tests/first-sound-signer-query-contract.test.mjs`は3件PASS。
上記は実行前のoffline証拠であり、実機結果は別節に保存した。旧署名試験のbuild／reviewは当候補へ流用しない。

---

以下は今回終了した実鍵試験scopeの記録である。元のscopeから対応照会のflagsだけを0へ変更した。
新しい承認で1回実行済みであり、このscopeも再使用できない。

今回使用した実行対象はsource `c74013c675f2fac6723cc118daeaecfed0d9731b`のRelease buildで、
`out/first-sound-signer-flags-zero/build-manifest.json`に固定した6 fileを再照合済み。
exe SHA-256は`db84552c40b3973eff0eb5033d5cc159fe7631dac2b88eb4ae2c04d4b48a03f5`、
dll SHA-256は`930a744ae2ae0d7de2dcbc19567eb4b0be188eb2ce76037fafa68bdaa4b55674`。
実行は同buildの`Wvac.FirstSoundSignerProbe.exe --run-single-probe`だけ。
今回の記録更新は資料だけで、実行コード・依存関係・実行条件は不変である。
有効なbuild／selftest42件／契約検証3件／独立レビューを再利用し、再buildや実照会はしない。
必要な事前チェックも今回承認された1回の実鍵試験scopeに含め、実行済みである。

Ownerの操作順は、開始画面の「試験を進める」、鍵確定時に出る場合の試験鍵の保護画面、
案内された署名画面でのキャンセル、次の署名画面での承認である。
対応照会段階の想定外UIは入力せずキャンセルする。鍵確定・署名段階の試験鍵に対する確認UIとは区別し、
不明な画面では入力を進めない。PIN等はOwnerだけが扱い、AIは取得・記録・代行しない。
Hello PINの再登録や想定外の設定変更は行わない。承認後は結果・後片付け確認まで同じ親taskが所有する。

成功後もHello本人証明、本番authority、First Sound成功へ昇格しない。現在の実質的な後続障害は
Owner確認署名と承認対象の信頼できる結合、保護されたtrust／replay状態、消費済み承認から
既存card・実接続への一体化であり、試験結果に照らして最小の次の解消策を整理する。
失敗時はAPI・返却値・到達段階・鍵残留・process終了を分けて保存する。
修正可能な呼出契約の不一致が根拠で示せる場合だけこの方式の継続を検討し、必要な保護policyや
署名時の無操作拒否をproviderが満たせない証拠があれば方式変更の判断材料とする。
いずれも新条件の実機試験は別承認とし、同じ条件の再試行で埋めない。

First Soundへの実接続を増やす前に、候補providerが「確認を伴う署名」と「別processからの
無操作署名の拒否」を両立するかだけを確認する。既存のWindows Hello PIN設定は変更しない。
P-256対応という過去の観測だけを本人確認の証明にしない。

## 対象と実行境界

- 実装: `tests/live/Wvac.FirstSoundSignerProbe/`。既存S2、ProofOperator、driverとは依存関係なし。
- Windows x64、現在のuser、非管理者processのみ。昇格はしない。
- provider: `Microsoft Platform Crypto Provider`、algorithm: `ECDSA_P256`。
- 鍵名: `WVAC.FirstSoundSignerProbe.V1`。試験専用の1個だけ。machine key、overwrite、列挙なし。
- private export禁止、signing-only、`NCRYPT_UI_FORCE_HIGH_PROTECTION_FLAG`を確定前に指定。
- 固定のsynthetic文だけをSHA-256でhashして署名する。実承認packet・Run ID・grant・claim・cardは作らない。
- `--plan`（引数なしも同じ）は定数JSONだけ、`--selftest`はfake backendとparserだけ。
  どちらもprovider・実鍵・UIへ到達しない。
- `--run-single-probe`は下記のexact scope承認後だけ実行する。開始画面のボタンは誤起動防止であり、
  本番承認を認証する仕組みではない。child用入口も試験用で、実行authorityとして再利用しない。

## 過去の試験操作（履歴のみ・再実行の承認ではない）

1. `NCryptOpenStorageProvider`、hardware属性とP-256対応（`NCryptIsAlgSupported`のflags=0）、固定鍵名の不存在をread-only確認。
   対応照会でもUI非表示を保証しない。想定外の画面が出た場合はOwnerが入力せずキャンセルし、試験を止める。
   不存在は`NCryptOpenKey`の`NTE_BAD_KEYSET`だけ。既存鍵、権限不足、unknownなら作成も削除もしない。
2. `NCryptCreatePersistedKey` **最大1回**（flags=0、CurrentUser、上書きなし）。
   `NCryptSetProperty`でExport Policy=0、Key Usage=2、UI Policy/version=1/flags=2、親windowを固定。
3. `NCryptFinalizeKey` **最大1回**。この段階でもWindowsの保護設定画面が出る可能性がある。
   出た場合の入力はOwner自身が行う。Codexや試験programはPIN・passwordを取得、設定、記録しない。
   既存サインインPINの再登録はしない。想定外の設定変更を求める画面ならキャンセルする。
4. policyとP-256公開鍵をread-back。各署名childは同じ固定鍵名をopenし、作成元の公開鍵digestと照合。
   独立したfresh processを順に起動し、`NCryptSignHash`をそれぞれ**最大1回、合計最大4回**行う。
   - silent-before: `NCRYPT_SILENT_FLAG`付き。`NTE_SILENT_CONTEXT`だけが期待結果。
   - cancel: 試験画面の案内後、Windowsの署名画面でOwnerがキャンセル。`NTE_USER_CANCELLED`だけが期待結果。
   - approve: 試験画面の案内後、OwnerがWindowsの署名画面で承認。64-byte署名を固定文・同一公開鍵で検証。
   - silent-after: 新しいprocessでもう一度silent拒否を確認。承認のcacheによる無操作成功をPASSにしない。
   P-256の固定64-byte bufferを使い、署名size照会のための追加SignHashは行わない。
5. 子process終了を確認し、**今回の作成成功で得た元のhandle**から`NCryptDeleteKey`を
   `NCRYPT_SILENT_FLAG`付きで**最大1回**実行。固定鍵名の不存在をread-backして終了。

上記5は失敗した旧コードの操作。PR #1の現候補は削除だけをflags=0へ変更する。
UIが出る可能性と削除成功は未確認で、旧承認は無効。新規署名試験は再開しない。

最初の失敗で後続署名を止め、作成した鍵の後片付けへ進む。silent childは15秒、UI childは120秒で
timeoutとし、所有するchildだけを終了して終了確認する。key確定のWindows画面はOwnerが完了または
キャンセルする。programを強制終了しない。

## 影響、復旧と代替

変わるのは、このprovider内の試験専用鍵1個の作成・利用・削除だけ。新しいcertificate、trust root、
service、driver、registry設定、BCD、Secure Boot、BitLocker、HVCI、通常audioは変更しない。
providerによる鍵保存や内部TPM処理は発生し得るが、raw TPM commandや隔離中のNV indexへアクセスしない。
秘密鍵をexportせず、署名bytesやmachine identityを出力しない。結果は限定した状態・API失敗codeのみ。

正常終了時は試験鍵の不存在まで確認する。ただしprocess crash／強制終了、child終了不明、削除失敗、
不存在readback失敗では鍵が残る可能性がある。`finally`はcrash後の復旧保証ではない。
その場合は`NOT_PROVEN`相当の結果と再試行禁止を保持し、名前だけを根拠に自動削除せず別の判断へ戻す。
削除成功はprovider上の鍵の不存在を示し、TPM内部履歴の完全巻戻しやsecure eraseを証明しない。

推奨はこの1回の限定試験。代替は実機試験を見送り、無効状態のまま別方式を検討すること。
RSAや別providerへ無断fallbackしない。後者では今回のprovider成立性は未確認のままになる。

## 合否の上限

期待する4結果、exact公開鍵照合、署名検証、削除成功、不存在確認がすべて揃ったときだけ
`CapabilityVerdict=PASS`。別のエラーをsilent/cancel成功へ丸めない。preflight以前の停止は
`NOT_EXECUTED`、鍵作成試行後の失敗は`FAIL`、cleanupは`absent/present/unknown`を別に出す。
元の失敗は`Reason`、後片付けの失敗は`CleanupReason`と`CleanupStatus`へ分け、子process終了不明を
一般的なcleanup失敗で上書きしない。非管理者制限は親・子の両入口へ適用する。

PASSでも**Windows Hello本人証明、表示内容と本番操作の信頼できる結合、trust/replay保護、
First Sound本番authorityはNOT_PROVEN**。この診断から`approvalReady`を変更しない。
UIの実際の表示とOwner操作は未検証であり、synthetic PASSを実機証拠にしない。

## source検証と実行

```powershell
dotnet build tests/live/Wvac.FirstSoundSignerProbe/Wvac.FirstSoundSignerProbe.csproj -c Release
$probe = '.\tests\live\Wvac.FirstSoundSignerProbe\bin\Release\net10.0-windows10.0.26100.0\win-x64\Wvac.FirstSoundSignerProbe.exe'
& $probe --selftest
& $probe --plan
# 履歴上の入口。今回の調査で実行禁止。旧scope/承認は利用不可:
# & $probe --run-single-probe
```

実行前にsource commit、exe/dll/runtimeconfig/depsのSHA-256を固定し、同じhashのbuildを使う。
`--plan`は承認書や短命grantを発行せず、期限消費もない。実行後に別taskへ途中移管しない。

## API根拠

- [NCryptCreatePersistedKey](https://learn.microsoft.com/en-us/windows/win32/api/ncrypt/nf-ncrypt-ncryptcreatepersistedkey): CurrentUserとno-overwrite。
- [Key storage properties](https://learn.microsoft.com/en-us/windows/win32/seccng/key-storage-property-identifiers): UI policyはfinalize前に設定し、その後read-only。Use Contextはhandle単位の表示補助でありtrusted displayの保証ではない。
- [NCRYPT_UI_POLICY](https://learn.microsoft.com/en-us/windows/win32/api/ncrypt/ns-ncrypt-ncrypt_ui_policy): 強い保護の要求と鍵確定時のUI。
- [NCryptSignHash](https://learn.microsoft.com/en-us/windows/win32/api/ncrypt/nf-ncrypt-ncryptsignhash): silent flagとUIが必要な場合の拒否。
- [NCryptOpenKey](https://learn.microsoft.com/en-us/windows/win32/api/ncrypt/nf-ncrypt-ncryptopenkey): 不存在codeとprocess cacheの注意。
- [NCryptDeleteKey](https://learn.microsoft.com/en-us/windows/win32/api/ncrypt/nf-ncrypt-ncryptdeletekey): 削除成功でhandleも解放される。

これらはAPI契約であり、現端末のPlatform providerがすべてのpolicyを受理する保証ではない。
