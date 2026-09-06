# First Sound署名機能の限定試験

状態: **準備済みsource候補。実鍵・確認画面・実署名はNOT_EXECUTED。**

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

## 別途承認する操作

1. `NCryptOpenStorageProvider`、hardware属性とP-256対応、固定鍵名の不存在をread-only確認。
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
# 上記exact scopeとreview済みbuildのhashを確認して承認後にだけ1回実行:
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
