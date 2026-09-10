# 残存試験鍵の回収 — 2026-09-11

状態: **実機で現対象を同定済み / 回収source検証済み / 削除未実行**。

目的は現在残っている試験鍵1個を取り除き、署名試験の再実行をせずに残留問題を閉じること。
この回収はWindowsへdriverをロードする署名、Windows Helloの本人確認、First Sound実行承認とは別である。

## 現物確認で分かったこと

source `5f6200eb21cf2bf74fc087f3a5782d07a4f72c98`のV2 readerを1回実行した。
方式名は`ECDSA`、終端を含むUTF-16の長さは12 byteだった。V1が期待した`ECDSA_P256`との表記差であり、
不明だった具体値は取得できた。数値policyはExport=0、Usage=2、KeyType=0、Length=256、
UI Version=1／Flags=2。P-256 ECDSA public blob形式と公開鍵digestを取得し、handle解放は両方成功した。
runner／readerともexit 0、timeoutなし、process終了済み、終了後の同probe processは0。

privateな完全結果は`out/signer-residual-inspection-v2/result.json`、そのbuild bindingは同directoryの
`build-manifest.json`。V2診断は消費済みで、追加観測のためにmarkerを消さない。
現在の識別情報は以降の対象照合に使い、過去に作成した鍵との同一性の証明にはしない。

## 今回の対象と操作

対象は現在userの`Microsoft Platform Crypto Provider`にある`WVAC.FirstSoundSignerProbe.V1`だけ。
公開鍵digest、数値属性、方式名をV2観測結果と固定する。現在対象の不可逆削除として扱う。

1. source、固定6 build file、runner、V2観測file、現在userのbindingを照合する。
2. worktree外の専用local incident directoryへ一回限りの起動記録を作る。
3. 非管理者の専用processで固定provider／鍵を開き、**同じhandle**から全属性と公開鍵digestを再照合する。
4. 一致時だけ削除開始をwrite-throughで保存し、`NCryptDeleteKey(handle, 0)`を最大1回呼ぶ。
5. APIの返却statusを不在確認より先に保存する。成功時はkey handleが解放済みなので再解放しない。
6. 専用process終了後、別processで固定provider／鍵を一度だけ開いて不在を確認する。
   `NTE_BAD_KEYSET`だけを不在とする。返却status、解放、終了を記録する。

`DELETED_AND_ABSENT`は削除成功、耐久記録、終了、別processでの不在が揃う場合だけ。
実行前に既に不在なら`ALREADY_ABSENT_NO_DELETE`として削除なしを明記する。
削除失敗・結果不明と現在不在は別々に保存し、後から不在を見ただけで削除成功にしない。
対象の属性／digestが違う場合は変更せず停止する。
子processの結果は単一JSON objectに限定し、重複field、型違い、欠落、成功条件との矛盾を拒否する。
文字列の`"false"`や1要素arrayを成功判定へ変換しない。

## source検証

- C# synthetic selftest: 119件PASS。実鍵APIを使わず、同handle照合、削除回数、記録失敗、解放、不在判定を確認。
- PowerShell結果判定: 90件PASS。異常JSON、型違い、矛盾、削除失敗と現在不在の分離を確認。
- core suite: 184件PASS。driverのbuild／導入／通音の証明は含まない。
- Release build: 警告0、error0。追加・変更PowerShellの構文検査PASS。
- Astraの独立read-only review: 結果の型変換に関するmajor指摘を修正し、差分確認でblocking／majorなし。

これらはsourceとsynthetic検証であり、実機削除成功ではない。clean sourceからの凍結buildと
manifest固定は準備scriptで行い、実行前にlocalのmanifestと6実行物を照合する。

## 本人の協力と停止条件

実行は本人が対応できる時間にまとめる。Windowsの鍵削除確認が出る可能性がある。
対象が分からない画面、想定外の再登録やTPM初期化要求には応じず、キャンセルする。
署名probeの「キャンセル→承認」試験や新しい鍵作成は行わない。

削除processは最大120秒待ち、期限後は保持している当該processだけを終了し、さらに最大5秒確認する。
不在確認は最大15秒、終了確認は最大5秒。各標準出力のdrainは最大2秒。
timeout、強制終了、不完全出力、記録失敗は結果不明を保持し、再削除しない。
processの終了は、provider内部の処理やWindows確認画面の終了証明にはならない。

秘密鍵は非exportableなので削除は取り消せない。新しい鍵を作ることをrollbackとは呼ばない。
誤対象削除を避ける回復策は、削除前の同handle照合と不一致時の停止である。
失敗時は記録を保全し、対象外の鍵、Windows Hello設定、TPM、driver、既定audio、security設定を変更しない。
代替は現対象を隔離して残すことで、その場合は残存が解決したとはしない。

## 実行物と記録

`scripts/windows/Prepare-SignerResidualRecovery.ps1`はcleanなsourceをbuildし、固定6 fileを
`out/signer-residual-recovery-v1/build`へ凍結し、実行時と同じ共有読取り保持でsynthetic selftestを行う。観測と現在userを含む
`build-manifest.json`を作るだけで、provider／鍵操作は行わない。

実行候補は`Invoke-SignerResidualRecovery.ps1 -ExecuteReviewedRecovery`。
引数なしは案内だけで、switchやmanifestを承認そのものとは扱わない。
実行時は固定artifactを共有読取りで保持し、置換を拒否したまま2つのchildを順に実行する。
詳細記録は`%LOCALAPPDATA%/WvacTest/signer-residual-recovery-v1`に保持し、worktree整理で消さない。
既存root／markerがあれば再実行せず停止する。これはlocal incident記録であり、新しい信頼基盤ではない。

## First Soundの承認方式

現行A1の`windows_hello_keycredential_v1`とP-256／64-byte署名限定は、MicrosoftがKeyCredentialについて
示しているRSA／SHA256-PKCS1の実装説明と整合していない。CNGのUI high-protection指定だけでは、
Windows Hello本人確認・信頼できる操作内容表示・一回消費の成立も証明できない。
鍵probe成功を待つだけでは、未実装のtrust／replay rootや実First Sound接続は完成しない。

次の第一候補は本人立会いの固定手順による限定通音試験。ただし、同一Windows userによる改変まで防ぐ
従来要求を本人確認の運用へ変える差は、Ownerへ明示して選択する。既存A1／L0のdisabledを黙って外さない。
対象固定、失敗時停止、再起動を跨ぐ復旧、既定audio不変は共通して維持する。

一次資料:

- [NCryptDeleteKey](https://learn.microsoft.com/en-us/windows/win32/api/ncrypt/nf-ncrypt-ncryptdeletekey)
- [Windows Helloの実装説明](https://learn.microsoft.com/en-us/windows/apps/develop/security/windows-hello)
- [NCRYPT_UI_POLICY](https://learn.microsoft.com/en-us/windows/win32/api/ncrypt/ns-ncrypt-ncrypt_ui_policy)
