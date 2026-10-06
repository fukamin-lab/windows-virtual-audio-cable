# WVAC実機確認 — 本人立会い方式の準備と別承認

> 2026-10-06 continuation: 最新のOwner指示「全部許可だすからそのまま進めろ」を引継ぎ元から受領。
> 下記の「準備後に別承認」という待ち条件はこの最新指示で更新された。同じroutine承認を聞き直さず、
> 対象・baseline・risk・復旧を具体化して現在のWVAC Goalを継続する。無関係な削除・課金・公開・共有、
> guard/sandbox変更へ広げない。復旧手段への実アクセスと安全な現状態は許可から推定しない。
> 現在の接続graphと未実装edgeは docs/WVAC_WITNESSED_CONNECTION_GRAPH.md を参照。


2026-10-06更新。**本人立会い方式を選択済み。固定音声child接続と停止証拠によるunknown復旧義務照合はソフト検証済みだが、実機で使えることは未確認。**
10月2日のsource-only build承認待ちは、今回の製品改善依頼と実行結果で解消した。
現在の検証は[結果記録](WVAC_SOFTWARE_VALIDATION_20261002.md)を参照する。
この文書はdriver導入・鍵削除・security変更の実行承認ではない。

## 本人立会い方式を選択済み

Ownerの今回の指示は「本人立会い方式で、まず接続実装とソフト検証を進めて。
実機操作は、具体的な変更内容と復旧手順を見てから別途承認する。」である。
採用するのは**本人立会いの限定試験**。本人が対象と操作範囲を確認し、必要なWindows確認画面に対応する。
Codexが対象を照合し、固定試験、停止、復旧、結果確認を担当する。手動buildやagent間の転記は求めない。

| 比較 | 本人立会いの限定試験（推奨） | 従来の機械的な本人認証を維持 |
| --- | --- | --- |
| 本人確認 | このチャットで具体的な操作範囲を承認し、当日立ち会う | 従来方式の本人認証・改変防止を満たす |
| 維持する保護 | exact source/package、4 role帰属、直前baseline、単一run、最初の失敗で停止、対象限定rollback、security/audio復元 | 左記に加え従来の機械的なauthority要件 |
| 保護の違い | 同一Windowsユーザーによる改変に対する従来の機械的防御を保証しない。操作範囲の確認と立会いで扱う | 同一ユーザー改変への防御を維持するため、未完成の認証・接続部分の解決が必要 |
| sourceの現在地 | 固定音声child portへの接続とsynthetic失敗・復旧試験済み。platform操作と承認後の構築は残る | 現在は未採用。旧proofを自動再開しない |

**この方式選択とソフト作業の承認で、A1／L0を有効化したり実機操作を行ったりしない。**
現状のA1／L0はdisabledである。新しいapproval issuer、実run card、公開live commandは作っていない。

音声接続は、既存coordinatorが`started`を保存・読戻しし、leaseを保持する同期呼出し内だけで一度実行できる。
独立したrun／source／artifact／approval／process pinと、実取得済みdriver selectorを照合する。
正常終了・drain済みのPASS／FAILだけを保護証拠へ記録し、FAILはforwardを閉じて復旧へ進める。
例外、cancel、timeout、drain不足、結果保存失敗は再実行せず`outcome_unknown`へ照合する。
同じ保持Job／process handleで確認した終了・drain証拠を、結果JSONの判定前に保護保存する。
再開時にその証拠とrun／source／artifact／approval／process pin／取得済みdriver selectorが一致する場合だけ、
音声結果をunknownのまま停止義務を閉じる。他の復旧義務と2安定標本は省略しない。
証拠保存前の親crash、runner例外、drain不明は最終復元・cleanupをBLOCKEDに保つ。
PIDやprocess名の不在、新session、driver削除、通常audio復元を停止証拠へ読み替えない。
これはソフトの状態遷移試験であり、実process停止、driver削除、security/audio復元の成功ではない。

## 実機操作は準備後に別承認

Codexが残るplatform操作・承認後の構築を実装／検証し、証拠欠落時の停止境界を具体化し、
current artifact bindingとfresh baselineを揃え、次の操作を具体化して1つの短いpacketにまとめる。
各項目の承認は分ける。未確定の操作を包括承認で済ませない。

1. **残存試験鍵の回収**：9月11日に同定した対象1個。既存の
   [回収正本](WVAC_SIGNER_RESIDUAL_RECOVERY.md)と凍結候補を使う。現在の存在は今回未確認。
   同handleのexact属性再照合後だけ一回削除し、別processで不在確認する。
   nonexportable鍵の削除は不可逆で、作り直しをrollbackとは呼ばない。新規probe／TPM／Hello操作はしない。
2. **署名と試験環境**：今回のINF／SYS／CATは未署名。合法的にロードできる署名経路と対象機を先に固定する。
   通常配布のためにSecure Boot／HVCIを低下させない。一時test signingが必要なら、対象機・設定・再起動・
   BitLocker回復手段へのアクセス確認・復元を明示した別scopeとする。鍵や証明書の購入・申請は未承認。
3. **最大1回の導入→固定試験→削除・復元**：exact package、run固有root instance、published INF、
   必要な証明書／security／対象WVAC操作を固定する。通常device、既定6 role、通常音量／muteを保持する。
   install途中失敗・使用中・再起動要求・未知の差分は停止し、承認済み復旧範囲だけを実施する。

現時点ではSecure Boot／configured BCD／BitLockerのcurrent値と、2標本の通常audio baselineが揃っていない。
旧S2 bindingは旧artifactに固定されており、今回のpackageへ無断で更新しない。
実行用commandや新しいRun IDはまだ発行しない。

## 承認後の固定試験

対象はA Playback → A RecordingとB Playback → B Recording。名前や列挙順だけで選ばず、
package帰属・flow・Active状態・強いrole属性で一意に決める。通常マイクや会議音声を録音せず、
A/Bで異なる合成PCMだけを対応するRecordingから取得する。

| 順番 | 内容 | 現在の結果 |
| --- | --- | --- |
| 1 | 4 role一意確認、A shared open/close、B shared open/close | NOT_EXECUTED |
| 2 | A 10秒、B 10秒、A/B同時10秒。対応PCM、左右、混線、無音を検査 | NOT_EXECUTED |
| 3 | A/B同時を実時間300秒。各Cable最低14,400,000 framesと両clockを検査 | NOT_EXECUTED |
| 4 | 停止後の残留、最初の失敗で後続停止、再試行なし | NOT_EXECUTED |
| 5 | 同じtaskで対象限定rollback、security／通常audioの復元read-back | NOT_EXECUTED |
| 6 | Ownerが普段の再生・録音を確認 | 未確認 |

10秒stepは各active Cable最低480,000 frames、両clockは10秒／300秒以上、差1秒以内。
停止残音stepのframesは直前の5分stepと一致する。これはconsumerの証拠整合条件であり、
実capture信号の相関・gain・分離・dropout検査の代替にはならない。
復元まで揃って初めてFUNCTIONAL_ALPHA_PASSを判定する。
その後に30分安定性、再open・異常終了復帰、一般アプリ、導入／削除／再導入へ進む。
ChappyJoinや正式公開をFirst Soundの前提にはしない。

実行正本: [V4計画](../RELAY_IMPLEMENTATION_PLAN.md)と[既存runbook](WVAC_FIRST_SOUND_GATE_S2_RUNBOOK.md)。
