# evidence/README

本フォルダは2026-09-04自律作業の検証出力の要約である。機微（endpoint ID・実名・path・BCD全文・registry値・thumbprint・DER hash・machine固有値）は含めない。

- `test-core-summary.txt` — `npm run test:core` 149/149 PASS の末尾要約
- `test-native-summary.txt` — `npm run test:native` 3/3 の出力要約
- `liveaudio-selftest-marker.txt` — 既存Release binary selftest の public status のみ（巨大JSONは保存しない）
- `git-and-fork.txt` — git clean と fork差分statの要約
- `not-proven.txt` — timeout/未実行の境界記録
