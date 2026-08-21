<!-- FUKAMIN_CONTEXT_ANCHOR: 1 -->
## Fukamin context anchor (v1)

このProjectを直接workspaceとして開始した場合も、このProjectの内容に依存する最初の読取り・書込み・tool実行前に次を行う。

1. real parentを上へ辿り、reparse pointを経由せず最初の`FUKAMIN_WORKSPACE.json`を読む。
2. 見つからない場合だけ、Git worktreeなら`git rev-parse --path-format=absolute --git-common-dir`のreal parentから同じmarkerを探す。それでも見つからない場合だけ、`C:\dev\fukamin\FUKAMIN_WORKSPACE.json`をlegacy-exception候補として読む。
3. workspaceIdが`e28ba04a-3bfb-4c34-a74a-940458fb65d4`と一致し、rootの`PROJECT_ID.json`のprojectIdが`company\registry\workspace-project-locations.v1.json`の一意な`entityKind=project` entryと一致することを確認する。
4. 通常ProjectはcurrentRelativeRootと実rootが一致することを確認する。legacy fallbackは、そのentryが`move_exception`かつmarkerのlegacySourceRoot、legacySourceExceptions、currentAbsolutePathと実rootがすべて一致する場合だけ許可する。
5. workspace rootの`AGENTS.md`、`company\governance\AGENTS.md`、entryのowningUnitに対応する`<unit>\AGENTS.md`、その後このProject固有entrypointと正本を読む。Git worktreeではcanonical rootとobserved rootのgit common dirもreal pathで一致させる。

marker、identity、location、owning unit、common dirのいずれかが欠落・競合・不一致なら、このProjectに依存する作業を始める前に停止する。既存のProject固有規則はこのanchorにより置換されない。
<!-- /FUKAMIN_CONTEXT_ANCHOR -->

# Project entrypoint

PROJECT_SEED.mdをProject正本として読み、上位のworkspace／company／owning-unit規則と現在の本人指示に従う。このProjectはHOUGAへrouteする。HOUGAの実行・検証契約を読む。 無関係なdirty／untracked資産を変更しない。

# Autonomous operating boundary

- 現在のacceptance gateへ向け、Owner承認不要なread-only調査、source／test／diagnostic／documentation編集、build、review、反証、修正、local commit、許可済みpush、CI確認、次blocker解析を自律継続する。read-back、build/test/review成功、commit、push、進捗報告は停止条件ではない。
- repository、Git/GitHub、Windows、endpoint、driver、service、registry、certificate store、BCD、Secure Boot、BitLocker、HVCI/KMCI、Core Audio、既定audioの確認は、exact commandがread-onlyと事前確認できる限り、管理者権限が必要でもOwner承認不要とする。raw endpoint ID、machine固有値、secret-bearing logは不要に出力・保存しない。
- 通常commitと通常pushは、exact private canonical repository `fukamin-lab/windows-virtual-audio-cable`だけへstanding authorizationがある。push前にrepository/branch、staged/unstaged diff、secret、certificate/private key、machine固有情報、raw log、generated binary、signed package、unrelated file、test、worktreeを監査し、push後にremote HEADとCIをread-backする。
- force push、history rewrite、repository/branch削除、Public化、release/tag/package/Pages公開、third-party共有、移管、新規external remote、secret登録、課金GitHub設定は許可外とする。
- driver install/uninstall、device作成/削除、certificate/private key作成またはstore変更、registry/service書込み、BCD/TESTSIGNING/`nointegritychecks`、BitLocker、Secure Boot、HVCI、Windows security policy、既定または通常audio device、reboot/shutdown、その他OS/security状態変更は、exact scopeをまとめたOwner承認後だけ行う。承認要求には現在地、理由、exact操作、変更/不変状態、risk、rollback、推奨、代替、承認後の自律継続範囲を含める。
- exact scope承認後はroutine stepごとに再確認せず完了まで継続する。scope拡大、想定外security状態、rollback不能、通常device影響、新しい再install仮説、未説明riskが判明した場合だけ停止する。
