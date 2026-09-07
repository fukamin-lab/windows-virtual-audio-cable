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

PROJECT_SEED.mdをProject正本として読み、上位のworkspace／company／owning-unit規則と現在の本人指示に従う。共通手順はGitHub `fukamin-lab/agent-skills` の `START_HERE.md` を入口とし、許可された読取経路でmainをcommitへ一度固定して方針・目録・必要なスキルと参照を同じcommitから読む。Project固有の正本・制約を優先し、取得不能なら依存する危険操作だけを止める。 無関係なdirty／untracked資産を変更しない。

# Autonomous operating boundary

- 現在のacceptance gateへ向け、Owner承認不要なread-only調査、source／test／diagnostic／documentation編集、build、review、反証、修正、local commit、許可済みpush、CI確認、次blocker解析を自律継続する。read-back、build/test/review成功、commit、push、進捗報告は停止条件ではない。
- repository、Git/GitHub、Windows、endpoint、driver、service、registry、certificate store、BCD、Secure Boot、BitLocker、HVCI/KMCI、Core Audio、既定audioの確認は、exact commandがread-onlyと事前確認できる限り、管理者権限が必要でもOwner承認不要とする。raw endpoint ID、machine固有値、secret-bearing logは不要に出力・保存しない。
- 通常commitと通常pushは、exact private canonical repository `fukamin-lab/windows-virtual-audio-cable`だけへstanding authorizationがある。push前にrepository/branch、staged/unstaged diff、secret、certificate/private key、machine固有情報、raw log、generated binary、signed package、unrelated file、test、worktreeを監査し、push後にremote HEADとCIをread-backする。
- force push、history rewrite、repository/branch削除、Public化、release/tag/package/Pages公開、third-party共有、移管、新規external remote、secret登録、課金GitHub設定は許可外とする。
- driver install/uninstall、device作成/削除、certificate/private key作成またはstore変更、registry/service書込み、BCD/TESTSIGNING/`nointegritychecks`、BitLocker、Secure Boot、HVCI、Windows security policy、既定または通常audio device、reboot/shutdown、その他OS/security状態変更は、exact scopeをまとめたOwner承認後だけ行う。承認要求には現在地、理由、exact操作、変更/不変状態、risk、rollback、推奨、代替、承認後の自律継続範囲を含める。
- exact scope承認後はroutine stepごとに再確認せず完了まで継続する。scope拡大、想定外security状態、rollback不能、通常device影響、新しい再install仮説、未説明riskが判明した場合だけ停止する。

# 節目task rotation

- 意味のある受入単位が実装、targeted test、必要なfull suite、独立review、blocking finding解消、documentation／contract同期、commit、exact private canonical repositoryへの監査済みpush、local／remote HEAD一致、worktree cleanまで完了したとき、またはblocker／phaseの種類が変わり同じsafe checkpointを作れるときは、次の親taskへのrotationを必須とする。長大または複数回圧縮済みtaskから大きな一括system mutationへ入る前も必須とし、その一括scopeを完全rollbackしてsafe baselineへ戻した後はrotation候補とする。routine commit、小test、経過時間、consultation、進捗報告、token量だけでは切り替えない。
- 前回handoff以降に自動context compressionが2回以上発生した場合、次のclean checkpointで必ずrotationする。context pressureを未完成差分の途中のhandoff理由にしない。
- 重要なstaged／unstaged／untracked差分、known compile error、未完了build/test/review、未push commit、local／remote不一致、複数writer、不明なblocker／next action、active install／uninstall／reboot／rollback、一時security状態、run-owned certificate／private key／signed package、未閉鎖run ID、pending cleanup、通常／既定audio未復元の状態ではrotationしない。`BitLocker -> Secure Boot -> TESTSIGNING -> reboot -> certificate -> driver install -> test -> rollback -> security restoration`の一括承認scopeは1つのtaskが最初から最後まで所有する。
- outgoing親はexisting handoff skillを使い、現在surfaceにCodex task-creation handoff機構だけがある場合は既存handoff手順の短い引継ぎ入力と共にそれを使う。repository identityとしてcanonical repository／visibility、branch、local HEAD、remote HEAD、handoff commit SHA、clean／dirty、relevant secondary repository SHA、nested repository／submoduleを固定する。Goal stateとしてProject Goal、current phase／slice／blocker、次のacceptance gate、完成条件、未証明事項を固定する。
- 同じhandoffに、secretやraw private evidenceを含めずOS／architecture、Secure Boot、BitLocker volume／protection、configured／runtime TESTSIGNING、HVCI／KMCI、pending reboot／cleanup、target device／endpoint／package／service residue、active run ID、run-owned certificate／key／package、既定Playback／Recording baseline、rollback状態を記録する。test、対象SHA、環境、build／review／live結果、evidence有効範囲と再実行条件、採用／棄却hypothesis、実施済み／再試行禁止trial、material consultationも記録する。next exact actionは次に読むfile、read-only確認、edit範囲、test、Owner承認境界、停止条件まで固定する。
- outgoing親は新task作成後にwriterを放棄し、以後edit／commit／push／system変更を行わない。incoming親はhandoffと現在正本を読み、`git fetch`または同等のlive remote read-back後にcanonical repository／visibility、branch／exact SHA、worktree、safe machine baselineをread-only照合し、不一致ならfail-closedで原因確認し、continuity成立後だけ唯一のwriterとなる。同じGoalと同じ親modelを継続し、task変更だけを理由にmodel品質を下げず、source／artifactが不変で有効な高コスト証拠をtask変更だけで再実行しない。
- hard context／runtime／tool／session failureでclean checkpointへ到達できず、安全な代替継続もない場合だけ`EMERGENCY_HANDOFF`を許す。staged／unstaged／untracked path、last good commit、未完了test／known compile error、active system状態とrollback必要性、unpushed commit、local-only assetと安全な参照方法、incoming最初の復旧手順を記録し、secretやraw private evidenceを埋め込まない。
- safe checkpointのhandoff、新task作成、incomingのread-only continuity確認はstanding authorizationとし、rotationごとのOwner確認を求めない。すべてのhandoffは次の意味で終える: `このtaskを引き継いだ親エージェントも、次の定義済み節目へ到達したら、同じhandoff skillを使用して新しいtaskを作成し、Goalを継続すること。`
