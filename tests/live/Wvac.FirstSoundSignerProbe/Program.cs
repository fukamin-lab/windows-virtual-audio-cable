using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Wvac.FirstSoundSignerProbe;

internal static class Program
{
    [STAThread]
    private static int Main(string[] args)
    {
        try
        {
            if (args.Length == 0 || args.SequenceEqual(["--plan"]))
            {
                Console.WriteLine(JsonSerializer.Serialize(new
                {
                    schema = "WVAC_SIGNER_CAPABILITY_PROBE_PLAN_V1",
                    provider = Probe.Provider, keyName = Probe.KeyName,
                    algorithm = "ECDSA_P256", currentUserOnly = true,
                    maximumKeys = 1, maximumFinalizeCalls = 1, maximumSignCalls = 4,
                    maximumDeleteCalls = 1, uiPolicy = "NCRYPT_UI_FORCE_HIGH_PROTECTION_FLAG",
                    sequence = new[] { "exact_absence", "create_no_overwrite", "set_policy",
                        "finalize_may_show_ui", "readback", "silent-before", "cancel", "approve",
                        "silent-after", "delete_owned_handle_once", "exact_absence_readback" },
                    challenge = Probe.Challenge,
                    challengeSha256 = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(Probe.Challenge))),
                    realOperationsPerformed = false, productionAuthority = "NOT_PROVEN",
                    interruptedCleanup = "residue_possible_no_automatic_retry_or_name_based_delete",
                }));
                return 0;
            }
            if (args.SequenceEqual(["--selftest"]))
            {
                int count = SelfTests.Run();
                Console.WriteLine(JsonSerializer.Serialize(new
                { status = "PASS", tests = count, scope = "synthetic_only", realOperationsPerformed = false }));
                return 0;
            }
            if (args.SequenceEqual(["--inspect-residual-once"]))
            {
                ResidualResult result = ResidualInspection.RunNative();
                Console.WriteLine(JsonSerializer.Serialize(result));
                return result.Complete ? 0 : 2;
            }
            if (args.SequenceEqual(["--query-p256-once"]))
            {
                P256QueryResult result = P256Query.RunNative();
                Console.WriteLine(JsonSerializer.Serialize(result));
                return result.Verdict == "PASS" ? 0 : 2;
            }
            if (args.SequenceEqual(["--delete-current-residual-once"]))
            {
                NativeKey.RequireExecutionContext();
                string digest = ReadCurrentTargetDigest();
                using ResidualRecoveryJournal journal = ResidualRecoveryJournal.ForNative();
                ResidualRecoveryResult result = new ResidualRecovery(new ResidualRecoveryNativeApi(),
                    journal, NativeKey.RequireExecutionContext).Run(digest);
                Console.WriteLine(JsonSerializer.Serialize(result));
                return ResidualRecovery.ReturnedCleanly(result) ? 0 : 2;
            }
            if (args.SequenceEqual(["--observe-recovery-absence-once"]))
            {
                NativeKey.RequireExecutionContext();
                ResidualRecoveryJournal.ClaimAbsenceNative();
                ResidualAbsenceResult result = ResidualRecovery.ObserveAbsence(new ResidualNativeApi(),
                    NativeKey.RequireExecutionContext);
                Console.WriteLine(JsonSerializer.Serialize(result));
                return result.Complete && result.Presence == "absent" ? 0 : 2;
            }
            if (args.SequenceEqual(["--run-single-probe"]))
            {
                NativeKey.RequireExecutionContext();
                ChildProcess.Executable(); // Reject dotnet-hosted invocation before opening any provider.
                ProbeResult? result = null;
                RunWindow("署名機能の限定試験", "試験専用の鍵を1個作成します。\n" +
                    "Windowsの確認画面では、試験用の鍵であることを確認してください。\n" +
                    "続く画面は「キャンセル」、その次は「承認」の順です。\n" +
                    "完了時は今回作成した鍵だけを削除します。途中で強制終了しないでください。\n" +
                    "これはFirst Soundの実行承認ではありません。", window =>
                {
                    using NativeKey native = new(window);
                    result = new Probe(native).Run();
                });
                if (result is null)
                {
                    Console.WriteLine("{\"status\":\"NOT_EXECUTED\",\"reason\":\"window_closed_before_start\"}");
                    return 2;
                }
                Console.WriteLine(JsonSerializer.Serialize(result));
                return result.CapabilityVerdict == "PASS" ? 0 : 2;
            }
            if (args.Length == 3 && args[0] == "--sign-child" && args[2].Length == 64 &&
                args[2].All(c => char.IsAsciiHexDigitLower(c) || char.IsAsciiDigit(c)))
            {
                NativeKey.RequireExecutionContext();
                SignStage stage = args[1] switch
                {
                    "silent-before" => SignStage.SilentBefore, "cancel" => SignStage.Cancel,
                    "approve" => SignStage.Approve, "silent-after" => SignStage.SilentAfter,
                    _ => throw new ProbeFailure("invalid_child_stage"),
                };
                SignResult? result = null;
                if (stage is SignStage.SilentBefore or SignStage.SilentAfter)
                    result = NativeKey.SignOnce(stage, args[2], 0);
                else
                    RunWindow(stage == SignStage.Cancel ? "次のWindows画面でキャンセル" : "次のWindows画面で承認",
                        "次のWindows署名画面で「" + (stage == SignStage.Cancel ? "キャンセル" : "承認") +
                        "」を選んでください。\n署名対象は次の固定試験文だけです。\n\n" + Probe.Challenge,
                        window => result = NativeKey.SignOnce(stage, args[2], window));
                if (result is null) throw new ProbeFailure("child_window_closed_before_sign");
                Console.WriteLine(JsonSerializer.Serialize(result));
                return 0;
            }
            throw new ProbeFailure("invalid_arguments");
        }
        catch (Exception error) when (error is not OutOfMemoryException)
        {
            Console.WriteLine(JsonSerializer.Serialize(new
            {
                status = "NOT_PROVEN", reason = error is ProbeFailure failure ? failure.Reason : "runtime_failure",
                nativeStatus = error is ProbeFailure { Status: uint code } ? $"0x{code:X8}" : null,
                retryProhibited = true,
            }));
            return 3;
        }
    }

    private static string ReadCurrentTargetDigest()
    {
        // Exactly 64 lowercase hexadecimal characters, LF, EOF. No target name/path/flags input.
        char[] input = new char[66];
        int count = 0;
        while (count < input.Length)
        {
            int next = Console.In.Read();
            if (next < 0) break;
            input[count++] = (char)next;
        }
        if (count != 65 || input[64] != '\n') throw new ProbeFailure("invalid_current_target_input");
        string digest = new(input, 0, 64);
        ResidualRecovery.RequireDigest(digest);
        return digest;
    }

    private static void RunWindow(string title, string explanation, Action<nint> action)
    {
        using Form form = new()
        {
            Text = title, ClientSize = new Size(620, 340), StartPosition = FormStartPosition.CenterScreen,
            Font = new Font("Yu Gothic UI", 11), BackColor = Color.White,
            FormBorderStyle = FormBorderStyle.FixedDialog, MaximizeBox = false,
        };
        Label label = new() { Text = explanation, Location = new Point(24, 24), Size = new Size(572, 240) };
        Button button = new() { Text = "試験を進める", Location = new Point(402, 278), Size = new Size(190, 40) };
        form.Controls.AddRange([label, button]);
        bool active = false;
        Exception? failure = null;
        form.FormClosing += (_, e) => { if (active) e.Cancel = true; };
        button.Click += (_, _) =>
        {
            button.Enabled = false;
            active = true;
            form.Refresh();
            try { action(form.Handle); }
            catch (Exception error) when (error is not OutOfMemoryException) { failure = error; }
            finally { active = false; form.Close(); }
        };
        Application.Run(form);
        if (failure is not null) throw failure;
    }
}
