using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Wvac.ProtectedReceipts;

namespace Wvac.ProofOperator;

internal static class FirstSoundProcessPortSelfTests
{
    private const string TestRunId = "e5075e8b-e606-4f56-9c92-1d879cf36910";

    internal static void Run()
    {
        RequestAndPassEvidence();
        SuccessfulMetricsRequireFullProducerRun();
        SuccessfulMetricsAcceptBoundaries();
        MetricWireTypesAreRejected();
        MetricNumericRangesAreRejected();
        FailedStepsPreservePartialMetrics();
        FailureEvidenceIsPreserved();
        UnsafeProcessOutcomesAreRejected();
        MalformedEvidenceIsRejected();
        ResultContradictionsAreRejected();
        PortIsOneUseAndZeroizesSecrets();
        DisposedPortCannotRun();
    }

    private static void RequestAndPassEvidence()
    {
        byte[] callerSecret = Secret();
        FakeFirstSoundProcessSession session = new(_ => Completed(0, PassJson()));
        FirstSoundProcessPort port = new(session, Selector(), callerSecret);

        FirstSoundProcessEvidence evidence = port.RunOnceAsync(CancellationToken.None)
            .GetAwaiter().GetResult();

        Require(evidence.Passed && evidence.ProcessExitCode == 0 &&
            evidence.Reason == "first_sound_sequence_pass");
        Require(session.Calls == 1 && session.ObservedOperation ==
            FixedProcessOperation.LiveAudioFirstSound);
        Require(session.ObservedArguments.SequenceEqual(
            ["first-sound", "--selector-stdin"], StringComparer.Ordinal));
        Require(session.ObservedRequiresAuditedSecretChannel);
        Require(session.ObservedMaximumStdinBytes == 2 * 1024 &&
            session.ObservedMaximumStdoutBytes == 256 * 1024 &&
            session.ObservedMaximumStderrBytes == 16 * 1024 &&
            session.ObservedTimeout == TimeSpan.FromMinutes(10));
        Require(session.ObservedStdinUtf8.Contains("WVAC_ENDPOINT_ATTESTATION_SELECTOR_V1",
            StringComparison.Ordinal));
        Require(callerSecret.SequenceEqual(Secret()));
        CryptographicOperations.ZeroMemory(callerSecret);
    }

    private static void SuccessfulMetricsRequireFullProducerRun()
    {
        foreach (string step in AudioSteps())
        {
            int seconds = step == "five_minute_simultaneous" ? 300 : 10;
            long frames = seconds * 48_000L;
            (double System, double Unbiased, long Frames)[] invalid =
            [
                (1, 1, 1),
                (0, 0, 0),
                (seconds - 0.001, seconds, frames),
                (seconds, seconds - 0.001, frames),
                (seconds, seconds, frames - 1),
                (seconds, seconds, frames + 1),
                (seconds, seconds, frames * 2),
                (seconds + 1.001, seconds, frames),
                (seconds, seconds + 1.001, frames),
            ];
            foreach (var metrics in invalid)
            {
                ExpectEvidenceGateFailure(Completed(0, ReplaceStepMetrics(
                    PassJson(), step, metrics.System, metrics.Unbiased, metrics.Frames)));
            }
        }

        foreach (string step in new[]
                 { "role_bind", "open_shared_cable_a", "open_shared_cable_b" })
        {
            ExpectEvidenceGateFailure(Completed(0,
                ReplaceStepMetrics(PassJson(), step, 1, 1, 1)));
        }
        foreach (long frames in new[] { 0L, 14_399_999L, 14_400_001L, 28_800_000L })
        {
            ExpectEvidenceGateFailure(Completed(0,
                ReplaceStepMetrics(PassJson(), "stop_residual", 1, 1, frames)));
        }

        // A preceding PASS must be valid even when the final result is a FAIL.
        ExpectEvidenceGateFailure(Completed(8,
            ReplaceStepMetrics(FailureJson(), "short_cable_a", 1, 1, 1)));
    }

    private static void SuccessfulMetricsAcceptBoundaries()
    {
        foreach (string step in AudioSteps())
        {
            int seconds = step == "five_minute_simultaneous" ? 300 : 10;
            long frames = seconds * 48_000L;
            foreach (var clocks in new[]
                     { (System: seconds + 1d, Unbiased: (double)seconds),
                       (System: (double)seconds, Unbiased: seconds + 1d) })
            {
                ExpectPass(ReplaceStepMetrics(
                    PassJson(), step, clocks.System, clocks.Unbiased, frames));
            }
        }
        ExpectPass(ReplaceStepMetrics(PassJson(), "stop_residual", 0, 0, 14_400_000));
        foreach (string step in new[]
                 { "role_bind", "open_shared_cable_a", "open_shared_cable_b" })
        {
            ExpectPass(ReplaceStepMetrics(PassJson(), step, 0, 0, 0));
        }
    }

    private static void MetricWireTypesAreRejected()
    {
        foreach (string property in new[]
                 { "system_monotonic_elapsed_seconds", "unbiased_elapsed_seconds", "frames" })
        {
            foreach (string value in new[] { "null", "true", "\"1\"", "[]", "{}" })
            {
                JsonObject wire = JsonNode.Parse(PassJson())!.AsObject();
                wire["details"]!["steps"]!.AsArray()[3]![property] = JsonNode.Parse(value);
                ExpectEvidenceGateFailure(Completed(0, wire.ToJsonString()));
            }
        }
    }

    private static void MetricNumericRangesAreRejected()
    {
        foreach (string property in new[]
                 { "system_monotonic_elapsed_seconds", "unbiased_elapsed_seconds" })
        {
            foreach (string rawValue in new[]
                     { "-1", "1e400", "-1e400", "NaN", "Infinity", "-Infinity" })
            {
                ExpectEvidenceGateFailure(Completed(0,
                    ReplaceStepRawMetric(PassJson(), "short_cable_a", property, rawValue)));
            }
        }
        foreach (string rawValue in new[]
                 { "-1", "9223372036854775808", "-9223372036854775809",
                   "480000.5", "1e400", "NaN", "Infinity" })
        {
            ExpectEvidenceGateFailure(Completed(0,
                ReplaceStepRawMetric(PassJson(), "short_cable_a", "frames", rawValue)));
        }
    }

    private static string ReplaceStepRawMetric(string wire, string name,
        string property, string rawValue)
    {
        const string marker = "__WVAC_RAW_METRIC__";
        JsonObject result = JsonNode.Parse(wire)!.AsObject();
        JsonNode step = result["details"]!["steps"]!.AsArray()
            .Single(item => item!["step"]!.GetValue<string>() == name)!;
        step[property] = marker;
        // Preserve overflowing numbers and invalid JSON tokens on the wire;
        // the fixture must reach the consumer without the serializer normalizing them.
        return result.ToJsonString().Replace("\"" + marker + "\"", rawValue,
            StringComparison.Ordinal) + "\n";
    }

    private static void FailedStepsPreservePartialMetrics()
    {
        foreach (string step in ExpectedSteps())
        {
            string reason = step switch
            {
                "role_bind" => "role_binding_runtime_failure",
                "open_shared_cable_a" or "open_shared_cable_b" => "shared_open_failure",
                "stop_residual" => "stop_residual_runtime_failure",
                _ => "audio_runtime_failure",
            };
            foreach (var metrics in new[]
                     { (System: 0d, Unbiased: 0d, Frames: 0L),
                       (System: 1d, Unbiased: 3d, Frames: 32L) })
            {
                JsonObject wire = JsonNode.Parse(PassJson())!.AsObject();
                JsonObject details = wire["details"]!.AsObject();
                JsonArray steps = details["steps"]!.AsArray();
                int index = Array.IndexOf(ExpectedSteps(), step);
                while (steps.Count > index + 1) steps.RemoveAt(steps.Count - 1);
                steps[index] = JsonNode.Parse(Step(step, "FAIL", reason,
                    metrics.System, metrics.Unbiased, metrics.Frames));
                wire["status"] = "first_sound_failure";
                details["verdict"] = "FAIL";
                details["reason"] = reason;
                byte[] secret = Secret();
                using FirstSoundProcessPort port = new(
                    new FakeFirstSoundProcessSession(_ => Completed(8, wire.ToJsonString())),
                    Selector(), secret);
                FirstSoundProcessEvidence evidence = port.RunOnceAsync(CancellationToken.None)
                    .GetAwaiter().GetResult();
                Require(!evidence.Passed && evidence.FailedStep == step &&
                    evidence.Reason == reason);
                CryptographicOperations.ZeroMemory(secret);
            }
        }
    }

    private static void ExpectPass(string wire)
    {
        byte[] secret = Secret();
        using FirstSoundProcessPort port = new(
            new FakeFirstSoundProcessSession(_ => Completed(0, wire)), Selector(), secret);
        Require(port.RunOnceAsync(CancellationToken.None).GetAwaiter().GetResult().Passed);
        CryptographicOperations.ZeroMemory(secret);
    }

    private static string ReplaceStepMetrics(string wire, string name,
        double systemSeconds, double unbiasedSeconds, long frames)
    {
        JsonObject result = JsonNode.Parse(wire)!.AsObject();
        JsonNode step = result["details"]!["steps"]!.AsArray()
            .Single(item => item!["step"]!.GetValue<string>() == name)!;
        step["system_monotonic_elapsed_seconds"] = systemSeconds;
        step["unbiased_elapsed_seconds"] = unbiasedSeconds;
        step["frames"] = frames;
        return result.ToJsonString() + "\n";
    }

    private static string[] AudioSteps() =>
        ["short_cable_a", "short_cable_b", "short_simultaneous", "five_minute_simultaneous"];

    private static void FailureEvidenceIsPreserved()
    {
        byte[] secret = Secret();
        FakeFirstSoundProcessSession session = new(_ => Completed(8, FailureJson()));
        FirstSoundProcessPort port = new(session, Selector(), secret);
        FirstSoundProcessEvidence evidence = port.RunOnceAsync(CancellationToken.None)
            .GetAwaiter().GetResult();

        Require(!evidence.Passed && evidence.ProcessExitCode == 8 &&
            evidence.Reason == "integrity_failure" && evidence.FailedStep ==
            "short_cable_b");
        CryptographicOperations.ZeroMemory(secret);

        secret = Secret();
        session = new(_ => Completed(7, FailureWithDefaultsChangedJson()));
        port = new(session, Selector(), secret);
        evidence = port.RunOnceAsync(CancellationToken.None).GetAwaiter().GetResult();

        Require(!evidence.Passed && evidence.ProcessExitCode == 7 &&
            evidence.Reason == "defaults_changed" && evidence.FailedStep ==
            "defaults_unchanged");
        CryptographicOperations.ZeroMemory(secret);
    }

    private static void UnsafeProcessOutcomesAreRejected()
    {
        ProcessExecutionResult[] outcomes =
        [
            Result(ProcessExecutionStatus.TimedOut, null, [], processMayHaveRun: true),
            Result(ProcessExecutionStatus.Cancelled, null, [], processMayHaveRun: true),
            Result(ProcessExecutionStatus.OutputLimitExceeded, null, [],
                processMayHaveRun: true),
            Result(ProcessExecutionStatus.Completed, 0, Utf8(PassJson()),
                processMayBeAlive: true, processMayHaveRun: true),
            Result(ProcessExecutionStatus.ExitDrainUncertain, 0, Utf8(PassJson()),
                exitDrainUncertain: true, processMayHaveRun: true),
            Result(ProcessExecutionStatus.Completed, 0, Utf8(PassJson()),
                processMayHaveRun: false),
        ];

        foreach (ProcessExecutionResult outcome in outcomes)
        {
            ExpectEvidenceGateFailure(outcome);
        }
    }

    private static void MalformedEvidenceIsRejected()
    {
        string[] invalid =
        [
            string.Empty,
            "not-json\n",
            PassJson() + PassJson(),
            PassJson().Replace("\"details\":", "\"extra\":true,\"details\":",
                StringComparison.Ordinal),
            PassJson().Replace("\"schema\":\"WVAC_FIRST_SOUND_V1\"",
                "\"schema\":\"WRONG\"", StringComparison.Ordinal),
            PassJson().Replace("\"fixed_sequence\":true",
                "\"fixed_sequence\":false", StringComparison.Ordinal),
            PassJson().Replace("\"public_wire_excludes_raw_identity\":true",
                "\"public_wire_excludes_raw_identity\":false", StringComparison.Ordinal),
        ];

        foreach (string wire in invalid)
        {
            ExpectEvidenceGateFailure(Completed(0, wire));
        }
    }

    private static void ResultContradictionsAreRejected()
    {
        (int ExitCode, string Wire)[] invalid =
        [
            (8, PassJson()),
            (0, FailureJson()),
            (0, PassJson().Replace("\"defaults_unchanged\":true",
                "\"defaults_unchanged\":false", StringComparison.Ordinal)),
            (0, PassJson().Replace("\"verdict\":\"PASS\"",
                "\"verdict\":\"FAIL\"", StringComparison.Ordinal)),
            (8, FailureJson().Replace("\"status\":\"first_sound_failure\"",
                "\"status\":\"first_sound_pass\"", StringComparison.Ordinal)),
            (7, FailureJson()),
            (8, SingleFailureJson("role_bind", "selector_failure", true)),
            (8, SingleFailureJson("role_bind", "defaults_readback_failure", true)),
            (7, FailureJson()
                .Replace("\"defaults_unchanged\":true", "\"defaults_unchanged\":false",
                    StringComparison.Ordinal)
                .Replace("integrity_failure", "defaults_changed", StringComparison.Ordinal)),
            (7, SingleFailureJson("defaults_unchanged", "defaults_changed", false)),
            (0, PassJson().Replace("\"reason\":\"roles_bound\"",
                "\"reason\":\"pass\"", StringComparison.Ordinal)),
            (8, FailureJson().Replace(
                "],\"verdict\":\"FAIL\",\"reason\":\"integrity_failure\"}",
                "],\"verdict\":\"FAIL\",\"reason\":\"different\"}",
                StringComparison.Ordinal)),
        ];

        foreach ((int exitCode, string wire) in invalid)
        {
            ExpectEvidenceGateFailure(Completed(exitCode, wire));
        }
    }

    private static void PortIsOneUseAndZeroizesSecrets()
    {
        byte[] secret = Secret();
        FakeFirstSoundProcessSession session = new(_ => Completed(0, PassJson()));
        FirstSoundProcessPort port = new(session, Selector(), secret);
        _ = port.RunOnceAsync(CancellationToken.None).GetAwaiter().GetResult();
        Require(session.ObservedSecret.All(static value => value == 0));
        Require(session.ObservedStdin.All(static value => value == 0));

        ExpectReason(
            () => port.RunOnceAsync(CancellationToken.None).GetAwaiter().GetResult(),
            OperatorReason.StateUnavailable);
        Require(session.Calls == 1);
        CryptographicOperations.ZeroMemory(secret);
    }

    private static void DisposedPortCannotRun()
    {
        byte[] secret = Secret();
        FakeFirstSoundProcessSession session = new(_ => Completed(0, PassJson()));
        FirstSoundProcessPort port = new(session, Selector(), secret);
        port.Dispose();

        ExpectReason(
            () => port.RunOnceAsync(CancellationToken.None).GetAwaiter().GetResult(),
            OperatorReason.StateUnavailable);
        Require(session.Calls == 0);
        CryptographicOperations.ZeroMemory(secret);
    }

    private static void ExpectEvidenceGateFailure(ProcessExecutionResult result)
    {
        byte[] secret = Secret();
        FakeFirstSoundProcessSession session = new(_ => result);
        FirstSoundProcessPort port = new(session, Selector(), secret);
        ExpectReason(
            () => port.RunOnceAsync(CancellationToken.None).GetAwaiter().GetResult(),
            OperatorReason.EvidenceGateFailed);
        Require(session.Calls == 1);
        CryptographicOperations.ZeroMemory(secret);
    }

    private static EndpointSelectorAsset Selector() => new(
        TestRunId,
        "ROOT\\FUKAMINVIRTUALAUDIOCABLE\\WVAC_" +
            Guid.ParseExact(TestRunId, "D").ToString("N").ToUpperInvariant(),
        "oem42.inf");

    private static byte[] Secret() => Enumerable.Range(1, 32)
        .Select(static value => (byte)value).ToArray();

    private static ProcessExecutionResult Completed(int exitCode, string stdout) =>
        Result(ProcessExecutionStatus.Completed, exitCode, Utf8(stdout),
            processMayHaveRun: true);

    private static ProcessExecutionResult Result(
        ProcessExecutionStatus status,
        int? exitCode,
        byte[] stdout,
        bool processMayBeAlive = false,
        bool exitDrainUncertain = false,
        bool processMayHaveRun = false) => new(
            status,
            exitCode,
            stdout,
            stdout.LongLength,
            StrictJson.Sha256Hex(stdout),
            0,
            StrictJson.Sha256Hex([]),
            processMayBeAlive,
            exitDrainUncertain,
            processMayHaveRun);

    private static byte[] Utf8(string value) => Encoding.UTF8.GetBytes(value);

    private static string PassJson() =>
        "{\"status\":\"first_sound_pass\",\"defaults_unchanged\":true," +
        "\"details\":{\"schema\":\"WVAC_FIRST_SOUND_V1\"," +
        "\"fixed_sequence\":true,\"public_wire_excludes_raw_identity\":true," +
        "\"steps\":[" + string.Join(',', ExpectedSteps().Select(step =>
            Step(step, "PASS", PassReason(step)))) +
        "],\"verdict\":\"PASS\",\"reason\":\"first_sound_sequence_pass\"}}\n";

    private static string FailureJson() =>
        "{\"status\":\"first_sound_failure\",\"defaults_unchanged\":true," +
        "\"details\":{\"schema\":\"WVAC_FIRST_SOUND_V1\"," +
        "\"fixed_sequence\":true,\"public_wire_excludes_raw_identity\":true," +
        "\"steps\":[" +
        Step("role_bind", "PASS", PassReason("role_bind")) + "," +
        Step("open_shared_cable_a", "PASS", PassReason("open_shared_cable_a")) + "," +
        Step("open_shared_cable_b", "PASS", PassReason("open_shared_cable_b")) + "," +
        Step("short_cable_a", "PASS", PassReason("short_cable_a")) + "," +
        Step("short_cable_b", "FAIL", "integrity_failure") +
        "],\"verdict\":\"FAIL\",\"reason\":\"integrity_failure\"}}\n";

    private static string FailureWithDefaultsChangedJson() =>
        "{\"status\":\"first_sound_failure\",\"defaults_unchanged\":false," +
        "\"details\":{\"schema\":\"WVAC_FIRST_SOUND_V1\"," +
        "\"fixed_sequence\":true,\"public_wire_excludes_raw_identity\":true," +
        "\"steps\":[" +
        Step("role_bind", "PASS", PassReason("role_bind")) + "," +
        Step("open_shared_cable_a", "PASS", PassReason("open_shared_cable_a")) + "," +
        Step("open_shared_cable_b", "PASS", PassReason("open_shared_cable_b")) + "," +
        Step("short_cable_a", "PASS", PassReason("short_cable_a")) + "," +
        Step("short_cable_b", "FAIL", "integrity_failure") + "," +
        Step("defaults_unchanged", "FAIL", "defaults_changed") +
        "],\"verdict\":\"FAIL\",\"reason\":\"defaults_changed\"}}\n";

    private static string SingleFailureJson(
        string step,
        string reason,
        bool defaultsUnchanged) =>
        "{\"status\":\"first_sound_failure\",\"defaults_unchanged\":" +
        (defaultsUnchanged ? "true" : "false") +
        ",\"details\":{\"schema\":\"WVAC_FIRST_SOUND_V1\"," +
        "\"fixed_sequence\":true,\"public_wire_excludes_raw_identity\":true," +
        "\"steps\":[" + Step(step, "FAIL", reason) +
        "],\"verdict\":\"FAIL\",\"reason\":\"" + reason + "\"}}\n";

    private static string PassReason(string step) => step switch
    {
        "role_bind" => "roles_bound",
        "open_shared_cable_a" or "open_shared_cable_b" => "shared_open_only_pass",
        "short_cable_a" or "short_cable_b" or "short_simultaneous" or
            "five_minute_simultaneous" => "audio_case_pass",
        "stop_residual" => "stop_residual_clean",
        _ => throw new InvalidOperationException("unexpected_first_sound_step"),
    };

    private static string Step(string name, string verdict, string reason,
        double? systemSeconds = null, double? unbiasedSeconds = null, long? frames = null)
    {
        int seconds = name switch
        {
            "short_cable_a" or "short_cable_b" or "short_simultaneous" => 10,
            "five_minute_simultaneous" => 300,
            _ => 0,
        };
        bool passed = verdict == "PASS";
        long expectedFrames = name == "stop_residual" ? 14_400_000 : seconds * 48_000L;
        return JsonSerializer.Serialize(new
        {
            step = name,
            system_monotonic_elapsed_seconds = systemSeconds ??
                (passed && seconds != 0 ? seconds : 1),
            unbiased_elapsed_seconds = unbiasedSeconds ??
                (passed && seconds != 0 ? seconds : 1),
            frames = frames ?? (passed ? expectedFrames : 1),
            verdict,
            reason,
        });
    }

    private static string[] ExpectedSteps() =>
    [
        "role_bind", "open_shared_cable_a", "open_shared_cable_b", "short_cable_a",
        "short_cable_b", "short_simultaneous", "five_minute_simultaneous",
        "stop_residual",
    ];

    private static void ExpectReason(Action action, OperatorReason expected)
    {
        try
        {
            action();
            throw new InvalidOperationException("expected_exception");
        }
        catch (OperatorException exception) when (exception.Reason == expected)
        {
        }
    }

    private static void Require(bool condition)
    {
        if (!condition) throw new InvalidOperationException("first_sound_process_port_selftest");
    }

    private sealed class FakeFirstSoundProcessSession(
        Func<FixedProcessRequest, ProcessExecutionResult> resultFactory)
        : IFirstSoundProcessSession
    {
        private readonly Func<FixedProcessRequest, ProcessExecutionResult> _resultFactory =
            resultFactory;

        internal int Calls { get; private set; }
        internal FixedProcessOperation ObservedOperation { get; private set; }
        internal string[] ObservedArguments { get; private set; } = [];
        internal byte[] ObservedStdin { get; private set; } = [];
        internal string ObservedStdinUtf8 { get; private set; } = string.Empty;
        internal byte[] ObservedSecret { get; private set; } = [];
        internal int ObservedMaximumStdinBytes { get; private set; }
        internal int ObservedMaximumStdoutBytes { get; private set; }
        internal int ObservedMaximumStderrBytes { get; private set; }
        internal TimeSpan ObservedTimeout { get; private set; }
        internal bool ObservedRequiresAuditedSecretChannel { get; private set; }

        public ValueTask<ProcessExecutionResult> RunAsync(
            FixedProcessRequest request,
            CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Calls++;
            ObservedOperation = request.Operation;
            ObservedArguments = request.Arguments.ToArray();
            ObservedStdin = request.Stdin;
            ObservedStdinUtf8 = Encoding.UTF8.GetString(request.Stdin);
            ObservedSecret = request.Secret;
            ObservedMaximumStdinBytes = request.MaximumStdinBytes;
            ObservedMaximumStdoutBytes = request.MaximumStdoutBytes;
            ObservedMaximumStderrBytes = request.MaximumStderrBytes;
            ObservedTimeout = request.Timeout;
            ObservedRequiresAuditedSecretChannel = request.RequiresAuditedSecretChannel;
            Require(FixedProcessCatalog.Validate(request));
            return ValueTask.FromResult(_resultFactory(request));
        }
    }
}
