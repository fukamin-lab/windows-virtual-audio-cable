using System.Text.Json;
using System.Text.Json.Nodes;

namespace Wvac.LiveAudio;

internal static class Program
{
    private const int MaximumSeconds = 1_800;

    public static async Task<int> Main(string[] args)
    {
        try
        {
            var digestKeyStartup = DigestKeyChannel.CaptureAndClearEnvironment();
            if (args.Length == 0)
            {
                return Emit(ExitCode.InvalidArguments, "invalid_arguments", false);
            }

            return args[0].ToLowerInvariant() switch
            {
                "selftest" when args.Length == 1 => RunSelfTest(),
                "probe" when args.Length == 1 => RunProbe(),
                "probe-attested" when args is [_, "--selector-stdin"] =>
                    RunAttestedProbe(digestKeyStartup),
                "target-absent-attestor-smoke" when args.Length == 1 =>
                    RunTargetAbsentAttestorSmoke(),
                "defaults-digest" when args.Length == 1 =>
                    RunDefaultsDigest(digestKeyStartup),
                "snapshot-digest" when args.Length == 1 =>
                    RunSnapshotDigest(digestKeyStartup),
                "ordinary-audio-smoke" when args.Length == 1 => RunOrdinaryAudioSmoke(),
                "first-sound" when args is [_, "--selector-stdin"] =>
                    await RunFirstSoundAsync(digestKeyStartup).ConfigureAwait(false),
                "verify" => await RunVerifyAsync(args[1..], digestKeyStartup)
                    .ConfigureAwait(false),
                _ => Emit(ExitCode.InvalidArguments, "invalid_arguments", false)
            };
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            // Exception messages can contain endpoint IDs or COM paths.
            return Emit(ExitCode.RuntimeFailure, "runtime_failure", false);
        }
    }

    private static int RunSelfTest()
    {
        var result = SelfTests.Run();
        var attestation = EndpointAttestationSelfTests.Run();
        var targetAbsentAttestorSmoke = TargetAbsentAttestorSmokeSelfTests.Run();
        var ordinaryAudioSmoke = OrdinaryAudioSmokeSelfTests.Run();
        var digestKeyChannel = DigestKeyChannelSelfTests.Run();
        var firstSound = FirstSoundSelfTests.Run();
        var ownership = WitnessedEndpointOwnershipSelfTests.Run();
        var details = JsonSerializer.SerializeToNode(result.PublicDetails)?.AsObject() ?? [];
        details["endpoint_attestation"] = JsonSerializer.SerializeToNode(attestation.PublicDetails);
        details["target_absent_attestor_smoke"] =
            JsonSerializer.SerializeToNode(targetAbsentAttestorSmoke.PublicDetails);
        details["ordinary_audio_smoke"] =
            JsonSerializer.SerializeToNode(ordinaryAudioSmoke.PublicDetails);
        details["digest_key_channel"] =
            JsonSerializer.SerializeToNode(digestKeyChannel.PublicDetails);
        details["first_sound"] = JsonSerializer.SerializeToNode(firstSound.PublicDetails);
        details["witnessed_endpoint_ownership"] = JsonSerializer.SerializeToNode(ownership.PublicDetails);
        var passed = result.Passed && attestation.Passed && targetAbsentAttestorSmoke.Passed &&
            ordinaryAudioSmoke.Passed && digestKeyChannel.Passed && firstSound.Passed && ownership.Passed;
        return Emit(
            passed ? ExitCode.Success : ExitCode.SelfTestFailure,
            passed ? "selftest_pass" : "selftest_failure",
            false,
            details);
    }

    private static int RunOrdinaryAudioSmoke()
    {
        var report = OrdinaryAudioSmokeRunner.RunProduction();
        Console.WriteLine(JsonSerializer.Serialize(report.PublicDetails));
        return report.ExitCode;
    }

    private static int RunTargetAbsentAttestorSmoke()
    {
        var key = System.Security.Cryptography.RandomNumberGenerator.GetBytes(32);
        try
        {
            using var defaults = DefaultEndpointSnapshot.TakeStrict();
            var result = TargetAbsentAttestorSmokeRunner.Run(
                new WindowsTargetAbsentAttestorCollector(),
                key,
                defaults.IsUnchangedStrict);
            return Emit(result.ExitCode, result.Status, result.DefaultsUnchanged,
                result.PublicDetails);
        }
        finally
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(key);
        }
    }

    private static int RunProbe()
    {
        using var defaults = DefaultEndpointSnapshot.TakeStrict();
        using var endpoints = EndpointSet.FindAndValidate();
        var visibility = EndpointSet.InspectVisibility();
        var unchanged = defaults.IsUnchangedStrict();

        if (!unchanged)
        {
            return Emit(ExitCode.DefaultEndpointChanged, "defaults_changed", false,
                new
                {
                    endpoint_contract = endpoints.IsComplete,
                    visibility = visibility.PublicDetails
                });
        }

        return Emit(
            endpoints.IsComplete ? ExitCode.Success : ExitCode.PrerequisiteFailure,
            endpoints.IsComplete ? "diagnostic_probe_pass" :
                "diagnostic_endpoint_contract_failure",
            true,
            new
            {
                endpoint_contract = endpoints.IsComplete,
                exact_names = endpoints.ExactNames,
                exact_flows = endpoints.ExactFlows,
                format_supported = endpoints.FormatSupported,
                volume_ready = endpoints.VolumeReady,
                duplicate_free = endpoints.DuplicateFree,
                visibility = visibility.PublicDetails
            });
    }

    private static int RunDefaultsDigest(DigestKeyChannelStartup digestKeyStartup)
    {
        if (!TryReadDigestKey(digestKeyStartup, out var key))
        {
            return Emit(ExitCode.InvalidArguments, "invalid_arguments", false);
        }

        try
        {
            using var defaults = DefaultEndpointSnapshot.TakeStrict();
            var digest = defaults.CreateDigest(key);
            var unchanged = defaults.IsUnchangedStrict();
            return Emit(
                unchanged ? ExitCode.Success : ExitCode.DefaultEndpointChanged,
                unchanged ? "defaults_digest" : "defaults_changed",
                unchanged,
                new { digest });
        }
        finally
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(key);
        }
    }

    private static int RunAttestedProbe(DigestKeyChannelStartup digestKeyStartup)
    {
        if (!TryReadDigestKey(digestKeyStartup, out var key))
        {
            return Emit(ExitCode.InvalidArguments, "invalid_arguments", false);
        }

        try
        {
            if (!EndpointAttestationSelectorCodec.TryReadFromStandardInput(
                    out var selector, out var selectorFailure))
            {
                var evaluation = EndpointAttestationEvaluation.Fail(selectorFailure);
                var outcome = new EndpointAttestationOutcome(evaluation, false,
                    selectorFailure,
                    EndpointAttestationEvidence.CreateFailureHmac(selectorFailure, key));
                return Emit(ExitCode.InvalidArguments, "endpoint_attestation_selector_failure",
                    false, outcome.PublicDetails);
            }

            using var defaults = DefaultEndpointSnapshot.TakeStrict();
            if (!WindowsEndpointAttestationCollector.TryOpen(selector, key, out var lease,
                    out var failure))
            {
                var unchangedAfterFailure = defaults.IsUnchangedStrict();
                return Emit(
                    unchangedAfterFailure ? ExitCode.PrerequisiteFailure :
                        ExitCode.DefaultEndpointChanged,
                    unchangedAfterFailure ? "endpoint_attestation_failure" : "defaults_changed",
                    unchangedAfterFailure, failure.PublicDetails);
            }
            using (lease)
            {
                var stable = lease.Revalidate();
                var unchanged = defaults.IsUnchangedStrict();
                if (!unchanged)
                {
                    return Emit(ExitCode.DefaultEndpointChanged, "defaults_changed", false,
                        lease.Outcome.PublicDetails);
                }
                return Emit(stable ? ExitCode.Success : ExitCode.PrerequisiteFailure,
                    stable ? "attestation_probe_pass" : "endpoint_attestation_failure",
                    true, lease.Outcome.PublicDetails);
            }
        }
        finally
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(key);
        }
    }

    private static int RunSnapshotDigest(DigestKeyChannelStartup digestKeyStartup)
    {
        if (!TryReadDigestKey(digestKeyStartup, out var key))
        {
            return Emit(ExitCode.InvalidArguments, "invalid_arguments", false);
        }

        try
        {
            using var defaults = DefaultEndpointSnapshot.TakeStrict();
            var defaultsDigest = defaults.CreateDigest(key);
            var inventory = AudioInventorySnapshot.Take();
            var inventoryDigest = inventory.CreateDigest(key);
            var unchanged = defaults.IsUnchangedStrict();
            if (!unchanged)
            {
                return Emit(ExitCode.DefaultEndpointChanged, "defaults_changed", false);
            }

            return Emit(ExitCode.Success, "snapshot_digest", true, new
            {
                defaultDigest = defaultsDigest,
                audioInventoryDigest = inventoryDigest,
                counts = inventory.PublicCounts
            });
        }
        finally
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(key);
        }
    }

    private static async Task<int> RunAttestedVerifyCoreAsync(VerifyOptions options,
        CancellationToken cancellationToken, DigestKeyChannelStartup digestKeyStartup)
    {
        if (!TryReadDigestKey(digestKeyStartup, out var key))
        {
            return Emit(ExitCode.InvalidArguments, "invalid_arguments", false);
        }

        try
        {
            if (!EndpointAttestationSelectorCodec.TryReadFromStandardInput(
                    out var selector, out var selectorFailure))
            {
                var evaluation = EndpointAttestationEvaluation.Fail(selectorFailure);
                var outcome = new EndpointAttestationOutcome(evaluation, false,
                    selectorFailure,
                    EndpointAttestationEvidence.CreateFailureHmac(selectorFailure, key));
                return Emit(ExitCode.InvalidArguments, "endpoint_attestation_selector_failure",
                    false, outcome.PublicDetails);
            }

            using var defaults = DefaultEndpointSnapshot.TakeStrict();
            if (!WindowsEndpointAttestationCollector.TryOpen(selector, key, out var lease,
                    out var failure))
            {
                var unchangedAfterFailure = defaults.IsUnchangedStrict();
                return Emit(
                    unchangedAfterFailure ? ExitCode.PrerequisiteFailure :
                        ExitCode.DefaultEndpointChanged,
                    unchangedAfterFailure ? "endpoint_attestation_failure" : "defaults_changed",
                    unchangedAfterFailure, failure.PublicDetails);
            }
            using (lease)
            {
                LiveAudioReport report;
                try
                {
                    report = await LiveAudioRunner.RunAsync(lease.Endpoints, defaults, options,
                        cancellationToken, lease.Revalidate).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    var identityStable = lease.Revalidate();
                    var defaultsUnchanged = defaults.IsUnchangedStrict();
                    if (!defaultsUnchanged)
                    {
                        return Emit(ExitCode.DefaultEndpointChanged, "defaults_changed", false,
                            lease.Outcome.PublicDetails);
                    }
                    return Emit(ExitCode.RuntimeFailure,
                        identityStable ? "cancelled" : "endpoint_attestation_failure", true,
                        lease.Outcome.PublicDetails);
                }

                var unchanged = defaults.IsUnchangedStrict();
                var details = new
                {
                    endpoint_attestation = lease.Outcome.PublicDetails,
                    audio = report.PublicDetails
                };
                if (!unchanged)
                {
                    return Emit(ExitCode.DefaultEndpointChanged, "defaults_changed", false, details);
                }
                return Emit(report.ExitCode, report.Status, true, details);
            }
        }
        finally
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(key);
        }
    }

    private static async Task<int> RunFirstSoundAsync(
        DigestKeyChannelStartup digestKeyStartup)
    {
        if (!TryReadDigestKey(digestKeyStartup, out var key))
        {
            return Emit(ExitCode.InvalidArguments, "invalid_arguments", false);
        }

        using var cancellation = new CancellationTokenSource();
        ConsoleCancelEventHandler handler = (_, eventArgs) =>
        {
            eventArgs.Cancel = true;
            cancellation.Cancel();
        };
        Console.CancelKeyPress += handler;
        try
        {
            if (!EndpointAttestationSelectorCodec.TryReadFromStandardInput(
                    out var selector, out _))
            {
                var invalid = FirstSoundReport.SingleFailure(
                    "role_bind", "selector_failure");
                return Emit(ExitCode.InvalidArguments, "first_sound_failure", false,
                    invalid.PublicDetails);
            }

            using var defaults = DefaultEndpointSnapshot.TakeStrict();
            if (!WindowsEndpointAttestationCollector.TryOpen(selector, key, out var lease,
                    out _))
            {
                var defaultsReadable = TryReadDefaultsUnchanged(defaults, out var unchanged);
                var unavailable = FirstSoundReport.SingleFailure(
                    "role_bind", !defaultsReadable ? "defaults_readback_failure" :
                        unchanged ? "endpoint_attestation_failure" : "defaults_changed");
                return Emit(!defaultsReadable ? ExitCode.RuntimeFailure :
                    unchanged ? ExitCode.PrerequisiteFailure : ExitCode.DefaultEndpointChanged,
                    "first_sound_failure", defaultsReadable && unchanged,
                    unavailable.PublicDetails);
            }

            using (lease)
            {
                var operations = new WindowsFirstSoundOperations(lease, defaults);
                var report = await FirstSoundCoordinator.RunAsync(
                    operations, cancellation.Token).ConfigureAwait(false);
                var defaultsReadable = TryReadDefaultsUnchanged(
                    defaults, out var defaultsUnchanged);
                if (!defaultsReadable || !defaultsUnchanged)
                {
                    report = FirstSoundReport.Failure(
                        report.Steps,
                        FirstSoundStepResult.Fail(
                            "defaults_unchanged", 0,
                            defaultsReadable ? "defaults_changed" :
                                "defaults_readback_failure"));
                }
                return Emit(
                    !defaultsReadable ? ExitCode.RuntimeFailure :
                        !defaultsUnchanged ? ExitCode.DefaultEndpointChanged :
                        report.Passed ? ExitCode.Success : ExitCode.RuntimeFailure,
                    report.Passed ? "first_sound_pass" : "first_sound_failure",
                    defaultsReadable && defaultsUnchanged,
                    report.PublicDetails);
            }
        }
        finally
        {
            Console.CancelKeyPress -= handler;
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(key);
        }
    }

    private static bool TryReadDefaultsUnchanged(
        DefaultEndpointSnapshot defaults, out bool unchanged)
    {
        try
        {
            unchanged = defaults.IsUnchangedStrict();
            return true;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            unchanged = false;
            return false;
        }
    }

    private static bool TryReadDigestKey(
        DigestKeyChannelStartup digestKeyStartup, out byte[] key) =>
        DigestKeyChannel.TryRead(digestKeyStartup, out key);

    private static async Task<int> RunVerifyAsync(
        string[] args, DigestKeyChannelStartup digestKeyStartup)
    {
        if (!VerifyOptions.TryParse(args, MaximumSeconds, out var options))
        {
            return Emit(ExitCode.InvalidArguments, "invalid_arguments", false);
        }

        using var cancellation = new CancellationTokenSource();
        ConsoleCancelEventHandler handler = (_, eventArgs) =>
        {
            eventArgs.Cancel = true;
            cancellation.Cancel();
        };
        Console.CancelKeyPress += handler;

        try
        {
            if (options.SelectorFromStdin)
            {
                return await RunAttestedVerifyCoreAsync(
                        options, cancellation.Token, digestKeyStartup)
                    .ConfigureAwait(false);
            }

            using var defaults = DefaultEndpointSnapshot.TakeStrict();
            using var endpoints = EndpointSet.FindAndValidate();
            if (!endpoints.IsComplete)
            {
                return Emit(ExitCode.PrerequisiteFailure, "endpoint_contract_failure",
                    defaults.IsUnchangedStrict(), new { endpoint_contract = false });
            }

            LiveAudioReport report;
            try
            {
                report = await LiveAudioRunner.RunAsync(endpoints, defaults, options, cancellation.Token)
                    .ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                var unchangedAfterCancellation = defaults.IsUnchangedStrict();
                return Emit(
                    unchangedAfterCancellation ? ExitCode.RuntimeFailure : ExitCode.DefaultEndpointChanged,
                    unchangedAfterCancellation ? "cancelled" : "defaults_changed",
                    unchangedAfterCancellation);
            }
            var unchanged = defaults.IsUnchangedStrict();
            if (!unchanged)
            {
                return Emit(ExitCode.DefaultEndpointChanged, "defaults_changed", false,
                    report.PublicDetails);
            }

            return Emit(report.ExitCode,
                report.ExitCode == ExitCode.Success ? "diagnostic_verify_pass" : report.Status,
                true, report.PublicDetails);
        }
        finally
        {
            Console.CancelKeyPress -= handler;
        }
    }

    private static int Emit(int code, string status, bool defaultsUnchanged, object? details = null)
    {
        Console.WriteLine(SerializePublicWire(status, defaultsUnchanged, details));
        return code;
    }

    internal static string SerializePublicWire(
        string status, bool defaultsUnchanged, object? details = null) =>
        JsonSerializer.Serialize(new
        {
            status,
            defaults_unchanged = defaultsUnchanged,
            details
        });
}

internal static class ExitCode
{
    public const int Success = 0;
    public const int InvalidArguments = 2;
    public const int SelfTestFailure = 3;
    public const int PrerequisiteFailure = 4;
    public const int IntegrityFailure = 5;
    public const int IsolationFailure = 6;
    public const int DefaultEndpointChanged = 7;
    public const int RuntimeFailure = 8;
}

internal sealed record VerifyOptions(string Mode, IReadOnlyList<string> Cases, int Seconds,
    bool SelectorFromStdin)
{
    public bool Exclusive => StringComparer.Ordinal.Equals(Mode, "exclusive");

    public static bool TryParse(string[] args, int maximumSeconds, out VerifyOptions options)
    {
        var mode = "shared";
        var requestedCase = "all";
        var seconds = 10;
        var selectorFromStdin = false;
        var seen = new HashSet<string>(StringComparer.Ordinal);

        for (var index = 0; index < args.Length; index++)
        {
            var name = args[index];
            if (name == "--selector-stdin")
            {
                if (!seen.Add(name))
                {
                    options = default!;
                    return false;
                }
                selectorFromStdin = true;
                continue;
            }
            if (name is not ("--mode" or "--case" or "--seconds") ||
                !seen.Add(name) || ++index >= args.Length)
            {
                options = default!;
                return false;
            }

            var value = args[index];
            switch (name)
            {
                case "--mode" when value is "shared" or "exclusive":
                    mode = value;
                    break;
                case "--case" when value is "a" or "b" or "simultaneous" or "all":
                    requestedCase = value;
                    break;
                case "--seconds" when int.TryParse(value, out var parsed) &&
                                            parsed is >= 3 && parsed <= maximumSeconds:
                    seconds = parsed;
                    break;
                default:
                    options = default!;
                    return false;
            }
        }

        if (selectorFromStdin && requestedCase == "all")
        {
            options = default!;
            return false;
        }

        IReadOnlyList<string> cases = requestedCase == "all"
            ? new[] { "a", "b", "simultaneous" }
            : new[] { requestedCase };
        options = new VerifyOptions(mode, cases, seconds, selectorFromStdin);
        return true;
    }
}
