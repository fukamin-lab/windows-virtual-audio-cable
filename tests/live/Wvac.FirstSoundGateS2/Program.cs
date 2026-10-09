using System.Buffers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Wvac.FirstSoundGateS2;

internal static class Program
{
    private const int MaximumInputBytes = 400 * 1024;
    private static readonly JsonSerializerOptions InputOptions = new()
    {
        PropertyNameCaseInsensitive = false,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        MaxDepth = 24,
    };

    public static int Main(string[] args)
    {
        try
        {
            if (NamespaceFixture.IsCommand(args)) return NamespaceFixture.Run();
            if (TryGetSyntheticChild(args, out string? childCommand, out string? childRoot))
            {
                CardRunRequest childRequest = ReadRequest<CardRunRequest>();
                return childCommand switch
                {
                    "selftest-resume" => RunSyntheticResume(childRoot!, childRequest.RunId),
                    "selftest-private-consume" => RunSyntheticPrivateConsume(
                        childRoot!, childRequest.RunId),
                    "selftest-witnessed-private" => RunSyntheticWitnessedPrivate(
                        childRoot!, childRequest.RunId),
                    "selftest-preparation-record" => RunSyntheticPreparationRecord(childRoot!, childRequest.RunId),
                    "selftest-lock-probe" => RunSyntheticLockProbe(
                        childRoot!, childRequest.RunId),
                    _ => throw new GateS2Exception("invalid_arguments"),
                };
            }
            if (args.Length != 1)
            {
                return Emit(false, "invalid", "rejected", "invalid_arguments", false, null);
            }
            return args[0] switch
            {
                "selftest" => RunSelfTest(),
                "selftest-preparation-records" => RunPreparationSelfTest(),
                "selftest-security-readbacks" => RunSecurityReadbackSelfTest(),
                "selftest-security-custody" => RunSecurityCustodySelfTest(),
                "audio-snapshot" => RunAudioSnapshot(),
                "machine-key-snapshot" => RunMachineKeySnapshot(),
                "artifact-candidate-readback" => RunArtifactCandidateReadback(),
                "process-custody-readback" => RunProcessCustodyReadback(),
                _ => Emit(false, "invalid", "rejected", "invalid_arguments", false, null),
            };
        }
        catch (GateS2Exception exception)
        {
            return Emit(false, "request", "rejected", exception.Reason, false, null);
        }
        catch (Exception exception) when (exception is not OutOfMemoryException)
        {
            // Exception text can contain a path, SID, endpoint ID, or private request value.
            return Emit(false, "request", "rejected", "runtime_failure", false, null);
        }
    }

    private static int RunProcessCustodyReadback()
    {
        ArtifactCandidateReadbackRequest request = ReadRequest<ArtifactCandidateReadbackRequest>();
        WitnessedNamespaceDiagnostics diagnostics = new();
        WitnessedProcessSession? session = null;
        try
        {
            session = WitnessedProcessSession.PrepareCurrent(request.WorkRoot,
                new(request.ExpectedToolingCommit, request.ExpectedToolingTree),
                new(request.ObservedToolingCommit, request.ObservedToolingTree), diagnostics);
            object readback = session.CurrentReadback(diagnostics);
            return Emit(true, "process-custody-readback", "current_process_custody_read_only", "pass", false,
                readback, scope: "read_only_source_artifact");
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            session?.CaptureNamespaceDiagnostics(diagnostics);
            string reason = ex is GateS2Exception gate ? WitnessedNamespaceDiagnostics.PublicReason(gate.Reason) : "runtime_failure";
            return Emit(false, "process-custody-readback", "rejected", reason, false,
                new { namespaceDiagnostics = diagnostics.PublicDetails }, scope: "read_only_source_artifact");
        }
        finally { session?.Dispose(); }
    }

    private static int RunArtifactCandidateReadback()
    {
        ArtifactCandidateReadbackRequest request = ReadRequest<ArtifactCandidateReadbackRequest>();
        using WitnessedArtifactCandidate candidate = WitnessedArtifactCandidate.OpenCurrent(request.WorkRoot,
            new(request.ExpectedToolingCommit, request.ExpectedToolingTree),
            new(request.ObservedToolingCommit, request.ObservedToolingTree));
        return Emit(true, "artifact-candidate-readback", "unsigned_candidate_read_only", "pass", false,
            candidate.PublicDetails, scope: "read_only_source_artifact");
    }

    private static int RunPreparationSelfTest()
    {
        bool passed = WitnessedPreparationCapsuleSelfTests.RunIsolated();
        return Emit(passed, "selftest-preparation-records", "preparation_record_selftest_pass", "pass", false,
            new { witnessedPreparationCapsuleSyntheticMatrix = passed, realRecoveryCardCreated = false },
            scope: "synthetic_temp_only");
    }

    private static int RunSecurityReadbackSelfTest()
    {
        bool passed = SecurityReadbackSelfTests.RunIsolated();
        return Emit(passed, "selftest-security-readbacks", "software_security_readback_selftest_pass", "pass", false,
            new { securityReadbackSoftwareMatrix = passed, runnerSecurityObservationSyntheticMatrix = passed, nativeSecurityCollectorConnected = false,
                recoveryAccessProven = false, realRecoveryCardCreated = false }, scope: "synthetic_temp_only");
    }

    private static int RunSecurityCustodySelfTest()
    {
        bool passed = WitnessedSecurityCustodySelfTests.RunIsolated();
        return Emit(passed, "selftest-security-custody", "software_security_custody_selftest_pass", "pass", false,
            new { witnessedSecurityCustodySyntheticMatrix = passed, securityManifestCandidateGraphSyntheticMatrix = passed,
                securityLoaderInputSyntaxSyntheticMatrix = passed, securityPublisherPolicyInputSyntheticMatrix = passed,
                securityDependencyClosureComplete = false,
                nativeSecurityCollectorConnected = false, realRecoveryCardCreated = false }, scope: "synthetic_temp_only");
    }

    private static int RunSelfTest()
    {
        SelfTestResult result = SelfTests.Run();
        return Emit(result.Passed, "selftest", result.Passed ? "selftest_pass" : "selftest_fail",
            result.Passed ? "pass" : result.Reason, false, result.PublicDetails,
            scope: "synthetic_temp_only");
    }

    private static int RunAudioSnapshot()
    {
        SnapshotRequest request = ReadRequest<SnapshotRequest>();
        byte[] key = RecoveryCard.DecodePrivate(request.KeyBase64);
        if (key.Length != 32)
        {
            CryptographicOperations.ZeroMemory(key);
            throw new GateS2Exception("invalid_digest_key");
        }
        try
        {
            AudioSnapshot snapshot = AudioSnapshot.Take();
            return Emit(true, "audio-snapshot", "read_only_pass", "pass", false,
                snapshot.PublicDetails(key), scope: "read_only_machine");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    private static int RunMachineKeySnapshot()
    {
        MachineKeyFamilySnapshot snapshot = MachineKeyFamilyReader.Read();
        return Emit(snapshot.ReadSucceeded, "machine-key-snapshot", "read_only_pass",
            snapshot.ReadSucceeded ? "pass" : "machine_key_readback_failed", false,
            snapshot.PublicDetails, scope: "read_only_machine");
    }

    private static bool TryGetSyntheticChild(string[] args, out string? command, out string? root)
    {
        command = null;
        root = null;
        if (args.Length != 2 ||
            args[0] is not ("selftest-resume" or "selftest-private-consume" or
                "selftest-witnessed-private" or "selftest-preparation-record" or "selftest-lock-probe") ||
            !string.Equals(Environment.GetEnvironmentVariable("WVAC_S2_SYNTHETIC_CHILD"), "1",
                StringComparison.Ordinal))
        {
            return false;
        }
        command = args[0];
        root = args[1];
        return true;
    }

    private static bool IsSafeSyntheticRoot(string root)
    {
        string full = Path.GetFullPath(root);
        string temp = Path.GetFullPath(Path.GetTempPath()).TrimEnd(Path.DirectorySeparatorChar) +
                      Path.DirectorySeparatorChar;
        return full.StartsWith(temp, StringComparison.OrdinalIgnoreCase) &&
               Path.GetFileName(full).StartsWith("wvac-s2-synthetic-", StringComparison.Ordinal);
    }

    private static int RunSyntheticResume(string root, string runId)
    {
        if (!IsSafeSyntheticRoot(root)) throw new GateS2Exception("unsafe_synthetic_root");
        RecoveryCardStore store = new(root);
        using RecoveryCardLease lease = store.AcquireLease(runId);
        RecoveryCard card = store.Load(runId);
        RecoveryStep first = card.Payload.Steps[0];
        if (first.Name != "security_prepare" || first.State != RecoveryCard.Started)
        {
            throw new GateS2Exception("fresh_process_state_mismatch");
        }
        card.Reconcile(first.Name, RecoveryCard.Completed, true,
            SelfTests.PrivateEvidence(first.Name, card.Payload.RunId));
        store.Save(card);
        return Emit(true, "selftest-resume", "fresh_process_reconciled", "pass", true,
            card.PublicSummary, scope: "synthetic_temp_only");
    }

    private static int RunSyntheticPrivateConsume(string root, string runId)
    {
        if (!IsSafeSyntheticRoot(root)) throw new GateS2Exception("unsafe_synthetic_root");
        RecoveryCard card = new RecoveryCardStore(root).Load(runId);
        bool exactSelectorsRecovered = card.ConsumePrivateRecoveryState(state =>
            state.Payload.Artifacts.InfSha256 == PrivateArtifactSetV1.ExpectedInfSha256 &&
            state.Payload.PlannedSelectors.DeviceInstanceId ==
                SelfTests.ExpectedDeviceInstanceId(runId) &&
            state.Evidence.TryGetValue("driver_install", out PrivateStepEvidenceV1? driver) &&
            driver.Selectors.PublishedInf == SelfTests.SyntheticPublishedInf &&
            driver.Selectors.TargetEndpointIds?.SequenceEqual(
                SelfTests.SyntheticTargetEndpointIds, StringComparer.Ordinal) == true);
        if (!exactSelectorsRecovered)
        {
            throw new GateS2Exception("fresh_private_selector_mismatch");
        }
        object readiness = card.ConsumePrivateRecoveryState(state =>
            state.PublicReadiness(card.UnresolvedObligations()));
        return Emit(true, "selftest-private-consume", "fresh_private_selectors_recovered",
            "pass", false, readiness, scope: "synthetic_temp_only");
    }

    private static int RunSyntheticLockProbe(string root, string runId)
    {
        if (!IsSafeSyntheticRoot(root)) throw new GateS2Exception("unsafe_synthetic_root");
        RecoveryCardStore store = new(root);
        using RecoveryCardLease lease = store.AcquireLease(runId);
        _ = store.Load(runId);
        return Emit(true, "selftest-lock-probe", "exclusive_lock_acquired", "pass", false,
            new { exclusive = true }, scope: "synthetic_temp_only");
    }

    private static int RunSyntheticWitnessedPrivate(string root, string runId)
    {
        if (!IsSafeSyntheticRoot(root)) throw new GateS2Exception("unsafe_synthetic_root");
        RecoveryCardStore store = new(root);
        using RecoveryCardLease lease = store.AcquireLease(runId);
        RecoveryCard card = store.Load(runId);
        bool recovered = card.ConsumeWitnessedRecoveryState(state =>
            state.Progress.Baselines.Length == 4 && state.Progress.Attempts.Length == 3 &&
            state.Progress.Attempts[^1].State == "started" &&
            state.Payload.ProcessBindingSha256 == WitnessedRecoverySelfTests.Pin);
        if (!recovered) throw new GateS2Exception("fresh_witnessed_private_mismatch");
        try
        {
            _ = card.ConsumePrivateRecoveryState(state => state.Payload.RunId);
            throw new GateS2Exception("legacy_decoder_admitted_witnessed_card");
        }
        catch (GateS2Exception exception) when (exception.Reason == "legacy_private_payload_required") { }
        return Emit(true, "selftest-witnessed-private", "fresh_witnessed_private_recovered",
            "pass", false, new { fourBaselinesRecovered = true, uncertainAttemptPreserved = true },
            scope: "synthetic_temp_only");
    }

    private static int RunSyntheticPreparationRecord(string root, string runId)
    {
        if (!IsSafeSyntheticRoot(root)) throw new GateS2Exception("unsafe_synthetic_root");
        var cards = new RecoveryCardStore(root);
        var recorded = WitnessedPreparationCapsuleStore.ForSoftwareVerification(cards).ReadRecordedForCard(cards, runId);
        if (!recorded.Matches(WitnessedOwnershipBridgeSelfTests.Frame()))
            throw new GateS2Exception("synthetic_preparation_fresh_process_mismatch");
        return Emit(true, "selftest-preparation-record", "fresh_preparation_record_only", "pass", false,
            recorded.PublicDetails, scope: "synthetic_temp_only");
    }

    private static T ReadRequest<T>()
    {
        byte[] input = ReadBoundedInput();
        try
        {
            using JsonDocument document = JsonDocument.Parse(input, new JsonDocumentOptions
            {
                AllowTrailingCommas = false,
                CommentHandling = JsonCommentHandling.Disallow,
                MaxDepth = 24,
            });
            RequireNoDuplicateProperties(document.RootElement);
            if (document.RootElement.ValueKind != JsonValueKind.Object)
            {
                throw new GateS2Exception("invalid_request");
            }
            return JsonSerializer.Deserialize<T>(input, InputOptions)
                   ?? throw new GateS2Exception("invalid_request");
        }
        catch (JsonException)
        {
            throw new GateS2Exception("invalid_request");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(input);
        }
    }

    private static byte[] ReadBoundedInput()
    {
        using MemoryStream buffer = new();
        Stream input = Console.OpenStandardInput();
        byte[] rented = ArrayPool<byte>.Shared.Rent(4096);
        try
        {
            int total = 0;
            while (true)
            {
                int allowed = MaximumInputBytes + 1 - total;
                if (allowed <= 0) throw new GateS2Exception("invalid_request");
                int read = input.Read(rented, 0, Math.Min(rented.Length, allowed));
                if (read == 0) break;
                buffer.Write(rented, 0, read);
                total += read;
                if (total > MaximumInputBytes) throw new GateS2Exception("invalid_request");
            }
            byte[] result = buffer.ToArray();
            if (result.Length == 0 || result.AsSpan().IndexOf((byte)0) >= 0 ||
                result.AsSpan().StartsWith(Encoding.UTF8.Preamble))
            {
                CryptographicOperations.ZeroMemory(result);
                throw new GateS2Exception("invalid_request");
            }
            _ = new UTF8Encoding(false, true).GetCharCount(result);
            return result;
        }
        catch (DecoderFallbackException)
        {
            throw new GateS2Exception("invalid_request");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(rented);
            ArrayPool<byte>.Shared.Return(rented, true);
        }
    }

    private static void RequireNoDuplicateProperties(JsonElement element)
    {
        if (element.ValueKind == JsonValueKind.Object)
        {
            HashSet<string> names = new(StringComparer.Ordinal);
            foreach (JsonProperty property in element.EnumerateObject())
            {
                if (!names.Add(property.Name)) throw new GateS2Exception("invalid_request");
                RequireNoDuplicateProperties(property.Value);
            }
        }
        else if (element.ValueKind == JsonValueKind.Array)
        {
            foreach (JsonElement item in element.EnumerateArray()) RequireNoDuplicateProperties(item);
        }
    }

    private static int Emit(bool ok, string operation, string state, string reason,
        bool cardStoreMutated, object? details, string scope = "private_recovery_card")
    {
        Console.WriteLine(JsonSerializer.Serialize(new
        {
            code = "WVAC_FIRST_SOUND_GATE_S2_V1",
            ok,
            operation,
            state,
            reason,
            scope,
            cardStoreMutated,
            systemMutated = false,
            realOperationsPerformed = false,
            details,
        }));
        return ok ? 0 : 1;
    }
}

internal sealed record SnapshotRequest(string KeyBase64);

internal sealed record ArtifactCandidateReadbackRequest(string WorkRoot, string ExpectedToolingCommit,
    string ExpectedToolingTree, string ObservedToolingCommit, string ObservedToolingTree);
