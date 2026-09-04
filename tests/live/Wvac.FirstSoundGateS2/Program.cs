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
            if (TryGetSyntheticChild(args, out string? childCommand, out string? childRoot))
            {
                CardRunRequest childRequest = ReadRequest<CardRunRequest>();
                return childCommand switch
                {
                    "selftest-resume" => RunSyntheticResume(childRoot!, childRequest.RunId),
                    "selftest-private-consume" => RunSyntheticPrivateConsume(
                        childRoot!, childRequest.RunId),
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
                "audio-snapshot" => RunAudioSnapshot(),
                "machine-key-snapshot" => RunMachineKeySnapshot(),
                "card-init" => RunCardInit(),
                "card-show" => RunCardShow(),
                "card-private-check" => RunCardPrivateCheck(),
                "card-begin" => RunCardBegin(),
                "card-complete" => RunCardComplete(),
                "card-reconcile" => RunCardReconcile(),
                "card-restoration-sample" => RunRestorationSample(),
                "card-cleanup" => RunCardCleanup(),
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

    private static int RunCardInit()
    {
        CardInitRequest request = ReadRequest<CardInitRequest>();
        RecoveryCardStore store = RecoveryCardStore.Production();
        using RecoveryCardLease lease = store.AcquireLease(request.RunId);
        RecoveryCard card = RecoveryCard.Create(request);
        store.Create(card);
        RecoveryCard readBack = store.Load(request.RunId);
        return Emit(true, "card-init", "durable", "pass", true, readBack.PublicSummary);
    }

    private static int RunCardShow()
    {
        CardRunRequest request = ReadRequest<CardRunRequest>();
        RecoveryCard card = RecoveryCardStore.Production().Load(request.RunId);
        return Emit(true, "card-show", "read_only_pass", "pass", false, card.PublicSummary);
    }

    private static int RunCardPrivateCheck()
    {
        CardRunRequest request = ReadRequest<CardRunRequest>();
        RecoveryCard card = RecoveryCardStore.Production().Load(request.RunId);
        object details = card.ConsumePrivateRecoveryState(state =>
            state.PublicReadiness(card.UnresolvedObligations()));
        return Emit(true, "card-private-check", "in_process_private_state_readable", "pass",
            false, details);
    }

    private static int RunCardBegin()
    {
        CardBeginRequest request = ReadRequest<CardBeginRequest>();
        RecoveryCardStore store = RecoveryCardStore.Production();
        using RecoveryCardLease lease = store.AcquireLease(request.RunId);
        RecoveryCard card = store.Load(request.RunId);
        card.Begin(request.Operation);
        store.Save(card);
        RecoveryCard readBack = store.Load(request.RunId);
        return Emit(true, "card-begin", "started_durable", "pass", true,
            readBack.PublicSummary);
    }

    private static int RunCardComplete()
    {
        CardCompleteRequest request = ReadRequest<CardCompleteRequest>();
        RecoveryCardStore store = RecoveryCardStore.Production();
        using RecoveryCardLease lease = store.AcquireLease(request.RunId);
        RecoveryCard card = store.Load(request.RunId);
        card.Complete(request.Operation, request.ObligationCreated,
            request.PrivateEvidenceBase64);
        store.Save(card);
        RecoveryCard readBack = store.Load(request.RunId);
        return Emit(true, "card-complete", "result_durable", "pass", true,
            readBack.PublicSummary);
    }

    private static int RunCardReconcile()
    {
        CardReconcileRequest request = ReadRequest<CardReconcileRequest>();
        RecoveryCardStore store = RecoveryCardStore.Production();
        using RecoveryCardLease lease = store.AcquireLease(request.RunId);
        RecoveryCard card = store.Load(request.RunId);
        card.Reconcile(request.Operation, request.Resolution, request.ObligationCreated,
            request.PrivateEvidenceBase64);
        store.Save(card);
        RecoveryCard readBack = store.Load(request.RunId);
        return Emit(true, "card-reconcile", request.Resolution, "pass", true,
            readBack.PublicSummary);
    }

    private static int RunRestorationSample()
    {
        CardRestorationSampleRequest request = ReadRequest<CardRestorationSampleRequest>();
        RecoveryCardStore store = RecoveryCardStore.Production();
        using RecoveryCardLease lease = store.AcquireLease(request.RunId);
        RecoveryCard card = store.Load(request.RunId);
        card.AddRestorationSample(request.Digest);
        store.Save(card);
        RecoveryCard readBack = store.Load(request.RunId);
        return Emit(true, "card-restoration-sample", "sample_durable", "pass", true,
            readBack.PublicSummary);
    }

    private static int RunCardCleanup()
    {
        CardRunRequest request = ReadRequest<CardRunRequest>();
        RecoveryCardStore store = RecoveryCardStore.Production();
        using RecoveryCardLease lease = store.AcquireLease(request.RunId);
        RecoveryCard card = store.Load(request.RunId);
        object summary = card.PublicSummary;
        store.Cleanup(card);
        return Emit(true, "card-cleanup", "absence_read_back", "pass", true, summary);
    }

    private static bool TryGetSyntheticChild(string[] args, out string? command, out string? root)
    {
        command = null;
        root = null;
        if (args.Length != 2 ||
            args[0] is not ("selftest-resume" or "selftest-private-consume" or
                "selftest-lock-probe") ||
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
