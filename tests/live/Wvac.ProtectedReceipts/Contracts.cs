using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace Wvac.ProtectedReceipts;

internal enum Reason
{
    Ok,
    SelftestPass,
    SelftestFailed,
    InvalidRequest,
    UnsupportedCommand,
    UnsupportedPlatform,
    RunNotFound,
    RunAlreadyExists,
    ConcurrentAccess,
    UnsafeStorage,
    JournalInvalid,
    TransitionRejected,
    DpapiFailure,
    StorageFailure,
}

internal sealed class ReceiptException(Reason reason, bool receiptStoreMutated = false) : Exception
{
    internal Reason Reason { get; } = reason;

    internal bool ReceiptStoreMutated { get; } = receiptStoreMutated;
}

internal static partial class ContractPatterns
{
    [GeneratedRegex("^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$", RegexOptions.CultureInvariant)]
    private static partial Regex UuidV4Regex();

    [GeneratedRegex("^[a-f0-9]{40}$", RegexOptions.CultureInvariant)]
    private static partial Regex GitObjectRegex();

    [GeneratedRegex("^[a-f0-9]{64}$", RegexOptions.CultureInvariant)]
    private static partial Regex Sha256Regex();

    [GeneratedRegex("^[A-Fa-f0-9]{64}$", RegexOptions.CultureInvariant)]
    private static partial Regex WireSha256Regex();

    [GeneratedRegex("^[A-F0-9]{40}$", RegexOptions.CultureInvariant)]
    private static partial Regex CertificateThumbprintRegex();

    [GeneratedRegex("^oem(?:0|[1-9][0-9]{0,9})\\.inf$", RegexOptions.CultureInvariant)]
    private static partial Regex PublishedInfRegex();

    internal static bool IsUuidV4(string value) => UuidV4Regex().IsMatch(value);

    internal static bool IsGitObject(string value) => GitObjectRegex().IsMatch(value);

    internal static bool IsSha256(string value) => Sha256Regex().IsMatch(value);

    internal static bool IsWireSha256(string value) => WireSha256Regex().IsMatch(value);

    internal static bool IsCertificateThumbprint(string value) =>
        CertificateThumbprintRegex().IsMatch(value);

    internal static bool IsPublishedInf(string value) => PublishedInfRegex().IsMatch(value);
}

internal static class ContractConstants
{
    internal const string InitializeRequestSchema = "WVAC_PROTECTED_RECEIPT_INITIALIZE_V1";
    internal const string AppendRequestSchema = "WVAC_PROTECTED_RECEIPT_APPEND_V1";
    internal const string RunRequestSchema = "WVAC_PROTECTED_RECEIPT_RUN_REQUEST_V1";
    internal const string ManifestSchema = "WVAC_PROTECTED_RECEIPT_MANIFEST_V1";
    internal const string RunMarkerSchema = "WVAC_PROTECTED_RECEIPT_RUN_V1";
    internal const string RecordSchema = "WVAC_PROTECTED_RECEIPT_RECORD_V1";
    internal const string RollbackSelectorSchema = "WVAC_PROTECTED_ROLLBACK_SELECTOR_V1";
    internal const string ProbeReceiptSchema = "WVAC_PROTECTED_POST_INSTALL_PROBE_ENVELOPE_V1";
    internal const string ReceiptBindingSchema = "WVAC_PROTECTED_TRIAL_BINDING_V1";
    internal const string ObserverReadyReceiptSchema = "WVAC_PROTECTED_OBSERVER_READY_ENVELOPE_V1";
    internal const string VerifyReceiptSchema = "WVAC_PROTECTED_VERIFY_ENVELOPE_V1";
    internal const string ObserverReceiptSchema = "WVAC_PROTECTED_OBSERVER_ENVELOPE_V1";
    internal const string PublicCode = "WVAC_PROTECTED_RECEIPTS_V1";
    internal const string HmacDomain = "WVAC_PROTECTED_RECEIPT_RECORD_HMAC_V1\0";
    internal const int InitializeMaximumBytes = 32 * 1024;
    internal const int AppendMaximumBytes = 256 * 1024;
    internal const int RecordMaximumBytes = AppendMaximumBytes + 4 * 1024;
    internal const int RunRequestMaximumBytes = 512;
    internal const int JournalRecordMaximumCount = 256;
    internal const int MaximumForwardLifecycleAppends = 77;
    internal const int MaximumRollbackAndSealRecords = 13;
    internal const int MaximumSuccessfulLifecycleRecords =
        1 + (2 * MaximumForwardLifecycleAppends) + MaximumRollbackAndSealRecords;

    internal static readonly string[] PackageNames = ["inf", "sys", "cat"];

    internal static readonly string[] ToolPinNames =
    [
        "readiness",
        "observer",
        "liveHarness",
        "protectedReceipts",
        "devgen",
        "inf2cat",
        "signtool",
        "pnputil",
    ];

    internal static readonly (string Forward, string Inverse)[] MutationPairs =
    [
        ("create-test-certificate", "remove-test-certificate"),
        ("create-signed-assets", "remove-signed-assets"),
        ("suspend-bitlocker", "resume-bitlocker"),
        ("disable-secure-boot", "enable-secure-boot"),
        ("enable-testsigning", "restore-testsigning"),
        ("create-root-device", "remove-root-device"),
        ("install-driver-package", "delete-driver-package"),
    ];
}

internal static class RecordSizeGuard
{
    internal static void RequireWritable(int length)
    {
        if (length <= 0 || length > ContractConstants.RecordMaximumBytes)
        {
            throw new ReceiptException(Reason.InvalidRequest);
        }
    }
}

internal sealed record InitializeRequest(ManifestInput Manifest)
{
    internal static InitializeRequest Parse(byte[] bytes)
    {
        using JsonDocument document = StrictJson.Parse(bytes);
        Dictionary<string, JsonElement> root = StrictJson.RequireObject(
            document.RootElement,
            "schema",
            "manifest");
        if (StrictJson.RequireString(root["schema"], 64) != ContractConstants.InitializeRequestSchema)
        {
            throw new ReceiptException(Reason.InvalidRequest);
        }

        return new InitializeRequest(ManifestInput.Parse(root["manifest"]));
    }
}

internal sealed record ManifestInput(
    string RunId,
    string SourceCommit,
    string SourceTree,
    IReadOnlyDictionary<string, string> PackageSha256,
    IReadOnlyDictionary<string, string> ToolPins,
    string TargetScopeSha256,
    string BaselineSha256,
    string InitialResidueSha256,
    string TrialMatrixSha256)
{
    internal static ManifestInput Parse(JsonElement element)
    {
        Dictionary<string, JsonElement> value = StrictJson.RequireObject(
            element,
            "schema",
            "runId",
            "sourceCommit",
            "sourceTree",
            "sourceClean",
            "packageSha256",
            "toolPins",
            "targetScopeSha256",
            "baselineSha256",
            "initialResidueSha256",
            "trialMatrixSha256");
        if (StrictJson.RequireString(value["schema"], 64) != ContractConstants.ManifestSchema ||
            StrictJson.RequireBoolean(value["sourceClean"]) != true)
        {
            throw new ReceiptException(Reason.InvalidRequest);
        }

        string runId = StrictJson.RequireString(value["runId"], 36);
        string sourceCommit = StrictJson.RequireString(value["sourceCommit"], 40);
        string sourceTree = StrictJson.RequireString(value["sourceTree"], 40);
        string targetScope = RequireSha256(value["targetScopeSha256"]);
        string baseline = RequireSha256(value["baselineSha256"]);
        string initialResidue = RequireSha256(value["initialResidueSha256"]);
        string trialMatrix = RequireSha256(value["trialMatrixSha256"]);
        if (!ContractPatterns.IsUuidV4(runId) ||
            !ContractPatterns.IsGitObject(sourceCommit) ||
            !ContractPatterns.IsGitObject(sourceTree) ||
            trialMatrix != TrialMatrix.CanonicalSha256)
        {
            throw new ReceiptException(Reason.InvalidRequest);
        }

        return new ManifestInput(
            runId,
            sourceCommit,
            sourceTree,
            RequireHashMap(value["packageSha256"], ContractConstants.PackageNames),
            RequireHashMap(value["toolPins"], ContractConstants.ToolPinNames),
            targetScope,
            baseline,
            initialResidue,
            trialMatrix);
    }

    private static IReadOnlyDictionary<string, string> RequireHashMap(
        JsonElement element,
        string[] names)
    {
        Dictionary<string, JsonElement> properties = StrictJson.RequireObject(element, names);
        return names.ToDictionary(
            static name => name,
            name => RequireSha256(properties[name]),
            StringComparer.Ordinal);
    }

    internal static string RequireSha256(JsonElement element)
    {
        string value = StrictJson.RequireString(element, 64);
        if (!ContractPatterns.IsSha256(value))
        {
            throw new ReceiptException(Reason.InvalidRequest);
        }

        return value;
    }
}

internal sealed record AppendRequest(string RunId, string Kind, JsonElement Payload)
{
    internal static AppendRequest Parse(byte[] bytes)
    {
        using JsonDocument document = StrictJson.Parse(bytes);
        Dictionary<string, JsonElement> root = StrictJson.RequireObject(
            document.RootElement,
            "schema",
            "runId",
            "kind",
            "payload");
        if (StrictJson.RequireString(root["schema"], 64) != ContractConstants.AppendRequestSchema)
        {
            throw new ReceiptException(Reason.InvalidRequest);
        }

        string runId = StrictJson.RequireString(root["runId"], 36);
        string kind = StrictJson.RequireString(root["kind"], 32);
        if (!ContractPatterns.IsUuidV4(runId))
        {
            throw new ReceiptException(Reason.InvalidRequest);
        }

        JsonElement payload = root["payload"].Clone();
        if (payload.ValueKind != JsonValueKind.Object)
        {
            throw new ReceiptException(Reason.InvalidRequest);
        }

        byte[]? canonical = null;
        try
        {
            canonical = StrictJson.Canonicalize(payload);
        }
        catch (ReceiptException)
        {
            throw new ReceiptException(Reason.InvalidRequest);
        }
        finally
        {
            if (canonical is not null)
            {
                CryptographicOperations.ZeroMemory(canonical);
            }
        }

        return new AppendRequest(runId, kind, payload);
    }
}

internal sealed record RunRequest(string RunId)
{
    internal static RunRequest Parse(byte[] bytes)
    {
        using JsonDocument document = StrictJson.Parse(bytes);
        Dictionary<string, JsonElement> root = StrictJson.RequireObject(
            document.RootElement,
            "schema",
            "runId");
        if (StrictJson.RequireString(root["schema"], 64) != ContractConstants.RunRequestSchema)
        {
            throw new ReceiptException(Reason.InvalidRequest);
        }

        string runId = StrictJson.RequireString(root["runId"], 36);
        if (!ContractPatterns.IsUuidV4(runId))
        {
            throw new ReceiptException(Reason.InvalidRequest);
        }

        return new RunRequest(runId);
    }
}

internal sealed record StoredManifest(
    [property: JsonPropertyName("schema")] string Schema,
    [property: JsonPropertyName("runId")] string RunId,
    [property: JsonPropertyName("sourceCommit")] string SourceCommit,
    [property: JsonPropertyName("sourceTree")] string SourceTree,
    [property: JsonPropertyName("sourceClean")] bool SourceClean,
    [property: JsonPropertyName("ownerSidSha256")] string OwnerSidSha256,
    [property: JsonPropertyName("packageSha256")] IReadOnlyDictionary<string, string> PackageSha256,
    [property: JsonPropertyName("toolPins")] IReadOnlyDictionary<string, string> ToolPins,
    [property: JsonPropertyName("targetScopeSha256")] string TargetScopeSha256,
    [property: JsonPropertyName("baselineSha256")] string BaselineSha256,
    [property: JsonPropertyName("initialResidueSha256")] string InitialResidueSha256,
    [property: JsonPropertyName("trialMatrixSha256")] string TrialMatrixSha256,
    [property: JsonPropertyName("rollbackPlan")] IReadOnlyList<RollbackPair> RollbackPlan);

internal sealed record RollbackPair(
    [property: JsonPropertyName("forwardId")] string ForwardId,
    [property: JsonPropertyName("inverseId")] string InverseId);

internal sealed record StoredRecord(
    [property: JsonPropertyName("schema")] string Schema,
    [property: JsonPropertyName("manifestSha256")] string ManifestSha256,
    [property: JsonPropertyName("sequence")] int Sequence,
    [property: JsonPropertyName("previousRecordSha256")] string? PreviousRecordSha256,
    [property: JsonPropertyName("kind")] string Kind,
    [property: JsonPropertyName("payloadSha256")] string PayloadSha256,
    [property: JsonPropertyName("payload")] JsonElement Payload,
    [property: JsonPropertyName("hmacSha256")] string HmacSha256);

internal sealed record PublicResult(
    [property: JsonPropertyName("code")] string Code,
    [property: JsonPropertyName("operation")] string Operation,
    [property: JsonPropertyName("ok")] bool Ok,
    [property: JsonPropertyName("forward_allowed")] bool ForwardAllowed,
    [property: JsonPropertyName("restoration_required")] bool RestorationRequired,
    [property: JsonPropertyName("state")] string State,
    [property: JsonPropertyName("reason")] string Reason,
    [property: JsonPropertyName("receipt_store_mutated")] bool ReceiptStoreMutated,
    [property: JsonPropertyName("system_mutated")] bool SystemMutated);
