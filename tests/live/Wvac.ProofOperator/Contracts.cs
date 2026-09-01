using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Wvac.ProofOperator;

internal enum OperatorReason
{
    Ok,
    SelftestPass,
    SelftestFailed,
    InvalidRequest,
    UnsupportedCommand,
    UnsupportedPlatform,
    ElevationRequired,
    PreflightRequired,
    ApprovalRequired,
    PinGateFailed,
    ReadinessGateFailed,
    EvidenceGateFailed,
    StateUnavailable,
    BindingMismatch,
    MutationNotImplemented,
    ProcessRejected,
    ProcessStartFailed,
    ProcessTimedOut,
    ProcessOutputLimit,
    InternalFailure,
}

internal sealed class OperatorException(OperatorReason reason) : Exception
{
    internal OperatorReason Reason { get; } = reason;
}

internal static partial class ContractPatterns
{
    [GeneratedRegex("^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$", RegexOptions.CultureInvariant)]
    private static partial Regex UuidV4Regex();

    [GeneratedRegex("^[a-f0-9]{40}$", RegexOptions.CultureInvariant)]
    private static partial Regex GitObjectRegex();

    [GeneratedRegex("^[a-f0-9]{64}$", RegexOptions.CultureInvariant)]
    private static partial Regex Sha256Regex();

    [GeneratedRegex("^oem(?:0|[1-9][0-9]{0,9})\\.inf$", RegexOptions.CultureInvariant)]
    private static partial Regex PublishedInfRegex();

    internal static bool IsRunId(string value) => UuidV4Regex().IsMatch(value);

    internal static bool IsGitObject(string value) => GitObjectRegex().IsMatch(value);

    internal static bool IsSha256(string value) => Sha256Regex().IsMatch(value);

    internal static bool IsPublishedInf(string value) => PublishedInfRegex().IsMatch(value);
}

internal static class OperatorContract
{
    internal const string PublicCode = "WVAC_PROOF_OPERATOR_V2";
    internal const string PreflightRequestSchema = "WVAC_PROOF_OPERATOR_PREFLIGHT_REQUEST_V4";
    internal const string PreapprovalRequestSchema =
        "WVAC_PROOF_OPERATOR_PREAPPROVAL_READINESS_REQUEST_V1";
    internal const string OwnerApprovalSigningRequestSchema =
        "WVAC_OWNER_APPROVAL_SIGNING_REQUEST_V4";
    internal const string AdvanceRequestSchema = "WVAC_PROOF_OPERATOR_ADVANCE_REQUEST_V2";
    internal const string StatusRequestSchema = "WVAC_PROOF_OPERATOR_STATUS_REQUEST_V2";
    internal const int RunRequestMaximumBytes = 1024;
    internal const int OwnerGrantEnvelopeMaximumBytes = 4 * 1024;
    internal const int PreflightRequestMaximumBytes = 6 * 1024;

    internal static readonly string[] PublicResultProperties =
    [
        "code",
        "forwardAllowed",
        "gatePassed",
        "ok",
        "operation",
        "reason",
        "restorationRequired",
        "state",
        "systemMutated",
    ];
}

internal sealed record OperatorPublicResult(
    string Code,
    string Operation,
    bool Ok,
    bool GatePassed,
    bool ForwardAllowed,
    bool RestorationRequired,
    string State,
    string Reason,
    bool SystemMutated,
    PreapprovalEvidence? PreapprovalEvidence = null,
    OwnerApprovalSigningRequestV4? ApprovalSigningRequest = null)
{
    internal JsonElement ToJson()
    {
        Dictionary<string, object?> value = new()
        {
            ["code"] = Code,
            ["operation"] = Operation,
            ["ok"] = Ok,
            ["gatePassed"] = GatePassed,
            ["forwardAllowed"] = ForwardAllowed,
            ["restorationRequired"] = RestorationRequired,
            ["state"] = State,
            ["reason"] = Reason,
            ["systemMutated"] = SystemMutated,
        };
        if (PreapprovalEvidence is not null)
        {
            value["evidence"] = new Dictionary<string, object?>
            {
                ["schema"] = "WVAC_PREAPPROVAL_PUBLIC_EVIDENCE_V1",
                ["sourceCommit"] = PreapprovalEvidence.SourceCommit,
                ["sourceTree"] = PreapprovalEvidence.SourceTree,
                ["observerSourceCommit"] = PreapprovalEvidence.ObserverSourceCommit,
                ["observerSourceTree"] = PreapprovalEvidence.ObserverSourceTree,
                ["pinSetSha256"] = PreapprovalEvidence.PinSetSha256,
                ["proofOperationsSha256"] = PreapprovalEvidence.ProofOperationsSha256,
                ["preapprovalEvidenceSha256"] =
                PreapprovalEvidence.PreapprovalEvidenceSha256,
            };
        }
        if (ApprovalSigningRequest is not null)
        {
            value["signingRequest"] = ApprovalSigningRequest.ToJson();
        }
        return StrictJson.ToElement(value);
    }
}

internal sealed record PreapprovalReadinessRequest(string ExpectedPinSetSha256)
{
    internal static PreapprovalReadinessRequest Parse(byte[] bytes) => new(
        PublicRequestParser.Parse(bytes, OperatorContract.PreapprovalRequestSchema));
}

internal sealed class PreflightRequest : IDisposable
{
    private byte[]? _ownerGrantEnvelope;

    internal PreflightRequest(string expectedPinSetSha256, byte[] ownerGrantEnvelope)
    {
        if (!ContractPatterns.IsSha256(expectedPinSetSha256) ||
            ownerGrantEnvelope is null ||
            ownerGrantEnvelope.Length is <= 0 or > OperatorContract.OwnerGrantEnvelopeMaximumBytes)
        {
            throw new OperatorException(OperatorReason.InvalidRequest);
        }
        _ = DetachedOwnerGrantVerifierV4.ReadSigningRequest(ownerGrantEnvelope);
        ExpectedPinSetSha256 = expectedPinSetSha256;
        _ownerGrantEnvelope = ownerGrantEnvelope.ToArray();
    }

    internal string ExpectedPinSetSha256 { get; }

    internal byte[] CloneOwnerGrantEnvelope()
    {
        byte[] envelope = _ownerGrantEnvelope ??
            throw new ObjectDisposedException(nameof(PreflightRequest));
        return envelope.ToArray();
    }

    internal static PreflightRequest Parse(byte[] bytes)
    {
        using JsonDocument document = StrictJson.Parse(bytes);
        Dictionary<string, JsonElement> value = StrictJson.RequireObject(
            document.RootElement,
            "schema",
            "expectedPinSetSha256",
            "ownerGrantEnvelope");
        StrictJson.RequireLiteral(
            value["schema"],
            OperatorContract.PreflightRequestSchema);
        string expectedPin = StrictJson.RequireSha256(value["expectedPinSetSha256"]);
        if (value["ownerGrantEnvelope"].ValueKind != JsonValueKind.Object)
        {
            throw new OperatorException(OperatorReason.InvalidRequest);
        }
        byte[] envelope = StrictJson.Canonicalize(value["ownerGrantEnvelope"]);
        try
        {
            return new PreflightRequest(expectedPin, envelope);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(envelope);
        }
    }

    public void Dispose()
    {
        if (_ownerGrantEnvelope is not null)
        {
            CryptographicOperations.ZeroMemory(_ownerGrantEnvelope);
            _ownerGrantEnvelope = null;
        }
    }
}

internal sealed record AdvanceRequest(string ExpectedPinSetSha256)
{
    internal static AdvanceRequest Parse(byte[] bytes) => new(
        PublicRequestParser.Parse(bytes, OperatorContract.AdvanceRequestSchema));
}

internal sealed record StatusRequest(string ExpectedPinSetSha256)
{
    internal static StatusRequest Parse(byte[] bytes) => new(
        PublicRequestParser.Parse(bytes, OperatorContract.StatusRequestSchema));
}

internal static class PublicRequestParser
{
    internal static string Parse(byte[] bytes, string expectedSchema)
    {
        using JsonDocument document = StrictJson.Parse(bytes);
        Dictionary<string, JsonElement> value = StrictJson.RequireObject(
            document.RootElement,
            "schema",
            "expectedPinSetSha256");
        StrictJson.RequireLiteral(value["schema"], expectedSchema);
        return StrictJson.RequireSha256(value["expectedPinSetSha256"]);
    }
}
