using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Wvac.ProofOperator;

internal sealed record DetachedOwnerGrantExpectation(
    string SourceCommit,
    string SourceTree,
    string ObserverSourceCommit,
    string ObserverSourceTree,
    string PinSetSha256,
    string PreapprovalEvidenceSha256,
    string ProofOperationsSha256);

internal sealed class VerifiedDetachedOwnerGrant
{
    private int _consumed;

    internal VerifiedDetachedOwnerGrant(string grantId, string bindingSha256)
    {
        GrantId = grantId;
        BindingSha256 = bindingSha256;
    }

    internal string GrantId { get; }

    internal string BindingSha256 { get; }

    // This guards only one process. A durable cross-process replay guard is
    // deliberately required before this token can be wired to production.
    internal bool TryConsume() => Interlocked.Exchange(ref _consumed, 1) == 0;
}

internal sealed class DetachedOwnerGrantVerifierV3
{
    internal const string EnvelopeSchema = "WVAC_DETACHED_OWNER_GRANT_ENVELOPE_V3";
    internal const string GrantSchema = "WVAC_DETACHED_OWNER_GRANT_V3";
    internal const string SignatureAlgorithm = "ecdsa-p256-sha256-p1363";
    internal const string Scope = "wvac-production-run-v1";
    internal static readonly TimeSpan MaximumLifetime = TimeSpan.FromMinutes(30);
    internal static readonly TimeSpan MaximumClockSkew = TimeSpan.FromMinutes(2);

    private readonly byte[] _subjectPublicKeyInfo;
    private readonly string _verificationKeyIdSha256;

    internal DetachedOwnerGrantVerifierV3(ReadOnlySpan<byte> subjectPublicKeyInfo)
    {
        _subjectPublicKeyInfo = subjectPublicKeyInfo.ToArray();
        try
        {
            using ECDsa key = ECDsa.Create();
            key.ImportSubjectPublicKeyInfo(_subjectPublicKeyInfo, out int consumed);
            if (consumed != _subjectPublicKeyInfo.Length || key.KeySize != 256)
            {
                throw new OperatorException(OperatorReason.ApprovalRequired);
            }
            _verificationKeyIdSha256 = StrictJson.Sha256Hex(_subjectPublicKeyInfo);
        }
        catch (OperatorException)
        {
            throw;
        }
        catch (CryptographicException)
        {
            throw new OperatorException(OperatorReason.ApprovalRequired);
        }
    }

    internal VerifiedDetachedOwnerGrant Verify(
        byte[] envelopeBytes,
        DetachedOwnerGrantExpectation expected,
        DateTimeOffset nowUtc)
    {
        ArgumentNullException.ThrowIfNull(envelopeBytes);
        ArgumentNullException.ThrowIfNull(expected);
        try
        {
            using JsonDocument document = StrictJson.Parse(envelopeBytes);
            Dictionary<string, JsonElement> envelope = StrictJson.RequireObject(
                document.RootElement,
                "schema", "grant", "signatureAlgorithm", "verificationKeyIdSha256",
                "signatureBase64");
            StrictJson.RequireLiteral(envelope["schema"], EnvelopeSchema);
            StrictJson.RequireLiteral(envelope["signatureAlgorithm"], SignatureAlgorithm);
            if (!FixedEquals(
                    StrictJson.RequireSha256(envelope["verificationKeyIdSha256"]),
                    _verificationKeyIdSha256))
            {
                throw new OperatorException(OperatorReason.ApprovalRequired);
            }

            Dictionary<string, JsonElement> grant = StrictJson.RequireObject(
                envelope["grant"],
                "schema", "scope", "grantId", "issuedAtUtc", "expiresAtUtc", "maxRuns",
                "sourceCommit", "sourceTree", "observerSourceCommit", "observerSourceTree",
                "pinSetSha256", "preapprovalEvidenceSha256", "proofOperationsSha256");
            StrictJson.RequireLiteral(grant["schema"], GrantSchema);
            StrictJson.RequireLiteral(grant["scope"], Scope);
            string grantId = StrictJson.RequireRunId(grant["grantId"]);
            if (StrictJson.RequireInteger(grant["maxRuns"], 1, 1) != 1)
            {
                throw new OperatorException(OperatorReason.ApprovalRequired);
            }

            DateTimeOffset issuedAt = ParseUtc(grant["issuedAtUtc"]);
            DateTimeOffset expiresAt = ParseUtc(grant["expiresAtUtc"]);
            DateTimeOffset utcNow = nowUtc.ToUniversalTime();
            if (expiresAt <= issuedAt || expiresAt - issuedAt > MaximumLifetime ||
                issuedAt > utcNow + MaximumClockSkew || expiresAt <= utcNow)
            {
                throw new OperatorException(OperatorReason.ApprovalRequired);
            }

            RequireGitObjectEqual(grant["sourceCommit"], expected.SourceCommit);
            RequireGitObjectEqual(grant["sourceTree"], expected.SourceTree);
            RequireGitObjectEqual(
                grant["observerSourceCommit"], expected.ObserverSourceCommit);
            RequireGitObjectEqual(grant["observerSourceTree"], expected.ObserverSourceTree);
            RequireSha256Equal(grant["pinSetSha256"], expected.PinSetSha256);
            RequireSha256Equal(
                grant["preapprovalEvidenceSha256"], expected.PreapprovalEvidenceSha256);
            RequireSha256Equal(
                grant["proofOperationsSha256"], expected.ProofOperationsSha256);

            byte[] signature;
            try
            {
                signature = Convert.FromBase64String(
                    StrictJson.RequireString(envelope["signatureBase64"], 128));
            }
            catch (FormatException)
            {
                throw new OperatorException(OperatorReason.ApprovalRequired);
            }
            byte[] canonical = StrictJson.Canonicalize(envelope["grant"]);
            try
            {
                using ECDsa key = ECDsa.Create();
                key.ImportSubjectPublicKeyInfo(_subjectPublicKeyInfo, out _);
                if (signature.Length != 64 || !key.VerifyData(
                        canonical,
                        signature,
                        HashAlgorithmName.SHA256,
                        DSASignatureFormat.IeeeP1363FixedFieldConcatenation))
                {
                    throw new OperatorException(OperatorReason.ApprovalRequired);
                }
                return new VerifiedDetachedOwnerGrant(
                    grantId,
                    StrictJson.Sha256Hex(canonical));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(signature);
                CryptographicOperations.ZeroMemory(canonical);
            }
        }
        catch (OperatorException exception) when (
            exception.Reason is OperatorReason.InvalidRequest or OperatorReason.BindingMismatch)
        {
            throw new OperatorException(OperatorReason.ApprovalRequired);
        }
    }

    private static DateTimeOffset ParseUtc(JsonElement element)
    {
        string value = StrictJson.RequireString(element, 32);
        if (!DateTimeOffset.TryParseExact(
                value,
                "yyyy-MM-dd'T'HH:mm:ss'Z'",
                CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal,
                out DateTimeOffset parsed))
        {
            throw new OperatorException(OperatorReason.ApprovalRequired);
        }
        return parsed;
    }

    private static void RequireGitObjectEqual(JsonElement element, string expected)
    {
        string actual = StrictJson.RequireGitObject(element);
        if (!ContractPatterns.IsGitObject(expected) || !FixedEquals(actual, expected))
        {
            throw new OperatorException(OperatorReason.BindingMismatch);
        }
    }

    private static void RequireSha256Equal(JsonElement element, string expected)
    {
        string actual = StrictJson.RequireSha256(element);
        if (!ContractPatterns.IsSha256(expected) || !FixedEquals(actual, expected))
        {
            throw new OperatorException(OperatorReason.BindingMismatch);
        }
    }

    private static bool FixedEquals(string left, string right)
    {
        byte[] leftBytes = Encoding.ASCII.GetBytes(left);
        byte[] rightBytes = Encoding.ASCII.GetBytes(right);
        try
        {
            return CryptographicOperations.FixedTimeEquals(leftBytes, rightBytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(leftBytes);
            CryptographicOperations.ZeroMemory(rightBytes);
        }
    }
}
