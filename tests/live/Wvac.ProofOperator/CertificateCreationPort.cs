using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Wvac.ProtectedReceipts;

namespace Wvac.ProofOperator;

internal enum CertificateCreationReadbackState
{
    Complete,
    Partial,
    Unknown,
}

internal sealed record CertificateCreationObservation(
    CertificateCreationReadbackState State,
    PartialCertificateRealizationV2 Realization,
    string EvidenceSha256)
{
    internal bool Complete => State == CertificateCreationReadbackState.Complete;

    public override string ToString() => nameof(CertificateCreationObservation);
}

internal interface ICertificateCreationPort
{
    CertificateCreationObservation CreateOnceAndReadBack(StoredManifest manifest);

    CertificateCreationObservation ReadBack(StoredManifest manifest);
}

internal sealed class UnavailableCertificateCreationPort : ICertificateCreationPort
{
    internal static UnavailableCertificateCreationPort Instance { get; } = new();

    private UnavailableCertificateCreationPort()
    {
    }

    public CertificateCreationObservation CreateOnceAndReadBack(StoredManifest manifest) =>
        throw new OperatorException(OperatorReason.MutationNotImplemented);

    public CertificateCreationObservation ReadBack(StoredManifest manifest) =>
        throw new OperatorException(OperatorReason.MutationNotImplemented);
}

internal sealed record CertificateCreationBinding(
    string RunId,
    string Subject,
    string FriendlyName,
    string KeyContainerName)
{
    internal static CertificateCreationBinding FromManifest(StoredManifest manifest)
    {
        ArgumentNullException.ThrowIfNull(manifest);
        if (!Guid.TryParseExact(manifest.RunId, "D", out Guid runId) ||
            runId.Version != 4)
        {
            throw new OperatorException(OperatorReason.ProcessRejected);
        }

        return new CertificateCreationBinding(
            manifest.RunId,
            $"CN=WVAC Test {manifest.RunId}",
            $"WVAC Test {manifest.RunId}",
            BindingDigests.CertificateKeyContainerName(manifest.RunId));
    }

    public override string ToString() => nameof(CertificateCreationBinding);
}

internal interface ICertificateCreationNativeApi
{
    PartialCertificateRealizationV2 ReadBack(CertificateCreationBinding binding);

    void CreateMyCertificate(
        CertificateCreationBinding binding,
        DateTimeOffset notBefore,
        DateTimeOffset notAfter);

    void AddPublicCertificateCopy(
        CertificateCreationBinding binding,
        StoreName storeName);
}

internal interface ICertificateCreationClock
{
    DateTimeOffset UtcNow { get; }
}

internal sealed class SystemCertificateCreationClock : ICertificateCreationClock
{
    internal static SystemCertificateCreationClock Instance { get; } = new();

    private SystemCertificateCreationClock()
    {
    }

    public DateTimeOffset UtcNow => DateTimeOffset.UtcNow;
}

internal sealed class WindowsCertificateCreationPort : ICertificateCreationPort
{
    private readonly ICertificateCreationNativeApi _nativeApi;
    private readonly ICertificateCreationClock _clock;

    internal WindowsCertificateCreationPort()
        : this(
            new WindowsCertificateCreationNativeApi(),
            SystemCertificateCreationClock.Instance)
    {
    }

    internal WindowsCertificateCreationPort(
        ICertificateCreationNativeApi nativeApi,
        ICertificateCreationClock clock)
    {
        _nativeApi = nativeApi ?? throw new ArgumentNullException(nameof(nativeApi));
        _clock = clock ?? throw new ArgumentNullException(nameof(clock));
    }

    internal bool UsesExactProductionDependencies() =>
        _nativeApi.GetType() == typeof(WindowsCertificateCreationNativeApi) &&
        _clock.GetType() == typeof(SystemCertificateCreationClock);

    public CertificateCreationObservation CreateOnceAndReadBack(StoredManifest manifest)
    {
        CertificateCreationBinding binding = CertificateCreationBinding.FromManifest(manifest);
        CertificateCreationObservation before = Observe(binding);
        if (before.State == CertificateCreationReadbackState.Unknown ||
            AnyPresent(before.Realization))
        {
            return Unknown(binding);
        }

        DateTimeOffset notBefore = _clock.UtcNow.AddMinutes(-5);
        DateTimeOffset notAfter = notBefore.AddDays(2);
        try
        {
            _nativeApi.CreateMyCertificate(binding, notBefore, notAfter);
            _nativeApi.AddPublicCertificateCopy(binding, StoreName.Root);
            _nativeApi.AddPublicCertificateCopy(binding, StoreName.TrustedPublisher);
        }
        catch
        {
            // The exact operation is never repeated in this process. Fresh
            // read-back below determines whether a strict full or partial
            // rollback selector can be journaled.
        }

        return Observe(binding);
    }

    public CertificateCreationObservation ReadBack(StoredManifest manifest) =>
        Observe(CertificateCreationBinding.FromManifest(manifest));

    private CertificateCreationObservation Observe(CertificateCreationBinding binding)
    {
        try
        {
            PartialCertificateRealizationV2 realization = _nativeApi.ReadBack(binding);
            if (!ValidShape(realization))
            {
                return Unknown(binding);
            }

            CertificateCreationReadbackState state = FullyPresent(realization)
                ? CertificateCreationReadbackState.Complete
                : CertificateCreationReadbackState.Partial;
            return new CertificateCreationObservation(
                state,
                realization,
                EvidenceSha256(binding, realization, state));
        }
        catch
        {
            return Unknown(binding);
        }
    }

    private static CertificateCreationObservation Unknown(
        CertificateCreationBinding binding)
    {
        var realization = new PartialCertificateRealizationV2(
            keyPresent: false,
            myStorePresent: false,
            rootStorePresent: false,
            trustedPublisherStorePresent: false,
            thumbprint: null,
            publicDerSha256: null);
        return new CertificateCreationObservation(
            CertificateCreationReadbackState.Unknown,
            realization,
            EvidenceSha256(binding, realization, CertificateCreationReadbackState.Unknown));
    }

    private static bool ValidShape(PartialCertificateRealizationV2 value)
    {
        bool certificatePresent = value.MyStorePresent ||
            value.RootStorePresent || value.TrustedPublisherStorePresent;
        return (!certificatePresent || value.KeyPresent) &&
            (!value.RootStorePresent || value.MyStorePresent) &&
            (!value.TrustedPublisherStorePresent || value.RootStorePresent) &&
            (certificatePresent
                ? value.Thumbprint is not null &&
                  IsCertificateThumbprint(value.Thumbprint) &&
                  value.PublicDerSha256 is not null &&
                  ContractPatterns.IsSha256(value.PublicDerSha256!)
                : value.Thumbprint is null && value.PublicDerSha256 is null);
    }

    private static bool FullyPresent(PartialCertificateRealizationV2 value) =>
        value.KeyPresent && value.MyStorePresent && value.RootStorePresent &&
        value.TrustedPublisherStorePresent;

    private static bool IsCertificateThumbprint(string value) =>
        value.Length == 40 && value.All(static character =>
            character is >= '0' and <= '9' or >= 'A' and <= 'F');

    private static bool AnyPresent(PartialCertificateRealizationV2 value) =>
        value.KeyPresent || value.MyStorePresent || value.RootStorePresent ||
        value.TrustedPublisherStorePresent;

    private static string EvidenceSha256(
        CertificateCreationBinding binding,
        PartialCertificateRealizationV2 realization,
        CertificateCreationReadbackState state)
    {
        JsonElement evidence = StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["schema"] = "WVAC_CERTIFICATE_CREATION_READBACK_V1",
            ["runBindingSha256"] = BindingDigests.Utf8(binding.RunId),
            ["state"] = state switch
            {
                CertificateCreationReadbackState.Complete => "complete",
                CertificateCreationReadbackState.Partial => "partial",
                CertificateCreationReadbackState.Unknown => "unknown",
                _ => "invalid",
            },
            ["keyPresent"] = realization.KeyPresent,
            ["myStorePresent"] = realization.MyStorePresent,
            ["rootStorePresent"] = realization.RootStorePresent,
            ["trustedPublisherStorePresent"] =
                realization.TrustedPublisherStorePresent,
            ["certificateIdentityPresent"] = realization.Thumbprint is not null,
        });
        byte[] canonical = StrictJson.Canonicalize(evidence);
        try
        {
            return StrictJson.Sha256Hex(canonical);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(canonical);
        }
    }
}

internal sealed class WindowsCertificateCreationNativeApi : ICertificateCreationNativeApi
{
    private static readonly CngProvider Provider =
        CngProvider.MicrosoftSoftwareKeyStorageProvider;
    private static readonly Oid CodeSigningEku = new("1.3.6.1.5.5.7.3.3");

    public void CreateMyCertificate(
        CertificateCreationBinding binding,
        DateTimeOffset notBefore,
        DateTimeOffset notAfter)
    {
        ArgumentNullException.ThrowIfNull(binding);
        if (notAfter - notBefore != TimeSpan.FromDays(2) ||
            CngKey.Exists(
                binding.KeyContainerName,
                Provider,
                CngKeyOpenOptions.MachineKey))
        {
            throw new OperatorException(OperatorReason.ProcessRejected);
        }

        var creation = new CngKeyCreationParameters
        {
            ExportPolicy = CngExportPolicies.None,
            KeyCreationOptions = CngKeyCreationOptions.MachineKey,
            KeyUsage = CngKeyUsages.Signing,
            Provider = Provider,
        };
        creation.Parameters.Add(new CngProperty(
            "Length",
            BitConverter.GetBytes(3072),
            CngPropertyOptions.None));

        using CngKey key = CngKey.Create(
            CngAlgorithm.Rsa,
            binding.KeyContainerName,
            creation);
        using var rsa = new RSACng(key);
        var request = new CertificateRequest(
            new X500DistinguishedName(binding.Subject),
            rsa,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(
            certificateAuthority: false,
            hasPathLengthConstraint: false,
            pathLengthConstraint: 0,
            critical: true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(
            X509KeyUsageFlags.DigitalSignature,
            critical: true));
        var eku = new OidCollection { CodeSigningEku };
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            eku,
            critical: true));

        using X509Certificate2 certificate = request.CreateSelfSigned(
            notBefore,
            notAfter);
        certificate.FriendlyName = binding.FriendlyName;
        using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadWrite | OpenFlags.OpenExistingOnly);
        store.Add(certificate);
    }

    public void AddPublicCertificateCopy(
        CertificateCreationBinding binding,
        StoreName storeName)
    {
        ArgumentNullException.ThrowIfNull(binding);
        if (storeName is not (StoreName.Root or StoreName.TrustedPublisher))
        {
            throw new OperatorException(OperatorReason.ProcessRejected);
        }

        using X509Certificate2 source = FindExactMyCertificate(binding);
        using X509Certificate2 publicCopy =
            X509CertificateLoader.LoadCertificate(source.RawData);
        publicCopy.FriendlyName = binding.FriendlyName;
        using var target = new X509Store(storeName, StoreLocation.LocalMachine);
        target.Open(OpenFlags.ReadWrite | OpenFlags.OpenExistingOnly);
        target.Add(publicCopy);
    }

    public PartialCertificateRealizationV2 ReadBack(
        CertificateCreationBinding binding)
    {
        ArgumentNullException.ThrowIfNull(binding);
        bool keyPresent = CngKey.Exists(
            binding.KeyContainerName,
            Provider,
            CngKeyOpenOptions.MachineKey);
        if (keyPresent)
        {
            using CngKey key = CngKey.Open(
                binding.KeyContainerName,
                Provider,
                CngKeyOpenOptions.MachineKey);
            ValidateKey(key, binding);
        }

        using X509Certificate2? my = FindOptionalMyCertificate(binding);
        if (my is not null && !keyPresent)
        {
            throw new OperatorException(OperatorReason.ProcessRejected);
        }

        string? thumbprint = my is null
            ? null
            : NormalizeThumbprint(my.Thumbprint);
        string? publicDerSha256 = my is null
            ? null
            : Convert.ToHexString(SHA256.HashData(my.RawData));
        bool rootPresent;
        bool trustedPublisherPresent;
        if (my is null)
        {
            if (HasSubjectCandidate(StoreName.Root, binding) ||
                HasSubjectCandidate(StoreName.TrustedPublisher, binding))
            {
                throw new OperatorException(OperatorReason.ProcessRejected);
            }
            rootPresent = false;
            trustedPublisherPresent = false;
        }
        else
        {
            rootPresent = ReadPublicCopy(
                StoreName.Root,
                binding,
                thumbprint!,
                publicDerSha256!);
            trustedPublisherPresent = ReadPublicCopy(
                StoreName.TrustedPublisher,
                binding,
                thumbprint!,
                publicDerSha256!);
        }
        if (trustedPublisherPresent && !rootPresent)
        {
            throw new OperatorException(OperatorReason.ProcessRejected);
        }

        return new PartialCertificateRealizationV2(
            keyPresent,
            myStorePresent: my is not null,
            rootPresent,
            trustedPublisherPresent,
            thumbprint,
            publicDerSha256);
    }

    private static X509Certificate2 FindExactMyCertificate(
        CertificateCreationBinding binding) =>
        FindOptionalMyCertificate(binding) ??
            throw new OperatorException(OperatorReason.ProcessRejected);

    private static X509Certificate2? FindOptionalMyCertificate(
        CertificateCreationBinding binding)
    {
        using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
        X509Certificate2[] candidates = store.Certificates
            .Where(certificate => string.Equals(
                certificate.SubjectName.Name,
                binding.Subject,
                StringComparison.Ordinal))
            .ToArray();
        try
        {
            if (candidates.Length == 0)
            {
                return null;
            }
            if (candidates.Length != 1)
            {
                throw new OperatorException(OperatorReason.ProcessRejected);
            }

            X509Certificate2 candidate = candidates[0];
            ValidateMyCertificate(candidate, binding);
            candidates[0] = null!;
            return candidate;
        }
        finally
        {
            foreach (X509Certificate2? candidate in candidates)
            {
                candidate?.Dispose();
            }
        }
    }

    private static void ValidateMyCertificate(
        X509Certificate2 certificate,
        CertificateCreationBinding binding)
    {
        if (!certificate.HasPrivateKey ||
            !string.Equals(certificate.FriendlyName, binding.FriendlyName,
                StringComparison.Ordinal) ||
            !string.Equals(certificate.SignatureAlgorithm.Value,
                "1.2.840.113549.1.1.11", StringComparison.Ordinal) ||
            certificate.NotAfter.ToUniversalTime() -
                certificate.NotBefore.ToUniversalTime() != TimeSpan.FromDays(2))
        {
            throw new OperatorException(OperatorReason.ProcessRejected);
        }

        using RSA? rsa = certificate.GetRSAPrivateKey();
        if (rsa is not RSACng rsaCng ||
            !string.Equals(rsaCng.Key.KeyName, binding.KeyContainerName,
                StringComparison.Ordinal))
        {
            throw new OperatorException(OperatorReason.ProcessRejected);
        }
        ValidateKey(rsaCng.Key, binding);

        X509KeyUsageExtension? keyUsage = certificate.Extensions
            .OfType<X509KeyUsageExtension>().SingleOrDefault();
        X509EnhancedKeyUsageExtension? enhanced = certificate.Extensions
            .OfType<X509EnhancedKeyUsageExtension>().SingleOrDefault();
        X509BasicConstraintsExtension? constraints = certificate.Extensions
            .OfType<X509BasicConstraintsExtension>().SingleOrDefault();
        if (keyUsage?.KeyUsages != X509KeyUsageFlags.DigitalSignature ||
            enhanced is null || enhanced.EnhancedKeyUsages.Count != 1 ||
            enhanced.EnhancedKeyUsages[0]?.Value != CodeSigningEku.Value ||
            constraints is null || constraints.CertificateAuthority)
        {
            throw new OperatorException(OperatorReason.ProcessRejected);
        }
    }

    private static void ValidateKey(
        CngKey key,
        CertificateCreationBinding binding)
    {
        using var rsa = new RSACng(key);
        if (!key.IsMachineKey ||
            !string.Equals(key.KeyName, binding.KeyContainerName,
                StringComparison.Ordinal) ||
            key.Provider != Provider ||
            key.AlgorithmGroup != CngAlgorithmGroup.Rsa ||
            rsa.KeySize != 3072 ||
            key.ExportPolicy != CngExportPolicies.None ||
            key.KeyUsage != CngKeyUsages.Signing)
        {
            throw new OperatorException(OperatorReason.ProcessRejected);
        }
    }

    private static bool ReadPublicCopy(
        StoreName storeName,
        CertificateCreationBinding binding,
        string thumbprint,
        string publicDerSha256)
    {
        using var store = new X509Store(storeName, StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
        X509Certificate2[] candidates = store.Certificates
            .Where(certificate => string.Equals(
                certificate.SubjectName.Name,
                binding.Subject,
                StringComparison.Ordinal))
            .ToArray();
        try
        {
            if (candidates.Length == 0)
            {
                return false;
            }
            if (candidates.Length != 1)
            {
                throw new OperatorException(OperatorReason.ProcessRejected);
            }

            X509Certificate2 candidate = candidates[0];
            if (candidate.HasPrivateKey ||
                !string.Equals(candidate.FriendlyName, binding.FriendlyName,
                    StringComparison.Ordinal) ||
                !string.Equals(NormalizeThumbprint(candidate.Thumbprint), thumbprint,
                    StringComparison.Ordinal) ||
                !string.Equals(
                    Convert.ToHexString(SHA256.HashData(candidate.RawData)),
                    publicDerSha256,
                    StringComparison.Ordinal))
            {
                throw new OperatorException(OperatorReason.ProcessRejected);
            }
            return true;
        }
        finally
        {
            foreach (X509Certificate2 candidate in candidates)
            {
                candidate.Dispose();
            }
        }
    }

    private static bool HasSubjectCandidate(
        StoreName storeName,
        CertificateCreationBinding binding)
    {
        using var store = new X509Store(storeName, StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
        X509Certificate2[] certificates = store.Certificates.ToArray();
        try
        {
            return certificates.Any(certificate => string.Equals(
                certificate.SubjectName.Name,
                binding.Subject,
                StringComparison.Ordinal));
        }
        finally
        {
            foreach (X509Certificate2 certificate in certificates)
            {
                certificate.Dispose();
            }
        }
    }

    private static string NormalizeThumbprint(string thumbprint) =>
        thumbprint.Replace(" ", string.Empty, StringComparison.Ordinal)
            .ToUpperInvariant();
}
