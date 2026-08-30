using System.Security.Cryptography;
using Wvac.ProtectedReceipts;

namespace Wvac.ProofOperator;

internal sealed record OwnerTrustHardwareEvidenceV1(
    bool TwoElevatedSamplesConcordant,
    bool Administrator,
    bool Tpm20ReadSucceeded,
    bool Tpm20Present,
    bool PlatformCryptoProviderReadSucceeded,
    bool PlatformCryptoProviderPresent,
    bool PlatformCryptoProviderP256Supported,
    bool RetirementAnchorReadSucceeded,
    bool RetirementAnchorSupported);

internal enum OwnerTrustPathKindV1
{
    Missing,
    File,
    Directory,
}

internal static class OwnerTrustReadOnlyPathProbeV1
{
    internal static OwnerTrustPathKindV1 Probe(string path)
    {
        try
        {
            FileAttributes attributes = File.GetAttributes(path);
            if ((attributes & FileAttributes.ReparsePoint) != 0)
            {
                throw new OperatorException(OperatorReason.ApprovalRequired);
            }
            return (attributes & FileAttributes.Directory) != 0
                ? OwnerTrustPathKindV1.Directory
                : OwnerTrustPathKindV1.File;
        }
        catch (FileNotFoundException)
        {
            return OwnerTrustPathKindV1.Missing;
        }
        catch (DirectoryNotFoundException)
        {
            return OwnerTrustPathKindV1.Missing;
        }
        catch (Exception exception) when (
            exception is IOException or UnauthorizedAccessException or
                CryptographicException)
        {
            throw new OperatorException(OperatorReason.ApprovalRequired);
        }
    }

    internal static void RequireExistingDirectoryComponentsSafe(string path)
    {
        Stack<string> components = new();
        DirectoryInfo? cursor = new(Path.GetFullPath(path));
        while (cursor is not null)
        {
            components.Push(cursor.FullName);
            cursor = cursor.Parent;
        }
        while (components.Count > 0)
        {
            OwnerTrustPathKindV1 kind = Probe(components.Pop());
            if (kind == OwnerTrustPathKindV1.Missing)
            {
                return;
            }
            if (kind != OwnerTrustPathKindV1.Directory)
            {
                throw new OperatorException(OperatorReason.ApprovalRequired);
            }
        }
    }
}

internal interface IOwnerTrustReadOnlyInspectorV1
{
    OwnerTrustEnvironmentSnapshotV1 Inspect();
}

internal sealed class ProductionOwnerTrustDryRunV1
{
    private readonly IOwnerTrustReadOnlyInspectorV1 _inspector;

    internal ProductionOwnerTrustDryRunV1(IOwnerTrustReadOnlyInspectorV1 inspector)
    {
        _inspector = inspector ?? throw new ArgumentNullException(nameof(inspector));
    }

    internal OwnerTrustEnvironmentSnapshotV1 Inspect() => _inspector.Inspect();

    internal OwnerTrustPreparationResultV1 Prepare(OwnerTrustOperationV1 operation) =>
        ProductionOwnerTrustPreparationV1.Prepare(operation, Inspect());

    internal OwnerTrustPreparationResultV1 DryRun(OwnerTrustOperationV1 operation) =>
        Prepare(operation);
}

internal sealed class ProductionOwnerTrustReadOnlyInspectorV1 :
    IOwnerTrustReadOnlyInspectorV1
{
    private const string ManualDirectoryName = "manual";
    private readonly OwnerTrustHardwareEvidenceV1 _hardware;

    internal ProductionOwnerTrustReadOnlyInspectorV1(
        OwnerTrustHardwareEvidenceV1 hardware)
    {
        _hardware = hardware ?? throw new ArgumentNullException(nameof(hardware));
    }

    public OwnerTrustEnvironmentSnapshotV1 Inspect()
    {
        if (!OperatingSystem.IsWindows())
        {
            return Unknown();
        }

        bool inspectionComplete = true;
        bool storageSafe = true;
        bool trustRootStateKnown = false;
        bool trustRootPresent = false;
        bool trustRootValid = false;
        bool keyStateKnown = false;
        bool keyPresent = false;
        bool keyMatchesTrust = false;
        bool activeLeasePresent = false;
        bool consumedClaimPresent = false;
        bool productionRunRootPresent = false;
        bool ambiguousResidue = false;
        OwnerApprovalTrustRootV1? trustRoot = null;

        try
        {
            OwnerApprovalTrustRootFileV1 trustRootFile =
                OwnerApprovalTrustRootFileV1.CreateProduction();
            string trustDirectory = trustRootFile.RootPath;
            string trustPath = Path.Combine(
                trustDirectory,
                OwnerApprovalTrustRootFileV1.TrustRootFileName);
            string parent = Directory.GetParent(trustDirectory)?.FullName ??
                throw new OperatorException(OperatorReason.ApprovalRequired);
            string manualPath = Path.Combine(parent, ManualDirectoryName);
            string lockPath = Path.Combine(trustDirectory, "trust-root.update.lock");

            trustRootFile.RequireLocalFixedStorage();
            OwnerTrustReadOnlyPathProbeV1
                .RequireExistingDirectoryComponentsSafe(trustDirectory);
            OwnerTrustPathKindV1 parentKind =
                OwnerTrustReadOnlyPathProbeV1.Probe(parent);
            if (parentKind == OwnerTrustPathKindV1.File)
            {
                throw new OperatorException(OperatorReason.ApprovalRequired);
            }
            if (parentKind == OwnerTrustPathKindV1.Directory)
            {
                ProtectedAcl.VerifyDirectory(parent);
            }

            OwnerTrustPathKindV1 trustDirectoryKind =
                OwnerTrustReadOnlyPathProbeV1.Probe(trustDirectory);
            if (trustDirectoryKind == OwnerTrustPathKindV1.File)
            {
                throw new OperatorException(OperatorReason.ApprovalRequired);
            }
            if (trustDirectoryKind == OwnerTrustPathKindV1.Directory)
            {
                ProtectedAcl.VerifyDirectory(trustDirectory);
                ambiguousResidue |= HasUnexpectedTrustEntry(trustDirectory);
                OwnerTrustPathKindV1 trustKind =
                    OwnerTrustReadOnlyPathProbeV1.Probe(trustPath);
                if (trustKind == OwnerTrustPathKindV1.Directory)
                {
                    ambiguousResidue = true;
                }
                trustRootPresent = trustKind == OwnerTrustPathKindV1.File;
                if (trustRootPresent)
                {
                    try
                    {
                        trustRoot = trustRootFile.Load();
                        trustRootValid = true;
                    }
                    catch (OperatorException)
                    {
                        trustRootValid = false;
                    }
                    activeLeasePresent = HasActiveTrustLease(trustPath);
                }

                OwnerTrustPathKindV1 lockKind =
                    OwnerTrustReadOnlyPathProbeV1.Probe(lockPath);
                if (lockKind == OwnerTrustPathKindV1.Directory)
                {
                    ambiguousResidue = true;
                }
                else if (lockKind == OwnerTrustPathKindV1.File)
                {
                    ProtectedAcl.VerifyFile(lockPath);
                    activeLeasePresent |= HasActiveTrustLease(lockPath);
                    ambiguousResidue |= !trustRootPresent;
                }

                string claimsPath = trustRootFile.ClaimsPath;
                OwnerTrustPathKindV1 claimsKind =
                    OwnerTrustReadOnlyPathProbeV1.Probe(claimsPath);
                if (claimsKind == OwnerTrustPathKindV1.File)
                {
                    ambiguousResidue = true;
                }
                if (claimsKind == OwnerTrustPathKindV1.Directory)
                {
                    ProtectedAcl.VerifyDirectory(claimsPath);
                    consumedClaimPresent = Directory
                        .EnumerateFileSystemEntries(claimsPath)
                        .Any();
                }
            }
            trustRootStateKnown = true;

            OwnerTrustPathKindV1 manualKind =
                OwnerTrustReadOnlyPathProbeV1.Probe(manualPath);
            if (manualKind == OwnerTrustPathKindV1.File)
            {
                ambiguousResidue = true;
            }
            productionRunRootPresent = manualKind == OwnerTrustPathKindV1.Directory;
            if (productionRunRootPresent)
            {
                OwnerTrustReadOnlyPathProbeV1
                    .RequireExistingDirectoryComponentsSafe(manualPath);
                ProtectedAcl.VerifyDirectory(manualPath);
            }
            if (parentKind == OwnerTrustPathKindV1.Directory)
            {
                ambiguousResidue |= HasProductionRunSiblingResidue(parent);
            }

            var provider = new CngProvider(OwnerTrustKeyPolicyV1.ProviderName);
            keyPresent = CngKey.Exists(
                OwnerTrustKeyPolicyV1.KeyName,
                provider,
                CngKeyOpenOptions.UserKey);
            if (keyPresent)
            {
                using OwnerTrustSigningKeyLeaseV1 lease =
                    new ProductionOwnerTrustSigningKeyProviderV1().Open();
                byte[] publicKey = lease.Key.ExportSubjectPublicKeyInfo();
                try
                {
                    keyMatchesTrust = trustRoot is not null &&
                        OwnerApprovalTrustRootV1.FixedEquals(
                            StrictJson.Sha256Hex(publicKey),
                            trustRoot.VerificationKeyIdSha256);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(publicKey);
                }
            }
            keyStateKnown = true;
        }
        catch (Exception exception) when (
            exception is OperatorException or ReceiptException or IOException or
                UnauthorizedAccessException or CryptographicException)
        {
            inspectionComplete = false;
            storageSafe = false;
        }

        inspectionComplete &= _hardware.TwoElevatedSamplesConcordant &&
            _hardware.Tpm20ReadSucceeded &&
            _hardware.PlatformCryptoProviderReadSucceeded;
        return new OwnerTrustEnvironmentSnapshotV1(
            inspectionComplete,
            _hardware.Administrator,
            storageSafe,
            _hardware.Tpm20Present,
            _hardware.PlatformCryptoProviderPresent,
            _hardware.PlatformCryptoProviderP256Supported,
            _hardware.RetirementAnchorReadSucceeded,
            _hardware.RetirementAnchorSupported,
            trustRootStateKnown,
            trustRootPresent,
            trustRootValid,
            keyStateKnown,
            keyPresent,
            keyMatchesTrust,
            activeLeasePresent,
            consumedClaimPresent,
            productionRunRootPresent,
            ambiguousResidue);
    }

    private static bool HasActiveTrustLease(string trustPath)
    {
        try
        {
            using FileStream exclusiveRead = new(
                trustPath,
                FileMode.Open,
                FileAccess.Read,
                FileShare.None,
                1,
                FileOptions.SequentialScan);
            return false;
        }
        catch (IOException exception) when (
            (exception.HResult & 0xffff) is 32 or 33)
        {
            return true;
        }
    }

    private static bool HasUnexpectedTrustEntry(string trustDirectory)
    {
        HashSet<string> allowed = new(StringComparer.OrdinalIgnoreCase)
        {
            OwnerApprovalTrustRootFileV1.TrustRootFileName,
            OwnerApprovalTrustRootFileV1.ClaimsDirectoryName,
            "trust-root.update.lock",
        };
        return Directory.EnumerateFileSystemEntries(trustDirectory)
            .Select(Path.GetFileName)
            .Any(name => string.IsNullOrWhiteSpace(name) || !allowed.Contains(name));
    }

    private static bool HasProductionRunSiblingResidue(string parent) =>
        Directory.EnumerateFileSystemEntries(parent)
            .Select(Path.GetFileName)
            .OfType<string>()
            .Any(static name =>
                string.Equals(name, "manual.cleanup-v2", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(name, "manual.init-cleanup-v2",
                    StringComparison.OrdinalIgnoreCase) ||
                name.StartsWith("manual.init-cleanup-v4-",
                    StringComparison.OrdinalIgnoreCase) ||
                name.StartsWith("manual.init-staging-v4-",
                    StringComparison.OrdinalIgnoreCase));

    private OwnerTrustEnvironmentSnapshotV1 Unknown() => new(
        InspectionComplete: false,
        Administrator: false,
        StorageSafe: false,
        Tpm20Present: false,
        PlatformCryptoProviderPresent: false,
        PlatformCryptoProviderP256Supported: false,
        RetirementAnchorReadSucceeded: false,
        RetirementAnchorSupported: false,
        TrustRootStateKnown: false,
        TrustRootPresent: false,
        TrustRootValid: false,
        KeyStateKnown: false,
        KeyPresent: false,
        KeyMatchesTrust: false,
        ActiveLeasePresent: false,
        ConsumedClaimPresent: false,
        ProductionRunRootPresent: false,
        AmbiguousResidue: true);
}
