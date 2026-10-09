using System.Diagnostics;
using System.Globalization;
using System.IO.Pipes;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Win32.SafeHandles;
using Wvac.ProtectedReceipts;

namespace Wvac.ProofOperator;

internal enum FixedExecutable
{
    WindowsPowerShell,
    Node,
    ProtectedReceipts,
    LiveAudio,
    ProofOperator,
    DevGen,
    PnpUtil,
    BcdEdit,
    Inf2Cat,
    SignTool,
}

internal enum FixedProcessOperation
{
    CollectPins,
    CollectReadiness,
    CollectPrivateSecurityReadback,
    AddRootDevice,
    AddDriverPackage,
    DeleteDriverPackage,
    SignRunCopySys,
    RegenerateRunCopyCatalog,
    SignRunCopyCatalog,
    VerifyRunCopySysSignature,
    VerifyRunCopyCatalogSignature,
    VerifyRunCopySysCatalogMembership,
    VerifyRunCopyInfCatalogMembership,
    EnableTestSigning,
    RestoreTestSigningAbsent,
    RestoreTestSigningExplicitOff,
    SuspendBitLockerSystemVolume,
    ResumeBitLockerSystemVolume,
    ProtectedReceiptsRootAbsent,
    ProtectedReceiptsSelftest,
    LiveAudioSnapshotDigest,
    LiveAudioAttestedProbe,
    LiveAudioTrialVerify,
    LiveAudioFirstSound,
    LiveAudioProbe,
    LiveAudioTargetAbsentAttestorSmoke,
    LiveAudioOrdinaryAudioSmoke,
    LiveAudioSelftest,
    ChappyObserverPreflight,
    ChappyInstallObserver,
    ChappyTrialObserver,
    // These three fixed request shapes are available only to pure/source verification.
    // ProductionFixedProcessBindingCatalog deliberately issues no session capability for them.
    WvacCoreTests,
    WvacNativeTests,
    ChappyTests,
    NativeSmokeRoundTrip,
    NativeSmokeTimeout,
    NativeSmokeCancellation,
    // Dedicated read-only getter SOURCE shape. No production session capability is issued.
    CollectWitnessedSecurityData,
}

internal sealed class FixedProcessRequest
{
    internal FixedProcessRequest(
        FixedProcessOperation operation,
        FixedExecutable executable,
        IEnumerable<string> arguments,
        ReadOnlySpan<byte> stdin,
        int maximumStdinBytes,
        int maximumStdoutBytes,
        int maximumStderrBytes,
        TimeSpan timeout,
        bool requiresAuditedSecretChannel = false,
        ReadOnlySpan<byte> secret = default,
        string? expectedPinSetSha256 = null)
    {
        Operation = operation;
        Executable = executable;
        Arguments = Array.AsReadOnly(arguments.ToArray());
        Stdin = stdin.ToArray();
        MaximumStdinBytes = maximumStdinBytes;
        MaximumStdoutBytes = maximumStdoutBytes;
        MaximumStderrBytes = maximumStderrBytes;
        Timeout = timeout;
        RequiresAuditedSecretChannel = requiresAuditedSecretChannel;
        Secret = secret.ToArray();
        ExpectedPinSetSha256 = expectedPinSetSha256;
    }

    internal FixedProcessOperation Operation { get; }

    internal FixedExecutable Executable { get; }

    internal IReadOnlyList<string> Arguments { get; }

    internal byte[] Stdin { get; }

    internal int MaximumStdinBytes { get; }

    internal int MaximumStdoutBytes { get; }

    internal int MaximumStderrBytes { get; }

    internal TimeSpan Timeout { get; }

    internal bool RequiresAuditedSecretChannel { get; }

    internal byte[] Secret { get; }

    internal string? ExpectedPinSetSha256 { get; }
}

internal static class FixedProcessCatalog
{
    private sealed record SignedAssetsRequestRegistration(
        string PackageDirectory,
        string? CertificateThumbprint);

    private sealed record InstallRequestRegistration(
        string? RunId,
        string? PackageInfPath,
        string? ObserverRunSetId,
        JsonElement? Selector);

    private sealed record TrialRequestRegistration(
        TrialDefinition Trial,
        string? ObserverRunSetId,
        JsonElement? Selector);

    private static readonly ConditionalWeakTable<FixedProcessRequest,
        SignedAssetsRequestRegistration> SignedAssetsRequests = new();
    private static readonly ConditionalWeakTable<FixedProcessRequest,
        InstallRequestRegistration> InstallRequests = new();
    private static readonly ConditionalWeakTable<FixedProcessRequest,
        TrialRequestRegistration> TrialRequests = new();
    internal const string NativeSmokeChildSchema = "WVAC_PROOF_OPERATOR_NATIVE_SMOKE_CHILD_V1";
    private static readonly string[] PowerShellPrefix =
    [
        "-NoLogo",
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-File",
    ];
    private static readonly string[] PowerShellCommandPrefix =
    [
        "-NoLogo",
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-Command",
    ];
    private const string ResumeBitLockerSystemVolumeCommand =
        "$module=Join-Path $env:SystemRoot 'System32\\WindowsPowerShell\\v1.0\\Modules\\BitLocker\\BitLocker.psd1'; " +
        "Import-Module -Name $module -Force -ErrorAction Stop; " +
        "Resume-BitLocker -MountPoint 'C:' -Confirm:$false -ErrorAction Stop | Out-Null";
    private const string SuspendBitLockerSystemVolumeCommand =
        "$module=Join-Path $env:SystemRoot 'System32\\WindowsPowerShell\\v1.0\\Modules\\BitLocker\\BitLocker.psd1'; " +
        "Import-Module -Name $module -Force -ErrorAction Stop; " +
        "Suspend-BitLocker -MountPoint 'C:' -RebootCount 0 -Confirm:$false -ErrorAction Stop | Out-Null";
    private static readonly byte[] NativeSmokeChallenge =
        Encoding.UTF8.GetBytes("{\"schema\":\"WVAC_PROOF_OPERATOR_NATIVE_SMOKE_STDIN_V1\"}\n");
    private static readonly string[] WvacCoreTestArguments =
    [
        "--test",
        "tests/cable-bank.test.mjs",
        "tests/provenance.test.mjs",
        "tests/source-contract.test.mjs",
        "tests/wvac-endpoint-attestation-contract.test.mjs",
        "tests/wvac-live-audio-contract.test.mjs",
        "tests/wvac-protected-receipts-contract.test.mjs",
        "tests/wvac-readiness.test.mjs",
        "tests/x64-proof-pins.test.mjs",
        "tests/x64-proof-plan.test.mjs",
        "tests/x64-proof-runbook.test.mjs",
        "tests/x64-run-lifecycle.test.mjs",
    ];

    internal static FixedProcessRequest Create(
        FixedProcessOperation operation,
        ReadOnlySpan<byte> secret = default)
    {
        if (operation is FixedProcessOperation.CollectPins or
            FixedProcessOperation.DeleteDriverPackage ||
            IsSignedAssetsOperation(operation) ||
            IsInstallDynamicOperation(operation) ||
            IsTrialDynamicOperation(operation))
        {
            throw new OperatorException(OperatorReason.ProcessRejected);
        }

        FixedProcessRequest request = Expected(operation, secret, expectedPinSetSha256: null);
        if (!Validate(request))
        {
            CryptographicOperations.ZeroMemory(request.Stdin);
            CryptographicOperations.ZeroMemory(request.Secret);
            throw new OperatorException(OperatorReason.ProcessRejected);
        }

        return request;
    }

    internal static FixedProcessRequest CreateCollectPins(string expectedPinSetSha256)
    {
        if (!ContractPatterns.IsSha256(expectedPinSetSha256))
        {
            throw new OperatorException(OperatorReason.ProcessRejected);
        }

        FixedProcessRequest request = Expected(
            FixedProcessOperation.CollectPins,
            [],
            expectedPinSetSha256);
        if (!Validate(request))
        {
            CryptographicOperations.ZeroMemory(request.Stdin);
            throw new OperatorException(OperatorReason.ProcessRejected);
        }

        return request;
    }

    internal static FixedProcessRequest CreateDeleteDriverPackage(string publishedInf)
    {
        if (!ContractPatterns.IsPublishedInf(publishedInf))
        {
            throw new OperatorException(OperatorReason.ProcessRejected);
        }

        FixedProcessRequest request = ExpectedDeleteDriverPackage(publishedInf);
        if (!Validate(request))
        {
            CryptographicOperations.ZeroMemory(request.Stdin);
            CryptographicOperations.ZeroMemory(request.Secret);
            throw new OperatorException(OperatorReason.ProcessRejected);
        }

        return request;
    }

    internal static FixedProcessRequest CreateAddRootDevice(string runId)
    {
        string exactRunId = RequireRunId(runId);
        FixedProcessRequest request = ExpectedAddRootDevice(exactRunId);
        InstallRequests.Add(request, new(exactRunId, null, null, null));
        return Validate(request)
            ? request
            : throw new OperatorException(OperatorReason.ProcessRejected);
    }

    internal static FixedProcessRequest CreateAddDriverPackage(
        ProtectedSignedPackageLease packageLease)
    {
        ArgumentNullException.ThrowIfNull(packageLease);
        string infPath = packageLease.InfPath;
        FixedProcessRequest request = ExpectedAddDriverPackage(infPath);
        InstallRequests.Add(request, new(null, infPath, null, null));
        return Validate(request)
            ? request
            : throw new OperatorException(OperatorReason.ProcessRejected);
    }

    internal static (FixedProcessRequest Request, string RunSetId)
        CreateInstallObserver()
    {
        string runSetId = Guid.NewGuid().ToString("D");
        FixedProcessRequest request = ExpectedInstallObserver(runSetId);
        InstallRequests.Add(request, new(null, null, runSetId, null));
        return Validate(request)
            ? (request, runSetId)
            : throw new OperatorException(OperatorReason.ProcessRejected);
    }

    internal static (FixedProcessRequest Request, string RunSetId)
        CreateTrialObserver(TrialDefinition trial)
    {
        TrialDefinition exactTrial = RequireCanonicalTrial(trial);
        string runSetId = Guid.NewGuid().ToString("D");
        FixedProcessRequest request = ExpectedTrialObserver(exactTrial, runSetId);
        TrialRequests.Add(request, new(exactTrial, runSetId, null));
        return Validate(request)
            ? (request, runSetId)
            : throw new OperatorException(OperatorReason.ProcessRejected);
    }

    internal static FixedProcessRequest CreateTrialVerify(
        TrialDefinition trial,
        EndpointSelectorAsset selector,
        ReadOnlySpan<byte> secret)
    {
        TrialDefinition exactTrial = RequireCanonicalTrial(trial);
        ArgumentNullException.ThrowIfNull(selector);
        if (secret.Length != 32)
        {
            throw new OperatorException(OperatorReason.ProcessRejected);
        }
        JsonElement exactSelector = selector.ToJsonElement();
        FixedProcessRequest request = ExpectedTrialVerify(
            exactTrial,
            exactSelector,
            secret);
        TrialRequests.Add(request, new(exactTrial, null, exactSelector.Clone()));
        return Validate(request)
            ? request
            : throw new OperatorException(OperatorReason.ProcessRejected);
    }

    internal static FixedProcessRequest CreateFirstSound(
        EndpointSelectorAsset selector,
        ReadOnlySpan<byte> secret)
    {
        ArgumentNullException.ThrowIfNull(selector);
        if (secret.Length != 32)
        {
            throw new OperatorException(OperatorReason.ProcessRejected);
        }

        JsonElement exactSelector = selector.ToJsonElement();
        FixedProcessRequest request = ExpectedFirstSound(exactSelector, secret);
        InstallRequests.Add(request, new(null, null, null, exactSelector.Clone()));
        return Validate(request)
            ? request
            : throw new OperatorException(OperatorReason.ProcessRejected);
    }

    internal static FixedProcessRequest CreateLiveAudioAttestedProbe(
        EndpointSelectorAsset selector,
        ReadOnlySpan<byte> secret)
    {
        ArgumentNullException.ThrowIfNull(selector);
        if (secret.Length != 32)
        {
            throw new OperatorException(OperatorReason.ProcessRejected);
        }

        JsonElement exactSelector = selector.ToJsonElement();
        FixedProcessRequest request = ExpectedLiveAudioAttestedProbe(
            exactSelector,
            secret);
        InstallRequests.Add(request, new(null, null, null, exactSelector.Clone()));
        return Validate(request)
            ? request
            : throw new OperatorException(OperatorReason.ProcessRejected);
    }

    internal static FixedProcessRequest CreateSignRunCopySys(
        WindowsSignedAssetsCreationPort.RequestAuthority authority) =>
        CreateSignedAssetsRequest(
            FixedProcessOperation.SignRunCopySys,
            authority);

    internal static FixedProcessRequest CreateRegenerateRunCopyCatalog(
        WindowsSignedAssetsCreationPort.RequestAuthority authority) =>
        CreateSignedAssetsRequest(
            FixedProcessOperation.RegenerateRunCopyCatalog,
            authority);

    internal static FixedProcessRequest CreateSignRunCopyCatalog(
        WindowsSignedAssetsCreationPort.RequestAuthority authority) =>
        CreateSignedAssetsRequest(
            FixedProcessOperation.SignRunCopyCatalog,
            authority);

    internal static FixedProcessRequest CreateVerifyRunCopySysSignature(
        WindowsSignedAssetsCreationPort.RequestAuthority authority) =>
        CreateSignedAssetsRequest(
            FixedProcessOperation.VerifyRunCopySysSignature,
            authority);

    internal static FixedProcessRequest CreateVerifyRunCopyCatalogSignature(
        WindowsSignedAssetsCreationPort.RequestAuthority authority) =>
        CreateSignedAssetsRequest(
            FixedProcessOperation.VerifyRunCopyCatalogSignature,
            authority);

    internal static FixedProcessRequest CreateVerifyRunCopySysCatalogMembership(
        WindowsSignedAssetsCreationPort.RequestAuthority authority) =>
        CreateSignedAssetsRequest(
            FixedProcessOperation.VerifyRunCopySysCatalogMembership,
            authority);

    internal static FixedProcessRequest CreateVerifyRunCopyInfCatalogMembership(
        WindowsSignedAssetsCreationPort.RequestAuthority authority) =>
        CreateSignedAssetsRequest(
            FixedProcessOperation.VerifyRunCopyInfCatalogMembership,
            authority);

    internal static FixedProcessRequest CreateRestoreTestSigning(bool baselineElementPresent)
    {
        FixedProcessOperation operation = baselineElementPresent
            ? FixedProcessOperation.RestoreTestSigningExplicitOff
            : FixedProcessOperation.RestoreTestSigningAbsent;
        FixedProcessRequest request = Expected(operation, [], expectedPinSetSha256: null);
        if (!Validate(request))
        {
            throw new OperatorException(OperatorReason.ProcessRejected);
        }
        return request;
    }

    internal static byte[] CloneNativeSmokeChallenge() => NativeSmokeChallenge.ToArray();

    internal static bool Validate(FixedProcessRequest request)
    {
        FixedProcessRequest expected;
        try
        {
            expected = request.Operation == FixedProcessOperation.DeleteDriverPackage
                ? ExpectedDeleteDriverPackage(RequireDeleteDriverPackageSelector(request))
                : IsTrialDynamicOperation(request.Operation)
                    ? TrialRequests.TryGetValue(
                        request,
                        out TrialRequestRegistration? trialRegistration)
                            ? ExpectedTrialRequest(
                                request.Operation,
                                trialRegistration,
                                request.Secret)
                            : throw new OperatorException(
                                OperatorReason.ProcessRejected)
                : IsInstallDynamicOperation(request.Operation)
                    ? InstallRequests.TryGetValue(
                        request,
                        out InstallRequestRegistration? installRegistration)
                            ? ExpectedInstallRequest(
                                request.Operation,
                                installRegistration,
                                request.Secret)
                            : throw new OperatorException(
                                OperatorReason.ProcessRejected)
                : IsSignedAssetsOperation(request.Operation)
                    ? SignedAssetsRequests.TryGetValue(
                        request,
                        out SignedAssetsRequestRegistration? registration)
                            ? ExpectedSignedAssetsRequest(
                                request.Operation,
                                registration.PackageDirectory,
                                registration.CertificateThumbprint)
                            : throw new OperatorException(
                                OperatorReason.ProcessRejected)
                    : Expected(
                        request.Operation,
                        request.RequiresAuditedSecretChannel ? new byte[32] : [],
                        request.ExpectedPinSetSha256);
        }
        catch (OperatorException)
        {
            return false;
        }

        try
        {
            return request.Executable == expected.Executable &&
                request.Arguments.SequenceEqual(expected.Arguments, StringComparer.Ordinal) &&
                request.Stdin.AsSpan().SequenceEqual(expected.Stdin) &&
                request.MaximumStdinBytes == expected.MaximumStdinBytes &&
                request.MaximumStdoutBytes == expected.MaximumStdoutBytes &&
                request.MaximumStderrBytes == expected.MaximumStderrBytes &&
                request.Timeout == expected.Timeout &&
                request.RequiresAuditedSecretChannel == expected.RequiresAuditedSecretChannel &&
                string.Equals(
                    request.ExpectedPinSetSha256,
                    expected.ExpectedPinSetSha256,
                    StringComparison.Ordinal) &&
                (request.RequiresAuditedSecretChannel
                    ? request.Secret.Length == 32
                    : request.Secret.Length == 0);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(expected.Stdin);
            CryptographicOperations.ZeroMemory(expected.Secret);
        }
    }

    private static FixedProcessRequest CreateSignedAssetsRequest(
        FixedProcessOperation operation,
        WindowsSignedAssetsCreationPort.RequestAuthority authority)
    {
        ArgumentNullException.ThrowIfNull(authority);
        string packageDirectory = authority.RequirePackageDirectory();
        string? certificateThumbprint = operation is
            FixedProcessOperation.SignRunCopySys or
            FixedProcessOperation.SignRunCopyCatalog
                ? authority.CertificateThumbprint
                : null;
        FixedProcessRequest request = ExpectedSignedAssetsRequest(
            operation,
            RequireExactSignedAssetsPackageDirectory(packageDirectory),
            certificateThumbprint);
        SignedAssetsRequests.Add(
            request,
            new SignedAssetsRequestRegistration(
                packageDirectory,
                certificateThumbprint));
        if (!Validate(request))
        {
            throw new OperatorException(OperatorReason.ProcessRejected);
        }
        return request;
    }

    private static FixedProcessRequest ExpectedSignedAssetsRequest(
        FixedProcessOperation operation,
        string packageDirectory,
        string? certificateThumbprint)
    {
        string exactDirectory = RequireExactSignedAssetsPackageDirectory(packageDirectory);
        string inf = Path.Combine(exactDirectory, "VirtualAudioCable.inf");
        string sys = Path.Combine(exactDirectory, "wvac.sys");
        string cat = Path.Combine(exactDirectory, "wvac.cat");
        string[] arguments = operation switch
        {
            FixedProcessOperation.SignRunCopySys =>
            [
                "sign", "/q", "/fd", "SHA256", "/sm", "/s", "My", "/sha1",
                RequireCertificateThumbprint(certificateThumbprint), sys,
            ],
            FixedProcessOperation.RegenerateRunCopyCatalog =>
                [$"/driver:{exactDirectory}", "/os:10_25H2_X64", "/uselocaltime"],
            FixedProcessOperation.SignRunCopyCatalog =>
            [
                "sign", "/q", "/fd", "SHA256", "/sm", "/s", "My", "/sha1",
                RequireCertificateThumbprint(certificateThumbprint), cat,
            ],
            FixedProcessOperation.VerifyRunCopySysSignature =>
                ["verify", "/q", "/pa", sys],
            FixedProcessOperation.VerifyRunCopyCatalogSignature =>
                ["verify", "/q", "/pa", cat],
            FixedProcessOperation.VerifyRunCopySysCatalogMembership =>
                ["verify", "/q", "/pa", "/c", cat, sys],
            FixedProcessOperation.VerifyRunCopyInfCatalogMembership =>
                ["verify", "/q", "/pa", "/c", cat, inf],
            _ => throw new OperatorException(OperatorReason.ProcessRejected),
        };
        return new FixedProcessRequest(
            operation,
            operation == FixedProcessOperation.RegenerateRunCopyCatalog
                ? FixedExecutable.Inf2Cat
                : FixedExecutable.SignTool,
            arguments,
            [],
            maximumStdinBytes: 0,
            maximumStdoutBytes: 64 * 1024,
            maximumStderrBytes: 64 * 1024,
            timeout: operation == FixedProcessOperation.RegenerateRunCopyCatalog
                ? TimeSpan.FromMinutes(5)
                : TimeSpan.FromMinutes(2));
    }

    private static string RequireExactSignedAssetsPackageDirectory(string value)
    {
        if (string.IsNullOrWhiteSpace(value) || value.IndexOf('\0') >= 0 ||
            !Path.IsPathFullyQualified(value))
        {
            throw new OperatorException(OperatorReason.ProcessRejected);
        }
        string exact = Path.GetFullPath(value).TrimEnd(Path.DirectorySeparatorChar);
        DirectoryInfo package = new(exact);
        if (!string.Equals(exact, value.TrimEnd(Path.DirectorySeparatorChar),
                StringComparison.Ordinal) ||
            !string.Equals(package.Name, "package", StringComparison.Ordinal) ||
            package.Parent is null ||
            !string.Equals(package.Parent.Name, "assets", StringComparison.Ordinal))
        {
            throw new OperatorException(OperatorReason.ProcessRejected);
        }
        return exact;
    }

    private static string RequireCertificateThumbprint(string? value)
    {
        if (value is null ||
            !Wvac.ProtectedReceipts.ContractPatterns.IsCertificateThumbprint(value))
        {
            throw new OperatorException(OperatorReason.ProcessRejected);
        }
        return value;
    }

    private static bool IsSignedAssetsOperation(FixedProcessOperation operation) =>
        operation is FixedProcessOperation.SignRunCopySys or
            FixedProcessOperation.RegenerateRunCopyCatalog or
            FixedProcessOperation.SignRunCopyCatalog or
            FixedProcessOperation.VerifyRunCopySysSignature or
            FixedProcessOperation.VerifyRunCopyCatalogSignature or
            FixedProcessOperation.VerifyRunCopySysCatalogMembership or
            FixedProcessOperation.VerifyRunCopyInfCatalogMembership;

    private static bool IsInstallDynamicOperation(FixedProcessOperation operation) =>
        operation is FixedProcessOperation.AddRootDevice or
            FixedProcessOperation.AddDriverPackage or
            FixedProcessOperation.LiveAudioAttestedProbe or
            FixedProcessOperation.LiveAudioFirstSound or
            FixedProcessOperation.ChappyInstallObserver;

    private static bool IsTrialDynamicOperation(FixedProcessOperation operation) =>
        operation is FixedProcessOperation.LiveAudioTrialVerify or
            FixedProcessOperation.ChappyTrialObserver;

    private static FixedProcessRequest ExpectedInstallRequest(
        FixedProcessOperation operation,
        InstallRequestRegistration registration,
        ReadOnlySpan<byte> secret) => operation switch
        {
            FixedProcessOperation.AddRootDevice =>
                ExpectedAddRootDevice(RequireRunId(registration.RunId)),
            FixedProcessOperation.AddDriverPackage =>
                ExpectedAddDriverPackage(RequireProtectedPackageInfPath(
                    registration.PackageInfPath)),
            FixedProcessOperation.ChappyInstallObserver =>
                ExpectedInstallObserver(RequireRunId(registration.ObserverRunSetId)),
            FixedProcessOperation.LiveAudioAttestedProbe when registration.Selector is not null =>
                ExpectedLiveAudioAttestedProbe(registration.Selector.Value, secret),
            FixedProcessOperation.LiveAudioFirstSound when registration.Selector is not null =>
                ExpectedFirstSound(registration.Selector.Value, secret),
            _ => throw new OperatorException(OperatorReason.ProcessRejected),
        };

    private static FixedProcessRequest ExpectedTrialRequest(
        FixedProcessOperation operation,
        TrialRequestRegistration registration,
        ReadOnlySpan<byte> secret) => operation switch
        {
            FixedProcessOperation.ChappyTrialObserver => ExpectedTrialObserver(
                RequireCanonicalTrial(registration.Trial),
                RequireRunId(registration.ObserverRunSetId)),
            FixedProcessOperation.LiveAudioTrialVerify
                when registration.Selector is not null => ExpectedTrialVerify(
                    RequireCanonicalTrial(registration.Trial),
                    registration.Selector.Value,
                    secret),
            _ => throw new OperatorException(OperatorReason.ProcessRejected),
        };

    private static FixedProcessRequest ExpectedAddRootDevice(string runId) => new(
        FixedProcessOperation.AddRootDevice,
        FixedExecutable.DevGen,
        [
            "/add", "/bus", "ROOT", "/instanceid",
            "WVAC_" + runId.Replace("-", string.Empty, StringComparison.Ordinal)
                .ToUpperInvariant(),
            "/hardwareid", "Root\\FukaminVirtualAudioCable",
        ],
        [],
        maximumStdinBytes: 0,
        maximumStdoutBytes: 64 * 1024,
        maximumStderrBytes: 16 * 1024,
        timeout: TimeSpan.FromMinutes(2));

    private static FixedProcessRequest ExpectedAddDriverPackage(string infPath) => new(
        FixedProcessOperation.AddDriverPackage,
        FixedExecutable.PnpUtil,
        ["/add-driver", RequireProtectedPackageInfPath(infPath), "/install"],
        [],
        maximumStdinBytes: 0,
        maximumStdoutBytes: 64 * 1024,
        maximumStderrBytes: 16 * 1024,
        timeout: TimeSpan.FromMinutes(2));

    private static FixedProcessRequest ExpectedInstallObserver(string runSetId) =>
        NodeReadOnly(
            FixedProcessOperation.ChappyInstallObserver,
            [
                "scripts/windows/default-endpoint-observer.mjs", "check",
                "--duration-ms", "600000", "--heartbeat-ms", "250",
                "--run-set-id", RequireRunId(runSetId), "--emit-ready",
            ],
            TimeSpan.FromMinutes(11),
            maximumStdoutBytes: 64 * 1024,
            maximumStderrBytes: 16 * 1024);

    private static FixedProcessRequest ExpectedLiveAudioAttestedProbe(
        JsonElement selector,
        ReadOnlySpan<byte> secret) => new(
            FixedProcessOperation.LiveAudioAttestedProbe,
            FixedExecutable.LiveAudio,
            ["probe-attested", "--selector-stdin"],
            StrictJson.Canonicalize(selector),
            maximumStdinBytes: 2 * 1024,
            maximumStdoutBytes: 64 * 1024,
            maximumStderrBytes: 4096,
            timeout: TimeSpan.FromMinutes(2),
            requiresAuditedSecretChannel: true,
            secret: secret);

    private static FixedProcessRequest ExpectedTrialObserver(
        TrialDefinition trial,
        string runSetId) => NodeReadOnly(
        FixedProcessOperation.ChappyTrialObserver,
        [
            "scripts/windows/default-endpoint-observer.mjs", "check",
            "--duration-ms", trial.ObserverDurationMilliseconds.ToString(
                CultureInfo.InvariantCulture),
            "--heartbeat-ms", "250",
            "--run-set-id", RequireRunId(runSetId), "--emit-ready",
        ],
        TimeSpan.FromMilliseconds(
            checked(trial.ObserverDurationMilliseconds + 60_000)),
        maximumStdoutBytes: 64 * 1024,
        maximumStderrBytes: 16 * 1024);

    private static FixedProcessRequest ExpectedTrialVerify(
        TrialDefinition trial,
        JsonElement selector,
        ReadOnlySpan<byte> secret) => new(
        FixedProcessOperation.LiveAudioTrialVerify,
        FixedExecutable.LiveAudio,
        [
            "verify", "--selector-stdin",
            "--mode", trial.Mode,
            "--case", trial.Case,
            "--seconds", trial.Seconds.ToString(CultureInfo.InvariantCulture),
        ],
        StrictJson.Canonicalize(selector),
        maximumStdinBytes: 2 * 1024,
        maximumStdoutBytes: 256 * 1024,
        maximumStderrBytes: 16 * 1024,
        timeout: TimeSpan.FromSeconds(checked(trial.Seconds + 300)),
        requiresAuditedSecretChannel: true,
        secret: secret);

    private static FixedProcessRequest ExpectedFirstSound(
        JsonElement selector,
        ReadOnlySpan<byte> secret) => new(
        FixedProcessOperation.LiveAudioFirstSound,
        FixedExecutable.LiveAudio,
        ["first-sound", "--selector-stdin"],
        StrictJson.Canonicalize(selector),
        maximumStdinBytes: 2 * 1024,
        maximumStdoutBytes: 256 * 1024,
        maximumStderrBytes: 16 * 1024,
        timeout: TimeSpan.FromMinutes(10),
        requiresAuditedSecretChannel: true,
        secret: secret);

    private static TrialDefinition RequireCanonicalTrial(TrialDefinition? trial)
    {
        if (trial is null || trial.Order < 1 || trial.Order > TrialMatrix.All.Count ||
            !ReferenceEquals(TrialMatrix.All[trial.Order - 1], trial))
        {
            throw new OperatorException(OperatorReason.ProcessRejected);
        }
        return trial;
    }

    private static string RequireRunId(string? value)
    {
        if (value is null || !Guid.TryParseExact(value, "D", out Guid parsed) ||
            parsed.Version != 4 ||
            !string.Equals(parsed.ToString("D"), value, StringComparison.Ordinal))
        {
            throw new OperatorException(OperatorReason.ProcessRejected);
        }
        return value!;
    }

    private static string RequireProtectedPackageInfPath(string? value)
    {
        if (string.IsNullOrWhiteSpace(value) || !Path.IsPathFullyQualified(value) ||
            value.IndexOf('\0') >= 0)
        {
            throw new OperatorException(OperatorReason.ProcessRejected);
        }
        string full = Path.GetFullPath(value);
        if (!string.Equals(full, value, StringComparison.Ordinal) ||
            !string.Equals(Path.GetFileName(full), "VirtualAudioCable.inf",
                StringComparison.Ordinal) ||
            !string.Equals(new FileInfo(full).Directory?.Name, "package",
                StringComparison.Ordinal))
        {
            throw new OperatorException(OperatorReason.ProcessRejected);
        }
        return full;
    }

    private static FixedProcessRequest Expected(
        FixedProcessOperation operation,
        ReadOnlySpan<byte> secret,
        string? expectedPinSetSha256)
    {
        return operation switch
        {
            FixedProcessOperation.CollectPins => new FixedProcessRequest(
                operation,
                FixedExecutable.WindowsPowerShell,
                [
                    .. PowerShellPrefix,
                    @".\tools\Get-WvacX64ProofPins.ps1",
                    "-ExpectedPinSetSha256",
                    RequireExpectedPinSetSha256(expectedPinSetSha256),
                ],
                [],
                maximumStdinBytes: 0,
                maximumStdoutBytes: 128 * 1024,
                maximumStderrBytes: 16 * 1024,
                timeout: TimeSpan.FromMinutes(2),
                secret: secret,
                expectedPinSetSha256: expectedPinSetSha256),
            FixedProcessOperation.CollectReadiness => new FixedProcessRequest(
                operation,
                FixedExecutable.WindowsPowerShell,
                [.. PowerShellPrefix, @".\tools\Get-WvacV1Readiness.ps1"],
                [],
                maximumStdinBytes: 0,
                maximumStdoutBytes: 64 * 1024,
                maximumStderrBytes: 16 * 1024,
                timeout: TimeSpan.FromMinutes(2),
                secret: secret),
            FixedProcessOperation.CollectPrivateSecurityReadback => new FixedProcessRequest(
                operation,
                FixedExecutable.WindowsPowerShell,
                [
                    .. PowerShellPrefix,
                    @".\tools\Get-WvacV1Readiness.ps1",
                    "-PrivateSecurityReadback",
                ],
                [],
                maximumStdinBytes: 0,
                maximumStdoutBytes: 64 * 1024,
                maximumStderrBytes: 16 * 1024,
                timeout: TimeSpan.FromMinutes(2),
                secret: secret),
            FixedProcessOperation.CollectWitnessedSecurityData => new FixedProcessRequest(
                operation,
                FixedExecutable.WindowsPowerShell,
                [.. PowerShellPrefix, @".\tools\Get-WvacSecurityReadbackData.ps1"],
                [], maximumStdinBytes: 0, maximumStdoutBytes: 16 * 1024,
                maximumStderrBytes: 512, timeout: TimeSpan.FromMinutes(2), secret: secret),
            FixedProcessOperation.EnableTestSigning => new FixedProcessRequest(
                operation,
                FixedExecutable.BcdEdit,
                ["/set", "{current}", "testsigning", "on"],
                [],
                maximumStdinBytes: 0,
                maximumStdoutBytes: 16 * 1024,
                maximumStderrBytes: 16 * 1024,
                timeout: TimeSpan.FromMinutes(2),
                secret: secret),
            FixedProcessOperation.RestoreTestSigningAbsent => new FixedProcessRequest(
                operation,
                FixedExecutable.BcdEdit,
                ["/deletevalue", "{current}", "testsigning"],
                [],
                maximumStdinBytes: 0,
                maximumStdoutBytes: 16 * 1024,
                maximumStderrBytes: 16 * 1024,
                timeout: TimeSpan.FromMinutes(2),
                secret: secret),
            FixedProcessOperation.RestoreTestSigningExplicitOff => new FixedProcessRequest(
                operation,
                FixedExecutable.BcdEdit,
                ["/set", "{current}", "testsigning", "off"],
                [],
                maximumStdinBytes: 0,
                maximumStdoutBytes: 16 * 1024,
                maximumStderrBytes: 16 * 1024,
                timeout: TimeSpan.FromMinutes(2),
                secret: secret),
            FixedProcessOperation.ResumeBitLockerSystemVolume => new FixedProcessRequest(
                operation,
                FixedExecutable.WindowsPowerShell,
                [.. PowerShellCommandPrefix, ResumeBitLockerSystemVolumeCommand],
                [],
                maximumStdinBytes: 0,
                maximumStdoutBytes: 16 * 1024,
                maximumStderrBytes: 16 * 1024,
                timeout: TimeSpan.FromMinutes(2),
                secret: secret),
            FixedProcessOperation.SuspendBitLockerSystemVolume => new FixedProcessRequest(
                operation,
                FixedExecutable.WindowsPowerShell,
                [.. PowerShellCommandPrefix, SuspendBitLockerSystemVolumeCommand],
                [],
                maximumStdinBytes: 0,
                maximumStdoutBytes: 16 * 1024,
                maximumStderrBytes: 16 * 1024,
                timeout: TimeSpan.FromMinutes(2),
                secret: secret),
            FixedProcessOperation.ProtectedReceiptsRootAbsent => new FixedProcessRequest(
                operation,
                FixedExecutable.ProtectedReceipts,
                ["root-absent"],
                [],
                maximumStdinBytes: 0,
                maximumStdoutBytes: 16 * 1024,
                maximumStderrBytes: 4096,
                timeout: TimeSpan.FromSeconds(30),
                secret: secret),
            FixedProcessOperation.ProtectedReceiptsSelftest => new FixedProcessRequest(
                operation,
                FixedExecutable.ProtectedReceipts,
                ["selftest"],
                [],
                maximumStdinBytes: 0,
                maximumStdoutBytes: 64 * 1024,
                maximumStderrBytes: 4096,
                timeout: TimeSpan.FromMinutes(5),
                secret: secret),
            FixedProcessOperation.LiveAudioSnapshotDigest => new FixedProcessRequest(
                operation,
                FixedExecutable.LiveAudio,
                ["snapshot-digest"],
                [],
                maximumStdinBytes: 0,
                maximumStdoutBytes: 64 * 1024,
                maximumStderrBytes: 4096,
                timeout: TimeSpan.FromMinutes(2),
                requiresAuditedSecretChannel: true,
                secret: secret),
            FixedProcessOperation.LiveAudioProbe => DotnetReadOnly(
                operation,
                FixedExecutable.LiveAudio,
                ["probe"],
                TimeSpan.FromMinutes(2)),
            FixedProcessOperation.LiveAudioTargetAbsentAttestorSmoke => DotnetReadOnly(
                operation,
                FixedExecutable.LiveAudio,
                ["target-absent-attestor-smoke"],
                TimeSpan.FromMinutes(2)),
            FixedProcessOperation.LiveAudioOrdinaryAudioSmoke => DotnetReadOnly(
                operation,
                FixedExecutable.LiveAudio,
                ["ordinary-audio-smoke"],
                TimeSpan.FromMinutes(2)),
            FixedProcessOperation.LiveAudioSelftest => DotnetReadOnly(
                operation,
                FixedExecutable.LiveAudio,
                ["selftest"],
                TimeSpan.FromMinutes(5),
                maximumStdoutBytes: 256 * 1024),
            FixedProcessOperation.ChappyObserverPreflight => NodeReadOnly(
                operation,
                [
                    "scripts/windows/default-endpoint-observer.mjs",
                    "check",
                    "--duration-ms",
                    "1500",
                    "--heartbeat-ms",
                    "250",
                    "--emit-ready",
                ],
                TimeSpan.FromSeconds(30)),
            FixedProcessOperation.WvacCoreTests => NodeReadOnly(
                operation,
                WvacCoreTestArguments,
                TimeSpan.FromMinutes(10),
                maximumStdoutBytes: 2 * 1024 * 1024,
                maximumStderrBytes: 256 * 1024),
            FixedProcessOperation.WvacNativeTests => new FixedProcessRequest(
                operation,
                FixedExecutable.WindowsPowerShell,
                [.. PowerShellPrefix, @".\tests\run-native-test.ps1"],
                [],
                maximumStdinBytes: 0,
                maximumStdoutBytes: 1024 * 1024,
                maximumStderrBytes: 256 * 1024,
                timeout: TimeSpan.FromMinutes(10)),
            FixedProcessOperation.ChappyTests => NodeReadOnly(
                operation,
                ["tests/run-tests.mjs"],
                TimeSpan.FromMinutes(15),
                maximumStdoutBytes: 2 * 1024 * 1024,
                maximumStderrBytes: 256 * 1024),
            FixedProcessOperation.NativeSmokeRoundTrip => NativeSmoke(
                operation,
                [
                    "--internal-native-smoke-child",
                    NativeSmokeChildSchema,
                    "roundtrip",
                    "",
                    "space value",
                    "quote\"value",
                    "trailing\\",
                ],
                TimeSpan.FromSeconds(10),
                secret),
            FixedProcessOperation.NativeSmokeTimeout => NativeSmoke(
                operation,
                ["--internal-native-smoke-child", NativeSmokeChildSchema, "timeout"],
                TimeSpan.FromMilliseconds(300),
                secret),
            FixedProcessOperation.NativeSmokeCancellation => NativeSmoke(
                operation,
                ["--internal-native-smoke-child", NativeSmokeChildSchema, "cancellation"],
                TimeSpan.FromSeconds(10),
                secret),
            _ => throw new OperatorException(OperatorReason.ProcessRejected),
        };
    }

    private static FixedProcessRequest ExpectedDeleteDriverPackage(string publishedInf) => new(
        FixedProcessOperation.DeleteDriverPackage,
        FixedExecutable.PnpUtil,
        ["/delete-driver", publishedInf],
        [],
        maximumStdinBytes: 0,
        maximumStdoutBytes: 64 * 1024,
        maximumStderrBytes: 16 * 1024,
        timeout: TimeSpan.FromMinutes(2));

    internal static IReadOnlyList<string> AllowedEnvironmentNames(
        FixedProcessOperation operation) => operation switch
        {
            FixedProcessOperation.CollectPins =>
            [
                "APPDATA", "ComSpec", "LOCALAPPDATA", "OS", "ProgramData", "SystemDrive",
                "SystemRoot", "TEMP", "TMP", "USERPROFILE", "WINDIR",
            ],
            FixedProcessOperation.CollectWitnessedSecurityData => ["SystemRoot", "WINDIR"],
            FixedProcessOperation.CollectReadiness or
            FixedProcessOperation.CollectPrivateSecurityReadback or
            FixedProcessOperation.WvacNativeTests =>
                ["ComSpec", "OS", "SystemDrive", "SystemRoot", "TEMP", "TMP", "WINDIR"],
            FixedProcessOperation.DeleteDriverPackage or
            FixedProcessOperation.AddRootDevice or
            FixedProcessOperation.AddDriverPackage or
            FixedProcessOperation.SignRunCopySys or
            FixedProcessOperation.RegenerateRunCopyCatalog or
            FixedProcessOperation.SignRunCopyCatalog or
            FixedProcessOperation.VerifyRunCopySysSignature or
            FixedProcessOperation.VerifyRunCopyCatalogSignature or
            FixedProcessOperation.VerifyRunCopySysCatalogMembership or
            FixedProcessOperation.VerifyRunCopyInfCatalogMembership or
            FixedProcessOperation.EnableTestSigning or
            FixedProcessOperation.RestoreTestSigningAbsent or
            FixedProcessOperation.RestoreTestSigningExplicitOff or
            FixedProcessOperation.SuspendBitLockerSystemVolume or
            FixedProcessOperation.ResumeBitLockerSystemVolume => ["SystemRoot", "WINDIR"],
            FixedProcessOperation.WvacCoreTests or
            FixedProcessOperation.ChappyObserverPreflight or
            FixedProcessOperation.ChappyInstallObserver or
            FixedProcessOperation.ChappyTrialObserver or
            FixedProcessOperation.ChappyTests =>
                [
                    "ComSpec", "LOCALAPPDATA", "OS", "SystemDrive", "SystemRoot", "TEMP",
                    "TMP", "USERPROFILE", "WINDIR",
                ],
            FixedProcessOperation.ProtectedReceiptsRootAbsent or
            FixedProcessOperation.ProtectedReceiptsSelftest or
            FixedProcessOperation.LiveAudioSnapshotDigest or
            FixedProcessOperation.LiveAudioAttestedProbe or
            FixedProcessOperation.LiveAudioTrialVerify or
            FixedProcessOperation.LiveAudioFirstSound or
            FixedProcessOperation.LiveAudioProbe or
            FixedProcessOperation.LiveAudioTargetAbsentAttestorSmoke or
            FixedProcessOperation.LiveAudioOrdinaryAudioSmoke or
            FixedProcessOperation.LiveAudioSelftest =>
                ["DOTNET_ROOT_X64", "SystemRoot", "WINDIR"],
            FixedProcessOperation.NativeSmokeRoundTrip or
            FixedProcessOperation.NativeSmokeTimeout or
            FixedProcessOperation.NativeSmokeCancellation =>
                [
                    "DOTNET_ROOT_X64",
                    "WVAC_PROOF_OPERATOR_SMOKE_SENTINEL_HANDLE",
                    "WVAC_PROOF_OPERATOR_SMOKE_SENTINEL_NAME",
                ],
            _ => throw new OperatorException(OperatorReason.ProcessRejected),
        };

    internal static bool IsForbiddenEnvironmentName(string name)
    {
        if (name.StartsWith("NODE_", StringComparison.OrdinalIgnoreCase) ||
            (name.StartsWith("DOTNET_", StringComparison.OrdinalIgnoreCase) &&
                !name.Equals("DOTNET_ROOT_X64", StringComparison.OrdinalIgnoreCase)) ||
            (name.StartsWith("CORECLR_", StringComparison.OrdinalIgnoreCase) &&
                name.Contains("PROFIL", StringComparison.OrdinalIgnoreCase)) ||
            (name.StartsWith("COR_", StringComparison.OrdinalIgnoreCase) &&
                name.Contains("PROFIL", StringComparison.OrdinalIgnoreCase)))
        {
            return true;
        }

        return name.StartsWith("WVAC_", StringComparison.OrdinalIgnoreCase) &&
            !name.Equals(
                "WVAC_PROOF_OPERATOR_SMOKE_SENTINEL_HANDLE",
                StringComparison.OrdinalIgnoreCase) &&
            !name.Equals(
                "WVAC_PROOF_OPERATOR_SMOKE_SENTINEL_NAME",
                StringComparison.OrdinalIgnoreCase);
    }

    private static string RequireExpectedPinSetSha256(string? value)
    {
        if (value is null || !ContractPatterns.IsSha256(value))
        {
            throw new OperatorException(OperatorReason.ProcessRejected);
        }

        return value;
    }

    private static string RequireDeleteDriverPackageSelector(FixedProcessRequest request)
    {
        if (request.Arguments.Count != 2 ||
            !string.Equals(request.Arguments[0], "/delete-driver", StringComparison.Ordinal) ||
            !ContractPatterns.IsPublishedInf(request.Arguments[1]) ||
            request.ExpectedPinSetSha256 is not null ||
            request.RequiresAuditedSecretChannel)
        {
            throw new OperatorException(OperatorReason.ProcessRejected);
        }

        return request.Arguments[1];
    }

    private static FixedProcessRequest DotnetReadOnly(
        FixedProcessOperation operation,
        FixedExecutable executable,
        IEnumerable<string> arguments,
        TimeSpan timeout,
        int maximumStdoutBytes = 64 * 1024) => new(
            operation,
            executable,
            arguments,
            [],
            maximumStdinBytes: 0,
            maximumStdoutBytes,
            maximumStderrBytes: 4096,
            timeout);

    private static FixedProcessRequest NodeReadOnly(
        FixedProcessOperation operation,
        IEnumerable<string> arguments,
        TimeSpan timeout,
        int maximumStdoutBytes = 128 * 1024,
        int maximumStderrBytes = 16 * 1024) => new(
            operation,
            FixedExecutable.Node,
            arguments,
            [],
            maximumStdinBytes: 0,
            maximumStdoutBytes,
            maximumStderrBytes,
            timeout);

    private static FixedProcessRequest NativeSmoke(
        FixedProcessOperation operation,
        IEnumerable<string> arguments,
        TimeSpan timeout,
        ReadOnlySpan<byte> secret) => new(
            operation,
            FixedExecutable.ProofOperator,
            arguments,
            NativeSmokeChallenge,
            maximumStdinBytes: NativeSmokeChallenge.Length,
            maximumStdoutBytes: 16 * 1024,
            maximumStderrBytes: 4096,
            timeout,
            requiresAuditedSecretChannel: true,
            secret);
}

internal sealed record FixedProcessLocation(
    string FileName,
    string WorkingDirectory,
    IReadOnlyDictionary<string, string> Environment);

internal interface IFixedProcessLocationResolver
{
    FixedProcessLocation Resolve(FixedProcessOperation operation, FixedExecutable executable);
}

// Exact canonical path, reparse and file-hash verification belongs to the future
// production resolver. Until that verifier exists, the default runner cannot launch.
internal interface IFixedProcessBindingVerifier
{
    IFixedProcessBindingLease? TryAcquire(
        FixedProcessRequest request,
        FixedProcessLocation location);
}

internal interface IFixedProcessBindingLease : IDisposable
{
    Task BreakRequested { get; }

    CancellationToken BreakCancellationToken { get; }

    bool ConfirmBeforeExecution();

    bool ConfirmAfterExecution();

    void ReportBreakContainment(bool processTreeStopped);
}

internal sealed class DisabledFixedProcessBindingVerifier : IFixedProcessBindingVerifier
{
    public IFixedProcessBindingLease? TryAcquire(
        FixedProcessRequest request,
        FixedProcessLocation location) => null;
}

internal enum ProcessExecutionStatus
{
    Completed,
    Rejected,
    SecretChannelUnavailable,
    ContainmentUnavailable,
    StartFailed,
    TimedOut,
    Cancelled,
    OutputLimitExceeded,
    ExitDrainUncertain,
}

internal sealed class ProcessExecutionResult : IDisposable
{
    internal ProcessExecutionResult(
        ProcessExecutionStatus status,
        int? exitCode,
        byte[] stdout,
        long stdoutBytes,
        string stdoutSha256,
        long stderrBytes,
        string stderrSha256,
        bool processMayBeAlive,
        bool exitDrainUncertain,
        bool processMayHaveRun)
    {
        Status = status;
        ExitCode = exitCode;
        Stdout = stdout;
        StdoutBytes = stdoutBytes;
        StdoutSha256 = stdoutSha256;
        StderrBytes = stderrBytes;
        StderrSha256 = stderrSha256;
        ProcessMayBeAlive = processMayBeAlive;
        ExitDrainUncertain = exitDrainUncertain;
        ProcessMayHaveRun = processMayHaveRun;
    }

    internal ProcessExecutionStatus Status { get; }

    internal int? ExitCode { get; }

    internal byte[] Stdout { get; }

    internal long StdoutBytes { get; }

    internal string StdoutSha256 { get; }

    internal long StderrBytes { get; }

    internal string StderrSha256 { get; }

    internal bool ProcessMayBeAlive { get; }

    internal bool ExitDrainUncertain { get; }

    internal bool ProcessMayHaveRun { get; }

    public void Dispose() => CryptographicOperations.ZeroMemory(Stdout);
}

internal interface IFixedProcessRunner
{
    ValueTask<ProcessExecutionResult> RunAsync(
        FixedProcessRequest request,
        CancellationToken cancellationToken);
}

/// <summary>
/// Narrow streaming seam used only by the fixed install observer. The callback
/// receives exactly the first complete stdout line while the same contained
/// child remains alive; it cannot select a command, path, argument or environment.
/// </summary>
internal interface IFixedReadyProcessRunner
{
    ValueTask<ProcessExecutionResult> RunWithReadySignalAsync(
        FixedProcessRequest request,
        Action<ReadOnlyMemory<byte>> onFirstStdoutLine,
        CancellationToken cancellationToken);
}

internal interface IFixedChildProcess : IDisposable
{
    Stream StandardOutput { get; }

    Stream StandardError { get; }

    bool HasSecretChannel { get; }

    bool TryUseProcessHandle(Func<IntPtr, bool> action);

    ValueTask WriteStandardInputAsync(
        ReadOnlyMemory<byte> value,
        CancellationToken cancellationToken);

    ValueTask CompleteStandardInputAsync(CancellationToken cancellationToken);

    ValueTask WriteSecretAsync(
        ReadOnlyMemory<byte> value,
        CancellationToken cancellationToken);

    ValueTask CompleteSecretAsync(CancellationToken cancellationToken);

    void AbortStandardInput();

    void AbortSecret();

    bool TryResume();

    Task WaitForExitAsync(CancellationToken cancellationToken);

    bool TryGetExitCode(out int exitCode);

    bool TryTerminateDirect();
}

internal interface IFixedChildProcessFactory
{
    bool SupportsAuditedSecretChannel { get; }

    FixedChildCreateResult TryCreateSuspended(
        ProcessStartInfo startInfo,
        bool createSecretChannel);
}

internal enum FixedChildCreateStatus
{
    Created,
    NotCreated,
    CreatedCleanupUncertain,
}

internal readonly record struct FixedChildCreateResult(
    FixedChildCreateStatus Status,
    IFixedChildProcess? Process)
{
    internal static FixedChildCreateResult Created(IFixedChildProcess process) =>
        new(FixedChildCreateStatus.Created, process);

    internal static FixedChildCreateResult NotCreated() =>
        new(FixedChildCreateStatus.NotCreated, null);

    internal static FixedChildCreateResult CreatedCleanupUncertain() =>
        new(FixedChildCreateStatus.CreatedCleanupUncertain, null);
}

internal interface IResumeCancellationSeam
{
    void BeforeNativeResume();

    void AfterNativeResume();
}

internal sealed class NullResumeCancellationSeam : IResumeCancellationSeam
{
    public void BeforeNativeResume()
    {
    }

    public void AfterNativeResume()
    {
    }
}

internal readonly record struct JobAccountingSnapshot(uint ActiveProcesses);

internal interface IKillOnCloseJob : IDisposable
{
    bool TryAssign(IFixedChildProcess process);

    bool TryTerminate();

    bool TryReadAccounting(out JobAccountingSnapshot snapshot);

    bool TryClose();
}

internal interface IKillOnCloseJobFactory
{
    IKillOnCloseJob? TryCreate();
}

internal enum ProcessDelayKind
{
    OperationTimeout,
    CleanupDeadline,
    AccountingPoll,
}

internal interface IProcessRunnerClock
{
    Task DelayAsync(ProcessDelayKind kind, TimeSpan delay, CancellationToken cancellationToken);
}

internal sealed class SystemProcessRunnerClock : IProcessRunnerClock
{
    public Task DelayAsync(
        ProcessDelayKind kind,
        TimeSpan delay,
        CancellationToken cancellationToken) => Task.Delay(delay, cancellationToken);
}

internal sealed partial class FixedProcessRunner : IFixedProcessRunner, IFixedReadyProcessRunner
{
    private static readonly TimeSpan CleanupDeadline = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan AccountingPollInterval = TimeSpan.FromMilliseconds(25);
    private static readonly Task Never = Task.Delay(Timeout.InfiniteTimeSpan);
    private static readonly string EmptySha256 = StrictJson.Sha256Hex([]);
    private readonly IFixedProcessLocationResolver _locations;
    private readonly IFixedProcessBindingVerifier _bindings;
    private readonly IFixedChildProcessFactory _processes;
    private readonly IKillOnCloseJobFactory _jobs;
    private readonly IProcessRunnerClock _clock;
    private readonly IResumeCancellationSeam _resumeSeam;

    internal FixedProcessRunner(IFixedProcessLocationResolver locations)
        : this(
            locations,
            new DisabledFixedProcessBindingVerifier(),
            new WindowsFixedChildProcessFactory(),
            new WindowsKillOnCloseJobFactory(),
            new SystemProcessRunnerClock(),
            new NullResumeCancellationSeam())
    {
    }

    internal FixedProcessRunner(
        IFixedProcessLocationResolver locations,
        IFixedProcessBindingVerifier bindings,
        IFixedChildProcessFactory processes,
        IKillOnCloseJobFactory jobs,
        IProcessRunnerClock clock,
        IResumeCancellationSeam? resumeSeam = null)
    {
        _locations = locations;
        _bindings = bindings;
        _processes = processes;
        _jobs = jobs;
        _clock = clock;
        _resumeSeam = resumeSeam ?? new NullResumeCancellationSeam();
    }

    public async ValueTask<ProcessExecutionResult> RunAsync(
        FixedProcessRequest request,
        CancellationToken cancellationToken)
    {
        try
        {
            return await RunCoreAsync(request, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(request.Stdin);
            CryptographicOperations.ZeroMemory(request.Secret);
        }
    }

    public async ValueTask<ProcessExecutionResult> RunWithReadySignalAsync(
        FixedProcessRequest request,
        Action<ReadOnlyMemory<byte>> onFirstStdoutLine,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(onFirstStdoutLine);
        if (request.Operation is not (
                FixedProcessOperation.ChappyInstallObserver or
                FixedProcessOperation.ChappyTrialObserver))
        {
            CryptographicOperations.ZeroMemory(request.Stdin);
            CryptographicOperations.ZeroMemory(request.Secret);
            return Empty(ProcessExecutionStatus.Rejected);
        }
        try
        {
            return await RunCoreAsync(request, cancellationToken, onFirstStdoutLine)
                .ConfigureAwait(false);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(request.Stdin);
            CryptographicOperations.ZeroMemory(request.Secret);
        }
    }

    internal async ValueTask<ProcessExecutionResult>
        RunNativeSmokeCancellationWithReadySignalAsync(
            FixedProcessRequest request,
            Action<ReadOnlyMemory<byte>> onFirstStdoutLine,
            CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(onFirstStdoutLine);
        if (request.Operation != FixedProcessOperation.NativeSmokeCancellation)
        {
            CryptographicOperations.ZeroMemory(request.Stdin);
            CryptographicOperations.ZeroMemory(request.Secret);
            return Empty(ProcessExecutionStatus.Rejected);
        }
        try
        {
            return await RunCoreAsync(request, cancellationToken, onFirstStdoutLine)
                .ConfigureAwait(false);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(request.Stdin);
            CryptographicOperations.ZeroMemory(request.Secret);
        }
    }

    private async ValueTask<ProcessExecutionResult> RunCoreAsync(
        FixedProcessRequest request,
        CancellationToken cancellationToken,
        Action<ReadOnlyMemory<byte>>? onFirstStdoutLine = null,
        SecurityInvocation? securityInvocation = null)
    {
        if (!FixedProcessCatalog.Validate(request))
        {
            return Empty(ProcessExecutionStatus.Rejected);
        }

        if (cancellationToken.IsCancellationRequested)
        {
            return Empty(ProcessExecutionStatus.Cancelled);
        }

        if (request.RequiresAuditedSecretChannel &&
            !_processes.SupportsAuditedSecretChannel)
        {
            return Empty(ProcessExecutionStatus.SecretChannelUnavailable);
        }

        FixedProcessLocation location;
        IFixedProcessBindingLease? binding;
        try
        {
            location = _locations.Resolve(request.Operation, request.Executable);
            ValidateLocation(location, request.Operation);
            binding = _bindings.TryAcquire(request, location);
            if (binding is null)
            {
                return Empty(ProcessExecutionStatus.Rejected);
            }
        }
        catch
        {
            return Empty(ProcessExecutionStatus.Rejected);
        }

        return await RunWithBindingAsync(
            binding,
            location,
            request,
            cancellationToken,
            onFirstStdoutLine,
            securityInvocation).ConfigureAwait(false);
    }

    private async ValueTask<ProcessExecutionResult> RunWithBindingAsync(
        IFixedProcessBindingLease binding,
        FixedProcessLocation location,
        FixedProcessRequest request,
        CancellationToken cancellationToken,
        Action<ReadOnlyMemory<byte>>? onFirstStdoutLine,
        SecurityInvocation? securityInvocation = null)
    {
        using (binding)
        {
            ProcessExecutionResult result;
            try
            {
                result = await RunBoundCoreAsync(
                    binding,
                    location,
                    request,
                    cancellationToken,
                    onFirstStdoutLine,
                    securityInvocation)
                    .ConfigureAwait(false);
            }
            catch
            {
                TryReportBreakContainment(binding, processTreeStopped: false);
                _ = TryConfirmBinding(binding);
                TryReportBreakContainment(binding, processTreeStopped: false);
                return Empty(
                    ProcessExecutionStatus.StartFailed,
                    processMayBeAlive: true,
                    exitDrainUncertain: true,
                    processMayHaveRun: true);
            }

            TryReportBreakContainment(binding, processTreeStopped: !result.ProcessMayBeAlive);
            if (TryConfirmBinding(binding))
            {
                SealSecurityObservation(securityInvocation, binding, result);
                return result;
            }

            TryReportBreakContainment(binding, processTreeStopped: !result.ProcessMayBeAlive);

            bool processMayBeAlive = result.ProcessMayBeAlive;
            bool processMayHaveRun = result.ProcessMayHaveRun;
            result.Dispose();
            return Empty(
                ProcessExecutionStatus.Rejected,
                processMayBeAlive,
                exitDrainUncertain: true,
                processMayHaveRun);
        }
    }

    private async ValueTask<ProcessExecutionResult> RunBoundCoreAsync(
        IFixedProcessBindingLease binding,
        FixedProcessLocation location,
        FixedProcessRequest request,
        CancellationToken cancellationToken,
        Action<ReadOnlyMemory<byte>>? onFirstStdoutLine,
        SecurityInvocation? securityInvocation = null)
    {
        IKillOnCloseJob? createdJob;
        try
        {
            createdJob = _jobs.TryCreate();
        }
        catch
        {
            createdJob = null;
        }

        using IKillOnCloseJob? job = createdJob;
        if (job is null)
        {
            return Empty(ProcessExecutionStatus.ContainmentUnavailable);
        }

        if (binding.BreakRequested.IsCompleted)
        {
            return Empty(ProcessExecutionStatus.Rejected);
        }

        FixedChildCreateResult created;
        try
        {
            created = _processes.TryCreateSuspended(
                CreateStartInfo(location, request),
                request.RequiresAuditedSecretChannel);
        }
        catch
        {
            created = FixedChildCreateResult.CreatedCleanupUncertain();
        }

        bool exactCreated =
            created.Status == FixedChildCreateStatus.Created && created.Process is not null;
        bool exactNotCreated =
            created.Status == FixedChildCreateStatus.NotCreated && created.Process is null;
        if (!exactCreated)
        {
            if (!exactNotCreated && created.Process is not null)
            {
                await TryCleanupInvalidFactoryProcessAsync(created.Process).ConfigureAwait(false);
            }

            if (!exactNotCreated)
            {
                // Once the factory boundary returns an impossible combination,
                // the runner cannot prove whether CreateProcess succeeded or any
                // child code ran. Normalize every such result to the same
                // conservative cleanup-uncertain state.
                created = FixedChildCreateResult.CreatedCleanupUncertain();
            }

            _ = TryCloseJob(job);
            return Empty(
                ProcessExecutionStatus.StartFailed,
                processMayBeAlive:
                    created.Status == FixedChildCreateStatus.CreatedCleanupUncertain,
                exitDrainUncertain:
                    created.Status == FixedChildCreateStatus.CreatedCleanupUncertain,
                processMayHaveRun:
                    created.Status == FixedChildCreateStatus.CreatedCleanupUncertain);
        }

        using IFixedChildProcess process = created.Process!;

        if (request.RequiresAuditedSecretChannel && !process.HasSecretChannel)
        {
            return await StopSuspendedAsync(
                ProcessExecutionStatus.SecretChannelUnavailable,
                job,
                process).ConfigureAwait(false);
        }

        if (!TryAssign(job, process))
        {
            _ = TryTerminateDirect(process);
            bool empty = await AwaitJobEmptyAsync(job).ConfigureAwait(false);
            bool exited = await TryAwaitExitBoundedAsync(process).ConfigureAwait(false);
            bool closed = TryCloseJob(job);
            return Empty(
                ProcessExecutionStatus.ContainmentUnavailable,
                processMayBeAlive: !empty || !exited,
                exitDrainUncertain: !empty || !exited || !closed,
                processMayHaveRun: false);
        }

        using ResumeCancellationCoordinator resume = new(
            cancellationToken,
            binding.BreakCancellationToken,
            job,
            process,
            _resumeSeam);
        if (!TryConfirmBindingBeforeExecution(binding))
        {
            return await StopSuspendedAsync(
                ProcessExecutionStatus.Rejected,
                job,
                process).ConfigureAwait(false);
        }

        if (securityInvocation is not null &&
            !BindSecurityChild(securityInvocation, request, binding, process, job))
        {
            return await StopSuspendedAsync(ProcessExecutionStatus.Rejected, job, process).ConfigureAwait(false);
        }

        ResumeOutcome resumeOutcome = resume.TryResume();
        if (resumeOutcome == ResumeOutcome.BindingBreakBeforeResume)
        {
            return await StopSuspendedAsync(
                ProcessExecutionStatus.Rejected,
                job,
                process).ConfigureAwait(false);
        }

        if (resumeOutcome == ResumeOutcome.CancelledBeforeResume)
        {
            return await StopSuspendedAsync(
                ProcessExecutionStatus.Cancelled,
                job,
                process).ConfigureAwait(false);
        }

        if (resumeOutcome == ResumeOutcome.ResumeFailed)
        {
            return await StopSuspendedAsync(
                ProcessExecutionStatus.StartFailed,
                job,
                process).ConfigureAwait(false);
        }

        if (resume.BindingBreakObservedAfterResume)
        {
            return await StopWithoutCapturesAsync(
                ProcessExecutionStatus.Rejected,
                job,
                process,
                processMayHaveRun: true).ConfigureAwait(false);
        }

        if (resume.CancellationObservedAfterResume)
        {
            return await StopWithoutCapturesAsync(
                ProcessExecutionStatus.Cancelled,
                job,
                process,
                processMayHaveRun: true).ConfigureAwait(false);
        }

        try
        {
            return await RunResumedAsync(
                job,
                process,
                request,
                cancellationToken,
                binding.BreakRequested,
                onFirstStdoutLine)
                .ConfigureAwait(false);
        }
        catch
        {
            return await StopWithoutCapturesAsync(
                ProcessExecutionStatus.StartFailed,
                job,
                process,
                processMayHaveRun: true).ConfigureAwait(false);
        }
    }

    private static bool TryConfirmBinding(IFixedProcessBindingLease binding)
    {
        try
        {
            return binding.ConfirmAfterExecution();
        }
        catch
        {
            return false;
        }
    }

    private static bool TryConfirmBindingBeforeExecution(IFixedProcessBindingLease binding)
    {
        try
        {
            return binding.ConfirmBeforeExecution();
        }
        catch
        {
            return false;
        }
    }

    private static void TryReportBreakContainment(
        IFixedProcessBindingLease binding,
        bool processTreeStopped)
    {
        if (!binding.BreakRequested.IsCompleted)
        {
            return;
        }

        try
        {
            binding.ReportBreakContainment(processTreeStopped);
        }
        catch
        {
        }
    }

    private async ValueTask TryCleanupInvalidFactoryProcessAsync(IFixedChildProcess process)
    {
        try
        {
            AbortInputs(process);
            _ = TryTerminateDirect(process);
            _ = await TryAwaitExitBoundedAsync(process).ConfigureAwait(false);
        }
        catch
        {
        }
        finally
        {
            try
            {
                process.Dispose();
            }
            catch
            {
            }
        }
    }

    private async ValueTask<ProcessExecutionResult> RunResumedAsync(
        IKillOnCloseJob job,
        IFixedChildProcess process,
        FixedProcessRequest request,
        CancellationToken cancellationToken,
        Task bindingBreakTask,
        Action<ReadOnlyMemory<byte>>? onFirstStdoutLine)
    {
        // This one task is the absolute operation deadline. It is created before
        // any redirected-stream work and is reused for write, close and exit.
        Task timeoutTask = _clock.DelayAsync(
            ProcessDelayKind.OperationTimeout,
            request.Timeout,
            CancellationToken.None);
        Task cancellationTask = cancellationToken.CanBeCanceled
            ? Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken)
            : Never;
        TaskCompletionSource<bool> overflow = new(TaskCreationOptions.RunContinuationsAsynchronously);
        Task<CapturedStream> stdoutTask = CaptureAsync(
            process.StandardOutput,
            request.MaximumStdoutBytes,
            retainBytes: true,
            overflow,
            onFirstStdoutLine);
        Task<CapturedStream> stderrTask = CaptureAsync(
            process.StandardError,
            request.MaximumStderrBytes,
            retainBytes: false,
            overflow,
            onFirstLine: null);
        Task exitTask = process.WaitForExitAsync(CancellationToken.None);
        using SensitiveWriteLease stdinLease = new(request.Stdin);
        using SensitiveWriteLease secretLease = new(request.Secret);
        CryptographicOperations.ZeroMemory(request.Stdin);
        CryptographicOperations.ZeroMemory(request.Secret);
        Task? channelTask = null;
        Task? stdinWriteTask = null;
        Task? secretWriteTask = null;
        try
        {
            if (secretLease.Length > 0)
            {
                if (!process.HasSecretChannel)
                {
                    return await StopAndSummarizeAsync(
                        ProcessExecutionStatus.SecretChannelUnavailable,
                        job,
                        process,
                        exitTask,
                        stdoutTask,
                        stderrTask,
                        channelTask,
                        processMayHaveRun: true).ConfigureAwait(false);
                }

                secretWriteTask = StartSecretWrite(process, secretLease.Memory);
                channelTask = secretWriteTask;
                OperationStepOutcome write = await AwaitOperationStepAsync(
                    channelTask,
                    exitTask,
                    overflow.Task,
                    timeoutTask,
                    cancellationTask,
                    cancellationToken,
                    bindingBreakTask).ConfigureAwait(false);
                if (!write.Completed)
                {
                    AbortInputs(process);
                    ProcessExecutionResult result = await StopAndSummarizeAsync(
                        write.Status,
                        job,
                        process,
                        exitTask,
                        stdoutTask,
                        stderrTask,
                        channelTask,
                        processMayHaveRun: true).ConfigureAwait(false);
                    secretLease.ZeroOrDeferUntil(channelTask);
                    return result;
                }

                secretLease.ZeroNow();

                channelTask = StartSecretComplete(process);
                OperationStepOutcome secretCompleted = await AwaitOperationStepAsync(
                    channelTask,
                    exitTask,
                    overflow.Task,
                    timeoutTask,
                    cancellationTask,
                    cancellationToken,
                    bindingBreakTask).ConfigureAwait(false);
                if (!secretCompleted.Completed)
                {
                    AbortInputs(process);
                    return await StopAndSummarizeAsync(
                        secretCompleted.Status,
                        job,
                        process,
                        exitTask,
                        stdoutTask,
                        stderrTask,
                        channelTask,
                        processMayHaveRun: true).ConfigureAwait(false);
                }
            }

            if (stdinLease.Length > 0)
            {
                stdinWriteTask = StartStdinWrite(process, stdinLease.Memory);
                channelTask = stdinWriteTask;
                OperationStepOutcome write = await AwaitOperationStepAsync(
                    channelTask,
                    exitTask,
                    overflow.Task,
                    timeoutTask,
                    cancellationTask,
                    cancellationToken,
                    bindingBreakTask).ConfigureAwait(false);
                if (!write.Completed)
                {
                    AbortInputs(process);
                    ProcessExecutionResult result = await StopAndSummarizeAsync(
                        write.Status,
                        job,
                        process,
                        exitTask,
                        stdoutTask,
                        stderrTask,
                        channelTask,
                        processMayHaveRun: true).ConfigureAwait(false);
                    stdinLease.ZeroOrDeferUntil(channelTask);
                    return result;
                }

                stdinLease.ZeroNow();
            }

            channelTask = StartStdinComplete(process);
            OperationStepOutcome completed = await AwaitOperationStepAsync(
                channelTask,
                exitTask,
                overflow.Task,
                timeoutTask,
                cancellationTask,
                cancellationToken,
                bindingBreakTask).ConfigureAwait(false);
            if (!completed.Completed)
            {
                AbortInputs(process);
                return await StopAndSummarizeAsync(
                    completed.Status,
                    job,
                    process,
                    exitTask,
                    stdoutTask,
                    stderrTask,
                    channelTask,
                    processMayHaveRun: true).ConfigureAwait(false);
            }

            Task first = await Task.WhenAny(
                exitTask,
                overflow.Task,
                timeoutTask,
                cancellationTask,
                bindingBreakTask).ConfigureAwait(false);
            ProcessExecutionStatus status = TerminalStatus(
                first,
                exitTask,
                overflow.Task,
                timeoutTask,
                cancellationToken,
                bindingBreakTask);
            return await StopAndSummarizeAsync(
                status,
                job,
                process,
                exitTask,
                stdoutTask,
                stderrTask,
                channelTask,
                processMayHaveRun: true).ConfigureAwait(false);
        }
        finally
        {
            if (stdinWriteTask is not null)
            {
                stdinLease.ZeroOrDeferUntil(stdinWriteTask);
            }
            if (secretWriteTask is not null)
            {
                secretLease.ZeroOrDeferUntil(secretWriteTask);
            }
        }
    }

    private async ValueTask<OperationStepOutcome> AwaitOperationStepAsync(
        Task stepTask,
        Task exitTask,
        Task overflowTask,
        Task timeoutTask,
        Task cancellationTask,
        CancellationToken cancellationToken,
        Task bindingBreakTask)
    {
        Task first = await Task.WhenAny(
            stepTask,
            exitTask,
            overflowTask,
            timeoutTask,
            cancellationTask,
            bindingBreakTask).ConfigureAwait(false);
        if (bindingBreakTask.IsCompleted)
        {
            return new OperationStepOutcome(false, ProcessExecutionStatus.Rejected);
        }

        if (overflowTask.IsCompleted)
        {
            return new OperationStepOutcome(false, ProcessExecutionStatus.OutputLimitExceeded);
        }

        if (cancellationToken.IsCancellationRequested)
        {
            return new OperationStepOutcome(false, ProcessExecutionStatus.Cancelled);
        }

        if (timeoutTask.IsCompleted)
        {
            return new OperationStepOutcome(false, ProcessExecutionStatus.TimedOut);
        }

        if (first == stepTask && await ObserveCompletedTaskAsync(stepTask).ConfigureAwait(false))
        {
            return new OperationStepOutcome(true, ProcessExecutionStatus.Completed);
        }

        return new OperationStepOutcome(false, ProcessExecutionStatus.StartFailed);
    }

    private static ProcessExecutionStatus TerminalStatus(
        Task first,
        Task exitTask,
        Task overflowTask,
        Task timeoutTask,
        CancellationToken cancellationToken,
        Task bindingBreakTask)
    {
        if (bindingBreakTask.IsCompleted)
        {
            return ProcessExecutionStatus.Rejected;
        }

        if (overflowTask.IsCompleted)
        {
            return ProcessExecutionStatus.OutputLimitExceeded;
        }

        if (cancellationToken.IsCancellationRequested)
        {
            return ProcessExecutionStatus.Cancelled;
        }

        if (timeoutTask.IsCompleted)
        {
            return ProcessExecutionStatus.TimedOut;
        }

        return first == exitTask
            ? ProcessExecutionStatus.Completed
            : ProcessExecutionStatus.StartFailed;
    }

    private async ValueTask<ProcessExecutionResult> StopSuspendedAsync(
        ProcessExecutionStatus status,
        IKillOnCloseJob job,
        IFixedChildProcess process)
    {
        bool terminated = TryTerminateJob(job);
        if (!terminated)
        {
            _ = TryTerminateDirect(process);
        }

        bool empty = await AwaitJobEmptyAsync(job).ConfigureAwait(false);
        bool exited = await TryAwaitExitBoundedAsync(process).ConfigureAwait(false);
        bool closed = TryCloseJob(job);
        return Empty(
            status,
            processMayBeAlive: !empty || !exited,
            exitDrainUncertain: !empty || !exited || !closed,
            processMayHaveRun: false);
    }

    private async ValueTask<ProcessExecutionResult> StopWithoutCapturesAsync(
        ProcessExecutionStatus status,
        IKillOnCloseJob job,
        IFixedChildProcess process,
        bool processMayHaveRun)
    {
        AbortInputs(process);
        bool terminated = TryTerminateJob(job);
        if (!terminated)
        {
            _ = TryTerminateDirect(process);
        }

        bool empty = await AwaitJobEmptyAsync(job).ConfigureAwait(false);
        bool exited = await TryAwaitExitBoundedAsync(process).ConfigureAwait(false);
        _ = TryCloseJob(job);
        return Empty(
            status,
            processMayBeAlive: !empty || !exited,
            exitDrainUncertain: true,
            processMayHaveRun);
    }

    private async ValueTask<ProcessExecutionResult> StopAndSummarizeAsync(
        ProcessExecutionStatus requestedStatus,
        IKillOnCloseJob job,
        IFixedChildProcess process,
        Task exitTask,
        Task<CapturedStream> stdoutTask,
        Task<CapturedStream> stderrTask,
        Task? channelTask,
        bool processMayHaveRun)
    {
        AbortInputs(process);
        bool terminated = TryTerminateJob(job);
        if (!terminated)
        {
            _ = TryTerminateDirect(process);
        }

        bool empty = await AwaitJobEmptyAsync(job).ConfigureAwait(false);
        bool exited = await AwaitBoundedAsync(
            exitTask,
            ProcessDelayKind.CleanupDeadline,
            CleanupDeadline).ConfigureAwait(false);
        bool channelCompleted = channelTask is null || await AwaitBoundedAsync(
            channelTask,
            ProcessDelayKind.CleanupDeadline,
            CleanupDeadline).ConfigureAwait(false);
        CapturedPair? captures = await AwaitCapturesBoundedAsync(stdoutTask, stderrTask)
            .ConfigureAwait(false);
        bool closed = TryCloseJob(job);
        bool processMayBeAlive = !empty || !exited;
        bool exitDrainUncertain = !empty || !exited || !channelCompleted || captures is null || !closed;
        ProcessExecutionStatus status = requestedStatus == ProcessExecutionStatus.Completed &&
            (processMayBeAlive || exitDrainUncertain)
                ? ProcessExecutionStatus.ExitDrainUncertain
                : requestedStatus;
        if (captures is null)
        {
            return Empty(
                status,
                processMayBeAlive,
                exitDrainUncertain: true,
                processMayHaveRun);
        }

        using (captures)
        {
            if (captures.Stdout.Exceeded || captures.Stderr.Exceeded)
            {
                status = ProcessExecutionStatus.OutputLimitExceeded;
            }

            if (status != ProcessExecutionStatus.Completed)
            {
                return FailureFromCaptures(
                    status,
                    captures,
                    processMayBeAlive,
                    exitDrainUncertain,
                    processMayHaveRun);
            }

            int? exitCode = process.TryGetExitCode(out int value) ? value : null;
            var result = new ProcessExecutionResult(
                ProcessExecutionStatus.Completed,
                exitCode,
                captures.Stdout.TakeBytes(),
                captures.Stdout.TotalBytes,
                captures.Stdout.Sha256,
                captures.Stderr.TotalBytes,
                captures.Stderr.Sha256,
                processMayBeAlive: false,
                exitDrainUncertain: false,
                processMayHaveRun);
            RecordSecurityTerminal(process, job, result,
                empty && exited && channelCompleted && closed, captures.Stdout.Exceeded || captures.Stderr.Exceeded);
            return result;
        }
    }

    private async ValueTask<bool> AwaitJobEmptyAsync(IKillOnCloseJob job)
    {
        Task deadline = _clock.DelayAsync(
            ProcessDelayKind.CleanupDeadline,
            CleanupDeadline,
            CancellationToken.None);
        while (true)
        {
            try
            {
                if (job.TryReadAccounting(out JobAccountingSnapshot snapshot) &&
                    snapshot.ActiveProcesses == 0)
                {
                    return true;
                }
            }
            catch
            {
            }

            if (deadline.IsCompleted)
            {
                return false;
            }

            Task poll = _clock.DelayAsync(
                ProcessDelayKind.AccountingPoll,
                AccountingPollInterval,
                CancellationToken.None);
            Task first = await Task.WhenAny(poll, deadline).ConfigureAwait(false);
            if (first == deadline)
            {
                return false;
            }
        }
    }

    private async ValueTask<CapturedPair?> AwaitCapturesBoundedAsync(
        Task<CapturedStream> stdoutTask,
        Task<CapturedStream> stderrTask)
    {
        Task all = Task.WhenAll(stdoutTask, stderrTask);
        if (!await AwaitBoundedAsync(
                all,
                ProcessDelayKind.CleanupDeadline,
                CleanupDeadline).ConfigureAwait(false))
        {
            return null;
        }

        try
        {
            return new CapturedPair(await stdoutTask.ConfigureAwait(false), await stderrTask.ConfigureAwait(false));
        }
        catch
        {
            return null;
        }
    }

    private async ValueTask<bool> TryAwaitExitBoundedAsync(IFixedChildProcess process)
    {
        Task exitTask;
        try
        {
            exitTask = process.WaitForExitAsync(CancellationToken.None);
        }
        catch
        {
            return false;
        }

        return await AwaitBoundedAsync(
            exitTask,
            ProcessDelayKind.CleanupDeadline,
            CleanupDeadline).ConfigureAwait(false);
    }

    private async ValueTask<bool> AwaitBoundedAsync(
        Task task,
        ProcessDelayKind delayKind,
        TimeSpan deadline)
    {
        if (task.IsCompleted)
        {
            return await ObserveCompletedTaskAsync(task).ConfigureAwait(false);
        }

        Task timeout = _clock.DelayAsync(delayKind, deadline, CancellationToken.None);
        Task first = await Task.WhenAny(task, timeout).ConfigureAwait(false);
        return first == task && await ObserveCompletedTaskAsync(task).ConfigureAwait(false);
    }

    private static async ValueTask<bool> ObserveCompletedTaskAsync(Task task)
    {
        try
        {
            await task.ConfigureAwait(false);
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static Task StartStdinWrite(
        IFixedChildProcess process,
        ReadOnlyMemory<byte> value)
    {
        try
        {
            return process.WriteStandardInputAsync(value, CancellationToken.None).AsTask();
        }
        catch
        {
            return Task.FromException(new InvalidOperationException());
        }
    }

    private static Task StartSecretWrite(
        IFixedChildProcess process,
        ReadOnlyMemory<byte> value)
    {
        try
        {
            return process.WriteSecretAsync(value, CancellationToken.None).AsTask();
        }
        catch
        {
            return Task.FromException(new InvalidOperationException());
        }
    }

    private static Task StartStdinComplete(IFixedChildProcess process)
    {
        try
        {
            return process.CompleteStandardInputAsync(CancellationToken.None).AsTask();
        }
        catch
        {
            return Task.FromException(new InvalidOperationException());
        }
    }

    private static Task StartSecretComplete(IFixedChildProcess process)
    {
        try
        {
            return process.CompleteSecretAsync(CancellationToken.None).AsTask();
        }
        catch
        {
            return Task.FromException(new InvalidOperationException());
        }
    }

    private static void AbortInputs(IFixedChildProcess process)
    {
        try
        {
            process.AbortSecret();
        }
        catch
        {
        }

        try
        {
            process.AbortStandardInput();
        }
        catch
        {
        }
    }

    private static bool TryAssign(IKillOnCloseJob job, IFixedChildProcess process)
    {
        try
        {
            return job.TryAssign(process);
        }
        catch
        {
            return false;
        }
    }

    private static bool TryTerminateJob(IKillOnCloseJob job)
    {
        try
        {
            return job.TryTerminate();
        }
        catch
        {
            return false;
        }
    }

    private static bool TryCloseJob(IKillOnCloseJob job)
    {
        try
        {
            return job.TryClose();
        }
        catch
        {
            return false;
        }
    }

    private static bool TryTerminateDirect(IFixedChildProcess process)
    {
        try
        {
            return process.TryTerminateDirect();
        }
        catch
        {
            return false;
        }
    }

    private static ProcessStartInfo CreateStartInfo(
        FixedProcessLocation location,
        FixedProcessRequest request)
    {
        ProcessStartInfo start = new()
        {
            FileName = location.FileName,
            WorkingDirectory = location.WorkingDirectory,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        foreach (string argument in request.Arguments)
        {
            start.ArgumentList.Add(argument);
        }

        start.Environment.Clear();
        foreach ((string name, string value) in location.Environment)
        {
            start.Environment.Add(name, value);
        }

        return start;
    }

    private static void ValidateLocation(
        FixedProcessLocation location,
        FixedProcessOperation operation)
    {
        if (!Path.IsPathFullyQualified(location.FileName) ||
            !Path.IsPathFullyQualified(location.WorkingDirectory) ||
            location.FileName.IndexOf('\0') >= 0 ||
            location.WorkingDirectory.IndexOf('\0') >= 0)
        {
            throw new OperatorException(OperatorReason.ProcessRejected);
        }

        IReadOnlyList<string> allowed = FixedProcessCatalog.AllowedEnvironmentNames(operation);
        if (location.Environment.Count > allowed.Count)
        {
            throw new OperatorException(OperatorReason.ProcessRejected);
        }
        HashSet<string> names = new(StringComparer.OrdinalIgnoreCase);
        foreach ((string name, string value) in location.Environment)
        {
            if (!allowed.Contains(name, StringComparer.OrdinalIgnoreCase) ||
                FixedProcessCatalog.IsForbiddenEnvironmentName(name) ||
                !names.Add(name) ||
                string.IsNullOrEmpty(value) ||
                value.Length > 32_768 ||
                value.IndexOf('\0') >= 0)
            {
                throw new OperatorException(OperatorReason.ProcessRejected);
            }
        }
    }

    private static async Task<CapturedStream> CaptureAsync(
        Stream stream,
        int maximumBytes,
        bool retainBytes,
        TaskCompletionSource<bool> overflow,
        Action<ReadOnlyMemory<byte>>? onFirstLine)
    {
        using IncrementalHash hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        using MemoryStream? bounded = retainBytes
            ? new MemoryStream(capacity: Math.Min(maximumBytes, 64 * 1024))
            : null;
        byte[] buffer = new byte[4096];
        long total = 0;
        bool exceeded = false;
        bool firstLineDelivered = onFirstLine is null;
        using MemoryStream? firstLine = onFirstLine is null
            ? null
            : new MemoryStream(capacity: Math.Min(maximumBytes, 4096));
        try
        {
            while (true)
            {
                int read = await stream.ReadAsync(buffer, CancellationToken.None).ConfigureAwait(false);
                if (read == 0)
                {
                    break;
                }

                hash.AppendData(buffer, 0, read);
                total = total > long.MaxValue - read ? long.MaxValue : total + read;
                if (bounded is not null)
                {
                    int remaining = maximumBytes - checked((int)Math.Min(bounded.Length, maximumBytes));
                    if (remaining > 0)
                    {
                        bounded.Write(buffer, 0, Math.Min(remaining, read));
                    }
                }

                if (!firstLineDelivered && firstLine is not null)
                {
                    int newline = Array.IndexOf(buffer, (byte)'\n', 0, read);
                    int take = newline >= 0 ? newline + 1 : read;
                    if (firstLine.Length + take > maximumBytes)
                    {
                        exceeded = true;
                        overflow.TrySetResult(true);
                    }
                    else
                    {
                        firstLine.Write(buffer, 0, take);
                        if (newline >= 0)
                        {
                            byte[] line = firstLine.ToArray();
                            try
                            {
                                onFirstLine!(line);
                                firstLineDelivered = true;
                            }
                            finally
                            {
                                CryptographicOperations.ZeroMemory(line);
                            }
                        }
                    }
                }

                if (total > maximumBytes)
                {
                    exceeded = true;
                    overflow.TrySetResult(true);
                }
            }

            byte[] bytes = bounded?.ToArray() ?? [];
            if (exceeded)
            {
                CryptographicOperations.ZeroMemory(bytes);
                bytes = [];
            }

            return new CapturedStream(
                bytes,
                total,
                Convert.ToHexString(hash.GetHashAndReset()).ToLowerInvariant(),
                exceeded);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer);
        }
    }

    private static ProcessExecutionResult FailureFromCaptures(
        ProcessExecutionStatus status,
        CapturedPair captures,
        bool processMayBeAlive,
        bool exitDrainUncertain,
        bool processMayHaveRun) => new(
            status,
            exitCode: null,
            stdout: [],
            captures.Stdout.TotalBytes,
            captures.Stdout.Sha256,
            captures.Stderr.TotalBytes,
            captures.Stderr.Sha256,
            processMayBeAlive,
            exitDrainUncertain,
            processMayHaveRun);

    private static ProcessExecutionResult Empty(
        ProcessExecutionStatus status,
        bool processMayBeAlive = false,
        bool exitDrainUncertain = false,
        bool processMayHaveRun = false) => new(
            status,
            exitCode: null,
            stdout: [],
            stdoutBytes: 0,
            EmptySha256,
            stderrBytes: 0,
            EmptySha256,
            processMayBeAlive,
            exitDrainUncertain,
            processMayHaveRun);

    private sealed record OperationStepOutcome(bool Completed, ProcessExecutionStatus Status);

    private enum ResumeOutcome
    {
        Resumed,
        CancelledBeforeResume,
        BindingBreakBeforeResume,
        ResumeFailed,
    }

    private sealed class ResumeCancellationCoordinator : IDisposable
    {
        private readonly object _gate = new();
        private readonly IKillOnCloseJob _job;
        private readonly IFixedChildProcess _process;
        private readonly IResumeCancellationSeam _seam;
        private readonly CancellationTokenRegistration _cancellationRegistration;
        private readonly CancellationTokenRegistration _bindingBreakRegistration;
        private bool _cancellationRequested;
        private bool _bindingBreakRequested;
        private bool _resumed;
        private bool _cancellationObservedAfterResume;
        private bool _bindingBreakObservedAfterResume;

        internal ResumeCancellationCoordinator(
            CancellationToken cancellationToken,
            CancellationToken bindingBreakToken,
            IKillOnCloseJob job,
            IFixedChildProcess process,
            IResumeCancellationSeam seam)
        {
            _job = job;
            _process = process;
            _seam = seam;
            _cancellationRegistration = cancellationToken.UnsafeRegister(
                static state => ((ResumeCancellationCoordinator)state!).Cancel(),
                this);
            _bindingBreakRegistration = bindingBreakToken.UnsafeRegister(
                static state => ((ResumeCancellationCoordinator)state!).BreakBinding(),
                this);
        }

        internal bool CancellationObservedAfterResume
        {
            get
            {
                lock (_gate)
                {
                    return _cancellationObservedAfterResume;
                }
            }
        }

        internal bool BindingBreakObservedAfterResume
        {
            get
            {
                lock (_gate)
                {
                    return _bindingBreakObservedAfterResume;
                }
            }
        }

        internal ResumeOutcome TryResume()
        {
            lock (_gate)
            {
                try
                {
                    _seam.BeforeNativeResume();
                }
                catch
                {
                    _cancellationRequested = true;
                }

                if (_bindingBreakRequested)
                {
                    return ResumeOutcome.BindingBreakBeforeResume;
                }

                if (_cancellationRequested)
                {
                    return ResumeOutcome.CancelledBeforeResume;
                }

                bool resumed;
                try
                {
                    resumed = _process.TryResume();
                }
                catch
                {
                    resumed = false;
                }

                if (!resumed)
                {
                    return ResumeOutcome.ResumeFailed;
                }

                _resumed = true;
                try
                {
                    _seam.AfterNativeResume();
                }
                catch
                {
                    _cancellationRequested = true;
                    _cancellationObservedAfterResume = true;
                    TerminateResumedProcessLocked();
                }

                return ResumeOutcome.Resumed;
            }
        }

        private void Cancel()
        {
            lock (_gate)
            {
                _cancellationRequested = true;
                if (_resumed)
                {
                    _cancellationObservedAfterResume = true;
                    TerminateResumedProcessLocked();
                }
            }
        }

        private void BreakBinding()
        {
            lock (_gate)
            {
                _bindingBreakRequested = true;
                if (_resumed)
                {
                    _bindingBreakObservedAfterResume = true;
                    TerminateResumedProcessLocked();
                }
            }
        }

        private void TerminateResumedProcessLocked()
        {
            AbortInputs(_process);
            if (!TryTerminateJob(_job))
            {
                _ = TryTerminateDirect(_process);
            }
        }

        public void Dispose()
        {
            _bindingBreakRegistration.Dispose();
            _cancellationRegistration.Dispose();
        }
    }

    private sealed class SensitiveWriteLease : IDisposable
    {
        private readonly object _gate = new();
        private byte[]? _buffer;
        private bool _deferred;

        internal SensitiveWriteLease(ReadOnlySpan<byte> source) => _buffer = source.ToArray();

        internal int Length
        {
            get
            {
                lock (_gate)
                {
                    return _buffer?.Length ?? 0;
                }
            }
        }

        internal ReadOnlyMemory<byte> Memory
        {
            get
            {
                lock (_gate)
                {
                    return _buffer ?? ReadOnlyMemory<byte>.Empty;
                }
            }
        }

        internal void ZeroNow()
        {
            byte[]? value;
            lock (_gate)
            {
                if (_deferred)
                {
                    return;
                }

                value = _buffer;
                _buffer = null;
            }

            Zero(value);
        }

        internal void ZeroOrDeferUntil(Task operation)
        {
            ArgumentNullException.ThrowIfNull(operation);
            byte[]? immediate = null;
            bool attachContinuation = false;
            lock (_gate)
            {
                if (_buffer is null || _deferred)
                {
                    return;
                }

                if (operation.IsCompleted)
                {
                    immediate = _buffer;
                    _buffer = null;
                }
                else
                {
                    _deferred = true;
                    attachContinuation = true;
                }
            }

            Zero(immediate);
            if (attachContinuation)
            {
                _ = operation.ContinueWith(
                    static (_, state) => ((SensitiveWriteLease)state!).ZeroAfterCompletion(),
                    this,
                    CancellationToken.None,
                    TaskContinuationOptions.ExecuteSynchronously,
                    TaskScheduler.Default);
            }
        }

        private void ZeroAfterCompletion()
        {
            byte[]? value;
            lock (_gate)
            {
                value = _buffer;
                _buffer = null;
                _deferred = false;
            }

            Zero(value);
        }

        public void Dispose()
        {
            byte[]? value;
            lock (_gate)
            {
                if (_deferred)
                {
                    return;
                }

                value = _buffer;
                _buffer = null;
            }

            Zero(value);
        }

        private static void Zero(byte[]? value)
        {
            if (value is not null)
            {
                CryptographicOperations.ZeroMemory(value);
            }
        }
    }

    private sealed class CapturedStream : IDisposable
    {
        private byte[] _bytes;

        internal CapturedStream(byte[] bytes, long totalBytes, string sha256, bool exceeded)
        {
            _bytes = bytes;
            TotalBytes = totalBytes;
            Sha256 = sha256;
            Exceeded = exceeded;
        }

        internal long TotalBytes { get; }

        internal string Sha256 { get; }

        internal bool Exceeded { get; }

        internal byte[] TakeBytes()
        {
            byte[] value = _bytes;
            _bytes = [];
            return value;
        }

        public void Dispose()
        {
            CryptographicOperations.ZeroMemory(_bytes);
            _bytes = [];
        }
    }

    private sealed record CapturedPair(CapturedStream Stdout, CapturedStream Stderr) : IDisposable
    {
        public void Dispose()
        {
            Stdout.Dispose();
            Stderr.Dispose();
        }
    }
}

internal readonly record struct FixedChildHandlePlan(
    IntPtr StandardInputRead,
    IntPtr StandardOutputWrite,
    IntPtr StandardErrorWrite,
    IntPtr SecretRead,
    IntPtr SecretWrite,
    IReadOnlyList<IntPtr> InheritedHandles);

internal sealed class SafeKernelObjectHandle : SafeHandleZeroOrMinusOneIsInvalid
{
    internal SafeKernelObjectHandle()
        : base(ownsHandle: true)
    {
    }

    internal SafeKernelObjectHandle(IntPtr handle, bool ownsHandle)
        : base(ownsHandle)
    {
        SetHandle(handle);
    }

    protected override bool ReleaseHandle() => NativeMethods.CloseHandle(handle);

    private static class NativeMethods
    {
        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool CloseHandle(IntPtr handle);
    }
}

internal sealed class WindowsFixedChildProcessFactory : IFixedChildProcessFactory
{
    internal const string SecretPipeHandleEnvironmentVariable =
        "WVAC_DEFAULT_DIGEST_KEY_PIPE_HANDLE";
    internal const string LegacySecretEnvironmentVariable = "WVAC_DEFAULT_DIGEST_KEY";
    private static readonly TimeSpan CreatedProcessCleanupTimeout = TimeSpan.FromSeconds(5);

    public bool SupportsAuditedSecretChannel => true;

    public FixedChildCreateResult TryCreateSuspended(
        ProcessStartInfo startInfo,
        bool createSecretChannel)
    {
        if (!OperatingSystem.IsWindows())
        {
            return FixedChildCreateResult.NotCreated();
        }

        AnonymousPipeServerStream? stdin = null;
        AnonymousPipeServerStream? stdout = null;
        AnonymousPipeServerStream? stderr = null;
        AnonymousPipeServerStream? secret = null;
        SafeKernelObjectHandle? processHandle = null;
        SafeKernelObjectHandle? threadHandle = null;
        IntPtr attributeList = IntPtr.Zero;
        IntPtr handleList = IntPtr.Zero;
        IntPtr environment = IntPtr.Zero;
        ProcessInformation information = default;
        bool attributeListInitialized = false;
        bool processCreated = false;
        bool ownershipTransferred = false;
        try
        {
            stdin = new AnonymousPipeServerStream(
                PipeDirection.Out,
                HandleInheritability.Inheritable);
            stdout = new AnonymousPipeServerStream(
                PipeDirection.In,
                HandleInheritability.Inheritable);
            stderr = new AnonymousPipeServerStream(
                PipeDirection.In,
                HandleInheritability.Inheritable);
            if (createSecretChannel)
            {
                secret = new AnonymousPipeServerStream(
                    PipeDirection.Out,
                    HandleInheritability.Inheritable);
            }

            FixedChildHandlePlan plan = BuildHandlePlan(
                stdin.ClientSafePipeHandle.DangerousGetHandle(),
                stdout.ClientSafePipeHandle.DangerousGetHandle(),
                stderr.ClientSafePipeHandle.DangerousGetHandle(),
                secret?.ClientSafePipeHandle.DangerousGetHandle() ?? IntPtr.Zero,
                secret?.SafePipeHandle.DangerousGetHandle() ?? IntPtr.Zero);
            Dictionary<string, string?> childEnvironment = BuildChildEnvironment(
                startInfo.Environment,
                plan.SecretRead);

            nuint attributeBytes = 0;
            _ = NativeMethods.InitializeProcThreadAttributeList(
                IntPtr.Zero,
                1,
                0,
                ref attributeBytes);
            if (attributeBytes == 0 || attributeBytes > int.MaxValue)
            {
                return FixedChildCreateResult.NotCreated();
            }

            attributeList = Marshal.AllocHGlobal(checked((int)attributeBytes));
            if (!NativeMethods.InitializeProcThreadAttributeList(
                    attributeList,
                    1,
                    0,
                    ref attributeBytes))
            {
                return FixedChildCreateResult.NotCreated();
            }
            attributeListInitialized = true;

            handleList = Marshal.AllocHGlobal(
                checked(plan.InheritedHandles.Count * IntPtr.Size));
            for (var index = 0; index < plan.InheritedHandles.Count; index++)
            {
                Marshal.WriteIntPtr(
                    handleList,
                    checked(index * IntPtr.Size),
                    plan.InheritedHandles[index]);
            }
            if (!NativeMethods.UpdateProcThreadAttribute(
                    attributeList,
                    0,
                    NativeMethods.ProcThreadAttributeHandleList,
                    handleList,
                    checked((nuint)(plan.InheritedHandles.Count * IntPtr.Size)),
                    IntPtr.Zero,
                    IntPtr.Zero))
            {
                return FixedChildCreateResult.NotCreated();
            }

            environment = CreateEnvironmentBlock(childEnvironment);
            StartupInfoEx startup = new()
            {
                StartupInfo = new StartupInfo
                {
                    Size = checked((uint)Marshal.SizeOf<StartupInfoEx>()),
                    Flags = NativeMethods.StartfUseStdHandles,
                    StandardInput = plan.StandardInputRead,
                    StandardOutput = plan.StandardOutputWrite,
                    StandardError = plan.StandardErrorWrite,
                },
                AttributeList = attributeList,
            };
            StringBuilder commandLine = BuildCommandLine(startInfo);
            bool created = NativeMethods.CreateProcessW(
                startInfo.FileName,
                commandLine,
                IntPtr.Zero,
                IntPtr.Zero,
                inheritHandles: true,
                NativeMethods.CreateSuspended |
                    NativeMethods.CreateUnicodeEnvironment |
                    NativeMethods.CreateNoWindow |
                    NativeMethods.ExtendedStartupInfoPresent,
                environment,
                startInfo.WorkingDirectory,
                ref startup,
                out information);
            if (!created)
            {
                return FixedChildCreateResult.NotCreated();
            }

            // Transfer both exact handles into SafeHandle ownership before any
            // managed operation that can fault. PID lookup is intentionally absent.
            processCreated = true;
            processHandle = new SafeKernelObjectHandle(information.Process, ownsHandle: true);
            information.Process = IntPtr.Zero;
            threadHandle = new SafeKernelObjectHandle(information.Thread, ownsHandle: true);
            information.Thread = IntPtr.Zero;
            if (processHandle.IsInvalid || threadHandle.IsInvalid)
            {
                throw new InvalidOperationException();
            }

            stdin.DisposeLocalCopyOfClientHandle();
            stdout.DisposeLocalCopyOfClientHandle();
            stderr.DisposeLocalCopyOfClientHandle();
            secret?.DisposeLocalCopyOfClientHandle();

            WindowsFixedChildProcess result = new(
                processHandle,
                threadHandle,
                stdin,
                stdout,
                stderr,
                secret);
            processHandle = null;
            threadHandle = null;
            stdin = null;
            stdout = null;
            stderr = null;
            secret = null;
            ownershipTransferred = true;
            return FixedChildCreateResult.Created(result);
        }
        catch
        {
            if (processCreated)
            {
                _ = TryTerminateAndConfirmExit(processHandle);
                return FixedChildCreateResult.CreatedCleanupUncertain();
            }

            return FixedChildCreateResult.NotCreated();
        }
        finally
        {
            if (!ownershipTransferred)
            {
                if (processCreated && information.Process != IntPtr.Zero)
                {
                    _ = NativeMethods.TerminateProcessRaw(
                        information.Process,
                        0xC000013A);
                }
                if (information.Thread != IntPtr.Zero)
                {
                    _ = NativeMethods.CloseHandle(information.Thread);
                    information.Thread = IntPtr.Zero;
                }
                if (information.Process != IntPtr.Zero)
                {
                    _ = NativeMethods.CloseHandle(information.Process);
                    information.Process = IntPtr.Zero;
                }
                threadHandle?.Dispose();
                processHandle?.Dispose();
                stdin?.Dispose();
                stdout?.Dispose();
                stderr?.Dispose();
                secret?.Dispose();
            }

            if (attributeListInitialized)
            {
                NativeMethods.DeleteProcThreadAttributeList(attributeList);
            }
            if (attributeList != IntPtr.Zero)
            {
                Marshal.FreeHGlobal(attributeList);
            }

            if (handleList != IntPtr.Zero)
            {
                Marshal.FreeHGlobal(handleList);
            }

            if (environment != IntPtr.Zero)
            {
                Marshal.FreeHGlobal(environment);
            }
        }
    }

    internal static FixedChildHandlePlan BuildHandlePlan(
        IntPtr stdinRead,
        IntPtr stdoutWrite,
        IntPtr stderrWrite,
        IntPtr secretRead,
        IntPtr secretWrite)
    {
        if (stdinRead == IntPtr.Zero || stdoutWrite == IntPtr.Zero ||
            stderrWrite == IntPtr.Zero ||
            (secretRead == IntPtr.Zero) != (secretWrite == IntPtr.Zero) ||
            (secretRead != IntPtr.Zero && secretRead == secretWrite))
        {
            throw new OperatorException(OperatorReason.ProcessRejected);
        }

        IntPtr[] inherited = secretRead == IntPtr.Zero
            ? [stdinRead, stdoutWrite, stderrWrite]
            : [stdinRead, stdoutWrite, stderrWrite, secretRead];
        if (secretWrite != IntPtr.Zero && inherited.Contains(secretWrite))
        {
            throw new OperatorException(OperatorReason.ProcessRejected);
        }

        return new FixedChildHandlePlan(
            stdinRead,
            stdoutWrite,
            stderrWrite,
            secretRead,
            secretWrite,
            Array.AsReadOnly(inherited));
    }

    internal static Dictionary<string, string?> BuildChildEnvironment(
        IDictionary<string, string?> source,
        IntPtr secretRead)
    {
        Dictionary<string, string?> result = new(StringComparer.OrdinalIgnoreCase);
        foreach ((string name, string? value) in source)
        {
            if (FixedProcessCatalog.IsForbiddenEnvironmentName(name) ||
                string.IsNullOrEmpty(value) || value.IndexOf('\0') >= 0 ||
                !result.TryAdd(name, value))
            {
                throw new OperatorException(OperatorReason.ProcessRejected);
            }
        }

        if (result.ContainsKey(SecretPipeHandleEnvironmentVariable) ||
            result.ContainsKey(LegacySecretEnvironmentVariable))
        {
            throw new OperatorException(OperatorReason.ProcessRejected);
        }

        if (secretRead != IntPtr.Zero)
        {
            long raw = secretRead.ToInt64();
            if (raw <= 0)
            {
                throw new OperatorException(OperatorReason.ProcessRejected);
            }
            result.Add(
                SecretPipeHandleEnvironmentVariable,
                raw.ToString(CultureInfo.InvariantCulture));
        }

        return result;
    }

    private static bool TryTerminateAndConfirmExit(SafeKernelObjectHandle? process)
    {
        if (process is null || process.IsInvalid || process.IsClosed)
        {
            return false;
        }

        try
        {
            bool terminated = NativeMethods.TerminateProcess(process, 0xC000013A);
            uint wait = NativeMethods.WaitForSingleObject(
                process,
                checked((uint)CreatedProcessCleanupTimeout.TotalMilliseconds));
            bool exitKnown = NativeMethods.GetExitCodeProcess(process, out uint code) &&
                code != NativeMethods.StillActive;
            return terminated && wait == NativeMethods.WaitObject0 && exitKnown;
        }
        catch
        {
            return false;
        }
    }

    private static IntPtr CreateEnvironmentBlock(IDictionary<string, string?> values)
    {
        string joined = string.Join(
            '\0',
            values.OrderBy(static pair => pair.Key, StringComparer.OrdinalIgnoreCase)
                .Select(static pair => $"{pair.Key}={pair.Value}")) + "\0\0";
        byte[] bytes = Encoding.Unicode.GetBytes(joined);
        try
        {
            IntPtr result = Marshal.AllocHGlobal(bytes.Length);
            Marshal.Copy(bytes, 0, result, bytes.Length);
            return result;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    internal static StringBuilder BuildCommandLine(ProcessStartInfo startInfo)
    {
        StringBuilder result = new();
        AppendQuotedArgument(result, startInfo.FileName);
        foreach (string argument in startInfo.ArgumentList)
        {
            result.Append(' ');
            AppendQuotedArgument(result, argument);
        }

        if (result.Length > 32_767)
        {
            throw new OperatorException(OperatorReason.ProcessRejected);
        }

        return result;
    }

    private static void AppendQuotedArgument(StringBuilder target, string value)
    {
        target.Append('"');
        int backslashes = 0;
        foreach (char character in value)
        {
            if (character == '\\')
            {
                backslashes++;
                continue;
            }

            if (character == '"')
            {
                target.Append('\\', backslashes * 2 + 1);
                target.Append('"');
                backslashes = 0;
                continue;
            }

            target.Append('\\', backslashes);
            backslashes = 0;
            target.Append(character);
        }

        target.Append('\\', backslashes * 2);
        target.Append('"');
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct StartupInfo
    {
        internal uint Size;
        internal string? Reserved;
        internal string? Desktop;
        internal string? Title;
        internal uint X;
        internal uint Y;
        internal uint XSize;
        internal uint YSize;
        internal uint XCountChars;
        internal uint YCountChars;
        internal uint FillAttribute;
        internal uint Flags;
        internal ushort ShowWindow;
        internal ushort Reserved2Count;
        internal IntPtr Reserved2;
        internal IntPtr StandardInput;
        internal IntPtr StandardOutput;
        internal IntPtr StandardError;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct StartupInfoEx
    {
        internal StartupInfo StartupInfo;
        internal IntPtr AttributeList;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessInformation
    {
        internal IntPtr Process;
        internal IntPtr Thread;
        internal uint ProcessId;
        internal uint ThreadId;
    }

    private static class NativeMethods
    {
        internal const uint CreateSuspended = 0x00000004;
        internal const uint CreateUnicodeEnvironment = 0x00000400;
        internal const uint ExtendedStartupInfoPresent = 0x00080000;
        internal const uint CreateNoWindow = 0x08000000;
        internal const uint StartfUseStdHandles = 0x00000100;
        internal const uint WaitObject0 = 0x00000000;
        internal const uint StillActive = 259;
        internal static readonly IntPtr ProcThreadAttributeHandleList = new(0x00020002);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool InitializeProcThreadAttributeList(
            IntPtr attributeList,
            int attributeCount,
            int flags,
            ref nuint size);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool UpdateProcThreadAttribute(
            IntPtr attributeList,
            uint flags,
            IntPtr attribute,
            IntPtr value,
            nuint size,
            IntPtr previousValue,
            IntPtr returnSize);

        [DllImport("kernel32.dll")]
        internal static extern void DeleteProcThreadAttributeList(IntPtr attributeList);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool CreateProcessW(
            string applicationName,
            StringBuilder commandLine,
            IntPtr processAttributes,
            IntPtr threadAttributes,
            [MarshalAs(UnmanagedType.Bool)] bool inheritHandles,
            uint creationFlags,
            IntPtr environment,
            string currentDirectory,
            ref StartupInfoEx startupInfo,
            out ProcessInformation processInformation);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool TerminateProcess(
            SafeKernelObjectHandle process,
            uint exitCode);

        [DllImport("kernel32.dll", SetLastError = true)]
        internal static extern uint WaitForSingleObject(
            SafeKernelObjectHandle handle,
            uint milliseconds);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool GetExitCodeProcess(
            SafeKernelObjectHandle process,
            out uint exitCode);

        [DllImport("kernel32.dll", EntryPoint = "TerminateProcess", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool TerminateProcessRaw(IntPtr process, uint exitCode);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool CloseHandle(IntPtr handle);
    }
}

internal sealed class WindowsFixedChildProcess : IFixedChildProcess
{
    private readonly object _gate = new();
    private readonly SafeKernelObjectHandle _processHandle;
    private readonly SafeKernelObjectHandle _threadHandle;
    private readonly AnonymousPipeServerStream _stdin;
    private readonly AnonymousPipeServerStream _stdout;
    private readonly AnonymousPipeServerStream _stderr;
    private readonly AnonymousPipeServerStream? _secret;
    private readonly CancellationTokenSource _waitCancellation = new();
    private readonly Task _exitTask;
    private bool _resumed;
    private bool _disposed;

    internal WindowsFixedChildProcess(
        SafeKernelObjectHandle processHandle,
        SafeKernelObjectHandle threadHandle,
        AnonymousPipeServerStream stdin,
        AnonymousPipeServerStream stdout,
        AnonymousPipeServerStream stderr,
        AnonymousPipeServerStream? secret)
    {
        _processHandle = processHandle;
        _threadHandle = threadHandle;
        _stdin = stdin;
        _stdout = stdout;
        _stderr = stderr;
        _secret = secret;
        _exitTask = PollForExitAsync(_waitCancellation.Token);
    }

    public Stream StandardOutput => _stdout;

    public Stream StandardError => _stderr;

    public bool HasSecretChannel => _secret is not null;

    public bool TryUseProcessHandle(Func<IntPtr, bool> action)
    {
        ArgumentNullException.ThrowIfNull(action);
        bool addedRef = false;
        try
        {
            lock (_gate)
            {
                if (_disposed || _processHandle.IsInvalid || _processHandle.IsClosed)
                {
                    return false;
                }
                _processHandle.DangerousAddRef(ref addedRef);
            }

            return action(_processHandle.DangerousGetHandle());
        }
        catch
        {
            return false;
        }
        finally
        {
            if (addedRef)
            {
                _processHandle.DangerousRelease();
            }
        }
    }

    public ValueTask WriteStandardInputAsync(
        ReadOnlyMemory<byte> value,
        CancellationToken cancellationToken) => _stdin.WriteAsync(value, cancellationToken);

    public async ValueTask CompleteStandardInputAsync(CancellationToken cancellationToken)
    {
        await _stdin.FlushAsync(cancellationToken).ConfigureAwait(false);
        await _stdin.DisposeAsync().ConfigureAwait(false);
    }

    public ValueTask WriteSecretAsync(
        ReadOnlyMemory<byte> value,
        CancellationToken cancellationToken) => _secret is null
            ? ValueTask.FromException(new InvalidOperationException())
            : _secret.WriteAsync(value, cancellationToken);

    public async ValueTask CompleteSecretAsync(CancellationToken cancellationToken)
    {
        if (_secret is null)
        {
            throw new InvalidOperationException();
        }

        await _secret.FlushAsync(cancellationToken).ConfigureAwait(false);
        await _secret.DisposeAsync().ConfigureAwait(false);
    }

    public void AbortStandardInput()
    {
        try
        {
            _stdin.Dispose();
        }
        catch
        {
        }
    }

    public void AbortSecret()
    {
        try
        {
            _secret?.Dispose();
        }
        catch
        {
        }
    }

    public bool TryResume()
    {
        lock (_gate)
        {
            if (_resumed || _disposed || _threadHandle.IsInvalid || _threadHandle.IsClosed)
            {
                return false;
            }

            uint result = NativeMethods.ResumeThread(_threadHandle);
            bool resumed = result != uint.MaxValue;
            _resumed = resumed;
            _threadHandle.Dispose();
            return resumed;
        }
    }

    public Task WaitForExitAsync(CancellationToken cancellationToken) =>
        cancellationToken.CanBeCanceled
            ? _exitTask.WaitAsync(cancellationToken)
            : _exitTask;

    public bool TryGetExitCode(out int exitCode)
    {
        try
        {
            bool succeeded = NativeMethods.GetExitCodeProcess(
                _processHandle,
                out uint value);
            exitCode = unchecked((int)value);
            return succeeded && value != NativeMethods.StillActive;
        }
        catch
        {
            exitCode = 0;
            return false;
        }
    }

    public bool TryTerminateDirect()
    {
        lock (_gate)
        {
            if (_disposed || _processHandle.IsInvalid || _processHandle.IsClosed)
            {
                return false;
            }

            return NativeMethods.TerminateProcess(_processHandle, 0xC000013A);
        }
    }

    public void Dispose()
    {
        AbortStandardInput();
        AbortSecret();
        try
        {
            _stdout.Dispose();
            _stderr.Dispose();
        }
        catch
        {
        }

        lock (_gate)
        {
            if (_disposed)
            {
                return;
            }
            _disposed = true;

            if (!_resumed && !_processHandle.IsInvalid && !_processHandle.IsClosed)
            {
                _ = NativeMethods.TerminateProcess(_processHandle, 0xC000013A);
            }
            _threadHandle.Dispose();
            _waitCancellation.Cancel();
            _processHandle.Dispose();
            _waitCancellation.Dispose();
        }
    }

    private async Task PollForExitAsync(CancellationToken cancellationToken)
    {
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            uint wait = NativeMethods.WaitForSingleObject(
                _processHandle,
                milliseconds: 0);
            if (wait == NativeMethods.WaitObject0)
            {
                return;
            }
            if (wait != NativeMethods.WaitTimeout)
            {
                throw new InvalidOperationException();
            }

            await Task.Delay(
                TimeSpan.FromMilliseconds(25),
                cancellationToken).ConfigureAwait(false);
        }
    }

    private static class NativeMethods
    {
        internal const uint StillActive = 259;
        internal const uint WaitObject0 = 0x00000000;
        internal const uint WaitTimeout = 0x00000102;

        [DllImport("kernel32.dll", SetLastError = true)]
        internal static extern uint ResumeThread(SafeKernelObjectHandle thread);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool TerminateProcess(
            SafeKernelObjectHandle process,
            uint exitCode);

        [DllImport("kernel32.dll", SetLastError = true)]
        internal static extern uint WaitForSingleObject(
            SafeKernelObjectHandle handle,
            uint milliseconds);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool GetExitCodeProcess(
            SafeKernelObjectHandle process,
            out uint exitCode);
    }
}

internal sealed class WindowsKillOnCloseJobFactory : IKillOnCloseJobFactory
{
    public IKillOnCloseJob? TryCreate()
    {
        if (!OperatingSystem.IsWindows())
        {
            return null;
        }

        IntPtr handle = NativeMethods.CreateJobObjectW(IntPtr.Zero, null);
        if (handle == IntPtr.Zero)
        {
            return null;
        }

        JobObjectExtendedLimitInformation information = new();
        information.BasicLimitInformation.LimitFlags = NativeMethods.JobObjectLimitKillOnJobClose;
        if (!NativeMethods.SetInformationJobObject(
                handle,
                NativeMethods.JobObjectExtendedLimitInformationClass,
                ref information,
                checked((uint)Marshal.SizeOf<JobObjectExtendedLimitInformation>())))
        {
            _ = NativeMethods.CloseHandle(handle);
            return null;
        }

        return new WindowsKillOnCloseJob(handle);
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct IoCounters
    {
        internal ulong ReadOperationCount;
        internal ulong WriteOperationCount;
        internal ulong OtherOperationCount;
        internal ulong ReadTransferCount;
        internal ulong WriteTransferCount;
        internal ulong OtherTransferCount;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct JobObjectBasicLimitInformation
    {
        internal long PerProcessUserTimeLimit;
        internal long PerJobUserTimeLimit;
        internal uint LimitFlags;
        internal UIntPtr MinimumWorkingSetSize;
        internal UIntPtr MaximumWorkingSetSize;
        internal uint ActiveProcessLimit;
        internal UIntPtr Affinity;
        internal uint PriorityClass;
        internal uint SchedulingClass;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct JobObjectExtendedLimitInformation
    {
        internal JobObjectBasicLimitInformation BasicLimitInformation;
        internal IoCounters IoInfo;
        internal UIntPtr ProcessMemoryLimit;
        internal UIntPtr JobMemoryLimit;
        internal UIntPtr PeakProcessMemoryUsed;
        internal UIntPtr PeakJobMemoryUsed;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct JobObjectBasicAccountingInformation
    {
        internal long TotalUserTime;
        internal long TotalKernelTime;
        internal long ThisPeriodTotalUserTime;
        internal long ThisPeriodTotalKernelTime;
        internal uint TotalPageFaultCount;
        internal uint TotalProcesses;
        internal uint ActiveProcesses;
        internal uint TotalTerminatedProcesses;
    }

    private sealed class WindowsKillOnCloseJob(IntPtr handle) : IKillOnCloseJob
    {
        private readonly object _gate = new();
        private IntPtr _handle = handle;

        public bool TryAssign(IFixedChildProcess process)
        {
            lock (_gate)
            {
                if (_handle == IntPtr.Zero)
                {
                    return false;
                }

                return process.TryUseProcessHandle(
                    nativeProcess => NativeMethods.AssignProcessToJobObject(
                        _handle,
                        nativeProcess));
            }
        }

        public bool TryTerminate()
        {
            lock (_gate)
            {
                return _handle != IntPtr.Zero &&
                    NativeMethods.TerminateJobObject(_handle, 0xC000013A);
            }
        }

        public bool TryReadAccounting(out JobAccountingSnapshot snapshot)
        {
            lock (_gate)
            {
                JobObjectBasicAccountingInformation information = new();
                bool succeeded = _handle != IntPtr.Zero &&
                    NativeMethods.QueryInformationJobObject(
                        _handle,
                        NativeMethods.JobObjectBasicAccountingInformationClass,
                        ref information,
                        checked((uint)Marshal.SizeOf<JobObjectBasicAccountingInformation>()),
                        IntPtr.Zero);
                snapshot = succeeded
                    ? new JobAccountingSnapshot(information.ActiveProcesses)
                    : default;
                return succeeded;
            }
        }

        public bool TryClose()
        {
            lock (_gate)
            {
                if (_handle == IntPtr.Zero)
                {
                    return true;
                }

                bool closed = NativeMethods.CloseHandle(_handle);
                if (closed)
                {
                    _handle = IntPtr.Zero;
                }

                return closed;
            }
        }

        public void Dispose()
        {
            _ = TryTerminate();
            _ = TryClose();
        }
    }

    private static class NativeMethods
    {
        internal const uint JobObjectLimitKillOnJobClose = 0x00002000;
        internal const int JobObjectBasicAccountingInformationClass = 1;
        internal const int JobObjectExtendedLimitInformationClass = 9;

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        internal static extern IntPtr CreateJobObjectW(IntPtr jobAttributes, string? name);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool SetInformationJobObject(
            IntPtr job,
            int informationClass,
            ref JobObjectExtendedLimitInformation information,
            uint informationLength);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool AssignProcessToJobObject(IntPtr job, IntPtr process);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool TerminateJobObject(IntPtr job, uint exitCode);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool QueryInformationJobObject(
            IntPtr job,
            int informationClass,
            ref JobObjectBasicAccountingInformation information,
            uint informationLength,
            IntPtr returnLength);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool CloseHandle(IntPtr handle);
    }
}
