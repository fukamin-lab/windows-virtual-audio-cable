using System.Security.Cryptography;
using System.Reflection;
using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Wvac.ProtectedReceipts;

internal sealed record ReadinessFacts(
    JsonElement Canonical,
    bool SecureBoot,
    bool HvciConfigured,
    bool HvciRunning,
    int VirtualizationBasedSecurityStatus,
    int KernelCodeIntegrityPolicyStatus,
    int UserModeCodeIntegrityPolicyStatus,
    bool CodeIntegrityRuntimeEnabled,
    bool TestSigningRuntimeEnabled,
    bool HvciKmciRuntimeEnabled,
    bool HvciKmciAuditModeEnabled,
    bool HvciKmciStrictModeEnabled,
    string BitLockerProtection,
    string BitLockerVolumeStatus,
    string BitLockerLockStatus,
    int BitLockerEncryptionPercentage,
    int RecoveryPasswordProtectorCount,
    bool BcdTestSigningElementPresent,
    bool? BcdTestSigningValue,
    bool BcdNoIntegrityChecksElementPresent,
    bool? BcdNoIntegrityChecksValue,
    bool PendingReboot,
    int TargetDeviceCount,
    int TargetDriverPackageCount,
    int TargetServiceCount,
    bool TargetServiceKeyPresent,
    int TargetDriverStoreFolderCount,
    bool TargetLegacyDriverBinaryPresent,
    bool TargetCertificateSelectorKnown,
    int? TargetCertificateCount,
    int? TargetCertificatePrivateKeyCount,
    int LegacyTestCertificateStoreEntryCount,
    int LegacyTestCertificateUniquePublicCount,
    int LegacyTestCertificatePrivateKeyCount);

internal sealed record SecurityReadbackValidation(
    bool Passed,
    string BootIdentitySha256,
    string BitLockerVolumeIdentitySha256,
    JsonElement FirstReadiness,
    JsonElement SecondReadiness);

internal enum SecureBootDisableReconciliationStatus
{
    Ready,
    PhysicalActionPending,
    Invalid,
}

internal enum TestSigningEnablementReconciliationStatus
{
    Ready,
    RebootPending,
    NotApplied,
    Invalid,
}

internal sealed record ObserverProcessValidation(
    JsonElement Normalized,
    string ReadyPublicSha256,
    string FinalPublicSha256);

internal static class ManifestV2
{
    internal sealed class ValidatedPreflightV2
    {
        private readonly PreflightResult _result;

        private ValidatedPreflightV2(string approvedPinSetSha256, PreflightResult result)
        {
            ApprovedPinSetSha256 = approvedPinSetSha256;
            _result = result;
            ApprovalBindingSha256 = DomainSha256(
                "WVAC_PROTECTED_APPROVAL_BINDING_V1",
                StrictJson.ToElement(new Dictionary<string, object?>
                {
                    ["approvedPinSetSha256"] = approvedPinSetSha256,
                    ["machineBaselineSha256"] = result.BaselineSha256,
                    ["proofOperationsSha256"] = TrialMatrix.CanonicalSha256,
                }));
        }

        internal string ApprovedPinSetSha256 { get; }

        // Binds approval to the exact repository/package pin, observed machine
        // baseline, and fixed proof operation set. It is derived only after the
        // complete read-only preflight evidence has passed strict validation.
        internal string ApprovalBindingSha256 { get; }

        internal static ValidatedPreflightV2 Parse(JsonElement element)
        {
            Dictionary<string, JsonElement> value = StrictJson.RequireObject(
                element,
                "schema",
                "approvedPinSetSha256",
                "preflightEvidence");
            if (StrictJson.RequireString(value["schema"], 64) !=
                "WVAC_PROTECTED_PREFLIGHT_VALIDATION_REQUEST_V2")
            {
                throw new ReceiptException(Reason.InvalidRequest);
            }

            return ParseParts(value["approvedPinSetSha256"], value["preflightEvidence"]);
        }

        internal static ValidatedPreflightV2 ParseParts(
            JsonElement approvedPinSetSha256,
            JsonElement preflightEvidence)
        {
            string approved = ManifestInput.RequireSha256(approvedPinSetSha256);
            return new ValidatedPreflightV2(
                approved,
                ValidatePreflight(preflightEvidence, approved));
        }

        internal ManifestInput Materialize(string runId)
        {
            if (!ContractPatterns.IsUuidV4(runId))
            {
                throw new ReceiptException(Reason.InvalidRequest);
            }

            string targetScope = ComputeTargetScope(runId);
            string plan = ComputeProofPlan(
                runId,
                _result.SourceCommit,
                _result.SourceTree,
                _result.PackageSha256,
                _result.ToolPins,
                targetScope);
            return new ManifestInput(
                runId,
                _result.SourceCommit,
                _result.SourceTree,
                _result.PackageSha256,
                _result.ToolPins,
                ApprovedPinSetSha256,
                targetScope,
                plan,
                _result.PreflightEvidenceSha256,
                _result.NormalizedEvidence.Clone(),
                _result.SecurityBaseline.Clone(),
                _result.AudioBaseline.Clone(),
                _result.InitialResidue.Clone(),
                _result.BaselineSha256,
                _result.InitialResidueSha256,
                TrialMatrix.CanonicalSha256);
        }

        public override string ToString() => nameof(ValidatedPreflightV2);
    }

    internal const string PreflightEvidenceSchema = "WVAC_PROTECTED_PREFLIGHT_EVIDENCE_V2";
    internal const string SecurityBaselineSchema = "WVAC_PROTECTED_SECURITY_BASELINE_V2";
    internal const string AudioBaselineSchema = "WVAC_PROTECTED_AUDIO_BASELINE_V2";
    internal const string InitialResidueSchema = "WVAC_PROTECTED_INITIAL_RESIDUE_V2";
    internal const string SecurityReadbackSchema = "WVAC_PROTECTED_SECURITY_READBACK_V2";
    internal const string BootIdentitySchema = "WVAC_PROTECTED_BOOT_IDENTITY_V1";
    internal const string ObserverProcessEvidenceSchema =
        "WVAC_PROTECTED_OBSERVER_PROCESS_EVIDENCE_V2";
    internal const string OrdinaryAudioSmokeEvidenceSchema =
        "WVAC_ORDINARY_AUDIO_SMOKE_EVIDENCE_V1";
    internal const string PinSetSchema = "WVAC_X64_VERIFIED_PIN_SET_V1";
    internal const string CrossLanguageFixtureRunId = "12345678-1234-4123-8123-123456789abc";
    internal const string CrossLanguageProofPlanSha256 =
        "a833d181e91146d1bffc1d6ee879f85b8aabdfcd68864178bced8a626cd39814";

    private const string PinSetDomain = "WVAC_X64_PIN_SET_V1";
    private const string PreflightDomain = "WVAC_PROTECTED_PREFLIGHT_EVIDENCE_V2";
    private const string BaselineDomain = "WVAC_PROTECTED_BASELINE_V2";
    private const string ResidueDomain = "WVAC_PROTECTED_INITIAL_RESIDUE_V2";
    private const string TargetScopeDomain = "WVAC_PROTECTED_TARGET_SCOPE_V2";
    private const string BootIdentityDomain = "WVAC_PROTECTED_BOOT_IDENTITY_V1";
    private const string ProofPlanTemplateResource =
        "Wvac.ProtectedReceipts.ProofPlanV3Template.json";

    private static readonly string[] ReadinessNames =
    [
        "code", "platformReady", "administrator", "devgenReady", "inf2catReady",
        "signtoolReady", "pnputilPresent", "toolsReady", "packagePresent",
        "packageMatchesX64Build", "targetDeviceCount", "targetDriverPackageCount",
        "targetServiceCount", "targetServiceKeyPresent", "targetDriverStoreFolderCount",
        "targetLegacyDriverBinaryPresent", "targetCertificateSelectorKnown",
        "targetCertificateCount", "targetCertificatePrivateKeyCount",
        "legacyTestCertificateFamilyReadSucceeded", "legacyTestCertificateStoreEntryCount",
        "legacyTestCertificateUniquePublicCount", "legacyTestCertificatePrivateKeyCount",
        "secureBootReadSucceeded", "secureBoot", "hvciReadSucceeded", "hvciConfigured",
        "hvciRunning", "virtualizationBasedSecurityStatus", "kernelCodeIntegrityPolicyStatus",
        "userModeCodeIntegrityPolicyStatus", "codeIntegrityRuntimeReadSucceeded",
        "codeIntegrityRuntimeEnabled", "testSigningRuntimeEnabled", "hvciKmciRuntimeEnabled",
        "hvciKmciAuditModeEnabled", "hvciKmciStrictModeEnabled", "bitLockerReadSucceeded",
        "bitLockerProtection", "bitLockerVolumeStatus", "bitLockerLockStatus",
        "bitLockerEncryptionPercentage", "bitLockerRecoveryPasswordProtectorReadSucceeded",
        "bitLockerRecoveryPasswordProtectorCount", "bcdReadSucceeded",
        "bcdTestSigningElementPresent", "bcdTestSigningValue",
        "bcdNoIntegrityChecksElementPresent", "bcdNoIntegrityChecksValue",
        "cbsPendingRebootReadSucceeded", "cbsPendingReboot",
        "windowsUpdatePendingRebootReadSucceeded", "windowsUpdatePendingReboot",
        "pendingFileRenameReadSucceeded", "pendingFileRenameOperationCount",
        "pendingFileRenameMentionsTarget", "pendingRebootReadSucceeded", "pendingReboot",
        "manualSigningPrechecksStatus", "installReadinessStatus", "mutatesSystem",
    ];

    private static readonly Regex IsoUtcPattern = new(
        "^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\\.[0-9]{1,7})?Z$",
        RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);

    private static readonly string[] ObserverLimitations =
    [
        "PASS applies only to the read-only Core Audio default-endpoint observer component.",
        "This component does not prove Windows 11 x64, audio routing, browser device selection, signal delivery, meeting continuity, or the absence of recording.",
        "The observer reads endpoint identifiers and notifications in private process memory but does not capture audio.",
    ];

    internal static ManifestInput ParseManifestInput(JsonElement element)
    {
        Dictionary<string, JsonElement> value = StrictJson.RequireObject(
            element,
            "schema",
            "runId",
            "approvedPinSetSha256",
            "proofPlanSha256",
            "preflightEvidence");
        if (StrictJson.RequireString(value["schema"], 64) != ContractConstants.ManifestSchema)
        {
            throw new ReceiptException(Reason.InvalidRequest);
        }

        string runId = StrictJson.RequireString(value["runId"], 36);
        string approvedPinSet = ManifestInput.RequireSha256(value["approvedPinSetSha256"]);
        string claimedPlan = ManifestInput.RequireSha256(value["proofPlanSha256"]);
        if (!ContractPatterns.IsUuidV4(runId))
        {
            throw new ReceiptException(Reason.InvalidRequest);
        }

        ValidatedPreflightV2 validated = ValidatedPreflightV2.ParseParts(
            value["approvedPinSetSha256"], value["preflightEvidence"]);
        ManifestInput manifest = validated.Materialize(runId);
        if (approvedPinSet != validated.ApprovedPinSetSha256 ||
            claimedPlan != manifest.ProofPlanSha256)
        {
            throw new ReceiptException(Reason.InvalidRequest);
        }

        return manifest;
    }

    internal static JsonElement CreateProofPlanElement(
        string runId,
        string sourceCommit,
        string sourceTree,
        IReadOnlyDictionary<string, string> packageSha256,
        IReadOnlyDictionary<string, string> toolPins,
        string targetScopeSha256)
    {
        using Stream stream = Assembly.GetExecutingAssembly().GetManifestResourceStream(
            ProofPlanTemplateResource) ?? throw new ReceiptException(Reason.JournalInvalid);
        if (!stream.CanRead || stream.Length <= 0 || stream.Length > 64 * 1024)
        {
            throw new ReceiptException(Reason.JournalInvalid);
        }
        byte[] bytes = new byte[checked((int)stream.Length)];
        try
        {
            stream.ReadExactly(bytes);
            if (stream.ReadByte() != -1)
            {
                throw new ReceiptException(Reason.JournalInvalid);
            }
            using JsonDocument document = StrictJson.Parse(bytes);
            Dictionary<string, JsonElement> template = StrictJson.RequireObject(
                document.RootElement,
                "schemaVersion",
                "planKind",
                "authority",
                "runId",
                "sourceCommit",
                "sourceTree",
                "sourceClean",
                "packageSha256",
                "toolPins",
                "target",
                "plannedSelectors",
                "mutations",
                "transitions",
                "acceptance",
                "forbiddenActions");
            if (StrictJson.RequireInteger(template["schemaVersion"], 3, 3) != 3 ||
                StrictJson.RequireString(template["planKind"], 64) !=
                    "x64-fresh-proof-manual-only" ||
                StrictJson.RequireString(template["authority"], 8) != "NONE")
            {
                throw new ReceiptException(Reason.JournalInvalid);
            }
            return StrictJson.ToElement(new Dictionary<string, object?>
            {
                ["schemaVersion"] = 3,
                ["planKind"] = "x64-fresh-proof-manual-only",
                ["authority"] = "NONE",
                ["runId"] = runId,
                ["sourceCommit"] = sourceCommit,
                ["sourceTree"] = sourceTree,
                ["sourceClean"] = true,
                ["packageSha256"] = packageSha256,
                ["toolPins"] = toolPins,
                ["target"] = template["target"].Clone(),
                ["plannedSelectors"] = new Dictionary<string, object?>
                {
                    ["certificateLabel"] = $"WVAC Test {runId}",
                    ["deviceInstanceLeaf"] = "WVAC_" +
                        runId.Replace("-", string.Empty, StringComparison.Ordinal),
                },
                ["mutations"] = template["mutations"].Clone(),
                ["transitions"] = template["transitions"].Clone(),
                ["acceptance"] = template["acceptance"].Clone(),
                ["forbiddenActions"] = template["forbiddenActions"].Clone(),
            });
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    internal static string ComputeProofPlan(
        string runId,
        string sourceCommit,
        string sourceTree,
        IReadOnlyDictionary<string, string> packageSha256,
        IReadOnlyDictionary<string, string> toolPins,
        string targetScopeSha256) =>
        CanonicalSha256(
            CreateProofPlanElement(
                runId,
                sourceCommit,
                sourceTree,
                packageSha256,
                toolPins,
                targetScopeSha256));

    internal static string ComputeTargetScope(string runId)
    {
        JsonElement target = StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["runId"] = runId,
            ["deviceInstanceId"] = "ROOT\\FUKAMINVIRTUALAUDIOCABLE\\WVAC_" +
                runId.Replace("-", string.Empty, StringComparison.Ordinal).ToUpperInvariant(),
            ["hardwareId"] = "Root\\FukaminVirtualAudioCable",
            ["provider"] = "Fukamin Lab",
            ["originalInf"] = "VirtualAudioCable.inf",
            ["service"] = "wvac",
            ["certificateSubject"] = $"CN=WVAC Test {runId}",
            ["certificateFriendlyName"] = $"WVAC Test {runId}",
        });
        return DomainSha256(TargetScopeDomain, target);
    }

    internal static string ComputeVerifiedPinSetSha256ForSelfTest(JsonElement unsignedPinSet) =>
        NamedDomainSha256(PinSetDomain, "pin-set", unsignedPinSet);

    internal static SecurityReadbackValidation ValidateSecurityReadback(
        JsonElement payload,
        string expectedPhase,
        JsonElement securityBaseline,
        string approvedPinSetSha256)
    {
        Dictionary<string, JsonElement> value = StrictJson.RequireObject(
            payload,
            "schema",
            "phase",
            "approvedPinSetSha256",
            "bitLockerVolumeIdentitySha256",
            "pinSamples",
            "bootIdentitySamples",
            "first",
            "second");
        if (StrictJson.RequireString(value["schema"], 64) != SecurityReadbackSchema ||
            StrictJson.RequireString(value["phase"], 32) != expectedPhase ||
            ManifestInput.RequireSha256(value["approvedPinSetSha256"]) != approvedPinSetSha256)
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        try
        {
            JsonElement[] pinSamples = RequirePair(value["pinSamples"]);
            PinFacts firstPin = ParsePinSet(pinSamples[0]);
            PinFacts secondPin = ParsePinSet(pinSamples[1]);
            if (!CanonicalEqual(firstPin.Canonical, secondPin.Canonical) ||
                firstPin.PinSetSha256 != approvedPinSetSha256)
            {
                throw new ReceiptException(Reason.TransitionRejected);
            }
        }
        catch (ReceiptException)
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        JsonElement[] bootSamples = RequirePair(value["bootIdentitySamples"]);
        string firstBoot = ParseBootIdentity(bootSamples[0], Reason.TransitionRejected);
        string secondBoot = ParseBootIdentity(bootSamples[1], Reason.TransitionRejected);
        if (firstBoot != secondBoot || !CanonicalEqual(bootSamples[0], bootSamples[1]))
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        ReadinessFacts first = ParseReadiness(value["first"], Reason.TransitionRejected);
        ReadinessFacts second = ParseReadiness(value["second"], Reason.TransitionRejected);
        if (!CanonicalEqual(first.Canonical, second.Canonical))
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }

        ReadinessFacts baseline = ParseSecurityBaseline(securityBaseline, Reason.JournalInvalid);
        return new SecurityReadbackValidation(
            SecurityPhaseMatches(first, baseline, expectedPhase),
            firstBoot,
            ManifestInput.RequireSha256(value["bitLockerVolumeIdentitySha256"]),
            first.Canonical.Clone(),
            second.Canonical.Clone());
    }

    internal static bool IsSecureBootDisablePhysicalActionPending(
        SecurityReadbackValidation validation,
        JsonElement securityBaseline)
    {
        try
        {
            ReadinessFacts first = ParseReadiness(
                validation.FirstReadiness,
                Reason.TransitionRejected);
            ReadinessFacts second = ParseReadiness(
                validation.SecondReadiness,
                Reason.TransitionRejected);
            if (!CanonicalEqual(first.Canonical, second.Canonical) ||
                !first.SecureBoot ||
                !second.SecureBoot)
            {
                return false;
            }

            ReadinessFacts baseline = ParseSecurityBaseline(
                securityBaseline,
                Reason.JournalInvalid);
            return SecurityPhaseMatches(
                first with { SecureBoot = false },
                baseline,
                "secure-boot-off");
        }
        catch (ReceiptException)
        {
            return false;
        }
    }

    internal static bool IsTestSigningEnablementRebootPending(
        SecurityReadbackValidation validation,
        JsonElement securityBaseline)
    {
        try
        {
            ReadinessFacts first = ParseReadiness(
                validation.FirstReadiness,
                Reason.TransitionRejected);
            ReadinessFacts second = ParseReadiness(
                validation.SecondReadiness,
                Reason.TransitionRejected);
            if (!CanonicalEqual(first.Canonical, second.Canonical) ||
                first.TestSigningRuntimeEnabled ||
                second.TestSigningRuntimeEnabled)
            {
                return false;
            }

            ReadinessFacts baseline = ParseSecurityBaseline(
                securityBaseline,
                Reason.JournalInvalid);
            return SecurityPhaseMatches(
                first with { TestSigningRuntimeEnabled = true },
                baseline,
                "testsigning-on");
        }
        catch (ReceiptException)
        {
            return false;
        }
    }

    internal static bool IsTestSigningEnablementNotApplied(
        SecurityReadbackValidation validation,
        JsonElement securityBaseline)
    {
        try
        {
            ReadinessFacts first = ParseReadiness(
                validation.FirstReadiness,
                Reason.TransitionRejected);
            ReadinessFacts second = ParseReadiness(
                validation.SecondReadiness,
                Reason.TransitionRejected);
            if (!CanonicalEqual(first.Canonical, second.Canonical))
            {
                return false;
            }

            ReadinessFacts baseline = ParseSecurityBaseline(
                securityBaseline,
                Reason.JournalInvalid);
            return SecurityPhaseMatches(first, baseline, "secure-boot-off");
        }
        catch (ReceiptException)
        {
            return false;
        }
    }

    internal static JsonElement SecurityReadbackPayload(
        string phase,
        string approvedPinSetSha256,
        string bitLockerVolumeIdentitySha256,
        JsonElement firstPin,
        JsonElement secondPin,
        JsonElement firstBootIdentity,
        JsonElement secondBootIdentity,
        JsonElement first,
        JsonElement second) => StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["schema"] = SecurityReadbackSchema,
            ["phase"] = phase,
            ["approvedPinSetSha256"] = approvedPinSetSha256,
            ["bitLockerVolumeIdentitySha256"] = bitLockerVolumeIdentitySha256,
            ["pinSamples"] = new[] { firstPin, secondPin },
            ["bootIdentitySamples"] = new[] { firstBootIdentity, secondBootIdentity },
            ["first"] = first,
            ["second"] = second,
        });

    internal static JsonElement CreateBootIdentity(string bootTimeUtc)
    {
        JsonElement unsigned = StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["schema"] = BootIdentitySchema,
            ["bootTimeUtc"] = bootTimeUtc,
        });
        return StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["schema"] = BootIdentitySchema,
            ["bootTimeUtc"] = bootTimeUtc,
            ["bootIdentitySha256"] = DomainSha256(BootIdentityDomain, unsigned),
        });
    }

    internal static JsonElement BootIdentityForSelfTest(string bootTimeUtc) =>
        CreateBootIdentity(bootTimeUtc);

    internal static ReadinessFacts ParseReadinessForSelfTest(JsonElement value) =>
        ParseReadiness(value, Reason.InvalidRequest);

    internal static bool AudioSnapshotPairMatchesBaseline(
        JsonElement first,
        JsonElement second,
        JsonElement audioBaseline)
    {
        try
        {
            AudioFacts firstFacts = ParseAudioSnapshot(first);
            AudioFacts secondFacts = ParseAudioSnapshot(second);
            AudioFacts baseline = ParseAudioBaseline(audioBaseline, Reason.JournalInvalid);
            return CanonicalEqual(firstFacts.Canonical, secondFacts.Canonical) &&
                   firstFacts.DefaultDigest == baseline.DefaultDigest &&
                   firstFacts.InventoryDigest == baseline.InventoryDigest &&
                   firstFacts.CountVectorSha256 == baseline.CountVectorSha256;
        }
        catch (ReceiptException)
        {
            return false;
        }
    }

    internal static bool AudioSnapshotPairMatchesPostInstall(
        JsonElement first,
        JsonElement second,
        JsonElement audioBaseline,
        string expectedInventorySha256,
        string expectedCountVectorSha256)
    {
        try
        {
            AudioFacts firstFacts = ParseAudioSnapshot(first);
            AudioFacts secondFacts = ParseAudioSnapshot(second);
            AudioFacts baseline = ParseAudioBaseline(audioBaseline, Reason.JournalInvalid);
            return CanonicalEqual(firstFacts.Canonical, secondFacts.Canonical) &&
                   firstFacts.DefaultDigest == baseline.DefaultDigest &&
                   firstFacts.InventoryDigest == expectedInventorySha256 &&
                   firstFacts.CountVectorSha256 == expectedCountVectorSha256;
        }
        catch (ReceiptException)
        {
            return false;
        }
    }

    internal static ObserverProcessValidation ValidateObserverProcessEvidence(
        JsonElement element,
        int expectedDurationMilliseconds,
        Reason invalidReason)
    {
        try
        {
            Dictionary<string, JsonElement> value = StrictJson.RequireObject(
                element,
                "schema",
                "durationMilliseconds",
                "heartbeatMilliseconds",
                "readyPublic",
                "finalPublic",
                "processExitCode");
            if (StrictJson.RequireString(value["schema"], 64) != ObserverProcessEvidenceSchema ||
                StrictJson.RequireInteger(value["durationMilliseconds"], 1_000, 2_100_000) !=
                    expectedDurationMilliseconds ||
                StrictJson.RequireInteger(value["heartbeatMilliseconds"], 250, 5_000) != 250 ||
                StrictJson.RequireInteger(value["processExitCode"], 0, 255) != 0)
            {
                throw new ReceiptException(invalidReason);
            }

            ValidateObserverReadyPublic(value["readyPublic"], invalidReason);
            ValidateObserverFinalPublic(value["finalPublic"], invalidReason);
            string readySha256 = CanonicalSha256(value["readyPublic"]);
            string finalSha256 = CanonicalSha256(value["finalPublic"]);
            if (readySha256 == finalSha256)
            {
                throw new ReceiptException(invalidReason);
            }

            JsonElement normalized = StrictJson.ToElement(new Dictionary<string, object?>
            {
                ["schema"] = ObserverProcessEvidenceSchema,
                ["durationMilliseconds"] = expectedDurationMilliseconds,
                ["heartbeatMilliseconds"] = 250,
                ["readyPublic"] = value["readyPublic"].Clone(),
                ["finalPublic"] = value["finalPublic"].Clone(),
                ["processExitCode"] = 0,
            });
            return new ObserverProcessValidation(normalized, readySha256, finalSha256);
        }
        catch (ReceiptException)
        {
            throw new ReceiptException(invalidReason);
        }
    }

    internal static string ValidateObserverReadyEvidence(
        JsonElement readyPublic,
        Reason invalidReason)
    {
        try
        {
            ValidateObserverReadyPublic(readyPublic, invalidReason);
            return CanonicalSha256(readyPublic);
        }
        catch (ReceiptException)
        {
            throw new ReceiptException(invalidReason);
        }
    }

    internal static ObserverProcessValidation ValidateObserverCompletionEvidence(
        JsonElement readyPublic,
        JsonElement finalPublic,
        int processExitCode,
        int durationMilliseconds,
        Reason invalidReason) =>
        ValidateObserverProcessEvidence(
            StrictJson.ToElement(new Dictionary<string, object?>
            {
                ["schema"] = ObserverProcessEvidenceSchema,
                ["durationMilliseconds"] = durationMilliseconds,
                ["heartbeatMilliseconds"] = 250,
                ["readyPublic"] = readyPublic,
                ["finalPublic"] = finalPublic,
                ["processExitCode"] = processExitCode,
            }),
            durationMilliseconds,
            invalidReason);

    internal static string ValidateOrdinaryAudioSmokeEvidence(
        JsonElement element,
        JsonElement audioBaseline,
        Reason invalidReason)
    {
        try
        {
            Dictionary<string, JsonElement> value = StrictJson.RequireObject(
                element,
                "schema",
                "beforeSnapshot",
                "beforeSnapshotExitCode",
                "smokePublic",
                "smokeExitCode",
                "afterSnapshot",
                "afterSnapshotExitCode",
                "observer");
            if (StrictJson.RequireString(value["schema"], 64) !=
                    OrdinaryAudioSmokeEvidenceSchema ||
                StrictJson.RequireInteger(value["beforeSnapshotExitCode"], 0, 255) != 0 ||
                StrictJson.RequireInteger(value["smokeExitCode"], 0, 255) != 0 ||
                StrictJson.RequireInteger(value["afterSnapshotExitCode"], 0, 255) != 0 ||
                !AudioSnapshotPairMatchesBaseline(
                    value["beforeSnapshot"], value["afterSnapshot"], audioBaseline))
            {
                throw new ReceiptException(invalidReason);
            }

            Dictionary<string, JsonElement> smoke = StrictJson.RequireObject(
                value["smokePublic"],
                "schema",
                "status",
                "failure",
                "target_endpoint_count",
                "default_render_present",
                "default_capture_present",
                "render_client_initialized",
                "capture_client_initialized",
                "render_started",
                "capture_started",
                "rendered_frames",
                "captured_frames",
                "defaults_unchanged");
            if (StrictJson.RequireString(smoke["schema"], 64) !=
                    "WVAC_ORDINARY_AUDIO_SMOKE_V1" ||
                StrictJson.RequireString(smoke["status"], 64) !=
                    "ordinary_audio_smoke_pass" ||
                StrictJson.RequireString(smoke["failure"], 32) != "none" ||
                StrictJson.RequireInteger(smoke["target_endpoint_count"], 0, 16) != 0 ||
                !StrictJson.RequireBoolean(smoke["default_render_present"]) ||
                !StrictJson.RequireBoolean(smoke["default_capture_present"]) ||
                !StrictJson.RequireBoolean(smoke["render_client_initialized"]) ||
                !StrictJson.RequireBoolean(smoke["capture_client_initialized"]) ||
                StrictJson.RequireBoolean(smoke["render_started"]) ||
                StrictJson.RequireBoolean(smoke["capture_started"]) ||
                StrictJson.RequireInteger(smoke["rendered_frames"], 0, int.MaxValue) != 0 ||
                StrictJson.RequireInteger(smoke["captured_frames"], 0, int.MaxValue) != 0 ||
                !StrictJson.RequireBoolean(smoke["defaults_unchanged"]))
            {
                throw new ReceiptException(invalidReason);
            }

            _ = ValidateObserverProcessEvidence(
                value["observer"], 1_500, invalidReason);
            return CanonicalSha256(element);
        }
        catch (ReceiptException)
        {
            throw new ReceiptException(invalidReason);
        }
    }

    internal static void ValidateApprovedPinPair(
        JsonElement element,
        string approvedPinSetSha256,
        Reason invalidReason)
    {
        try
        {
            JsonElement[] samples = RequirePair(element);
            PinFacts first = ParsePinSet(samples[0]);
            PinFacts second = ParsePinSet(samples[1]);
            if (!CanonicalEqual(first.Canonical, second.Canonical) ||
                first.PinSetSha256 != approvedPinSetSha256)
            {
                throw new ReceiptException(invalidReason);
            }
        }
        catch (ReceiptException)
        {
            throw new ReceiptException(invalidReason);
        }
    }

    internal static string ValidateLiveHarnessSelftestEvidence(
        JsonElement element,
        Reason invalidReason)
    {
        try
        {
            Dictionary<string, JsonElement> live = StrictJson.RequireObject(
                element, "processExitCode", "publicResult");
            Dictionary<string, JsonElement> livePublic = StrictJson.RequireObject(
                live["publicResult"], "status", "defaults_unchanged", "details");
            if (StrictJson.RequireInteger(live["processExitCode"], 0, 255) != 0 ||
                StrictJson.RequireString(livePublic["status"], 32) != "selftest_pass" ||
                StrictJson.RequireBoolean(livePublic["defaults_unchanged"]) ||
                livePublic["details"].ValueKind != JsonValueKind.Object ||
                !livePublic["details"].EnumerateObject().Any())
            {
                throw new ReceiptException(invalidReason);
            }
            return CanonicalSha256(element);
        }
        catch (ReceiptException)
        {
            throw new ReceiptException(invalidReason);
        }
    }

    internal static bool FinalResidueMatches(
        SecurityReadbackValidation validation,
        JsonElement initialResidue)
    {
        try
        {
            ReadinessFacts first = ParseReadiness(
                validation.FirstReadiness, Reason.TransitionRejected);
            ReadinessFacts second = ParseReadiness(
                validation.SecondReadiness, Reason.TransitionRejected);
            JsonElement firstResidue = CreateInitialResidue(first);
            JsonElement secondResidue = CreateInitialResidue(second);
            return CanonicalEqual(firstResidue, secondResidue) &&
                CanonicalEqual(firstResidue, initialResidue);
        }
        catch (ReceiptException)
        {
            return false;
        }
    }

    internal static string DomainSha256(string domain, JsonElement element)
    {
        byte[] domainBytes = Encoding.UTF8.GetBytes(domain);
        byte[] canonical = StrictJson.Canonicalize(element);
        byte[] input = new byte[checked(domainBytes.Length + 1 + canonical.Length)];
        try
        {
            domainBytes.CopyTo(input, 0);
            input[domainBytes.Length] = 0;
            canonical.CopyTo(input, domainBytes.Length + 1);
            return StrictJson.Sha256Hex(input);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(domainBytes);
            CryptographicOperations.ZeroMemory(canonical);
            CryptographicOperations.ZeroMemory(input);
        }
    }

    private static PreflightResult ValidatePreflight(JsonElement evidence, string approvedPinSet)
    {
        Dictionary<string, JsonElement> value = StrictJson.RequireObject(
            evidence,
            "schema",
            "pinSamples",
            "readinessSamples",
            "audioSnapshots",
            "diagnosticProbes",
            "targetAbsentAttestor",
            "observerPreflight",
            "ordinaryAudioSmokeEvidence",
            "sourceVerification",
            "missingRootVerification",
            "preInitializeRootAbsence");
        if (StrictJson.RequireString(value["schema"], 64) != PreflightEvidenceSchema)
        {
            throw new ReceiptException(Reason.InvalidRequest);
        }

        JsonElement[] pins = RequirePair(value["pinSamples"]);
        PinFacts firstPin = ParsePinSet(pins[0]);
        PinFacts secondPin = ParsePinSet(pins[1]);
        if (!CanonicalEqual(firstPin.Canonical, secondPin.Canonical) ||
            firstPin.PinSetSha256 != approvedPinSet)
        {
            throw new ReceiptException(Reason.InvalidRequest);
        }
        JsonElement[] readiness = RequirePair(value["readinessSamples"]);
        ReadinessFacts firstReadiness = ParseReadiness(readiness[0], Reason.InvalidRequest);
        ReadinessFacts secondReadiness = ParseReadiness(readiness[1], Reason.InvalidRequest);
        if (!CanonicalEqual(firstReadiness.Canonical, secondReadiness.Canonical) ||
            !PreflightReadinessMatches(firstReadiness))
        {
            throw new ReceiptException(Reason.InvalidRequest);
        }

        JsonElement[] snapshots = RequirePair(value["audioSnapshots"]);
        AudioFacts firstAudio = ParseAudioSnapshot(snapshots[0]);
        AudioFacts secondAudio = ParseAudioSnapshot(snapshots[1]);
        if (!CanonicalEqual(firstAudio.Canonical, secondAudio.Canonical))
        {
            throw new ReceiptException(Reason.InvalidRequest);
        }

        ValidateDiagnosticPair(value["diagnosticProbes"], firstAudio);
        ValidateTargetAbsentAttestor(value["targetAbsentAttestor"], firstAudio);
        ObserverProcessValidation observerPreflight = ValidateObserverProcessEvidence(
            value["observerPreflight"], 1_500, Reason.InvalidRequest);
        JsonElement audioBaseline = CreateAudioBaseline(firstAudio);
        _ = ValidateOrdinaryAudioSmokeEvidence(
            value["ordinaryAudioSmokeEvidence"],
            audioBaseline,
            Reason.InvalidRequest);
        ValidateSourceVerification(value["sourceVerification"]);
        ValidateMissingRoot(value["missingRootVerification"]);
        ValidateRootAbsence(value["preInitializeRootAbsence"]);

        JsonElement normalized = StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["schema"] = PreflightEvidenceSchema,
            ["pinSamples"] = new[] { firstPin.Canonical, secondPin.Canonical },
            ["readinessSamples"] = new[] { firstReadiness.Canonical, secondReadiness.Canonical },
            ["audioSnapshots"] = new[] { firstAudio.Canonical, secondAudio.Canonical },
            ["diagnosticProbes"] = value["diagnosticProbes"],
            ["targetAbsentAttestor"] = value["targetAbsentAttestor"],
            ["observerPreflight"] = observerPreflight.Normalized,
            ["ordinaryAudioSmokeEvidence"] = value["ordinaryAudioSmokeEvidence"],
            ["sourceVerification"] = value["sourceVerification"],
            ["missingRootVerification"] = value["missingRootVerification"],
            ["preInitializeRootAbsence"] = value["preInitializeRootAbsence"],
        });
        JsonElement securityBaseline = CreateSecurityBaseline(firstReadiness);
        JsonElement initialResidue = CreateInitialResidue(firstReadiness);
        JsonElement combinedBaseline = StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["securityBaseline"] = securityBaseline,
            ["audioBaseline"] = audioBaseline,
        });
        return new PreflightResult(
            firstPin.SourceCommit,
            firstPin.SourceTree,
            firstPin.PackageSha256,
            firstPin.ToolPins,
            normalized,
            DomainSha256(PreflightDomain, normalized),
            securityBaseline,
            audioBaseline,
            initialResidue,
            DomainSha256(BaselineDomain, combinedBaseline),
            DomainSha256(ResidueDomain, initialResidue));
    }

    private static PinFacts ParsePinSet(JsonElement element)
    {
        Dictionary<string, JsonElement> value = StrictJson.RequireObject(
            element,
            "schema",
            "mutatesSystem",
            "sourceCommit",
            "sourceTree",
            "observerSourceCommit",
            "observerSourceTree",
            "packageSha256",
            "toolPins",
            "pinSetSha256");
        string sourceCommit = StrictJson.RequireString(value["sourceCommit"], 40);
        string sourceTree = StrictJson.RequireString(value["sourceTree"], 40);
        string observerCommit = StrictJson.RequireString(value["observerSourceCommit"], 40);
        string observerTree = StrictJson.RequireString(value["observerSourceTree"], 40);
        if (StrictJson.RequireString(value["schema"], 64) != PinSetSchema ||
            StrictJson.RequireBoolean(value["mutatesSystem"]) ||
            !ContractPatterns.IsGitObject(sourceCommit) ||
            !ContractPatterns.IsGitObject(sourceTree) ||
            !ContractPatterns.IsGitObject(observerCommit) ||
            !ContractPatterns.IsGitObject(observerTree))
        {
            throw new ReceiptException(Reason.InvalidRequest);
        }
        IReadOnlyDictionary<string, string> package = RequireHashMap(
            value["packageSha256"], ContractConstants.PackageNames);
        IReadOnlyDictionary<string, string> tools = RequireHashMap(
            value["toolPins"], ContractConstants.ToolPinNames);
        JsonElement unsigned = StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["schema"] = PinSetSchema,
            ["mutatesSystem"] = false,
            ["sourceCommit"] = sourceCommit,
            ["sourceTree"] = sourceTree,
            ["observerSourceCommit"] = observerCommit,
            ["observerSourceTree"] = observerTree,
            ["packageSha256"] = package,
            ["toolPins"] = tools,
        });
        string expected = NamedDomainSha256(PinSetDomain, "pin-set", unsigned);
        if (ManifestInput.RequireSha256(value["pinSetSha256"]) != expected)
        {
            throw new ReceiptException(Reason.InvalidRequest);
        }
        JsonElement canonical = StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["schema"] = PinSetSchema,
            ["mutatesSystem"] = false,
            ["sourceCommit"] = sourceCommit,
            ["sourceTree"] = sourceTree,
            ["observerSourceCommit"] = observerCommit,
            ["observerSourceTree"] = observerTree,
            ["packageSha256"] = package,
            ["toolPins"] = tools,
            ["pinSetSha256"] = expected,
        });
        return new PinFacts(sourceCommit, sourceTree, package, tools, expected, canonical);
    }

    private static ReadinessFacts ParseReadiness(JsonElement element, Reason invalidReason)
    {
        try
        {
            Dictionary<string, JsonElement> value = StrictJson.RequireObject(element, ReadinessNames);
            if (StrictJson.RequireString(value["code"], 64) != "WVAC_READINESS_V1")
            {
                throw new ReceiptException(invalidReason);
            }

            bool selectorKnown = StrictJson.RequireBoolean(value["targetCertificateSelectorKnown"]);
            int? certificateCount = RequireNullableInteger(value["targetCertificateCount"], 0, 16);
            int? privateKeyCount = RequireNullableInteger(value["targetCertificatePrivateKeyCount"], 0, 16);
            if (selectorKnown != (certificateCount is not null && privateKeyCount is not null))
            {
                throw new ReceiptException(invalidReason);
            }

            bool bcdTestPresent = StrictJson.RequireBoolean(value["bcdTestSigningElementPresent"]);
            bool? bcdTestValue = RequireNullableBoolean(value["bcdTestSigningValue"]);
            bool noIntegrityPresent = StrictJson.RequireBoolean(value["bcdNoIntegrityChecksElementPresent"]);
            bool? noIntegrityValue = RequireNullableBoolean(value["bcdNoIntegrityChecksValue"]);
            if (bcdTestPresent != bcdTestValue.HasValue || noIntegrityPresent != noIntegrityValue.HasValue)
            {
                throw new ReceiptException(invalidReason);
            }
            _ = RequireOneOf(value["manualSigningPrechecksStatus"], 64,
                "pass", "fail", "unknown", "not_executed_missing_certificate_selector");
            _ = RequireOneOf(value["installReadinessStatus"], "not_executed");

            JsonElement canonical = StrictJson.ToElement(ReadinessNames.ToDictionary(
                static name => name,
                name => (object?)value[name].Clone(),
                StringComparer.Ordinal));
            return new ReadinessFacts(
                canonical,
                StrictJson.RequireBoolean(value["secureBoot"]),
                StrictJson.RequireBoolean(value["hvciConfigured"]),
                StrictJson.RequireBoolean(value["hvciRunning"]),
                StrictJson.RequireInteger(value["virtualizationBasedSecurityStatus"], 0, 2),
                StrictJson.RequireInteger(value["kernelCodeIntegrityPolicyStatus"], 0, 2),
                StrictJson.RequireInteger(value["userModeCodeIntegrityPolicyStatus"], 0, 2),
                StrictJson.RequireBoolean(value["codeIntegrityRuntimeEnabled"]),
                StrictJson.RequireBoolean(value["testSigningRuntimeEnabled"]),
                StrictJson.RequireBoolean(value["hvciKmciRuntimeEnabled"]),
                StrictJson.RequireBoolean(value["hvciKmciAuditModeEnabled"]),
                StrictJson.RequireBoolean(value["hvciKmciStrictModeEnabled"]),
                RequireOneOf(value["bitLockerProtection"], "On", "Off"),
                RequireOneOf(value["bitLockerVolumeStatus"], "FullyEncrypted"),
                RequireOneOf(value["bitLockerLockStatus"], "Unlocked"),
                StrictJson.RequireInteger(value["bitLockerEncryptionPercentage"], 0, 100),
                StrictJson.RequireInteger(value["bitLockerRecoveryPasswordProtectorCount"], 0, 16),
                bcdTestPresent,
                bcdTestValue,
                noIntegrityPresent,
                noIntegrityValue,
                StrictJson.RequireBoolean(value["pendingReboot"]),
                StrictJson.RequireInteger(value["targetDeviceCount"], 0, 16),
                StrictJson.RequireInteger(value["targetDriverPackageCount"], 0, 16),
                StrictJson.RequireInteger(value["targetServiceCount"], 0, 16),
                StrictJson.RequireBoolean(value["targetServiceKeyPresent"]),
                StrictJson.RequireInteger(value["targetDriverStoreFolderCount"], 0, 16),
                StrictJson.RequireBoolean(value["targetLegacyDriverBinaryPresent"]),
                selectorKnown,
                certificateCount,
                privateKeyCount,
                StrictJson.RequireInteger(value["legacyTestCertificateStoreEntryCount"], 0, 16),
                StrictJson.RequireInteger(value["legacyTestCertificateUniquePublicCount"], 0, 16),
                StrictJson.RequireInteger(value["legacyTestCertificatePrivateKeyCount"], 0, 16));
        }
        catch (ReceiptException)
        {
            throw new ReceiptException(invalidReason);
        }
    }

    private static bool PreflightReadinessMatches(ReadinessFacts facts)
    {
        Dictionary<string, JsonElement> value = StrictJson.RequireObject(facts.Canonical, ReadinessNames);
        return StrictJson.RequireBoolean(value["platformReady"]) &&
               StrictJson.RequireBoolean(value["administrator"]) &&
               StrictJson.RequireBoolean(value["devgenReady"]) &&
               StrictJson.RequireBoolean(value["inf2catReady"]) &&
               StrictJson.RequireBoolean(value["signtoolReady"]) &&
               StrictJson.RequireBoolean(value["pnputilPresent"]) &&
               StrictJson.RequireBoolean(value["toolsReady"]) &&
               StrictJson.RequireBoolean(value["packagePresent"]) &&
               StrictJson.RequireBoolean(value["packageMatchesX64Build"]) &&
               StrictJson.RequireBoolean(value["legacyTestCertificateFamilyReadSucceeded"]) &&
               StrictJson.RequireBoolean(value["secureBootReadSucceeded"]) &&
               StrictJson.RequireBoolean(value["hvciReadSucceeded"]) &&
               StrictJson.RequireBoolean(value["codeIntegrityRuntimeReadSucceeded"]) &&
               StrictJson.RequireBoolean(value["bitLockerReadSucceeded"]) &&
               StrictJson.RequireBoolean(value["bitLockerRecoveryPasswordProtectorReadSucceeded"]) &&
               StrictJson.RequireBoolean(value["bcdReadSucceeded"]) &&
               StrictJson.RequireBoolean(value["cbsPendingRebootReadSucceeded"]) &&
               StrictJson.RequireBoolean(value["windowsUpdatePendingRebootReadSucceeded"]) &&
               StrictJson.RequireBoolean(value["pendingFileRenameReadSucceeded"]) &&
               StrictJson.RequireBoolean(value["pendingRebootReadSucceeded"]) &&
               !StrictJson.RequireBoolean(value["mutatesSystem"]) &&
               facts.SecureBoot && facts.BitLockerProtection == "On" &&
               !facts.TestSigningRuntimeEnabled &&
               BcdOptionDisabled(
                   facts.BcdTestSigningElementPresent,
                   facts.BcdTestSigningValue) &&
               !facts.BcdNoIntegrityChecksElementPresent &&
               facts.BcdNoIntegrityChecksValue is null &&
               SecurityInvariantMatches(facts) && !facts.PendingReboot && ResidueIsClean(facts) &&
               !facts.TargetCertificateSelectorKnown &&
               facts.LegacyTestCertificateStoreEntryCount == 0 &&
               facts.LegacyTestCertificateUniquePublicCount == 0 &&
               facts.LegacyTestCertificatePrivateKeyCount == 0;
    }

    private static bool SecurityPhaseMatches(
        ReadinessFacts actual,
        ReadinessFacts baseline,
        string phase)
    {
        bool baselineInvariant = baseline.SecureBoot &&
                                 baseline.BitLockerProtection == "On" &&
                                 !baseline.TestSigningRuntimeEnabled &&
                                 BcdOptionDisabled(
                                     baseline.BcdTestSigningElementPresent,
                                     baseline.BcdTestSigningValue) &&
                                 !baseline.BcdNoIntegrityChecksElementPresent &&
                                 baseline.BcdNoIntegrityChecksValue is null &&
                                 SecurityInvariantMatches(baseline);
        bool invariantMatch = SecurityInvariantMatches(actual) &&
                              actual.HvciConfigured == baseline.HvciConfigured &&
                              actual.HvciRunning == baseline.HvciRunning &&
                              actual.VirtualizationBasedSecurityStatus == baseline.VirtualizationBasedSecurityStatus &&
                              actual.KernelCodeIntegrityPolicyStatus == baseline.KernelCodeIntegrityPolicyStatus &&
                              actual.UserModeCodeIntegrityPolicyStatus == baseline.UserModeCodeIntegrityPolicyStatus &&
                              actual.CodeIntegrityRuntimeEnabled == baseline.CodeIntegrityRuntimeEnabled &&
                              actual.HvciKmciRuntimeEnabled == baseline.HvciKmciRuntimeEnabled &&
                              actual.HvciKmciAuditModeEnabled == baseline.HvciKmciAuditModeEnabled &&
                              actual.HvciKmciStrictModeEnabled == baseline.HvciKmciStrictModeEnabled &&
                              actual.BitLockerVolumeStatus == baseline.BitLockerVolumeStatus &&
                              actual.BitLockerLockStatus == baseline.BitLockerLockStatus &&
                              actual.BitLockerEncryptionPercentage == baseline.BitLockerEncryptionPercentage &&
                              actual.RecoveryPasswordProtectorCount == baseline.RecoveryPasswordProtectorCount &&
                               !actual.PendingReboot &&
                               BcdMatchesBaseline(
                                   actual.BcdNoIntegrityChecksElementPresent,
                                   actual.BcdNoIntegrityChecksValue,
                                   baseline.BcdNoIntegrityChecksElementPresent,
                                   baseline.BcdNoIntegrityChecksValue);
        if (!baselineInvariant || !invariantMatch)
        {
            return false;
        }

        return phase switch
        {
            "pre-security" => actual.SecureBoot &&
                              actual.BitLockerProtection == "On" &&
                              !actual.TestSigningRuntimeEnabled &&
                              BcdMatchesBaseline(
                                  actual.BcdTestSigningElementPresent,
                                  actual.BcdTestSigningValue,
                                  baseline.BcdTestSigningElementPresent,
                                  baseline.BcdTestSigningValue) &&
                              ResidueIsClean(actual),
            "bitlocker-suspended" => actual.SecureBoot &&
                                       actual.BitLockerProtection == "Off" &&
                                       !actual.TestSigningRuntimeEnabled &&
                                       BcdMatchesBaseline(
                                           actual.BcdTestSigningElementPresent,
                                           actual.BcdTestSigningValue,
                                           baseline.BcdTestSigningElementPresent,
                                           baseline.BcdTestSigningValue) &&
                                       ResidueIsClean(actual),
            "secure-boot-off" => !actual.SecureBoot &&
                                  actual.BitLockerProtection == "Off" &&
                                  !actual.TestSigningRuntimeEnabled &&
                                  BcdMatchesBaseline(
                                      actual.BcdTestSigningElementPresent,
                                      actual.BcdTestSigningValue,
                                      baseline.BcdTestSigningElementPresent,
                                      baseline.BcdTestSigningValue) &&
                                  ResidueIsClean(actual),
            "testsigning-on" => !actual.SecureBoot &&
                                actual.BitLockerProtection == "Off" &&
                                actual.TestSigningRuntimeEnabled &&
                                actual.BcdTestSigningElementPresent &&
                                actual.BcdTestSigningValue == true &&
                                ResidueIsClean(actual),
            "testsigning-restored" => actual.SecureBoot &&
                                       actual.BitLockerProtection == "Off" &&
                                       !actual.TestSigningRuntimeEnabled &&
                                       BcdMatchesBaseline(
                                           actual.BcdTestSigningElementPresent,
                                           actual.BcdTestSigningValue,
                                           baseline.BcdTestSigningElementPresent,
                                           baseline.BcdTestSigningValue),
            "secure-boot-on" => actual.SecureBoot &&
                                 actual.BitLockerProtection == "Off" &&
                                 !actual.TestSigningRuntimeEnabled &&
                                 BcdMatchesBaseline(
                                     actual.BcdTestSigningElementPresent,
                                     actual.BcdTestSigningValue,
                                     baseline.BcdTestSigningElementPresent,
                                     baseline.BcdTestSigningValue),
            "bitlocker-on" => actual.SecureBoot &&
                               actual.BitLockerProtection == "On" &&
                               !actual.TestSigningRuntimeEnabled &&
                               BcdMatchesBaseline(
                                   actual.BcdTestSigningElementPresent,
                                   actual.BcdTestSigningValue,
                                   baseline.BcdTestSigningElementPresent,
                                   baseline.BcdTestSigningValue),
            _ => throw new ReceiptException(Reason.TransitionRejected),
        };
    }

    private static bool SecurityInvariantMatches(ReadinessFacts facts) =>
        facts.HvciConfigured &&
        facts.HvciRunning &&
        facts.VirtualizationBasedSecurityStatus == 2 &&
        facts.KernelCodeIntegrityPolicyStatus == 2 &&
        facts.UserModeCodeIntegrityPolicyStatus == 0 &&
        facts.CodeIntegrityRuntimeEnabled &&
        facts.HvciKmciRuntimeEnabled &&
        !facts.HvciKmciAuditModeEnabled &&
        facts.HvciKmciStrictModeEnabled &&
        facts.BitLockerVolumeStatus == "FullyEncrypted" &&
        facts.BitLockerLockStatus == "Unlocked" &&
        facts.BitLockerEncryptionPercentage == 100 &&
        facts.RecoveryPasswordProtectorCount >= 1;

    private static bool BcdOptionDisabled(bool present, bool? value) =>
        (!present && value is null) || (present && value == false);

    private static bool BcdMatchesBaseline(
        bool actualPresent,
        bool? actualValue,
        bool baselinePresent,
        bool? baselineValue) =>
        actualPresent == baselinePresent && actualValue == baselineValue;

    private static bool ResidueIsClean(ReadinessFacts facts) =>
        facts.TargetDeviceCount == 0 &&
        facts.TargetDriverPackageCount == 0 &&
        facts.TargetServiceCount == 0 &&
        !facts.TargetServiceKeyPresent &&
        facts.TargetDriverStoreFolderCount == 0 &&
        !facts.TargetLegacyDriverBinaryPresent;

    private static JsonElement CreateSecurityBaseline(ReadinessFacts facts) =>
        StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["schema"] = SecurityBaselineSchema,
            ["secureBoot"] = facts.SecureBoot,
            ["hvciConfigured"] = facts.HvciConfigured,
            ["hvciRunning"] = facts.HvciRunning,
            ["virtualizationBasedSecurityStatus"] = facts.VirtualizationBasedSecurityStatus,
            ["kernelCodeIntegrityPolicyStatus"] = facts.KernelCodeIntegrityPolicyStatus,
            ["userModeCodeIntegrityPolicyStatus"] = facts.UserModeCodeIntegrityPolicyStatus,
            ["codeIntegrityRuntimeEnabled"] = facts.CodeIntegrityRuntimeEnabled,
            ["testSigningRuntimeEnabled"] = facts.TestSigningRuntimeEnabled,
            ["hvciKmciRuntimeEnabled"] = facts.HvciKmciRuntimeEnabled,
            ["hvciKmciAuditModeEnabled"] = facts.HvciKmciAuditModeEnabled,
            ["hvciKmciStrictModeEnabled"] = facts.HvciKmciStrictModeEnabled,
            ["bitLockerProtection"] = facts.BitLockerProtection,
            ["bitLockerVolumeStatus"] = facts.BitLockerVolumeStatus,
            ["bitLockerLockStatus"] = facts.BitLockerLockStatus,
            ["bitLockerEncryptionPercentage"] = facts.BitLockerEncryptionPercentage,
            ["bitLockerRecoveryPasswordProtectorCount"] = facts.RecoveryPasswordProtectorCount,
            ["bcdTestSigningElementPresent"] = facts.BcdTestSigningElementPresent,
            ["bcdTestSigningValue"] = facts.BcdTestSigningValue,
            ["bcdNoIntegrityChecksElementPresent"] = facts.BcdNoIntegrityChecksElementPresent,
            ["bcdNoIntegrityChecksValue"] = facts.BcdNoIntegrityChecksValue,
        });

    private static ReadinessFacts ParseSecurityBaseline(JsonElement element, Reason invalidReason)
    {
        try
        {
            Dictionary<string, JsonElement> value = StrictJson.RequireObject(
                element,
                "schema", "secureBoot", "hvciConfigured", "hvciRunning",
                "virtualizationBasedSecurityStatus", "kernelCodeIntegrityPolicyStatus",
                "userModeCodeIntegrityPolicyStatus", "codeIntegrityRuntimeEnabled",
                "testSigningRuntimeEnabled", "hvciKmciRuntimeEnabled",
                "hvciKmciAuditModeEnabled", "hvciKmciStrictModeEnabled",
                "bitLockerProtection", "bitLockerVolumeStatus", "bitLockerLockStatus",
                "bitLockerEncryptionPercentage", "bitLockerRecoveryPasswordProtectorCount",
                "bcdTestSigningElementPresent", "bcdTestSigningValue",
                "bcdNoIntegrityChecksElementPresent", "bcdNoIntegrityChecksValue");
            if (StrictJson.RequireString(value["schema"], 64) != SecurityBaselineSchema)
            {
                throw new ReceiptException(invalidReason);
            }
            bool testPresent = StrictJson.RequireBoolean(value["bcdTestSigningElementPresent"]);
            bool? testValue = RequireNullableBoolean(value["bcdTestSigningValue"]);
            bool noIntegrityPresent = StrictJson.RequireBoolean(value["bcdNoIntegrityChecksElementPresent"]);
            bool? noIntegrityValue = RequireNullableBoolean(value["bcdNoIntegrityChecksValue"]);
            if (testPresent != testValue.HasValue || noIntegrityPresent != noIntegrityValue.HasValue)
            {
                throw new ReceiptException(invalidReason);
            }
            return new ReadinessFacts(
                element.Clone(),
                StrictJson.RequireBoolean(value["secureBoot"]),
                StrictJson.RequireBoolean(value["hvciConfigured"]),
                StrictJson.RequireBoolean(value["hvciRunning"]),
                StrictJson.RequireInteger(value["virtualizationBasedSecurityStatus"], 0, 2),
                StrictJson.RequireInteger(value["kernelCodeIntegrityPolicyStatus"], 0, 2),
                StrictJson.RequireInteger(value["userModeCodeIntegrityPolicyStatus"], 0, 2),
                StrictJson.RequireBoolean(value["codeIntegrityRuntimeEnabled"]),
                StrictJson.RequireBoolean(value["testSigningRuntimeEnabled"]),
                StrictJson.RequireBoolean(value["hvciKmciRuntimeEnabled"]),
                StrictJson.RequireBoolean(value["hvciKmciAuditModeEnabled"]),
                StrictJson.RequireBoolean(value["hvciKmciStrictModeEnabled"]),
                RequireOneOf(value["bitLockerProtection"], "On", "Off"),
                RequireOneOf(value["bitLockerVolumeStatus"], "FullyEncrypted"),
                RequireOneOf(value["bitLockerLockStatus"], "Unlocked"),
                StrictJson.RequireInteger(value["bitLockerEncryptionPercentage"], 0, 100),
                StrictJson.RequireInteger(value["bitLockerRecoveryPasswordProtectorCount"], 0, 16),
                testPresent, testValue, noIntegrityPresent, noIntegrityValue,
                PendingReboot: false,
                TargetDeviceCount: 0,
                TargetDriverPackageCount: 0,
                TargetServiceCount: 0,
                TargetServiceKeyPresent: false,
                TargetDriverStoreFolderCount: 0,
                TargetLegacyDriverBinaryPresent: false,
                TargetCertificateSelectorKnown: false,
                TargetCertificateCount: null,
                TargetCertificatePrivateKeyCount: null,
                LegacyTestCertificateStoreEntryCount: 0,
                LegacyTestCertificateUniquePublicCount: 0,
                LegacyTestCertificatePrivateKeyCount: 0);
        }
        catch (ReceiptException)
        {
            throw new ReceiptException(invalidReason);
        }
    }

    private static AudioFacts ParseAudioSnapshot(JsonElement element)
    {
        Dictionary<string, JsonElement> value = StrictJson.RequireObject(
            element, "status", "defaults_unchanged", "details");
        Dictionary<string, JsonElement> details = StrictJson.RequireObject(
            value["details"], "defaultDigest", "audioInventoryDigest", "counts");
        string defaultDigest = RequireWireSha256(details["defaultDigest"]);
        string inventory = RequireWireSha256(details["audioInventoryDigest"]);
        ValidateCountVector(details["counts"]);
        if (StrictJson.RequireString(value["status"], 32) != "snapshot_digest" ||
            !StrictJson.RequireBoolean(value["defaults_unchanged"]))
        {
            throw new ReceiptException(Reason.InvalidRequest);
        }
        JsonElement canonical = StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["status"] = "snapshot_digest",
            ["defaults_unchanged"] = true,
            ["details"] = new Dictionary<string, object?>
            {
                ["defaultDigest"] = defaultDigest,
                ["audioInventoryDigest"] = inventory,
                ["counts"] = details["counts"].Clone(),
            },
        });
        return new AudioFacts(
            canonical,
            defaultDigest,
            inventory,
            CanonicalSha256(details["counts"]),
            details["counts"].Clone());
    }

    private static JsonElement CreateAudioBaseline(AudioFacts facts) =>
        StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["schema"] = AudioBaselineSchema,
            ["defaultDigest"] = facts.DefaultDigest,
            ["audioInventoryDigest"] = facts.InventoryDigest,
            ["countVectorSha256"] = facts.CountVectorSha256,
            ["counts"] = facts.Counts,
        });

    private static AudioFacts ParseAudioBaseline(JsonElement element, Reason invalidReason)
    {
        try
        {
            Dictionary<string, JsonElement> value = StrictJson.RequireObject(
                element,
                "schema",
                "defaultDigest",
                "audioInventoryDigest",
                "countVectorSha256",
                "counts");
            if (StrictJson.RequireString(value["schema"], 64) != AudioBaselineSchema)
            {
                throw new ReceiptException(invalidReason);
            }
            string defaultDigest = RequireWireSha256(value["defaultDigest"]);
            string inventory = RequireWireSha256(value["audioInventoryDigest"]);
            ValidateCountVector(value["counts"]);
            string countsSha256 = CanonicalSha256(value["counts"]);
            if (ManifestInput.RequireSha256(value["countVectorSha256"]) != countsSha256)
            {
                throw new ReceiptException(invalidReason);
            }
            return new AudioFacts(
                element.Clone(),
                defaultDigest,
                inventory,
                countsSha256,
                value["counts"].Clone());
        }
        catch (ReceiptException)
        {
            throw new ReceiptException(invalidReason);
        }
    }

    private static JsonElement CreateInitialResidue(ReadinessFacts facts) =>
        StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["schema"] = InitialResidueSchema,
            ["targetDeviceCount"] = facts.TargetDeviceCount,
            ["targetDriverPackageCount"] = facts.TargetDriverPackageCount,
            ["targetServiceCount"] = facts.TargetServiceCount,
            ["targetServiceKeyPresent"] = facts.TargetServiceKeyPresent,
            ["targetDriverStoreFolderCount"] = facts.TargetDriverStoreFolderCount,
            ["targetLegacyDriverBinaryPresent"] = facts.TargetLegacyDriverBinaryPresent,
            ["targetCertificateSelectorKnown"] = facts.TargetCertificateSelectorKnown,
            ["targetCertificateCount"] = facts.TargetCertificateCount,
            ["targetCertificatePrivateKeyCount"] = facts.TargetCertificatePrivateKeyCount,
            ["legacyTestCertificateStoreEntryCount"] = facts.LegacyTestCertificateStoreEntryCount,
            ["legacyTestCertificateUniquePublicCount"] = facts.LegacyTestCertificateUniquePublicCount,
            ["legacyTestCertificatePrivateKeyCount"] = facts.LegacyTestCertificatePrivateKeyCount,
            ["pendingReboot"] = facts.PendingReboot,
        });

    private static void ValidateDiagnosticPair(JsonElement element, AudioFacts baseline)
    {
        _ = baseline;
        JsonElement[] pair = RequirePair(element);
        JsonElement? first = null;
        foreach (JsonElement sample in pair)
        {
            Dictionary<string, JsonElement> value = StrictJson.RequireObject(
                sample, "schema", "publicResult", "processExitCode");
            Dictionary<string, JsonElement> result = StrictJson.RequireObject(
                value["publicResult"], "status", "defaults_unchanged", "details");
            if (StrictJson.RequireString(value["schema"], 64) !=
                    "WVAC_PROTECTED_PREFLIGHT_DIAGNOSTIC_PROBE_V2" ||
                StrictJson.RequireString(result["status"], 64) !=
                    "diagnostic_endpoint_contract_failure" ||
                StrictJson.RequireInteger(value["processExitCode"], 0, 255) != 4 ||
                !StrictJson.RequireBoolean(result["defaults_unchanged"]) ||
                !DiagnosticTargetAbsent(result["details"]))
            {
                throw new ReceiptException(Reason.InvalidRequest);
            }
            if (first is not null && !CanonicalEqual(first.Value, sample))
            {
                throw new ReceiptException(Reason.InvalidRequest);
            }
            first = sample.Clone();
        }
    }

    private static void ValidateTargetAbsentAttestor(JsonElement element, AudioFacts baseline)
    {
        _ = baseline;
        Dictionary<string, JsonElement> value = StrictJson.RequireObject(
            element, "schema", "publicResult", "processExitCode");
        Dictionary<string, JsonElement> result = StrictJson.RequireObject(
            value["publicResult"], "status", "defaults_unchanged", "details");
        Dictionary<string, JsonElement> attestation = StrictJson.RequireObject(
            result["details"],
            "schema", "attested", "root_contract_matched", "target_endpoint_count",
            "active_target_endpoint_count", "container_binding_matched",
            "runtime_topology_contract_matched", "policy_format_volume_matched",
            "identity_stable", "evidence_hmac_sha256", "failure_reason");
        if (StrictJson.RequireString(value["schema"], 64) !=
                "WVAC_PROTECTED_PREFLIGHT_TARGET_ABSENT_ATTESTOR_V2" ||
            StrictJson.RequireString(result["status"], 64) != "endpoint_attestation_failure" ||
            StrictJson.RequireInteger(value["processExitCode"], 0, 255) != 4 ||
            !StrictJson.RequireBoolean(result["defaults_unchanged"]) ||
            StrictJson.RequireString(attestation["schema"], 64) !=
                "WVAC_ENDPOINT_ATTESTATION_V1" ||
            StrictJson.RequireBoolean(attestation["attested"]) ||
            StrictJson.RequireBoolean(attestation["root_contract_matched"]) ||
            StrictJson.RequireInteger(attestation["target_endpoint_count"], 0, 64) != 0 ||
            StrictJson.RequireInteger(attestation["active_target_endpoint_count"], 0, 64) != 0 ||
            StrictJson.RequireBoolean(attestation["container_binding_matched"]) ||
            StrictJson.RequireBoolean(attestation["runtime_topology_contract_matched"]) ||
            StrictJson.RequireBoolean(attestation["policy_format_volume_matched"]) ||
            StrictJson.RequireBoolean(attestation["identity_stable"]) ||
            StrictJson.RequireString(attestation["failure_reason"], 64) != "root_not_found")
        {
            throw new ReceiptException(Reason.InvalidRequest);
        }
        _ = RequireWireSha256(attestation["evidence_hmac_sha256"]);
    }

    private static bool DiagnosticTargetAbsent(JsonElement element)
    {
        Dictionary<string, JsonElement> details = StrictJson.RequireObject(
            element,
            "endpoint_contract", "exact_names", "exact_flows", "format_supported",
            "volume_ready", "duplicate_free", "visibility");
        Dictionary<string, JsonElement> visibility = StrictJson.RequireObject(
            details["visibility"],
            "candidate_count", "active_count", "disabled_count", "not_present_count",
            "unplugged_count", "exact_device_description_count",
            "exact_interface_friendly_name_count", "exact_friendly_name_count",
            "composite_friendly_name_count", "flow_match_count",
            "enumerated_endpoints", "roles");
        if (StrictJson.RequireBoolean(details["endpoint_contract"]) ||
            StrictJson.RequireBoolean(details["exact_names"]) ||
            StrictJson.RequireBoolean(details["exact_flows"]) ||
            StrictJson.RequireBoolean(details["format_supported"]) ||
            StrictJson.RequireBoolean(details["volume_ready"]) ||
            !StrictJson.RequireBoolean(details["duplicate_free"]) ||
            StrictJson.RequireInteger(visibility["candidate_count"], 0, 64) != 0 ||
            new[]
            {
                "active_count", "disabled_count", "not_present_count", "unplugged_count",
                "exact_device_description_count", "exact_interface_friendly_name_count",
                "exact_friendly_name_count", "composite_friendly_name_count", "flow_match_count",
            }.Any(name => StrictJson.RequireInteger(visibility[name], 0, 64) != 0))
        {
            return false;
        }
        Dictionary<string, JsonElement> flows = StrictJson.RequireObject(
            visibility["enumerated_endpoints"], "render", "capture");
        foreach (JsonElement flowElement in flows.Values)
        {
            Dictionary<string, JsonElement> counts = StrictJson.RequireObject(
                flowElement, "total_count", "active_count", "disabled_count",
                "not_present_count", "unplugged_count");
            int total = StrictJson.RequireInteger(counts["total_count"], 0, 4_096);
            int sum = new[] { "active_count", "disabled_count", "not_present_count", "unplugged_count" }
                .Sum(name => StrictJson.RequireInteger(counts[name], 0, 4_096));
            if (total != sum)
            {
                return false;
            }
        }
        Dictionary<string, JsonElement> roles = StrictJson.RequireObject(
            visibility["roles"], "cable_a_playback", "cable_a_recording",
            "cable_b_playback", "cable_b_recording");
        foreach (JsonElement roleElement in roles.Values)
        {
            Dictionary<string, JsonElement> role = StrictJson.RequireObject(
                roleElement,
                "candidate_count", "classification", "exact_identity_count",
                "exact_friendly_name_only_count", "composite_friendly_name_only_count",
                "active_count", "disabled_count", "not_present_count", "unplugged_count",
                "flow_match_count");
            if (StrictJson.RequireInteger(role["candidate_count"], 0, 16) != 0 ||
                StrictJson.RequireString(role["classification"], 32) != "absent" ||
                role.Where(pair => pair.Key != "classification")
                    .Any(pair => StrictJson.RequireInteger(pair.Value, 0, 16) != 0))
            {
                return false;
            }
        }
        return true;
    }

    private static void ValidateSourceVerification(JsonElement element)
    {
        Dictionary<string, JsonElement> value = StrictJson.RequireObject(
            element,
            "schema",
            "liveHarnessSelftest",
            "protectedReceiptsSelftest");
        if (StrictJson.RequireString(value["schema"], 64) !=
                "WVAC_PROTECTED_PREFLIGHT_SOURCE_VERIFICATION_V2")
        {
            throw new ReceiptException(Reason.InvalidRequest);
        }

        _ = ValidateLiveHarnessSelftestEvidence(
            value["liveHarnessSelftest"], Reason.InvalidRequest);

        Dictionary<string, JsonElement> receipts = StrictJson.RequireObject(
            value["protectedReceiptsSelftest"], "processExitCode", "publicResult");
        Dictionary<string, JsonElement> publicResult = StrictJson.RequireObject(
            receipts["publicResult"],
            "code",
            "operation",
            "ok",
            "forward_allowed",
            "restoration_required",
            "state",
            "reason",
            "receipt_store_mutated",
            "system_mutated");
        if (StrictJson.RequireInteger(receipts["processExitCode"], 0, 255) != 0 ||
            StrictJson.RequireString(publicResult["code"], 64) != ContractConstants.PublicCode ||
            StrictJson.RequireString(publicResult["operation"], 16) != "selftest" ||
            !StrictJson.RequireBoolean(publicResult["ok"]) ||
            StrictJson.RequireBoolean(publicResult["forward_allowed"]) ||
            StrictJson.RequireBoolean(publicResult["restoration_required"]) ||
            StrictJson.RequireString(publicResult["state"], 32) != "selftest_pass" ||
            StrictJson.RequireString(publicResult["reason"], 32) != "selftest_pass" ||
            StrictJson.RequireBoolean(publicResult["receipt_store_mutated"]) ||
            StrictJson.RequireBoolean(publicResult["system_mutated"]))
        {
            throw new ReceiptException(Reason.InvalidRequest);
        }
    }

    private static void ValidateMissingRoot(JsonElement element)
    {
        Dictionary<string, JsonElement> value = StrictJson.RequireObject(
            element, "schema", "publicResult", "processExitCode");
        Dictionary<string, JsonElement> result = StrictJson.RequireObject(
            value["publicResult"],
            "code",
            "operation",
            "ok",
            "forward_allowed",
            "restoration_required",
            "state",
            "reason",
            "receipt_store_mutated",
            "system_mutated");
        if (StrictJson.RequireString(value["schema"], 64) !=
                "WVAC_PROTECTED_PREFLIGHT_ROOT_ABSENT_V2" ||
            StrictJson.RequireInteger(value["processExitCode"], 0, 255) != 3 ||
            StrictJson.RequireString(result["code"], 64) != ContractConstants.PublicCode ||
            StrictJson.RequireString(result["operation"], 16) != "root-absent" ||
            StrictJson.RequireBoolean(result["ok"]) ||
            StrictJson.RequireBoolean(result["forward_allowed"]) ||
            StrictJson.RequireBoolean(result["restoration_required"]) ||
            StrictJson.RequireString(result["state"], 32) != "not_found" ||
            StrictJson.RequireString(result["reason"], 32) != "run_not_found" ||
            StrictJson.RequireBoolean(result["receipt_store_mutated"]) ||
            StrictJson.RequireBoolean(result["system_mutated"]))
        {
            throw new ReceiptException(Reason.InvalidRequest);
        }
    }

    private static void ValidateRootAbsence(JsonElement element)
    {
        Dictionary<string, JsonElement> value = StrictJson.RequireObject(
            element, "schema", "firstReadSucceeded", "firstExists",
            "secondReadSucceeded", "secondExists");
        if (StrictJson.RequireString(value["schema"], 64) !=
                "WVAC_PROTECTED_PREFLIGHT_ROOT_ABSENCE_V2" ||
            !StrictJson.RequireBoolean(value["firstReadSucceeded"]) ||
            StrictJson.RequireBoolean(value["firstExists"]) ||
            !StrictJson.RequireBoolean(value["secondReadSucceeded"]) ||
            StrictJson.RequireBoolean(value["secondExists"]))
        {
            throw new ReceiptException(Reason.InvalidRequest);
        }
    }

    private static JsonElement[] RequirePair(JsonElement element)
    {
        if (element.ValueKind != JsonValueKind.Array || element.GetArrayLength() != 2)
        {
            throw new ReceiptException(Reason.InvalidRequest);
        }
        return [element[0].Clone(), element[1].Clone()];
    }

    private static IReadOnlyDictionary<string, string> RequireHashMap(
        JsonElement element,
        string[] names)
    {
        Dictionary<string, JsonElement> value = StrictJson.RequireObject(element, names);
        return names.ToDictionary(
            static name => name,
            name => ManifestInput.RequireSha256(value[name]),
            StringComparer.Ordinal);
    }

    private static string NamedDomainSha256(string domain, string name, JsonElement element)
    {
        byte[] domainBytes = Encoding.UTF8.GetBytes(domain);
        byte[] nameBytes = Encoding.UTF8.GetBytes(name);
        byte[] canonical = StrictJson.Canonicalize(element);
        byte[] input = new byte[checked(domainBytes.Length + nameBytes.Length + canonical.Length + 2)];
        try
        {
            int offset = 0;
            domainBytes.CopyTo(input, offset);
            offset += domainBytes.Length;
            input[offset++] = 0;
            nameBytes.CopyTo(input, offset);
            offset += nameBytes.Length;
            input[offset++] = 0;
            canonical.CopyTo(input, offset);
            return StrictJson.Sha256Hex(input);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(domainBytes);
            CryptographicOperations.ZeroMemory(nameBytes);
            CryptographicOperations.ZeroMemory(canonical);
            CryptographicOperations.ZeroMemory(input);
        }
    }

    private static bool CanonicalEqual(JsonElement first, JsonElement second)
    {
        byte[] firstBytes = StrictJson.Canonicalize(first);
        byte[] secondBytes = StrictJson.Canonicalize(second);
        try
        {
            return firstBytes.Length == secondBytes.Length &&
                   CryptographicOperations.FixedTimeEquals(firstBytes, secondBytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(firstBytes);
            CryptographicOperations.ZeroMemory(secondBytes);
        }
    }

    private static string CanonicalSha256(JsonElement element)
    {
        byte[] canonical = StrictJson.Canonicalize(element);
        try
        {
            return StrictJson.Sha256Hex(canonical);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(canonical);
        }
    }

    private static string RequireWireSha256(JsonElement element)
    {
        string value = StrictJson.RequireString(element, 64);
        if (!ContractPatterns.IsWireSha256(value))
        {
            throw new ReceiptException(Reason.InvalidRequest);
        }
        return value.ToLowerInvariant();
    }

    private static int? RequireNullableInteger(JsonElement element, int minimum, int maximum) =>
        element.ValueKind == JsonValueKind.Null
            ? null
            : StrictJson.RequireInteger(element, minimum, maximum);

    private static bool? RequireNullableBoolean(JsonElement element) => element.ValueKind switch
    {
        JsonValueKind.Null => null,
        JsonValueKind.True => true,
        JsonValueKind.False => false,
        _ => throw new ReceiptException(Reason.InvalidRequest),
    };

    private static string RequireOneOf(JsonElement element, params string[] values) =>
        RequireOneOf(element, 32, values);

    private static string RequireOneOf(
        JsonElement element,
        int maximumLength,
        params string[] values)
    {
        string value = StrictJson.RequireString(element, maximumLength);
        if (!values.Contains(value, StringComparer.Ordinal))
        {
            throw new ReceiptException(Reason.InvalidRequest);
        }
        return value;
    }

    private static void ValidateCountVector(JsonElement element)
    {
        Dictionary<string, JsonElement> flows = StrictJson.RequireObject(element, "Render", "Capture");
        foreach (string flow in new[] { "Render", "Capture" })
        {
            Dictionary<string, JsonElement> counts = StrictJson.RequireObject(
                flows[flow], "Active", "Disabled", "NotPresent", "Unplugged", "Total");
            int total = StrictJson.RequireInteger(counts["Total"], 0, 4_096);
            int sum = StrictJson.RequireInteger(counts["Active"], 0, 4_096) +
                      StrictJson.RequireInteger(counts["Disabled"], 0, 4_096) +
                      StrictJson.RequireInteger(counts["NotPresent"], 0, 4_096) +
                      StrictJson.RequireInteger(counts["Unplugged"], 0, 4_096);
            if (sum != total)
            {
                throw new ReceiptException(Reason.InvalidRequest);
            }
        }
    }

    private static string ParseBootIdentity(JsonElement element, Reason invalidReason)
    {
        try
        {
            Dictionary<string, JsonElement> value = StrictJson.RequireObject(
                element, "schema", "bootTimeUtc", "bootIdentitySha256");
            string timestamp = StrictJson.RequireString(value["bootTimeUtc"], 40);
            if (StrictJson.RequireString(value["schema"], 64) != BootIdentitySchema ||
                !IsoUtcPattern.IsMatch(timestamp) ||
                !DateTimeOffset.TryParse(
                    timestamp,
                    CultureInfo.InvariantCulture,
                    DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal,
                    out DateTimeOffset parsed) ||
                parsed.Offset != TimeSpan.Zero)
            {
                throw new ReceiptException(invalidReason);
            }
            JsonElement unsigned = StrictJson.ToElement(new Dictionary<string, object?>
            {
                ["schema"] = BootIdentitySchema,
                ["bootTimeUtc"] = timestamp,
            });
            string expected = DomainSha256(BootIdentityDomain, unsigned);
            if (ManifestInput.RequireSha256(value["bootIdentitySha256"]) != expected)
            {
                throw new ReceiptException(invalidReason);
            }
            return expected;
        }
        catch (ReceiptException)
        {
            throw new ReceiptException(invalidReason);
        }
    }

    private static void ValidateObserverReadyPublic(JsonElement element, Reason invalidReason)
    {
        Dictionary<string, JsonElement> value = StrictJson.RequireObject(
            element, "schemaVersion", "kind", "status", "scope");
        if (StrictJson.RequireInteger(value["schemaVersion"], 1, 1) != 1 ||
            StrictJson.RequireString(value["kind"], 64) !=
                "default-endpoint-observer-ready" ||
            StrictJson.RequireString(value["status"], 8) != "READY" ||
            StrictJson.RequireString(value["scope"], 64) !=
                "read-only-default-endpoint-observer-component")
        {
            throw new ReceiptException(invalidReason);
        }
    }

    private static void ValidateObserverFinalPublic(JsonElement element, Reason invalidReason)
    {
        Dictionary<string, JsonElement> value = StrictJson.RequireObject(
            element,
            "schemaVersion",
            "kind",
            "decision",
            "exitCode",
            "scope",
            "collector",
            "summary",
            "checks",
            "limitations");
        Dictionary<string, JsonElement> collector = StrictJson.RequireObject(
            value["collector"], "id", "version", "api");
        Dictionary<string, JsonElement> summary = StrictJson.RequireObject(
            value["summary"],
            "durationRequirementMet",
            "heartbeatCoverage",
            "defaultEndpointInstabilityObserved",
            "otherDeviceEventsObserved",
            "initialAndFinalDefaultsMatched",
            "gracefulStop");
        if (StrictJson.RequireInteger(value["schemaVersion"], 1, 1) != 1 ||
            StrictJson.RequireString(value["kind"], 64) !=
                "default-endpoint-observer-public-summary" ||
            StrictJson.RequireString(value["decision"], 8) != "PASS" ||
            StrictJson.RequireInteger(value["exitCode"], 0, 3) != 0 ||
            StrictJson.RequireString(value["scope"], 64) !=
                "read-only-default-endpoint-observer-component" ||
            StrictJson.RequireString(collector["id"], 64) !=
                "meeting-copilot/windows-default-endpoint-observer" ||
            StrictJson.RequireString(collector["version"], 16) != "1.0.0" ||
            StrictJson.RequireString(collector["api"], 64) !=
                "Core Audio IMMNotificationClient" ||
            !StrictJson.RequireBoolean(summary["durationRequirementMet"]) ||
            StrictJson.RequireString(summary["heartbeatCoverage"], 16) != "FULL" ||
            StrictJson.RequireBoolean(summary["defaultEndpointInstabilityObserved"]) ||
            !StrictJson.RequireBoolean(summary["initialAndFinalDefaultsMatched"]) ||
            !StrictJson.RequireBoolean(summary["gracefulStop"]))
        {
            throw new ReceiptException(invalidReason);
        }
        _ = StrictJson.RequireBoolean(summary["otherDeviceEventsObserved"]);

        if (value["checks"].ValueKind != JsonValueKind.Array ||
            value["checks"].GetArrayLength() != 3)
        {
            throw new ReceiptException(invalidReason);
        }
        (string Id, string Detail)[] checks =
        [
            ("continuous-heartbeat", "Heartbeat coverage is evaluated from the private monotonic event chain."),
            ("default-endpoint-stability", "Default endpoint stability combines callbacks, periodic comparisons, and final comparison."),
            ("graceful-observer-stop", "A graceful stop requires callback unregistration and COM cleanup."),
        ];
        for (int index = 0; index < checks.Length; index++)
        {
            Dictionary<string, JsonElement> check = StrictJson.RequireObject(
                value["checks"][index], "id", "status", "detail");
            if (StrictJson.RequireString(check["id"], 64) != checks[index].Id ||
                StrictJson.RequireString(check["status"], 16) != "PASS" ||
                StrictJson.RequireString(check["detail"], 160) != checks[index].Detail)
            {
                throw new ReceiptException(invalidReason);
            }
        }

        if (value["limitations"].ValueKind != JsonValueKind.Array ||
            value["limitations"].GetArrayLength() != ObserverLimitations.Length)
        {
            throw new ReceiptException(invalidReason);
        }
        for (int index = 0; index < ObserverLimitations.Length; index++)
        {
            if (StrictJson.RequireString(value["limitations"][index], 256) !=
                ObserverLimitations[index])
            {
                throw new ReceiptException(invalidReason);
            }
        }
    }

    private sealed record PinFacts(
        string SourceCommit,
        string SourceTree,
        IReadOnlyDictionary<string, string> PackageSha256,
        IReadOnlyDictionary<string, string> ToolPins,
        string PinSetSha256,
        JsonElement Canonical);

    private sealed record AudioFacts(
        JsonElement Canonical,
        string DefaultDigest,
        string InventoryDigest,
        string CountVectorSha256,
        JsonElement Counts);

    private sealed record PreflightResult(
        string SourceCommit,
        string SourceTree,
        IReadOnlyDictionary<string, string> PackageSha256,
        IReadOnlyDictionary<string, string> ToolPins,
        JsonElement NormalizedEvidence,
        string PreflightEvidenceSha256,
        JsonElement SecurityBaseline,
        JsonElement AudioBaseline,
        JsonElement InitialResidue,
        string BaselineSha256,
        string InitialResidueSha256);
}
