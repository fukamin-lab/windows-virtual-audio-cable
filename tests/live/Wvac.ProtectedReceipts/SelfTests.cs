using System.Security.Cryptography;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Text;
using System.Text.Json;

namespace Wvac.ProtectedReceipts;

internal static class SelfTests
{
    internal static bool Run()
    {
        if (!OperatingSystem.IsWindows())
        {
            return false;
        }

        try
        {
            TestStrictManifestCodec();
            TestManifestV2DerivedEvidenceAndCrossLanguagePlan();
            TestSecurityReadbackPinBootAndBcdBaseline();
            TestCanonicalTrialMatrixAndRecordSizeBound();
            TestCurrentUserDpapiRoundTripAndTamper();
            TestOperatorFacadeActiveRunDiscovery();
            TestOperatorFacadeValidatedPreflightOrdering();
            TestOperatorFacadeDigestKeyCustodyAndAtomicity();
            TestOperatorFacadeEndpointSelectorAndRecoverySnapshot();
            TestSignedPackageAssetCustodyAndCrashRecovery();
            TestInstalledDriverPackageLeaseAtomicity();
            TestPartialRealizationFacadeAndRollbackCustody();
            TestOperatorFacadeRemainsInternalWithoutCliExpansion();
            TestReparseGuardSeam();
            TestExistingRootReparseRejectedBeforeAclMutation();
            TestStateMachineRejectsWrongFirstTransition();
            TestStoreRoundTripAbortSealAndConcurrentWriter();
            TestStoreDurablyClosesForwardOnRejectedAppend();
            TestNearMaximumRejectedRequestLeavesReadableIntent();
            TestAppendIntentProtocolRejectsMalformedPairs();
            TestFailedMutationCompletionAcceptsExactSelectorEveryFamily();
            TestTerminalMutationCompleteIntentRecoversEverySelector();
            TestMutationCompleteIntentTamperAndCrashBoundaries();
            TestConservativeRunDetectionFailsClosed();
            TestStoreRejectsDpapiAndAclTamper();
            TestStoreRejectsAtomicCrashAndJournalDamage();
            TestStoreRejectsCrossRunReplay();
            TestStrictSelectorProbeAndEnvelopeBindings();
            TestTransitionTrialReceiptIndexAndRestorationContract();
            TestInstallWindowOrderingAndRawEvidence();
            TestPendingRollbackAttemptCrashReconciliation();
            TestPrivacySafeFinalEvidenceAndSealedCleanupCrashRecovery();
            TestRollbackFailuresDoNotBlockIndependentRestoration();
            TestUnresolvedRootDeviceRollbackResult();
            TestUnresolvedDriverPackageRollbackResult();
            TestUnresolvedCertificateRollbackResult();
            TestRollbackUnavailableDoesNotBlockSecurityRestoration();
            TestFailedTrialCannotRetry();
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static void TestCanonicalTrialMatrixAndRecordSizeBound()
    {
        Require(TrialMatrix.All.Count == 18);
        Require(TrialMatrix.All[0].TrialId == "short-shared-a");
        Require(TrialMatrix.All[0].VerifyReceiptId == "verify-short-shared-a");
        Require(TrialMatrix.All[0].ObserverReceiptId == "observer-short-shared-a");
        Require(TrialMatrix.All[^1].TrialId == "thirty-minute-exclusive-simultaneous");
        Require(TrialMatrix.Sha256() == TrialMatrix.CanonicalSha256);
        Require(ContractConstants.RecordMaximumBytes > ContractConstants.AppendMaximumBytes);
        int derivedForwardAppends =
            (ContractConstants.MutationPairs.Length * 2) +
            1 +
            4 +
            1 +
            2 +
            (TrialMatrix.All.Count * 3) +
            2;
        int derivedRollbackAndSealRecords =
            (ContractConstants.MutationPairs.Length * 2) + 3 + 1 + 1 + 1;
        Require(derivedForwardAppends == ContractConstants.MaximumForwardLifecycleAppends);
        Require(derivedRollbackAndSealRecords == ContractConstants.MaximumRollbackAndSealRecords);
        Require(ContractConstants.MaximumSuccessfulLifecycleRecords == 177);
        Require(
            ContractConstants.MaximumSuccessfulLifecycleRecords <
            ContractConstants.JournalRecordMaximumCount);
        RecordSizeGuard.RequireWritable(ContractConstants.RecordMaximumBytes);
        ExpectReason(
            () => RecordSizeGuard.RequireWritable(ContractConstants.RecordMaximumBytes + 1),
            Reason.InvalidRequest);
    }

    private static void TestStrictManifestCodec()
    {
        byte[] bytes = JsonBytes(InitializeEnvelope(TestManifestInput()));
        Require(bytes.Length <= ContractConstants.InitializeMaximumBytes);
        InitializeRequest parsed = InitializeRequest.Parse(bytes);
        Require(parsed.Manifest.RunId == TestRunId);
        CryptographicOperations.ZeroMemory(bytes);

        Dictionary<string, object?> invalid = InitializeEnvelope(TestManifestInput());
        invalid["unexpected"] = true;
        ExpectReason(() => InitializeRequest.Parse(JsonBytes(invalid)), Reason.InvalidRequest);

        byte[] duplicate = Encoding.UTF8.GetBytes(
            $"{{\"schema\":\"{ContractConstants.InitializeRequestSchema}\",\"schema\":\"{ContractConstants.InitializeRequestSchema}\",\"manifest\":{{}}}}");
        ExpectReason(() => InitializeRequest.Parse(duplicate), Reason.InvalidRequest);
        byte[] trailing = Encoding.UTF8.GetBytes("{}{}");
        ExpectReason(() => InitializeRequest.Parse(trailing), Reason.InvalidRequest);
        byte[] duplicateAppendPayload = Encoding.UTF8.GetBytes(
            $"{{\"schema\":\"{ContractConstants.AppendRequestSchema}\",\"runId\":\"{TestRunId}\",\"kind\":\"abort\",\"payload\":{{\"reasonCode\":\"operator-stop\",\"reasonCode\":\"guard-failure\",\"evidenceSha256\":\"{Hash("duplicate-payload")}\"}}}}");
        ExpectReason(() => AppendRequest.Parse(duplicateAppendPayload), Reason.InvalidRequest);
        byte[] bom = [.. Encoding.UTF8.Preamble, .. Encoding.UTF8.GetBytes("{}")];
        ExpectReason(() => InitializeRequest.Parse(bom), Reason.InvalidRequest);

        byte[] numericReceipt = StrictJson.Canonicalize(StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["finiteDouble"] = 0.0001d,
            ["finiteDecimal"] = 123.456m,
            ["integer"] = 7,
        }));
        try
        {
            using JsonDocument numericDocument = StrictJson.Parse(numericReceipt);
            Require(numericDocument.RootElement.GetProperty("finiteDouble").GetDouble() == 0.0001d);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(numericReceipt);
        }

        Dictionary<string, object?> nonCanonical = InitializeEnvelope(TestManifestInput());
        ((Dictionary<string, object?>)nonCanonical["manifest"]!)["runId"] = TestRunId.ToUpperInvariant();
        ExpectReason(() => InitializeRequest.Parse(JsonBytes(nonCanonical)), Reason.InvalidRequest);

        Dictionary<string, object?> missingEvidence = InitializeEnvelope(TestManifestInput());
        Dictionary<string, object?> manifest = (Dictionary<string, object?>)missingEvidence["manifest"]!;
        manifest["preflightEvidence"] = new Dictionary<string, object?>();
        ExpectReason(() => InitializeRequest.Parse(JsonBytes(missingEvidence)), Reason.InvalidRequest);

        Dictionary<string, object?> wrongPlan = InitializeEnvelope(TestManifestInput());
        ((Dictionary<string, object?>)wrongPlan["manifest"]!)["proofPlanSha256"] =
            Hash("wrong-proof-plan");
        ExpectReason(() => InitializeRequest.Parse(JsonBytes(wrongPlan)), Reason.InvalidRequest);
    }

    private static void TestManifestV2DerivedEvidenceAndCrossLanguagePlan()
    {
        ManifestInput input = TestManifestInput();
        Dictionary<string, object?> callerPass = InitializeEnvelope(input);
        ((Dictionary<string, object?>)callerPass["manifest"]!)["pass"] = true;
        ExpectReason(() => InitializeRequest.Parse(JsonBytes(callerPass)), Reason.InvalidRequest);

        Dictionary<string, object?> evidencePass = InitializeEnvelope(input);
        ((Dictionary<string, object?>)evidencePass["manifest"]!)["preflightEvidence"] =
            ReplaceProperties(input.PreflightEvidence, ("pass", true));
        ExpectReason(() => InitializeRequest.Parse(JsonBytes(evidencePass)), Reason.InvalidRequest);

        JsonElement firstReadiness = input.PreflightEvidence.GetProperty("readinessSamples")[0];
        JsonElement nullableReadiness = ReplaceProperties(firstReadiness, ("secureBoot", null));
        JsonElement nullableEvidence = ReplaceProperties(
            input.PreflightEvidence,
            ("readinessSamples", new[] { nullableReadiness, nullableReadiness }));
        Dictionary<string, object?> nullableEnvelope = InitializeEnvelope(input);
        ((Dictionary<string, object?>)nullableEnvelope["manifest"]!)["preflightEvidence"] = nullableEvidence;
        ExpectReason(() => InitializeRequest.Parse(JsonBytes(nullableEnvelope)), Reason.InvalidRequest);

        JsonElement driftedReadiness = ReplaceProperties(firstReadiness, ("pendingReboot", true));
        JsonElement driftedEvidence = ReplaceProperties(
            input.PreflightEvidence,
            ("readinessSamples", new[] { firstReadiness, driftedReadiness }));
        Dictionary<string, object?> driftedEnvelope = InitializeEnvelope(input);
        ((Dictionary<string, object?>)driftedEnvelope["manifest"]!)["preflightEvidence"] = driftedEvidence;
        ExpectReason(() => InitializeRequest.Parse(JsonBytes(driftedEnvelope)), Reason.InvalidRequest);

        JsonElement callerApprovalEvidence = ReplaceProperties(
            input.PreflightEvidence,
            ("pinReviewAcknowledgement", new Dictionary<string, object?>
            {
                ["schema"] = "WVAC_PIN_REVIEW_ACKNOWLEDGEMENT_V1",
                ["pinSetSha256"] = input.ApprovedPinSetSha256,
                ["ownerAcknowledged"] = true,
            }));
        Dictionary<string, object?> callerApprovalEnvelope = InitializeEnvelope(input);
        ((Dictionary<string, object?>)callerApprovalEnvelope["manifest"]!)["preflightEvidence"] =
            callerApprovalEvidence;
        ExpectReason(
            () => InitializeRequest.Parse(JsonBytes(callerApprovalEnvelope)),
            Reason.InvalidRequest);

        JsonElement sourceVerification = input.PreflightEvidence.GetProperty(
            "sourceVerification");
        Require(sourceVerification.EnumerateObject().Select(static property => property.Name)
            .SequenceEqual(
            [
                "schema",
                "liveHarnessSelftest",
                "protectedReceiptsSelftest",
            ], StringComparer.Ordinal));
        foreach ((string field, string tool) in new[]
        {
            ("wvacCore", "wvac-core"),
            ("wvacNative", "wvac-native"),
            ("chappyObserver", "chappy-observer"),
        })
        {
            JsonElement callerShapedGenericRun = ReplaceProperties(
                sourceVerification,
                (field, new Dictionary<string, object?>
                {
                    ["tool"] = tool,
                    ["processExitCode"] = 0,
                    ["stdoutSha256"] = Hash($"caller-shaped-{tool}"),
                }));
            JsonElement genericRunEvidence = ReplaceProperties(
                input.PreflightEvidence,
                ("sourceVerification", callerShapedGenericRun));
            Dictionary<string, object?> genericRunEnvelope = InitializeEnvelope(input);
            ((Dictionary<string, object?>)genericRunEnvelope["manifest"]!)["preflightEvidence"] =
                genericRunEvidence;
            ExpectReason(
                () => InitializeRequest.Parse(JsonBytes(genericRunEnvelope)),
                Reason.InvalidRequest);
        }
        foreach (string semanticField in new[]
        {
            "liveHarnessSelftest",
            "protectedReceiptsSelftest",
        })
        {
            JsonElement callerShapedGenericRun = ReplaceProperties(
                sourceVerification,
                (semanticField, new Dictionary<string, object?>
                {
                    ["tool"] = semanticField,
                    ["processExitCode"] = 0,
                    ["stdoutSha256"] = Hash($"generic-under-{semanticField}"),
                }));
            JsonElement genericSemanticEvidence = ReplaceProperties(
                input.PreflightEvidence,
                ("sourceVerification", callerShapedGenericRun));
            Dictionary<string, object?> genericSemanticEnvelope = InitializeEnvelope(input);
            ((Dictionary<string, object?>)genericSemanticEnvelope["manifest"]!)["preflightEvidence"] =
                genericSemanticEvidence;
            ExpectReason(
                () => InitializeRequest.Parse(JsonBytes(genericSemanticEnvelope)),
                Reason.InvalidRequest);
        }

        JsonElement rawAttestor = StrictJson.ToElement(TestAbsentAttestor());
        JsonElement rawDetails = rawAttestor.GetProperty("publicResult").GetProperty("details");
        Require(rawDetails.GetProperty("schema").GetString() == "WVAC_ENDPOINT_ATTESTATION_V1");
        Require(!rawDetails.TryGetProperty("endpoint_attestation", out _));
        JsonElement badAttestorDetails = ReplaceProperties(
            rawDetails, ("failure_reason", "device_not_found"));
        JsonElement badAttestorPublic = ReplaceProperties(
            rawAttestor.GetProperty("publicResult"), ("details", badAttestorDetails));
        JsonElement badAttestor = ReplaceProperties(
            rawAttestor, ("publicResult", badAttestorPublic));
        JsonElement badAttestorEvidence = ReplaceProperties(
            input.PreflightEvidence, ("targetAbsentAttestor", badAttestor));
        Dictionary<string, object?> badAttestorEnvelope = InitializeEnvelope(input);
        ((Dictionary<string, object?>)badAttestorEnvelope["manifest"]!)["preflightEvidence"] =
            badAttestorEvidence;
        ExpectReason(
            () => InitializeRequest.Parse(JsonBytes(badAttestorEnvelope)),
            Reason.InvalidRequest);

        JsonElement missingRoot = input.PreflightEvidence.GetProperty(
            "missingRootVerification");
        JsonElement legacyMissingRootResult = ReplaceProperties(
            missingRoot.GetProperty("publicResult"),
            ("operation", "verify"));
        JsonElement legacyMissingRoot = ReplaceProperties(
            missingRoot,
            ("publicResult", legacyMissingRootResult));
        JsonElement legacyMissingRootEvidence = ReplaceProperties(
            input.PreflightEvidence,
            ("missingRootVerification", legacyMissingRoot));
        Dictionary<string, object?> legacyMissingRootEnvelope = InitializeEnvelope(input);
        ((Dictionary<string, object?>)legacyMissingRootEnvelope["manifest"]!)["preflightEvidence"] =
            legacyMissingRootEvidence;
        ExpectReason(
            () => InitializeRequest.Parse(JsonBytes(legacyMissingRootEnvelope)),
            Reason.InvalidRequest);

        JsonElement ordinaryPreflight = input.PreflightEvidence.GetProperty(
            "ordinaryAudioSmokeEvidence");
        JsonElement startedSmoke = ReplaceProperties(
            ordinaryPreflight.GetProperty("smokePublic"),
            ("render_started", true));
        JsonElement invalidOrdinaryPreflight = ReplaceProperties(
            ordinaryPreflight,
            ("smokePublic", startedSmoke));
        JsonElement invalidOrdinaryEvidence = ReplaceProperties(
            input.PreflightEvidence,
            ("ordinaryAudioSmokeEvidence", invalidOrdinaryPreflight));
        Dictionary<string, object?> invalidOrdinaryEnvelope = InitializeEnvelope(input);
        ((Dictionary<string, object?>)invalidOrdinaryEnvelope["manifest"]!)["preflightEvidence"] =
            invalidOrdinaryEvidence;
        ExpectReason(
            () => InitializeRequest.Parse(JsonBytes(invalidOrdinaryEnvelope)),
            Reason.InvalidRequest);

        JsonElement driftedAfterSnapshot = ReplaceProperties(
            ordinaryPreflight.GetProperty("afterSnapshot"),
            ("defaultDigest", Digest('9')));
        JsonElement driftedOrdinaryPreflight = ReplaceProperties(
            ordinaryPreflight,
            ("afterSnapshot", driftedAfterSnapshot));
        JsonElement driftedOrdinaryEvidence = ReplaceProperties(
            input.PreflightEvidence,
            ("ordinaryAudioSmokeEvidence", driftedOrdinaryPreflight));
        Dictionary<string, object?> driftedOrdinaryEnvelope = InitializeEnvelope(input);
        ((Dictionary<string, object?>)driftedOrdinaryEnvelope["manifest"]!)["preflightEvidence"] =
            driftedOrdinaryEvidence;
        ExpectReason(
            () => InitializeRequest.Parse(JsonBytes(driftedOrdinaryEnvelope)),
            Reason.InvalidRequest);

        IReadOnlyDictionary<string, string> package = HashMap(ContractConstants.PackageNames, 'a');
        IReadOnlyDictionary<string, string> tools = HashMap(ContractConstants.ToolPinNames, '1');
        string proofPlan = ManifestV2.ComputeProofPlan(
            ManifestV2.CrossLanguageFixtureRunId,
            new string('1', 40),
            new string('2', 40),
            package,
            tools,
            ManifestV2.ComputeTargetScope(ManifestV2.CrossLanguageFixtureRunId));
        Require(proofPlan == ManifestV2.CrossLanguageProofPlanSha256);
    }

    private static void TestSecurityReadbackPinBootAndBcdBaseline()
    {
        ManifestInput baseInput = TestManifestInput();
        JsonElement readiness = baseInput.PreflightEvidence.GetProperty("readinessSamples")[0];
        JsonElement explicitOff = ReplaceProperties(
            readiness,
            ("bcdTestSigningElementPresent", true),
            ("bcdTestSigningValue", false));
        JsonElement evidence = ReplaceProperties(
            baseInput.PreflightEvidence,
            ("readinessSamples", new[] { explicitOff, explicitOff }));
        ManifestInput explicitOffInput = ManifestInput.Parse(StrictJson.ToElement(
            new Dictionary<string, object?>
            {
                ["schema"] = ContractConstants.ManifestSchema,
                ["runId"] = baseInput.RunId,
                ["approvedPinSetSha256"] = baseInput.ApprovedPinSetSha256,
                ["proofPlanSha256"] = baseInput.ProofPlanSha256,
                ["preflightEvidence"] = evidence,
            }));
        Require(explicitOffInput.SecurityBaseline
            .GetProperty("bcdTestSigningElementPresent").GetBoolean());
        Require(!explicitOffInput.SecurityBaseline
            .GetProperty("bcdTestSigningValue").GetBoolean());

        JsonElement pin = explicitOffInput.PreflightEvidence.GetProperty("pinSamples")[0];
        JsonElement boot = ManifestV2.BootIdentityForSelfTest("2026-08-22T00:00:00Z");
        JsonElement readback = ManifestV2.SecurityReadbackPayload(
            "pre-security",
            explicitOffInput.ApprovedPinSetSha256,
            Hash("bitlocker-volume-identity"),
            pin,
            pin,
            boot,
            boot,
            explicitOff,
            explicitOff);
        SecurityReadbackValidation validation = ManifestV2.ValidateSecurityReadback(
            readback,
            "pre-security",
            explicitOffInput.SecurityBaseline,
            explicitOffInput.ApprovedPinSetSha256);
        Require(validation.Passed);
        Require(validation.BitLockerVolumeIdentitySha256 ==
            Hash("bitlocker-volume-identity"));

        ExpectReason(
            () => ManifestV2.ValidateSecurityReadback(
                ReplaceProperties(readback, ("approvedPinSetSha256", Hash("wrong-pin"))),
                "pre-security",
                explicitOffInput.SecurityBaseline,
                explicitOffInput.ApprovedPinSetSha256),
            Reason.TransitionRejected);

        JournalState volumeBound = NewState();
        ApplyMutationPair(
            volumeBound, "create-test-certificate", "remove-test-certificate");
        ApplyMutationPair(
            volumeBound, "create-signed-assets", "remove-signed-assets");
        volumeBound.Apply("signed-assets", SignedAssetsPayload(volumeBound.Manifest));
        volumeBound.Apply("security-readback", SecurityPayload("pre-security"));
        ApplyMutationPair(volumeBound, "suspend-bitlocker", "resume-bitlocker");
        ExpectReason(
            () => volumeBound.Apply(
                "security-readback",
                SecurityPayload(
                    "bitlocker-suspended",
                    bitLockerVolumeIdentitySha256: Hash("other-bitlocker-volume"))),
            Reason.TransitionRejected);
        JsonElement otherBoot = ManifestV2.BootIdentityForSelfTest("2026-08-22T00:00:01Z");
        ExpectReason(
            () => ManifestV2.ValidateSecurityReadback(
                ReplaceProperties(
                    readback,
                    ("bootIdentitySamples", new[] { boot, otherBoot })),
                "pre-security",
                explicitOffInput.SecurityBaseline,
                explicitOffInput.ApprovedPinSetSha256),
            Reason.TransitionRejected);
    }

    private static void TestCurrentUserDpapiRoundTripAndTamper()
    {
        byte[] plaintext = RandomNumberGenerator.GetBytes(32);
        byte[] protectedValue = CurrentUserDpapi.Protect(plaintext);
        byte[] roundTrip = CurrentUserDpapi.Unprotect(protectedValue);
        try
        {
            Require(CryptographicOperations.FixedTimeEquals(plaintext, roundTrip));
            protectedValue[protectedValue.Length / 2] ^= 0x5a;
            ExpectReason(() => CurrentUserDpapi.Unprotect(protectedValue), Reason.DpapiFailure);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
            CryptographicOperations.ZeroMemory(protectedValue);
            CryptographicOperations.ZeroMemory(roundTrip);
        }
    }

    private static void TestOperatorFacadeActiveRunDiscovery()
    {
        using (TempStoreScope absent = new())
        {
            ReceiptOperatorFacade facade = ReceiptOperatorFacade.CreateForSelfTest(absent.Store);
            ExpectReason(() => facade.DiscoverActiveRunId(), Reason.RunNotFound);
            absent.Store.Initialize(TestManifestInput());
            Require(facade.DiscoverActiveRunId() == TestRunId);
            Directory.Delete(absent.RunPath, recursive: true);
            ExpectReason(() => facade.DiscoverActiveRunId(), Reason.RunNotFound);
        }

        using (TempStoreScope ambiguous = new())
        {
            ambiguous.Store.Initialize(TestManifestInput());
            string second = Path.Combine(
                ambiguous.RootPath,
                "a5075e8b-e606-4f56-9c92-1d879cf36910");
            Directory.CreateDirectory(second);
            ProtectedAcl.ProtectDirectory(second);
            ReceiptOperatorFacade facade = ReceiptOperatorFacade.CreateForSelfTest(ambiguous.Store);
            ExpectReason(() => facade.DiscoverActiveRunId(), Reason.UnsafeStorage);
        }

        using (TempStoreScope unsafeEntry = new())
        {
            unsafeEntry.Store.Initialize(TestManifestInput());
            string unexpected = Path.Combine(unsafeEntry.RootPath, "unexpected.txt");
            File.WriteAllText(unexpected, "unsafe", new UTF8Encoding(false));
            ProtectedAcl.ProtectFile(unexpected);
            ReceiptOperatorFacade facade = ReceiptOperatorFacade.CreateForSelfTest(unsafeEntry.Store);
            ExpectReason(() => facade.DiscoverActiveRunId(), Reason.UnsafeStorage);
        }
    }

    private static void TestOperatorFacadeValidatedPreflightOrdering()
    {
        using TempStoreScope invalidScope = new();
        ReceiptOperatorFacade invalidFacade =
            ReceiptOperatorFacade.CreateForSelfTest(invalidScope.Store);
        ManifestInput fixture = TestManifestInput();
        JsonElement invalidEvidence = ReplaceProperties(
            fixture.PreflightEvidence,
            ("pass", true));
        JsonElement invalidRequest = StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["schema"] = "WVAC_PROTECTED_PREFLIGHT_VALIDATION_REQUEST_V2",
            ["approvedPinSetSha256"] = fixture.ApprovedPinSetSha256,
            ["preflightEvidence"] = invalidEvidence,
        });
        ExpectReason(
            () => invalidFacade.ValidatePreflightV2(invalidRequest),
            Reason.InvalidRequest);
        Require(!Directory.Exists(invalidScope.RootPath));

        using TempStoreScope scope = new();
        ReceiptOperatorFacade facade = ReceiptOperatorFacade.CreateForSelfTest(scope.Store);
        JsonElement request = StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["schema"] = "WVAC_PROTECTED_PREFLIGHT_VALIDATION_REQUEST_V2",
            ["approvedPinSetSha256"] = fixture.ApprovedPinSetSha256,
            ["preflightEvidence"] = fixture.PreflightEvidence,
        });
        ManifestV2.ValidatedPreflightV2 validated = facade.ValidatePreflightV2(request);
        Require(validated.ToString() == nameof(ManifestV2.ValidatedPreflightV2));
        Require(typeof(ManifestV2.ValidatedPreflightV2)
            .GetConstructors(BindingFlags.Public | BindingFlags.Instance).Length == 0);
        JsonElement withRunId = ReplaceProperties(request, ("runId", TestRunId));
        ExpectReason(() => facade.ValidatePreflightV2(withRunId), Reason.InvalidRequest);
        Require(!Directory.Exists(scope.RootPath));

        ApprovalGrantV2 oneUse =
            ApprovalGrantV2.IssueForTrustedSelfTestAuthority(validated);
        Require(oneUse.TryActivate(validated));
        Require(!oneUse.TryActivate(validated));
        oneUse.ConsumeForMutation(validated);
        ExpectReason(() => oneUse.ConsumeForMutation(validated), Reason.InvalidRequest);

        byte[] key = Enumerable.Range(0, 32).Select(static value => (byte)value).ToArray();
        byte[] expected = key.ToArray();
        try
        {
            RecoverySnapshot initialized = facade.InitializeV2(
                validated, key, ActivatedApproval(validated));
            Require(ContractPatterns.IsUuidV4(initialized.RunId));
            Require(initialized.RunId != TestRunId);
            Require(initialized.DigestKeyAssetPresent &&
                initialized.DigestKeyAssetState == "present");
            Require(key.AsSpan().SequenceEqual(expected));
            StoredManifest manifest = facade.ReadManifest();
            Require(manifest.RunId == initialized.RunId);
            Require(manifest.ApprovedPinSetSha256 == fixture.ApprovedPinSetSha256);
            Require(manifest.ProofPlanSha256 == ManifestV2.ComputeProofPlan(
                manifest.RunId,
                manifest.SourceCommit,
                manifest.SourceTree,
                manifest.PackageSha256,
                manifest.ToolPins,
                manifest.TargetScopeSha256));
            ExpectReason(
                () => facade.InitializeV2(validated, key, ActivatedApproval(validated)),
                Reason.RunAlreadyExists);
            ExpectReason(
                () => facade.CleanupIncompleteInitialization(),
                Reason.UnsafeStorage);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(expected);
        }

        byte[] recoveryKey = Enumerable.Range(32, 32)
            .Select(static value => (byte)value)
            .ToArray();
        byte[] recoveryExpected = recoveryKey.ToArray();
        try
        {
            using (TempStoreScope staging = new())
            {
                ReceiptOperatorFacade stagingFacade =
                    ReceiptOperatorFacade.CreateForSelfTest(staging.Store);
                staging.Store.AssetCrashPoint = AtomicAssetCrashPoint.AfterTempFlush;
                ExpectReason(
                    () => stagingFacade.InitializeV2(
                        validated, recoveryKey, ActivatedApproval(validated)),
                    Reason.StorageFailure);
                string incompleteRun = Directory.GetDirectories(staging.RootPath).Single();
                Require(File.Exists(Path.Combine(
                    incompleteRun, "assets", "digest-key.dpapi.tmp")));
                Require(File.Exists(Path.Combine(incompleteRun, "manifest.v1.json")));
                Require(!File.Exists(Path.Combine(incompleteRun, "key.dpapi")));
                Require(!File.Exists(Path.Combine(incompleteRun, "run.v1")));
                Require(Directory.GetFileSystemEntries(
                    Path.Combine(incompleteRun, "records")).Length == 0);
                ExpectReason(
                    () => stagingFacade.ReadRecoverySnapshot(),
                    Reason.JournalInvalid);
                Require(recoveryKey.AsSpan().SequenceEqual(recoveryExpected));
                byte[] replacement = RandomNumberGenerator.GetBytes(32);
                try
                {
                    ExpectReason(
                        () => staging.Store.CreateDigestKeyAsset(replacement),
                        Reason.JournalInvalid);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(replacement);
                }
                ReceiptOperatorFacade restartedFacade =
                    ReceiptOperatorFacade.CreateForSelfTest(staging.Store);
                RecoverySnapshot recovered =
                    restartedFacade.RecoverInitializationV2(
                        validated, ActivatedApproval(validated));
                Require(recovered.DigestKeyAssetPresent &&
                    recovered.DigestKeyAssetState == "present");
                byte[] recoveredKey = restartedFacade.ReadDigestKey();
                try
                {
                    Require(recoveredKey.AsSpan().SequenceEqual(recoveryExpected));
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(recoveredKey);
                }
                ExpectReason(
                    () => restartedFacade.InitializeV2(
                        validated, recoveryKey, ActivatedApproval(validated)),
                    Reason.RunAlreadyExists);
            }

            using (TempStoreScope renamed = new())
            {
                ReceiptOperatorFacade renamedFacade =
                    ReceiptOperatorFacade.CreateForSelfTest(renamed.Store);
                renamed.Store.AssetCrashPoint = AtomicAssetCrashPoint.AfterAtomicRename;
                ExpectReason(
                    () => renamedFacade.InitializeV2(
                        validated, recoveryKey, ActivatedApproval(validated)),
                    Reason.StorageFailure);
                ExpectReason(
                    () => renamedFacade.ReadRecoverySnapshot(),
                    Reason.JournalInvalid);
                RecoverySnapshot recovered =
                    renamedFacade.RecoverInitializationV2(
                        validated, ActivatedApproval(validated));
                Require(recovered.DigestKeyAssetPresent &&
                    recovered.DigestKeyAssetState == "present");
                byte[] readback = renamedFacade.ReadDigestKey();
                try
                {
                    Require(readback.AsSpan().SequenceEqual(recoveryExpected));
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(readback);
                }
            }

            using (TempStoreScope beforeBlob = new())
            {
                ReceiptOperatorFacade beforeBlobFacade =
                    ReceiptOperatorFacade.CreateForSelfTest(beforeBlob.Store);
                beforeBlob.Store.AssetCrashPoint = AtomicAssetCrashPoint.BeforeTempCreate;
                ExpectReason(
                    () => beforeBlobFacade.InitializeV2(
                        validated, recoveryKey, ActivatedApproval(validated)),
                    Reason.StorageFailure);
                string incompleteRun = Directory.GetDirectories(beforeBlob.RootPath).Single();
                Require(File.Exists(Path.Combine(incompleteRun, "manifest.v1.json")));
                Require(Directory.GetFileSystemEntries(
                    Path.Combine(incompleteRun, "assets")).Length == 0);
                Require(!File.Exists(Path.Combine(incompleteRun, "key.dpapi")));
                Require(!File.Exists(Path.Combine(incompleteRun, "run.v1")));
                Require(Directory.GetFileSystemEntries(
                    Path.Combine(incompleteRun, "records")).Length == 0);
                ExpectReason(
                    () => beforeBlobFacade.RecoverInitializationV2(
                        validated, ActivatedApproval(validated)),
                    Reason.StorageFailure);
                ExpectReason(
                    () => beforeBlobFacade.InitializeV2(
                        validated, recoveryKey, ActivatedApproval(validated)),
                    Reason.RunAlreadyExists);

                string manifestPath = Path.Combine(incompleteRun, "manifest.v1.json");
                Func<string, FileAttributes> originalAttributeReader = PathGuard.AttributeReader;
                try
                {
                    PathGuard.AttributeReader = path =>
                        StringComparer.OrdinalIgnoreCase.Equals(
                            Path.GetFullPath(path),
                            Path.GetFullPath(manifestPath))
                            ? FileAttributes.Normal | FileAttributes.ReparsePoint
                            : File.GetAttributes(path);
                    ExpectReason(
                        () => beforeBlobFacade.CleanupIncompleteInitialization(),
                        Reason.UnsafeStorage);
                }
                finally
                {
                    PathGuard.AttributeReader = originalAttributeReader;
                }

                beforeBlob.Store.IncompleteInitializationCleanupCrashPoint =
                    IncompleteInitializationCleanupCrashPoint.AfterRootTombstoneRename;
                ExpectReason(
                    () => beforeBlobFacade.CleanupIncompleteInitialization(),
                    Reason.StorageFailure);
                Require(!Directory.Exists(beforeBlob.RootPath));
                Require(Directory.Exists(beforeBlob.RootPath + ".init-cleanup-v2"));
                beforeBlobFacade.CleanupIncompleteInitialization();
                Require(!Directory.Exists(beforeBlob.RootPath));
                Require(!Directory.Exists(beforeBlob.RootPath + ".init-cleanup-v2"));

                RecoverySnapshot fresh =
                    beforeBlobFacade.InitializeV2(
                        validated, recoveryKey, ActivatedApproval(validated));
                Require(fresh.DigestKeyAssetPresent);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(recoveryKey);
            CryptographicOperations.ZeroMemory(recoveryExpected);
        }
    }

    private static void TestOperatorFacadeDigestKeyCustodyAndAtomicity()
    {
        byte[] callerKey = RandomNumberGenerator.GetBytes(32);
        byte[] expected = callerKey.ToArray();
        try
        {
            using (TempStoreScope scope = new())
            {
                scope.Store.Initialize(TestManifestInput());
                ReceiptOperatorFacade facade = ReceiptOperatorFacade.CreateForSelfTest(scope.Store);
                scope.Store.CreateDigestKeyAsset(callerKey);
                Require(callerKey.AsSpan().SequenceEqual(expected));

                string asset = Path.Combine(scope.RunPath, "assets", "digest-key.dpapi");
                ProtectedAcl.VerifyFile(asset);
                byte[] ciphertext = File.ReadAllBytes(asset);
                try
                {
                    Require(!ciphertext.AsSpan().SequenceEqual(expected));
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(ciphertext);
                }

                byte[] first = facade.ReadDigestKey();
                byte[] second = facade.ReadDigestKey();
                try
                {
                    Require(!ReferenceEquals(first, second));
                    Require(first.AsSpan().SequenceEqual(expected));
                    Require(second.AsSpan().SequenceEqual(expected));
                    first[0] ^= 0x5a;
                    Require(second.AsSpan().SequenceEqual(expected));
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(first);
                    CryptographicOperations.ZeroMemory(second);
                }

                RecoverySnapshot snapshot = facade.ReadRecoverySnapshot();
                Require(snapshot.DigestKeyAssetPresent);
                Require(snapshot.DigestKeyAssetState == "present");
                Func<string, FileAttributes> original = PathGuard.AttributeReader;
                try
                {
                    PathGuard.AttributeReader = path =>
                        StringComparer.OrdinalIgnoreCase.Equals(
                            Path.GetFullPath(path),
                            Path.GetFullPath(asset))
                            ? FileAttributes.Normal | FileAttributes.ReparsePoint
                            : File.GetAttributes(path);
                    ExpectReason(() => facade.ReadDigestKey(), Reason.UnsafeStorage);
                }
                finally
                {
                    PathGuard.AttributeReader = original;
                }

                scope.Store.AssetCrashPoint = AtomicAssetCrashPoint.BeforeDelete;
                ExpectReason(() => facade.DeleteDigestKey(), Reason.StorageFailure);
                Require(File.Exists(asset));
                facade.DeleteDigestKey();
                Require(!File.Exists(asset));
                RecoverySnapshot deleted = facade.ReadRecoverySnapshot();
                Require(!deleted.DigestKeyAssetPresent &&
                    deleted.DigestKeyAssetState == "absent");
                ExpectReason(() => facade.ReadDigestKey(), Reason.StorageFailure);
            }

            using (TempStoreScope beforeCreate = new())
            {
                beforeCreate.Store.Initialize(TestManifestInput());
                ReceiptOperatorFacade facade = ReceiptOperatorFacade.CreateForSelfTest(beforeCreate.Store);
                beforeCreate.Store.AssetCrashPoint = AtomicAssetCrashPoint.BeforeTempCreate;
                ExpectReason(
                    () => beforeCreate.Store.CreateDigestKeyAsset(callerKey),
                    Reason.StorageFailure);
                string asset = Path.Combine(beforeCreate.RunPath, "assets", "digest-key.dpapi");
                Require(!File.Exists(asset) && !File.Exists(asset + ".tmp"));
                Require(facade.DiscoverActiveRunId() == TestRunId);
            }

            using (TempStoreScope tempCrash = new())
            {
                tempCrash.Store.Initialize(TestManifestInput());
                ReceiptOperatorFacade facade = ReceiptOperatorFacade.CreateForSelfTest(tempCrash.Store);
                tempCrash.Store.AssetCrashPoint = AtomicAssetCrashPoint.AfterTempFlush;
                ExpectReason(
                    () => tempCrash.Store.CreateDigestKeyAsset(callerKey),
                    Reason.StorageFailure);
                string asset = Path.Combine(tempCrash.RunPath, "assets", "digest-key.dpapi");
                Require(!File.Exists(asset) && File.Exists(asset + ".tmp"));
                RecoverySnapshot staged = facade.ReadRecoverySnapshot();
                Require(!staged.DigestKeyAssetPresent &&
                    staged.DigestKeyAssetState == "staging");
                byte[] recovered = tempCrash.Store.RecoverDigestKeyAsset();
                try
                {
                    Require(recovered.AsSpan().SequenceEqual(expected));
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(recovered);
                }
            }

            using (TempStoreScope renameCrash = new())
            {
                renameCrash.Store.Initialize(TestManifestInput());
                ReceiptOperatorFacade facade = ReceiptOperatorFacade.CreateForSelfTest(renameCrash.Store);
                renameCrash.Store.AssetCrashPoint = AtomicAssetCrashPoint.AfterAtomicRename;
                ExpectReason(
                    () => renameCrash.Store.CreateDigestKeyAsset(callerKey),
                    Reason.StorageFailure);
                byte[] recovered = facade.ReadDigestKey();
                try
                {
                    Require(recovered.AsSpan().SequenceEqual(expected));
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(recovered);
                }

                renameCrash.Store.AssetCrashPoint = AtomicAssetCrashPoint.AfterDelete;
                ExpectReason(() => facade.DeleteDigestKey(), Reason.StorageFailure);
                Require(!File.Exists(Path.Combine(renameCrash.RunPath, "assets", "digest-key.dpapi")));
            }

            using (TempStoreScope tamper = new())
            {
                tamper.Store.Initialize(TestManifestInput());
                ReceiptOperatorFacade facade = ReceiptOperatorFacade.CreateForSelfTest(tamper.Store);
                tamper.Store.CreateDigestKeyAsset(callerKey);
                string asset = Path.Combine(tamper.RunPath, "assets", "digest-key.dpapi");
                using (FileStream stream = new(asset, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
                {
                    int first = stream.ReadByte();
                    Require(first >= 0);
                    stream.Position = 0;
                    stream.WriteByte((byte)(first ^ 0x5a));
                    stream.Flush(flushToDisk: true);
                }

                ExpectReason(() => facade.ReadDigestKey(), Reason.DpapiFailure);
            }

            using (TempStoreScope acl = new())
            {
                acl.Store.Initialize(TestManifestInput());
                ReceiptOperatorFacade facade = ReceiptOperatorFacade.CreateForSelfTest(acl.Store);
                acl.Store.CreateDigestKeyAsset(callerKey);
                string asset = Path.Combine(acl.RunPath, "assets", "digest-key.dpapi");
                FileSecurity security = new FileInfo(asset).GetAccessControl();
                security.AddAccessRule(new FileSystemAccessRule(
                    new SecurityIdentifier(WellKnownSidType.WorldSid, domainSid: null),
                    FileSystemRights.Read,
                    AccessControlType.Allow));
                new FileInfo(asset).SetAccessControl(security);
                ExpectReason(() => facade.ReadDigestKey(), Reason.UnsafeStorage);
            }

            byte[] invalid = [1, 2, 3];
            using TempStoreScope invalidScope = new();
            invalidScope.Store.Initialize(TestManifestInput());
            ExpectReason(
                () => invalidScope.Store.CreateDigestKeyAsset(invalid),
                Reason.InvalidRequest);
            Require(invalid.AsSpan().SequenceEqual(new byte[] { 1, 2, 3 }));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(callerKey);
            CryptographicOperations.ZeroMemory(expected);
        }
    }

    private static void TestOperatorFacadeEndpointSelectorAndRecoverySnapshot()
    {
        using TempStoreScope scope = new();
        StoreOutcome initialized = scope.Store.Initialize(TestManifestInput());
        StoredManifest manifest = initialized.State.Manifest;
        string manifestSha256 = initialized.State.ManifestSha256;
        _ = AdvanceStoreToMutationStarted(
            scope,
            manifest,
            manifestSha256,
            "install-driver-package",
            addAssets: false);
        ReceiptOperatorFacade facade = ReceiptOperatorFacade.CreateForSelfTest(scope.Store);
        string device = ExpectedDeviceInstanceId(TestRunId);
        facade.CreateEndpointSelector(device, "oem42.inf");
        string asset = Path.Combine(scope.RunPath, "assets", "endpoint-selector.v1.json");
        ProtectedAcl.VerifyFile(asset);
        EndpointSelectorAsset selected = facade.ReadEndpointSelector();
        Require(selected == new EndpointSelectorAsset(TestRunId, device, "oem42.inf"));

        RecoverySnapshot beforeCompletion = facade.ReadRecoverySnapshot();
        Require(beforeCompletion.Phase == nameof(ForwardPhase.PackageCompleted));
        Require(beforeCompletion.EndpointSelectorAssetPresent);
        Require(ContractPatterns.IsSha256(beforeCompletion.EndpointSelectorAssetSha256!));
        Require(beforeCompletion.JournalEndpointSelectorSha256 is null);
        Require(beforeCompletion.ActiveMutationIds.Count == ContractConstants.MutationPairs.Length);
        Require(beforeCompletion.FixedRollbackOrder.SequenceEqual(new[]
        {
            "remove-root-device",
            "delete-driver-package",
            "remove-test-certificate",
            "remove-signed-assets",
            "restore-testsigning",
            "enable-secure-boot",
            "resume-bitlocker",
        }, StringComparer.Ordinal));
        Require(beforeCompletion.PendingRollbackOrder.SequenceEqual(
            beforeCompletion.FixedRollbackOrder,
            StringComparer.Ordinal));
        RecoveryMutationSnapshot packageBefore = beforeCompletion.Mutations.Single(
            mutation => mutation.ForwardId == "install-driver-package");
        Require(packageBefore.Active && !packageBefore.SelectorPresent && packageBefore.SelectorSha256 is null);

        JsonElement completion = MutationCompletedPayload(
            "install-driver-package",
            "delete-driver-package",
            "operator-facade-package-complete",
            pass: true,
            manifest,
            manifestSha256);
        scope.Store.Append(new AppendRequest(TestRunId, "mutation-complete", completion));
        RecoverySnapshot afterCompletion = facade.ReadRecoverySnapshot();
        RecoveryMutationSnapshot packageAfter = afterCompletion.Mutations.Single(
            mutation => mutation.ForwardId == "install-driver-package");
        Require(packageAfter.Active && packageAfter.SelectorPresent);
        Require(ContractPatterns.IsSha256(packageAfter.SelectorSha256!));
        ExactRollbackSelector exactSelector = facade.ReadExactRollbackSelector("install-driver-package");
        Require(exactSelector.ToString() == nameof(ExactRollbackSelector));
        JsonElement exact = exactSelector.CloneJsonElement();
        Require(CanonicalObjectHash(exact) == packageAfter.SelectorSha256);
        Require(
            exact.GetProperty("selectorData").GetProperty("publishedInf").GetString() ==
            "oem42.inf");
        ExpectReason(
            () => facade.ReadExactRollbackSelector("not-a-mutation"),
            Reason.TransitionRejected);

        JsonElement installSelector = InstallSelectorPayload(manifest);
        scope.Store.Append(new AppendRequest(TestRunId, "install-selector", installSelector));
        RecoverySnapshot afterInstallSelector = facade.ReadRecoverySnapshot();
        Require(afterInstallSelector.ToString() == nameof(RecoverySnapshot));
        Require(selected.ToString() == nameof(EndpointSelectorAsset));
        Require(afterInstallSelector.JournalEndpointSelectorSha256 ==
            installSelector.GetProperty("selectorSha256").GetString());

        byte[] originalSelector = File.ReadAllBytes(asset);
        try
        {
            File.WriteAllText(asset, "{}", new UTF8Encoding(false));
            ProtectedAcl.ProtectFile(asset);
            ExpectReason(() => facade.ReadEndpointSelector(), Reason.JournalInvalid);
            File.WriteAllBytes(asset, originalSelector);
            ProtectedAcl.ProtectFile(asset);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(originalSelector);
        }

        FileSecurity selectorSecurity = new FileInfo(asset).GetAccessControl();
        selectorSecurity.AddAccessRule(new FileSystemAccessRule(
            new SecurityIdentifier(WellKnownSidType.WorldSid, domainSid: null),
            FileSystemRights.Read,
            AccessControlType.Allow));
        new FileInfo(asset).SetAccessControl(selectorSecurity);
        ExpectReason(() => facade.ReadEndpointSelector(), Reason.UnsafeStorage);
        ProtectedAcl.ProtectFile(asset);

        Func<string, FileAttributes> original = PathGuard.AttributeReader;
        try
        {
            PathGuard.AttributeReader = path =>
                StringComparer.OrdinalIgnoreCase.Equals(Path.GetFullPath(path), Path.GetFullPath(asset))
                    ? FileAttributes.Normal | FileAttributes.ReparsePoint
                    : File.GetAttributes(path);
            ExpectReason(() => facade.ReadEndpointSelector(), Reason.UnsafeStorage);
        }
        finally
        {
            PathGuard.AttributeReader = original;
        }

        facade.DeleteEndpointSelector();
        RecoverySnapshot afterDelete = facade.ReadRecoverySnapshot();
        Require(!afterDelete.EndpointSelectorAssetPresent);
        Require(afterDelete.EndpointSelectorAssetSha256 is null);
        Require(afterDelete.JournalEndpointSelectorSha256 is not null);

        using TempStoreScope atomic = new();
        StoreOutcome atomicInitialized = atomic.Store.Initialize(TestManifestInput());
        _ = AdvanceStoreToMutationStarted(
            atomic,
            atomicInitialized.State.Manifest,
            atomicInitialized.State.ManifestSha256,
            "install-driver-package",
            addAssets: false);
        ReceiptOperatorFacade atomicFacade = ReceiptOperatorFacade.CreateForSelfTest(atomic.Store);
        atomic.Store.AssetCrashPoint = AtomicAssetCrashPoint.AfterAtomicRename;
        ExpectReason(
            () => atomicFacade.CreateEndpointSelector(device, "oem42.inf"),
            Reason.StorageFailure);
        Require(atomicFacade.ReadEndpointSelector().PublishedInf == "oem42.inf");
    }

    private static void TestSignedPackageAssetCustodyAndCrashRecovery()
    {
        byte[] pinnedInf = Encoding.UTF8.GetBytes("signed-inf");
        byte[] pinnedSys = Encoding.UTF8.GetBytes("unsigned-sys");
        byte[] pinnedCat = Encoding.UTF8.GetBytes("unsigned-cat");
        byte[] signedSys = Encoding.UTF8.GetBytes("signed-sys");
        byte[] signedCat = Encoding.UTF8.GetBytes("signed-cat");
        using TempStoreScope scope = new();
        StoreOutcome initialized = scope.Store.Initialize(
            TestManifestInput(packageSha256: PackageHashes(pinnedInf, pinnedSys, pinnedCat)));
        StoredManifest manifest = initialized.State.Manifest;
        string manifestSha256 = initialized.State.ManifestSha256;
        scope.Store.Append(new AppendRequest(
            TestRunId,
            "mutation-started",
            MutationStartedPayload(
                "create-test-certificate", "remove-test-certificate", "package-cert-start")));
        scope.Store.Append(new AppendRequest(
            TestRunId,
            "mutation-complete",
            MutationCompletedPayload(
                "create-test-certificate", "remove-test-certificate", "package-cert-complete",
                true, manifest, manifestSha256)));
        scope.Store.Append(new AppendRequest(
            TestRunId,
            "mutation-started",
            MutationStartedPayload(
                "create-signed-assets", "remove-signed-assets", "package-assets-start")));

        ReceiptOperatorFacade facade = ReceiptOperatorFacade.CreateForSelfTest(scope.Store);
        try
        {
            MethodInfo createWorkspace = typeof(ReceiptOperatorFacade).GetMethod(
                "CreateProtectedPackageWorkspace",
                BindingFlags.NonPublic | BindingFlags.Instance) ??
                throw new InvalidOperationException();
            Require(createWorkspace.GetParameters().Select(static value => value.ParameterType)
                .SequenceEqual(
                    new[] { typeof(ReadOnlySpan<byte>), typeof(ReadOnlySpan<byte>), typeof(ReadOnlySpan<byte>) }));
            Require(!typeof(ProtectedPackageWorkspaceLease).IsPublic);
            Require(!typeof(ProtectedSignedPackageLease).IsPublic);
            MethodInfo commitPackage = typeof(ReceiptOperatorFacade).GetMethod(
                "CommitSignedPackage",
                BindingFlags.NonPublic | BindingFlags.Instance) ??
                throw new InvalidOperationException();
            Require(commitPackage.GetParameters().Select(static value => value.ParameterType)
                .SequenceEqual(new[] { typeof(ProtectedPackageWorkspaceLease), typeof(string) }));
            Require(typeof(ReceiptOperatorFacade).GetMethod(
                "PromoteSignedPackage",
                BindingFlags.NonPublic | BindingFlags.Instance) is null);

            byte[] wrongInf = Encoding.UTF8.GetBytes("wrong-signed-inf");
            try
            {
                ExpectReason(
                    () => facade.CreateProtectedPackageWorkspace(
                        wrongInf, pinnedSys, pinnedCat).Dispose(),
                    Reason.TransitionRejected);
                Require(facade.ReadRecoverySnapshot().SignedPackageAssetState == "absent");
            }
            finally
            {
                CryptographicOperations.ZeroMemory(wrongInf);
            }

            using (ProtectedPackageWorkspaceLease workspace =
                   facade.CreateProtectedPackageWorkspace(pinnedInf, pinnedSys, pinnedCat))
            {
                Require(Path.GetFileName(workspace.InfPath) == "VirtualAudioCable.inf");
                Require(Path.GetFileName(workspace.SysPath) == "wvac.sys");
                Require(Path.GetFileName(workspace.CatPath) == "wvac.cat");
                Require(workspace.ToString() == nameof(ProtectedPackageWorkspaceLease));
                Require(!workspace.ToString().Contains(scope.RunPath, StringComparison.Ordinal));
                ExpectReason(() => facade.ReadRecoverySnapshot(), Reason.ConcurrentAccess);

                File.WriteAllBytes(workspace.SysPath, signedSys);
                File.WriteAllBytes(workspace.CatPath, signedCat);
                using (SignedPackageAsset candidate = workspace.InspectCandidate())
                {
                    Require(candidate.InfSha256 == StrictJson.Sha256Hex(pinnedInf));
                    Require(candidate.SysSha256 == StrictJson.Sha256Hex(signedSys));
                    Require(candidate.CatSha256 == StrictJson.Sha256Hex(signedCat));
                }

                string unexpected = Path.Combine(
                    Path.GetDirectoryName(workspace.InfPath)!, "unexpected.bin");
                File.WriteAllBytes(unexpected, [1]);
                ProtectedAcl.ProtectFile(unexpected);
                ExpectReason(() => workspace.InspectCandidate().Dispose(), Reason.UnsafeStorage);
                File.Delete(unexpected);

                File.WriteAllBytes(workspace.InfPath, Encoding.UTF8.GetBytes("changed-inf"));
                ExpectReason(
                    () => workspace.InspectCandidate().Dispose(),
                    Reason.TransitionRejected);
                File.WriteAllBytes(workspace.InfPath, pinnedInf);

                Func<string, FileAttributes> workspaceAttributeReader = PathGuard.AttributeReader;
                try
                {
                    string fixedSysPath = Path.GetFullPath(workspace.SysPath);
                    PathGuard.AttributeReader = path =>
                        StringComparer.OrdinalIgnoreCase.Equals(
                            Path.GetFullPath(path), fixedSysPath)
                            ? FileAttributes.Normal | FileAttributes.ReparsePoint
                            : File.GetAttributes(path);
                    ExpectReason(
                        () => workspace.InspectCandidate().Dispose(),
                        Reason.UnsafeStorage);
                }
                finally
                {
                    PathGuard.AttributeReader = workspaceAttributeReader;
                }
                ExpectReason(
                    () => facade.CommitSignedPackage(workspace, "not-a-digest").Dispose(),
                    Reason.InvalidRequest);
                int beforeInjection = 0;
                int afterInjection = 0;
                scope.Store.PackageCommitInjection = (point, _, sysPath, _) =>
                {
                    AssertPackageCustodyBlocksMutation(sysPath);
                    if (point == PackageCommitInjectionPoint.BeforeSelectorAppend)
                    {
                        beforeInjection++;
                    }
                    else
                    {
                        afterInjection++;
                    }
                };
                using (ProtectedSignedPackageLease committed = facade.CommitSignedPackage(
                           workspace,
                           Hash("package-assets-complete")))
                {
                    Require(committed.InfSha256 == StrictJson.Sha256Hex(pinnedInf));
                    Require(committed.SysSha256 == StrictJson.Sha256Hex(signedSys));
                    Require(committed.CatSha256 == StrictJson.Sha256Hex(signedCat));
                    Require(Path.GetDirectoryName(committed.InfPath)!.EndsWith(
                        Path.Combine("assets", "package"),
                        StringComparison.Ordinal));
                    AssertPackageCustodyBlocksMutation(committed.SysPath);
                    ExpectReason(() => facade.ReadRecoverySnapshot(), Reason.ConcurrentAccess);
                }
                scope.Store.PackageCommitInjection = null;
                Require(beforeInjection == 1 && afterInjection == 1);
                ExpectReason(
                    () => facade.CommitSignedPackage(
                        workspace,
                        Hash("package-assets-duplicate")).Dispose(),
                    Reason.InvalidRequest);
            }

            Require(facade.ReadRecoverySnapshot().SignedPackageAssetState == "present");
            ExpectReason(
                () => facade.CreateProtectedPackageWorkspace(
                    pinnedInf, pinnedSys, pinnedCat).Dispose(),
                Reason.TransitionRejected);
            using (ProtectedSignedPackageLease reacquired = facade.AcquireSignedPackage())
            {
                Require(reacquired.ToString() == nameof(ProtectedSignedPackageLease));
                AssertPackageCustodyBlocksMutation(reacquired.CatPath);
                ExpectReason(() => facade.ReadRecoverySnapshot(), Reason.ConcurrentAccess);
            }
            using (SignedPackageAsset package = facade.ReadSignedPackage())
            {
                byte[] readInf = package.CloneInf();
                byte[] readSys = package.CloneSys();
                byte[] readCat = package.CloneCat();
                try
                {
                    Require(readInf.AsSpan().SequenceEqual(pinnedInf));
                    Require(readSys.AsSpan().SequenceEqual(signedSys));
                    Require(readCat.AsSpan().SequenceEqual(signedCat));
                    Require(package.ToString() == nameof(SignedPackageAsset));
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(readInf);
                    CryptographicOperations.ZeroMemory(readSys);
                    CryptographicOperations.ZeroMemory(readCat);
                }
            }

            string packageDirectory = Path.Combine(scope.RunPath, "assets", "package");
            string infPath = Path.Combine(packageDirectory, "VirtualAudioCable.inf");
            string unexpectedPath = Path.Combine(packageDirectory, "unexpected.bin");
            File.WriteAllBytes(unexpectedPath, [1]);
            ProtectedAcl.ProtectFile(unexpectedPath);
            ExpectReason(() => facade.ReadSignedPackage(), Reason.UnsafeStorage);
            File.Delete(unexpectedPath);

            FileSecurity packageSecurity = new FileInfo(infPath).GetAccessControl();
            packageSecurity.AddAccessRule(new FileSystemAccessRule(
                new SecurityIdentifier(WellKnownSidType.WorldSid, domainSid: null),
                FileSystemRights.Read,
                AccessControlType.Allow));
            new FileInfo(infPath).SetAccessControl(packageSecurity);
            ExpectReason(() => facade.ReadSignedPackage(), Reason.UnsafeStorage);
            ProtectedAcl.ProtectFile(infPath);

            Func<string, FileAttributes> originalAttributeReader = PathGuard.AttributeReader;
            try
            {
                PathGuard.AttributeReader = path =>
                    StringComparer.OrdinalIgnoreCase.Equals(
                        Path.GetFullPath(path),
                        Path.GetFullPath(infPath))
                        ? FileAttributes.Normal | FileAttributes.ReparsePoint
                        : File.GetAttributes(path);
                ExpectReason(() => facade.ReadSignedPackage(), Reason.UnsafeStorage);
            }
            finally
            {
                PathGuard.AttributeReader = originalAttributeReader;
            }

            scope.Store.Append(new AppendRequest(
                TestRunId, "signed-assets", SignedAssetsPayload(manifest)));
            scope.Store.Append(new AppendRequest(TestRunId, "abort", AbortPayload("operator-stop")));
            AppendRollbackPair(
                scope.Store,
                "create-test-certificate",
                "remove-test-certificate",
                "package-cert-rollback",
                true,
                manifest,
                manifestSha256);
            JsonElement signedAssetsSelector = scope.Store.Verify(TestRunId).State
                .ReadExactActiveRollbackSelector("create-signed-assets");
            scope.Store.Append(new AppendRequest(
                TestRunId,
                "rollback-attempt",
                RollbackAttemptPayload(
                    "create-signed-assets",
                    "remove-signed-assets",
                    "package-assets-rollback-attempt",
                    manifest,
                    manifestSha256,
                    signedAssetsSelector)));
            scope.Store.PackageCrashPoint = AtomicPackageCrashPoint.AfterDeleteTombstoneRename;
            ExpectReason(() => facade.DeleteSignedPackage(), Reason.StorageFailure);
            Require(facade.ReadRecoverySnapshot().SignedPackageAssetState == "delete-pending");
            scope.Store.PackageCrashPoint = AtomicPackageCrashPoint.AfterFirstDelete;
            ExpectReason(() => facade.DeleteSignedPackage(), Reason.StorageFailure);
            Require(facade.ReadRecoverySnapshot().SignedPackageAssetState == "delete-pending");
            facade.DeleteSignedPackage();
            Require(facade.ReadRecoverySnapshot().SignedPackageAssetState == "absent");
            facade.DeleteSignedPackage();
            scope.Store.Append(new AppendRequest(
                TestRunId,
                "rollback-result",
                RollbackResultPayload(
                    "create-signed-assets",
                    "remove-signed-assets",
                    "package-assets-rollback-result",
                    true,
                    manifest,
                    manifestSha256,
                    signedAssetsSelector)));
            ExpectReason(() => facade.ReadSignedPackage(), Reason.StorageFailure);

            using TempStoreScope crashed = new();
            StoreOutcome crashInitialized = crashed.Store.Initialize(
                TestManifestInput(packageSha256: PackageHashes(
                    pinnedInf, pinnedSys, pinnedCat)));
            StoredManifest crashManifest = crashInitialized.State.Manifest;
            string crashManifestSha256 = crashInitialized.State.ManifestSha256;
            crashed.Store.Append(new AppendRequest(
                TestRunId,
                "mutation-started",
                MutationStartedPayload(
                    "create-test-certificate",
                    "remove-test-certificate",
                    "package-crash-cert-start")));
            crashed.Store.Append(new AppendRequest(
                TestRunId,
                "mutation-complete",
                MutationCompletedPayload(
                    "create-test-certificate",
                    "remove-test-certificate",
                    "package-crash-cert-complete",
                    true,
                    crashManifest,
                    crashManifestSha256)));
            crashed.Store.Append(new AppendRequest(
                TestRunId,
                "mutation-started",
                MutationStartedPayload(
                    "create-signed-assets",
                    "remove-signed-assets",
                    "package-crash-assets-start")));
            ReceiptOperatorFacade crashFacade =
                ReceiptOperatorFacade.CreateForSelfTest(crashed.Store);
            crashed.Store.PackageCrashPoint = AtomicPackageCrashPoint.AfterFirstFileFlush;
            ExpectReason(
                () => crashFacade.CreateProtectedPackageWorkspace(
                    pinnedInf, pinnedSys, pinnedCat).Dispose(),
                Reason.StorageFailure);
            Require(crashFacade.ReadRecoverySnapshot().SignedPackageAssetState == "staging");
            PartialSignedPackageRealizationV2 crashRealization =
                crashFacade.InspectPartialSignedPackageRealization();
            Require(crashRealization.State == PartialSignedPackageStateV2.Staging);
            Require(crashRealization.InfSha256 == StrictJson.Sha256Hex(pinnedInf));
            Require(crashRealization.SysSha256 is null && crashRealization.CatSha256 is null);
            ExpectReason(
                () => crashFacade.CreateProtectedPackageWorkspace(
                    pinnedInf, pinnedSys, pinnedCat).Dispose(),
                Reason.UnsafeStorage);
            RecoverySnapshot crashFailure =
                crashFacade.RecordPartialSignedAssetsMutationFailure(
                    Hash("package-crash-partial-failure"));
            Require(crashFailure.FailureRecorded && crashFailure.RestorationRequired);
            Require(crashFacade.ReadExactRollbackSelector("create-signed-assets")
                .CloneJsonElement()
                .GetProperty("selectorData")
                .GetProperty("files")
                .GetProperty("VirtualAudioCable.inf")
                .GetString() == StrictJson.Sha256Hex(pinnedInf));

            foreach (AtomicPackageCrashPoint commitCrash in new[]
                     {
                         AtomicPackageCrashPoint.AfterDurableSelectorAppend,
                         AtomicPackageCrashPoint.AfterCustodyConfirmation,
                     })
            {
                using TempStoreScope commitCrashScope = new();
                (StoredManifest commitManifest, string commitManifestSha256,
                    ReceiptOperatorFacade commitFacade) =
                    InitializePackageSigningScope(
                        commitCrashScope,
                        pinnedInf,
                        pinnedSys,
                        pinnedCat,
                        commitCrash.ToString());
                using (ProtectedPackageWorkspaceLease workspace =
                       commitFacade.CreateProtectedPackageWorkspace(
                           pinnedInf,
                           pinnedSys,
                           pinnedCat))
                {
                    File.WriteAllBytes(workspace.SysPath, signedSys);
                    File.WriteAllBytes(workspace.CatPath, signedCat);
                    commitCrashScope.Store.PackageCrashPoint = commitCrash;
                    ExpectReason(
                        () => commitFacade.CommitSignedPackage(
                            workspace,
                            Hash($"commit-crash-{commitCrash}")).Dispose(),
                        Reason.StorageFailure);
                    ExpectReason(
                        () => commitFacade.CommitSignedPackage(
                            workspace,
                            Hash($"commit-crash-second-{commitCrash}")).Dispose(),
                        Reason.TransitionRejected);
                }

                RecoverySnapshot committed = commitFacade.ReadRecoverySnapshot();
                Require(committed.SignedPackageAssetState == "present");
                Require(committed.ActiveMutationIds.Count(static id =>
                    id == "create-signed-assets") == 1);
                Require(committed.Mutations.Single(static mutation =>
                    mutation.ForwardId == "create-signed-assets").SelectorPresent);
                JsonElement uniqueSelector = commitFacade.ReadExactRollbackSelector(
                    "create-signed-assets").CloneJsonElement();
                using (ProtectedSignedPackageLease recovered =
                       commitFacade.AcquireSignedPackage())
                {
                    Require(recovered.SysSha256 == StrictJson.Sha256Hex(signedSys));
                    AssertPackageCustodyBlocksMutation(recovered.SysPath);
                }
                ExpectReason(
                    () => commitFacade.CreateProtectedPackageWorkspace(
                        pinnedInf,
                        pinnedSys,
                        pinnedCat).Dispose(),
                    Reason.TransitionRejected);

                commitCrashScope.Store.Append(new AppendRequest(
                    TestRunId,
                    "signed-assets",
                    SignedAssetsPayload(commitManifest)));
                commitCrashScope.Store.Append(new AppendRequest(
                    TestRunId,
                    "abort",
                    AbortPayload("operator-stop")));
                AppendRollbackPair(
                    commitCrashScope.Store,
                    "create-test-certificate",
                    "remove-test-certificate",
                    $"commit-crash-certificate-rollback-{commitCrash}",
                    pass: true,
                    commitManifest,
                    commitManifestSha256);
                commitCrashScope.Store.Append(new AppendRequest(
                    TestRunId,
                    "rollback-attempt",
                    RollbackAttemptPayload(
                        "create-signed-assets",
                        "remove-signed-assets",
                        $"commit-crash-package-attempt-{commitCrash}",
                        commitManifest,
                        commitManifestSha256,
                        uniqueSelector)));
                commitFacade.DeleteSignedPackage();
                commitCrashScope.Store.Append(new AppendRequest(
                    TestRunId,
                    "rollback-result",
                    RollbackResultPayload(
                        "create-signed-assets",
                        "remove-signed-assets",
                        $"commit-crash-package-result-{commitCrash}",
                        pass: true,
                        commitManifest,
                        commitManifestSha256,
                        uniqueSelector)));
                Require(commitFacade.ReadRecoverySnapshot().SignedPackageAssetState == "absent");
                commitFacade.DeleteSignedPackage();
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(pinnedInf);
            CryptographicOperations.ZeroMemory(pinnedSys);
            CryptographicOperations.ZeroMemory(pinnedCat);
            CryptographicOperations.ZeroMemory(signedSys);
            CryptographicOperations.ZeroMemory(signedCat);
        }
    }

    private static void TestInstalledDriverPackageLeaseAtomicity()
    {
        using (InstalledPackageTestScope normal = CreateInstalledPackageTestScope("normal"))
        {
            ExpectReason(
                () => normal.Facade.Append(
                    "abort",
                    AbortPayload("operator-stop")),
                Reason.ConcurrentAccess);
            AssertPackageCustodyBlocksMutation(normal.Lease.SysPath);
            RecoverySnapshot recorded = normal.Facade.RecordInstalledDriverPackage(
                normal.Lease,
                normal.ValidReadback,
                Hash("installed-package-normal"),
                pass: true);
            Require(recorded.Phase == "ProbeOne");
            Require(recorded.EndpointSelectorAssetPresent);
            Require(recorded.JournalEndpointSelectorSha256 is not null);
            AssertPackageCustodyBlocksMutation(normal.Lease.CatPath);
            normal.ReleaseLease();
            Require(normal.Facade.ReadRecoverySnapshot().Phase == "ProbeOne");
        }

        (string Label, Func<InstalledDriverPackageReadbackV2, InstalledDriverPackageReadbackV2>
            Mutate, Reason Reason)[] invalidReadbacks =
        [
            ("device", value => value with
            {
                DeviceInstanceId = value.DeviceInstanceId + "_OTHER",
            }, Reason.InvalidRequest),
            ("provider", value => value with { Provider = "Other Provider" },
                Reason.TransitionRejected),
            ("original", value => value with { OriginalInf = "other.inf" },
                Reason.TransitionRejected),
            ("published", value => value with { PublishedInf = "OEM42.INF" },
                Reason.InvalidRequest),
            ("installed-hash", value => value with { InstalledInfSha256 = "not-a-hash" },
                Reason.TransitionRejected),
        ];
        foreach ((string label,
                  Func<InstalledDriverPackageReadbackV2, InstalledDriverPackageReadbackV2>
                      mutate,
                  Reason reason) in invalidReadbacks)
        {
            using InstalledPackageTestScope invalid =
                CreateInstalledPackageTestScope($"invalid-{label}");
            ExpectReason(
                () => invalid.Facade.RecordInstalledDriverPackage(
                    invalid.Lease,
                    mutate(invalid.ValidReadback),
                    Hash($"installed-package-invalid-{label}"),
                    pass: true),
                reason);
            invalid.ReleaseLease();
            RecoverySnapshot unchanged = invalid.Facade.ReadRecoverySnapshot();
            Require(unchanged.Phase == "PackageCompleted");
            Require(!unchanged.EndpointSelectorAssetPresent);
            Require(!unchanged.Mutations.Single(static mutation =>
                mutation.ForwardId == "install-driver-package").SelectorPresent);
        }

        using (InstalledPackageTestScope existingAsset =
               CreateInstalledPackageTestScope("existing-asset"))
        {
            existingAsset.ReleaseLease();
            existingAsset.Facade.CreateEndpointSelector(
                existingAsset.ValidReadback.DeviceInstanceId,
                existingAsset.ValidReadback.PublishedInf);
            EndpointSelectorAsset before = existingAsset.Facade.ReadEndpointSelector();
            existingAsset.ReacquireLease();
            RecoverySnapshot recorded = existingAsset.Facade.RecordInstalledDriverPackage(
                existingAsset.Lease,
                existingAsset.ValidReadback,
                Hash("installed-package-existing-asset"),
                pass: true);
            Require(recorded.Phase == "ProbeOne");
            existingAsset.ReleaseLease();
            Require(existingAsset.Facade.ReadEndpointSelector() == before);
        }

        using (InstalledPackageTestScope resume =
               CreateInstalledPackageTestScope("install-selector-resume"))
        {
            resume.ReleaseLease();
            resume.Facade.CreateEndpointSelector(
                resume.ValidReadback.DeviceInstanceId,
                resume.ValidReadback.PublishedInf);
            _ = resume.Facade.Append(
                "mutation-complete",
                MutationCompletedPayload(
                    "install-driver-package",
                    "delete-driver-package",
                    "install-selector-resume-package",
                    pass: true,
                    resume.Manifest,
                    resume.ManifestSha256));
            Require(resume.Facade.ReadRecoverySnapshot().Phase == "InstallSelector");
            resume.ReacquireLease();
            RecoverySnapshot resumed = resume.Facade.RecordInstalledDriverPackage(
                resume.Lease,
                resume.ValidReadback,
                Hash("installed-package-resume"),
                pass: true);
            Require(resumed.Phase == "ProbeOne");
        }

        using (InstalledPackageTestScope resumeMismatch =
               CreateInstalledPackageTestScope("install-selector-mismatch"))
        {
            resumeMismatch.ReleaseLease();
            resumeMismatch.Facade.CreateEndpointSelector(
                resumeMismatch.ValidReadback.DeviceInstanceId,
                resumeMismatch.ValidReadback.PublishedInf);
            _ = resumeMismatch.Facade.Append(
                "mutation-complete",
                MutationCompletedPayload(
                    "install-driver-package",
                    "delete-driver-package",
                    "install-selector-mismatch-package",
                    pass: true,
                    resumeMismatch.Manifest,
                    resumeMismatch.ManifestSha256));
            resumeMismatch.ReacquireLease();
            ExpectReason(
                () => resumeMismatch.Facade.RecordInstalledDriverPackage(
                    resumeMismatch.Lease,
                    resumeMismatch.ValidReadback with { PublishedInf = "oem43.inf" },
                    Hash("installed-package-resume-mismatch"),
                    pass: true),
                Reason.JournalInvalid);
            resumeMismatch.ReleaseLease();
            Require(resumeMismatch.Facade.ReadRecoverySnapshot().Phase == "InstallSelector");
        }

        using (InstalledPackageTestScope failed = CreateInstalledPackageTestScope("failed"))
        {
            RecoverySnapshot result = failed.Facade.RecordInstalledDriverPackage(
                failed.Lease,
                failed.ValidReadback,
                Hash("installed-package-failed"),
                pass: false);
            Require(result.Phase == "Rollback");
            Require(result.FailureRecorded && result.RestorationRequired);
            Require(result.EndpointSelectorAssetPresent);
            Require(result.JournalEndpointSelectorSha256 is null);
            RecoveryMutationSnapshot package = result.Mutations.Single(static mutation =>
                mutation.ForwardId == "install-driver-package");
            Require(package.Active && package.SelectorPresent);
        }

        (string Label,
            Func<InstalledDriverPackageReadbackV2, InstalledDriverPackageReadbackV2> Mutate)[]
            failedIdentityReadbacks =
        [
            ("provider", value => value with { Provider = "Other Provider" }),
            ("original", value => value with { OriginalInf = "other.inf" }),
        ];
        foreach ((string label,
                  Func<InstalledDriverPackageReadbackV2, InstalledDriverPackageReadbackV2>
                      mutate) in failedIdentityReadbacks)
        {
            using InstalledPackageTestScope failedIdentity =
                CreateInstalledPackageTestScope($"failed-{label}");
            InstalledDriverPackageReadbackV2 actual = mutate(failedIdentity.ValidReadback);
            RecoverySnapshot result = failedIdentity.Facade.RecordInstalledDriverPackage(
                failedIdentity.Lease,
                actual,
                Hash($"installed-package-failed-{label}"),
                pass: false);
            Require(result.Phase == "Rollback");
            Require(result.FailureRecorded && result.RestorationRequired);
            Require(result.EndpointSelectorAssetPresent);
            RecoveryMutationSnapshot package = result.Mutations.Single(static mutation =>
                mutation.ForwardId == "install-driver-package");
            Require(package.Active && package.SelectorPresent);
        }

        (string Label,
            Func<InstalledDriverPackageReadbackV2, InstalledDriverPackageReadbackV2> Mutate,
            Reason Reason)[]
            unsafeFailureReadbacks =
        [
            ("provider-padding", value => value with { Provider = " Other Provider" },
                Reason.TransitionRejected),
            ("provider-control", value => value with { Provider = "Other\nProvider" },
                Reason.TransitionRejected),
            ("original-path", value => value with { OriginalInf = "folder\\other.inf" },
                Reason.TransitionRejected),
            ("published", value => value with { PublishedInf = "oem42.inf.bak" },
                Reason.InvalidRequest),
            ("installed-hash", value => value with { InstalledInfSha256 = "not-a-hash" },
                Reason.TransitionRejected),
        ];
        foreach ((string label,
                  Func<InstalledDriverPackageReadbackV2, InstalledDriverPackageReadbackV2>
                      mutate,
                  Reason reason) in unsafeFailureReadbacks)
        {
            using InstalledPackageTestScope unsafeFailure =
                CreateInstalledPackageTestScope($"unsafe-failed-{label}");
            ExpectReason(
                () => unsafeFailure.Facade.RecordInstalledDriverPackage(
                    unsafeFailure.Lease,
                    mutate(unsafeFailure.ValidReadback),
                    Hash($"installed-package-unsafe-failed-{label}"),
                    pass: false),
                reason);
            unsafeFailure.ReleaseLease();
            RecoverySnapshot unchanged = unsafeFailure.Facade.ReadRecoverySnapshot();
            Require(unchanged.Phase == "PackageCompleted");
            Require(!unchanged.EndpointSelectorAssetPresent);
            Require(!unchanged.Mutations.Single(static mutation =>
                mutation.ForwardId == "install-driver-package").SelectorPresent);
        }

        using (InstalledPackageTestScope authorityOwner =
               CreateInstalledPackageTestScope("authority-owner"))
        using (TempStoreScope otherStore = new())
        {
            _ = otherStore.Store.Initialize(TestManifestInput());
            ReceiptOperatorFacade otherFacade =
                ReceiptOperatorFacade.CreateForSelfTest(otherStore.Store);
            ExpectReason(
                () => otherFacade.RecordInstalledDriverPackage(
                    authorityOwner.Lease,
                    authorityOwner.ValidReadback,
                    Hash("installed-package-cross-authority"),
                    pass: true),
                Reason.InvalidRequest);
            authorityOwner.ReleaseLease();
            Require(authorityOwner.Facade.ReadRecoverySnapshot().Phase ==
                "PackageCompleted");
        }
    }

    private static InstalledPackageTestScope CreateInstalledPackageTestScope(string suffix)
    {
        byte[] pinnedInf = Encoding.UTF8.GetBytes("signed-inf");
        byte[] pinnedSys = Encoding.UTF8.GetBytes("unsigned-sys");
        byte[] pinnedCat = Encoding.UTF8.GetBytes("unsigned-cat");
        byte[] signedSys = Encoding.UTF8.GetBytes("signed-sys");
        byte[] signedCat = Encoding.UTF8.GetBytes("signed-cat");
        TempStoreScope? scope = null;
        try
        {
            scope = new TempStoreScope();
            StoreOutcome initialized = scope.Store.Initialize(TestManifestInput(
                packageSha256: PackageHashes(pinnedInf, pinnedSys, pinnedCat)));
            StoredManifest manifest = initialized.State.Manifest;
            string manifestSha256 = initialized.State.ManifestSha256;
            ReceiptOperatorFacade facade = ReceiptOperatorFacade.CreateForSelfTest(scope.Store);

            _ = facade.Append(
                "mutation-started",
                MutationStartedPayload(
                    "create-test-certificate",
                    "remove-test-certificate",
                    $"installed-{suffix}-certificate-start"));
            _ = facade.Append(
                "mutation-complete",
                MutationCompletedPayload(
                    "create-test-certificate",
                    "remove-test-certificate",
                    $"installed-{suffix}-certificate-complete",
                    pass: true,
                    manifest,
                    manifestSha256));
            _ = facade.Append(
                "mutation-started",
                MutationStartedPayload(
                    "create-signed-assets",
                    "remove-signed-assets",
                    $"installed-{suffix}-assets-start"));

            using (ProtectedPackageWorkspaceLease workspace =
                   facade.CreateProtectedPackageWorkspace(pinnedInf, pinnedSys, pinnedCat))
            {
                File.WriteAllBytes(workspace.SysPath, signedSys);
                File.WriteAllBytes(workspace.CatPath, signedCat);
                using ProtectedSignedPackageLease committed = facade.CommitSignedPackage(
                    workspace,
                    Hash($"installed-{suffix}-assets-complete"));
            }

            _ = facade.Append("signed-assets", SignedAssetsPayload(manifest));
            _ = facade.Append(
                "security-readback",
                SecurityPayload("pre-security", manifest: manifest));
            AppendForwardMutation(
                facade,
                manifest,
                manifestSha256,
                "suspend-bitlocker",
                "resume-bitlocker",
                suffix);
            _ = facade.Append(
                "security-readback",
                SecurityPayload("bitlocker-suspended", manifest: manifest));
            AppendForwardMutation(
                facade,
                manifest,
                manifestSha256,
                "disable-secure-boot",
                "enable-secure-boot",
                suffix);
            _ = facade.Append(
                "security-readback",
                SecurityPayload("secure-boot-off", manifest: manifest));
            AppendForwardMutation(
                facade,
                manifest,
                manifestSha256,
                "enable-testsigning",
                "restore-testsigning",
                suffix);
            _ = facade.Append(
                "security-readback",
                SecurityPayload("testsigning-on", manifest: manifest));
            _ = facade.Append("install-window-start", InstallWindowStartPayload(manifest));
            AppendForwardMutation(
                facade,
                manifest,
                manifestSha256,
                "create-root-device",
                "remove-root-device",
                suffix);
            _ = facade.Append(
                "mutation-started",
                MutationStartedPayload(
                    "install-driver-package",
                    "delete-driver-package",
                    $"installed-{suffix}-package-start"));
            Require(facade.ReadRecoverySnapshot().Phase == "PackageCompleted");

            ProtectedSignedPackageLease lease = facade.AcquireSignedPackage();
            InstalledPackageTestScope result = new(
                scope,
                facade,
                manifest,
                manifestSha256,
                lease,
                new InstalledDriverPackageReadbackV2(
                    ExpectedDeviceInstanceId(manifest.RunId),
                    "oem42.inf",
                    "Fukamin Lab",
                    "VirtualAudioCable.inf",
                    Hash("installed-inf")));
            scope = null;
            return result;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(pinnedInf);
            CryptographicOperations.ZeroMemory(pinnedSys);
            CryptographicOperations.ZeroMemory(pinnedCat);
            CryptographicOperations.ZeroMemory(signedSys);
            CryptographicOperations.ZeroMemory(signedCat);
            scope?.Dispose();
        }
    }

    private static void AppendForwardMutation(
        ReceiptOperatorFacade facade,
        StoredManifest manifest,
        string manifestSha256,
        string forward,
        string inverse,
        string suffix)
    {
        _ = facade.Append(
            "mutation-started",
            MutationStartedPayload(forward, inverse, $"installed-{suffix}-{forward}-start"));
        _ = facade.Append(
            "mutation-complete",
            MutationCompletedPayload(
                forward,
                inverse,
                $"installed-{suffix}-{forward}-complete",
                pass: true,
                manifest,
                manifestSha256));
    }

    private sealed class InstalledPackageTestScope : IDisposable
    {
        private readonly TempStoreScope _scope;
        private ProtectedSignedPackageLease? _lease;

        internal InstalledPackageTestScope(
            TempStoreScope scope,
            ReceiptOperatorFacade facade,
            StoredManifest manifest,
            string manifestSha256,
            ProtectedSignedPackageLease lease,
            InstalledDriverPackageReadbackV2 validReadback)
        {
            _scope = scope;
            Facade = facade;
            Manifest = manifest;
            ManifestSha256 = manifestSha256;
            _lease = lease;
            ValidReadback = validReadback;
        }

        internal ReceiptOperatorFacade Facade { get; }

        internal StoredManifest Manifest { get; }

        internal string ManifestSha256 { get; }

        internal InstalledDriverPackageReadbackV2 ValidReadback { get; }

        internal ProtectedSignedPackageLease Lease => _lease ??
            throw new ObjectDisposedException(nameof(InstalledPackageTestScope));

        internal void ReleaseLease()
        {
            _lease?.Dispose();
            _lease = null;
        }

        internal void ReacquireLease()
        {
            if (_lease is not null)
            {
                throw new InvalidOperationException();
            }
            _lease = Facade.AcquireSignedPackage();
        }

        public void Dispose()
        {
            try
            {
                ReleaseLease();
            }
            finally
            {
                _scope.Dispose();
            }
        }
    }

    private static (StoredManifest Manifest, string ManifestSha256, ReceiptOperatorFacade Facade)
        InitializePackageSigningScope(
            TempStoreScope scope,
            ReadOnlySpan<byte> inf,
            ReadOnlySpan<byte> sys,
            ReadOnlySpan<byte> cat,
            string evidenceSuffix)
    {
        StoreOutcome initialized = scope.Store.Initialize(
            TestManifestInput(packageSha256: PackageHashes(inf, sys, cat)));
        StoredManifest manifest = initialized.State.Manifest;
        string manifestSha256 = initialized.State.ManifestSha256;
        scope.Store.Append(new AppendRequest(
            TestRunId,
            "mutation-started",
            MutationStartedPayload(
                "create-test-certificate",
                "remove-test-certificate",
                $"commit-crash-certificate-start-{evidenceSuffix}")));
        scope.Store.Append(new AppendRequest(
            TestRunId,
            "mutation-complete",
            MutationCompletedPayload(
                "create-test-certificate",
                "remove-test-certificate",
                $"commit-crash-certificate-complete-{evidenceSuffix}",
                pass: true,
                manifest,
                manifestSha256)));
        scope.Store.Append(new AppendRequest(
            TestRunId,
            "mutation-started",
            MutationStartedPayload(
                "create-signed-assets",
                "remove-signed-assets",
                $"commit-crash-package-start-{evidenceSuffix}")));
        return (manifest, manifestSha256, ReceiptOperatorFacade.CreateForSelfTest(scope.Store));
    }

    private static void TestPartialRealizationFacadeAndRollbackCustody()
    {
        (bool Key, bool My, bool Root, bool Trusted)[] certificateBoundaries =
        [
            (false, false, false, false),
            (true, false, false, false),
            (true, true, false, false),
            (true, true, true, false),
            (true, true, true, true),
        ];
        foreach ((bool key, bool my, bool root, bool trusted) in certificateBoundaries)
        {
            using TempStoreScope scope = new();
            StoreOutcome initialized = scope.Store.Initialize(TestManifestInput());
            ReceiptOperatorFacade facade = ReceiptOperatorFacade.CreateForSelfTest(scope.Store);
            _ = facade.Append(
                "mutation-started",
                MutationStartedPayload(
                    "create-test-certificate",
                    "remove-test-certificate",
                    "partial-certificate-start"));
            string? thumbprint = my ? new string('A', 40) : null;
            string? publicDer = my ? Hash("certificate-public") : null;
            PartialCertificateRealizationV2 realization = new(
                key,
                my,
                root,
                trusted,
                thumbprint,
                publicDer);
            RecoverySnapshot failed = facade.RecordPartialCertificateMutationFailure(
                realization,
                Hash("partial-certificate-failure"));
            Require(failed.FailureRecorded && failed.RestorationRequired);
            Require(realization.ToString() == nameof(PartialCertificateRealizationV2));
            Require(!realization.ToString().Contains("WVAC_Test_Key_", StringComparison.Ordinal));

            ExactRollbackSelector selectorOwner = facade.ReadExactRollbackSelector(
                "create-test-certificate");
            JsonElement selector = selectorOwner.CloneJsonElement();
            JsonElement data = selector.GetProperty("selectorData");
            string expectedKeyName = ExpectedCertificateKeyContainerName(
                initialized.State.Manifest.RunId);
            Require(data.GetProperty("realization").GetString() == "partial");
            Require(data.GetProperty("keyContainerName").GetString() == expectedKeyName);
            Require(data.GetProperty("keyContainerSha256").GetString() == Hash(expectedKeyName));
            Require(data.GetProperty("keyPresent").GetBoolean() == key);
            Require(data.GetProperty("myStorePresent").GetBoolean() == my);
            Require(data.GetProperty("rootStorePresent").GetBoolean() == root);
            Require(data.GetProperty("trustedPublisherStorePresent").GetBoolean() == trusted);
            Require(data.GetProperty("cleanupOrder").EnumerateArray()
                .Select(static item => item.GetString())
                .SequenceEqual(
                    new[] { "TrustedPublisher", "Root", "My", "CngKey" },
                    StringComparer.Ordinal));

            _ = facade.Append(
                "rollback-attempt",
                RollbackAttemptPayload(
                    "create-test-certificate",
                    "remove-test-certificate",
                    "partial-certificate-rollback-attempt",
                    initialized.State.Manifest,
                    initialized.State.ManifestSha256,
                    selector));
            Require(facade.ReadRecoverySnapshot().PendingRollbackAttempts.SequenceEqual(
                ["remove-test-certificate"],
                StringComparer.Ordinal));
            _ = facade.Append(
                "rollback-result",
                RollbackResultPayload(
                    "create-test-certificate",
                    "remove-test-certificate",
                    "partial-certificate-rollback-result",
                    pass: true,
                    initialized.State.Manifest,
                    initialized.State.ManifestSha256,
                    selector));
            Require(!facade.ReadRecoverySnapshot().ActiveMutationIds.Contains(
                "create-test-certificate",
                StringComparer.Ordinal));
        }

        for (int fileMask = 0; fileMask < 8; fileMask++)
        {
            using TempStoreScope scope = new();
            StoreOutcome initialized = scope.Store.Initialize(TestPackageManifestInput());
            StoredManifest manifest = initialized.State.Manifest;
            string manifestSha256 = initialized.State.ManifestSha256;
            scope.Store.Append(new AppendRequest(
                TestRunId,
                "mutation-started",
                MutationStartedPayload(
                    "create-test-certificate",
                    "remove-test-certificate",
                    "partial-package-certificate-start")));
            scope.Store.Append(new AppendRequest(
                TestRunId,
                "mutation-complete",
                MutationCompletedPayload(
                    "create-test-certificate",
                    "remove-test-certificate",
                    "partial-package-certificate-complete",
                    pass: true,
                    manifest,
                    manifestSha256)));
            scope.Store.Append(new AppendRequest(
                TestRunId,
                "mutation-started",
                MutationStartedPayload(
                    "create-signed-assets",
                    "remove-signed-assets",
                    "partial-package-start")));

            string?[] expectedHashes = CreatePartialPackageSubsetForSelfTest(scope, fileMask);
            ReceiptOperatorFacade facade = ReceiptOperatorFacade.CreateForSelfTest(scope.Store);
            PartialSignedPackageRealizationV2 realization =
                facade.InspectPartialSignedPackageRealization();
            Require(realization.State == PartialSignedPackageStateV2.Staging);
            Require(realization.InfSha256 == expectedHashes[0]);
            Require(realization.SysSha256 == expectedHashes[1]);
            Require(realization.CatSha256 == expectedHashes[2]);

            string packageDirectory = Path.Combine(scope.RunPath, "assets", "package");
            if (fileMask == 1)
            {
                string unexpected = Path.Combine(packageDirectory, "unexpected.bin");
                File.WriteAllBytes(unexpected, [1]);
                ProtectedAcl.ProtectFile(unexpected);
                ExpectReason(
                    () => facade.InspectPartialSignedPackageRealization(),
                    Reason.UnsafeStorage);
                File.Delete(unexpected);
            }
            if (fileMask == 2)
            {
                string sysPath = Path.Combine(packageDirectory, "wvac.sys");
                Func<string, FileAttributes> originalAttributeReader = PathGuard.AttributeReader;
                try
                {
                    PathGuard.AttributeReader = path =>
                        StringComparer.OrdinalIgnoreCase.Equals(
                            Path.GetFullPath(path),
                            Path.GetFullPath(sysPath))
                            ? FileAttributes.Normal | FileAttributes.ReparsePoint
                            : File.GetAttributes(path);
                    ExpectReason(
                        () => facade.InspectPartialSignedPackageRealization(),
                        Reason.UnsafeStorage);
                }
                finally
                {
                    PathGuard.AttributeReader = originalAttributeReader;
                }
            }
            if (fileMask == 4)
            {
                string catPath = Path.Combine(packageDirectory, "wvac.cat");
                using (FileStream oversized = new(
                           catPath,
                           FileMode.Open,
                           FileAccess.Write,
                           FileShare.None))
                {
                    oversized.SetLength((16 * 1024 * 1024) + 1L);
                    oversized.Flush(flushToDisk: true);
                }
                ExpectReason(
                    () => facade.InspectPartialSignedPackageRealization(),
                    Reason.UnsafeStorage);
                File.WriteAllBytes(catPath, []);
                ProtectedAcl.ProtectFile(catPath);
            }

            RecoverySnapshot failed = facade.RecordPartialSignedAssetsMutationFailure(
                Hash($"partial-package-failure-{fileMask}"));
            Require(failed.FailureRecorded && failed.RestorationRequired);
            Require(realization.ToString() == nameof(PartialSignedPackageRealizationV2));
            ExpectReason(() => facade.DeleteSignedPackage(), Reason.TransitionRejected);

            JsonElement selectorData = facade.ReadExactRollbackSelector(
                    "create-signed-assets")
                .CloneJsonElement()
                .GetProperty("selectorData");
            Require(selectorData.GetProperty("assetState").GetString() ==
                (fileMask == 0 ? "absent" : "staging"));
            JsonElement files = selectorData.GetProperty("files");
            Require(NullableString(files.GetProperty("VirtualAudioCable.inf")) == expectedHashes[0]);
            Require(NullableString(files.GetProperty("wvac.sys")) == expectedHashes[1]);
            Require(NullableString(files.GetProperty("wvac.cat")) == expectedHashes[2]);

            AppendRollbackPair(
                scope.Store,
                "create-test-certificate",
                "remove-test-certificate",
                "partial-package-certificate-rollback",
                pass: true,
                manifest,
                manifestSha256);

            JsonElement selector = facade.ReadExactRollbackSelector(
                "create-signed-assets").CloneJsonElement();
            _ = facade.Append(
                "rollback-attempt",
                RollbackAttemptPayload(
                    "create-signed-assets",
                    "remove-signed-assets",
                    "partial-package-rollback-attempt",
                    manifest,
                    manifestSha256,
                    selector));
            if (fileMask == 7)
            {
                string sysPath = Path.Combine(packageDirectory, "wvac.sys");
                File.WriteAllBytes(sysPath, Encoding.UTF8.GetBytes("post-selector-drift"));
                ProtectedAcl.ProtectFile(sysPath);
                ExpectReason(() => facade.ReadRecoverySnapshot(), Reason.UnsafeStorage);
            }
            facade.DeleteSignedPackage();
            Require(facade.ReadRecoverySnapshot().SignedPackageAssetState == "absent");
            _ = facade.Append(
                "rollback-result",
                RollbackResultPayload(
                    "create-signed-assets",
                    "remove-signed-assets",
                    "partial-package-rollback-result",
                    pass: true,
                    manifest,
                    manifestSha256,
                    selector));
            facade.DeleteSignedPackage();
        }
    }

    private static string? NullableString(JsonElement value) =>
        value.ValueKind == JsonValueKind.Null ? null : value.GetString();

    private static string?[] CreatePartialPackageSubsetForSelfTest(
        TempStoreScope scope,
        int fileMask)
    {
        string directory = Path.Combine(scope.RunPath, "assets", "package");
        Directory.CreateDirectory(directory);
        ProtectedAcl.ProtectDirectory(directory);
        (string Name, byte[] Bytes)[] files =
        [
            ("VirtualAudioCable.inf", fileMask == 1 ? [] : Encoding.UTF8.GetBytes("signed-inf")),
            ("wvac.sys", fileMask == 2 ? [0x53] : Encoding.UTF8.GetBytes("signed-sys")),
            ("wvac.cat", fileMask == 4 ? [] : Encoding.UTF8.GetBytes("signed-cat")),
        ];
        string?[] hashes = new string?[files.Length];
        try
        {
            for (int index = 0; index < files.Length; index++)
            {
                if ((fileMask & (1 << index)) == 0)
                {
                    continue;
                }
                string path = Path.Combine(directory, files[index].Name);
                File.WriteAllBytes(path, files[index].Bytes);
                ProtectedAcl.ProtectFile(path);
                hashes[index] = StrictJson.Sha256Hex(files[index].Bytes);
            }
            return hashes;
        }
        finally
        {
            foreach ((_, byte[] bytes) in files)
            {
                CryptographicOperations.ZeroMemory(bytes);
            }
        }
    }

    private static void CreatePartialPackageDirectoryForSelfTest(
        TempStoreScope scope,
        string directoryName,
        int fileCount)
    {
        string directory = Path.Combine(scope.RunPath, "assets", directoryName);
        Directory.CreateDirectory(directory);
        ProtectedAcl.ProtectDirectory(directory);
        (string Name, string Value)[] files =
        [
            ("VirtualAudioCable.inf", "signed-inf"),
            ("wvac.sys", "signed-sys"),
            ("wvac.cat", "signed-cat"),
        ];
        foreach ((string name, string value) in files.Take(fileCount))
        {
            string path = Path.Combine(directory, name);
            File.WriteAllBytes(path, Encoding.UTF8.GetBytes(value));
            ProtectedAcl.ProtectFile(path);
        }
    }

    private static void AssertPackageCustodyBlocksMutation(string path)
    {
        bool writeBlocked = false;
        try
        {
            File.WriteAllBytes(path, [0xA5]);
        }
        catch (IOException)
        {
            writeBlocked = true;
        }
        Require(writeBlocked);

        string moved = path + ".moved";
        bool replaceBlocked = false;
        try
        {
            File.Move(path, moved);
        }
        catch (IOException)
        {
            replaceBlocked = true;
        }
        Require(replaceBlocked && File.Exists(path) && !File.Exists(moved));
    }

    private static IReadOnlyDictionary<string, string> PackageHashes(
        ReadOnlySpan<byte> inf,
        ReadOnlySpan<byte> sys,
        ReadOnlySpan<byte> cat) => new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["inf"] = StrictJson.Sha256Hex(inf),
            ["sys"] = StrictJson.Sha256Hex(sys),
            ["cat"] = StrictJson.Sha256Hex(cat),
        };

    private static ManifestInput TestPackageManifestInput(string runId = TestRunId)
    {
        byte[] inf = Encoding.UTF8.GetBytes("signed-inf");
        byte[] sys = Encoding.UTF8.GetBytes("signed-sys");
        byte[] cat = Encoding.UTF8.GetBytes("signed-cat");
        try
        {
            return TestManifestInput(runId, PackageHashes(inf, sys, cat));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(inf);
            CryptographicOperations.ZeroMemory(sys);
            CryptographicOperations.ZeroMemory(cat);
        }
    }

    private static void TestOperatorFacadeRemainsInternalWithoutCliExpansion()
    {
        Assembly assembly = typeof(Program).Assembly;
        Require(assembly.GetExportedTypes().Length == 0);
        Require(!typeof(ReceiptOperatorFacade).IsPublic);
        Require(typeof(PartialCertificateRealizationV2).GetProperties(
            BindingFlags.Public | BindingFlags.Instance).Length == 0);
        Require(typeof(PartialSignedPackageRealizationV2).GetProperties(
            BindingFlags.Public | BindingFlags.Instance).Length == 0);
        string[] friends = assembly.GetCustomAttributes<InternalsVisibleToAttribute>()
            .Select(static attribute => attribute.AssemblyName)
            .ToArray();
        Require(friends.SequenceEqual(["Wvac.ProofOperator"], StringComparer.Ordinal));

        MethodInfo operationName = typeof(Program).GetMethod(
            "OperationName",
            BindingFlags.NonPublic | BindingFlags.Static) ?? throw new InvalidOperationException();
        foreach (string operation in new[] { "selftest", "root-absent" })
        {
            object? result = operationName.Invoke(null, [new[] { operation }]);
            Require(result is string name && name == operation);
        }

        foreach (string operation in new[]
        {
            "initialize", "append", "verify", "seal", "operator", "asset", "discover",
            "recovery",
        })
        {
            object? result = operationName.Invoke(null, [new[] { operation }]);
            Require(result is string name && name == "invalid");
        }

        foreach (string operation in new[] { "initialize", "append", "verify", "seal" })
        {
            object? result = operationName.Invoke(
                null,
                [new[] { operation, "--request-stdin" }]);
            Require(result is string name && name == "invalid");
        }

        PublicResult activeReadback = new(
            ContractConstants.PublicCode,
            "root-absent",
            Ok: true,
            ForwardAllowed: true,
            RestorationRequired: true,
            "active",
            "ok",
            ReceiptStoreMutated: false,
            SystemMutated: false);
        string activeJson = Encoding.UTF8.GetString(
            StrictJson.Canonicalize(StrictJson.ToElement(activeReadback)));
        Require(!activeJson.Contains(TestRunId, StringComparison.OrdinalIgnoreCase));
        Require(!activeJson.Contains("ROOT\\", StringComparison.OrdinalIgnoreCase));
        Require(!activeJson.Contains("oem", StringComparison.OrdinalIgnoreCase));
    }

    private static void TestReparseGuardSeam()
    {
        Func<string, FileAttributes> original = PathGuard.AttributeReader;
        try
        {
            PathGuard.AttributeReader = static _ => FileAttributes.Directory | FileAttributes.ReparsePoint;
            ExpectReason(() => PathGuard.RequireNoReparse("ignored"), Reason.UnsafeStorage);
        }
        finally
        {
            PathGuard.AttributeReader = original;
        }
    }

    private static void TestExistingRootReparseRejectedBeforeAclMutation()
    {
        using TempStoreScope scope = new();
        Directory.CreateDirectory(scope.RootPath);
        ProtectedAcl.ProtectDirectory(Directory.GetParent(scope.RootPath)!.FullName);
        string sentinel = Path.Combine(scope.RootPath, "sentinel.txt");
        File.WriteAllText(sentinel, "unchanged", new UTF8Encoding(false));
        string aclBefore = new DirectoryInfo(scope.RootPath).GetAccessControl()
            .GetSecurityDescriptorSddlForm(
                AccessControlSections.Access |
                AccessControlSections.Owner |
                AccessControlSections.Group);
        Func<string, FileAttributes> original = PathGuard.AttributeReader;
        try
        {
            PathGuard.AttributeReader = path =>
                StringComparer.OrdinalIgnoreCase.Equals(
                    Path.GetFullPath(path),
                    Path.GetFullPath(scope.RootPath))
                    ? FileAttributes.Directory | FileAttributes.ReparsePoint
                    : File.GetAttributes(path);
            ExpectReason(() => scope.Store.Initialize(TestManifestInput()), Reason.UnsafeStorage);
        }
        finally
        {
            PathGuard.AttributeReader = original;
        }

        string aclAfter = new DirectoryInfo(scope.RootPath).GetAccessControl()
            .GetSecurityDescriptorSddlForm(
                AccessControlSections.Access |
                AccessControlSections.Owner |
                AccessControlSections.Group);
        Require(aclAfter == aclBefore);
        Require(File.ReadAllText(sentinel, Encoding.UTF8) == "unchanged");
        Require(Directory.GetFileSystemEntries(scope.RootPath).Length == 1);
    }

    private static void TestStateMachineRejectsWrongFirstTransition()
    {
        StoredManifest manifest = TestStoredManifest();
        string manifestSha = "a".PadLeft(64, 'a');
        JournalState state = new(manifest, manifestSha);
        JsonElement payload = StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["reasonCode"] = "operator-stop",
            ["evidenceSha256"] = Digest('b'),
        });
        state.Apply("abort", payload);
        Require(!state.ForwardAllowed && state.RestorationRequired);
        ExpectReason(
            () => state.Apply("observer-ready", StrictJson.ToElement(new Dictionary<string, object?>())),
            Reason.TransitionRejected);
    }

    private static void TestStoreRoundTripAbortSealAndConcurrentWriter()
    {
        using TempStoreScope scope = new();
        StoreOutcome initialized = scope.Store.Initialize(TestManifestInput());
        Require(initialized.State.ForwardAllowed && !initialized.State.RestorationRequired);
        scope.AddValidAssets();
        Require(scope.Store.Verify(TestRunId).State.ForwardAllowed);

        using (FileStream held = new(
                   Path.Combine(scope.RunPath, "run.lock"),
                   FileMode.Open,
                   FileAccess.ReadWrite,
                   FileShare.None))
        {
            ExpectReason(() => scope.Store.Verify(TestRunId), Reason.ConcurrentAccess);
        }

        scope.Store.Append(new AppendRequest(
            TestRunId,
            "mutation-started",
            MutationStartedPayload("create-test-certificate", "remove-test-certificate", "certificate-start")));
        StoreOutcome active = scope.Store.Verify(TestRunId);
        Require(active.State.RestorationRequired && active.State.ForwardAllowed);

        scope.Store.Append(new AppendRequest(
            TestRunId,
            "mutation-complete",
            MutationCompletedPayload(
                "create-test-certificate",
                "remove-test-certificate",
                "certificate-partial",
                pass: false,
                initialized.State.Manifest,
                initialized.State.ManifestSha256)));
        scope.Store.Append(new AppendRequest(TestRunId, "abort", AbortPayload("operator-stop")));
        AppendRollbackPair(
            scope.Store,
            "create-test-certificate",
            "remove-test-certificate",
            "certificate-removed",
            pass: true,
            initialized.State.Manifest,
            initialized.State.ManifestSha256);
        scope.Store.Append(new AppendRequest(
            TestRunId,
            "final-restoration",
            FinalRestorationPayload(
                TestStoredManifest(),
                bitLockerSelectorPresent: false)));
        StoreOutcome restored = scope.Store.Verify(TestRunId);
        Require(restored.State.PublicState == "restored" && !restored.State.RestorationRequired);
        scope.Store.Seal(TestRunId);
        JournalState sealedState = scope.Store.Verify(TestRunId).State;
        Require(sealedState.Sealed && !sealedState.SealPassed && sealedState.PublicState == "sealed_abort");
    }

    private static void TestStoreDurablyClosesForwardOnRejectedAppend()
    {
        using TempStoreScope scope = new();
        scope.Store.Initialize(TestManifestInput());
        try
        {
            scope.Store.Append(new AppendRequest(TestRunId, "post-install-probe", ProbePayload(1)));
            throw new InvalidOperationException();
        }
        catch (ReceiptException exception) when (
            exception.Reason == Reason.TransitionRejected &&
            exception.ReceiptStoreMutated)
        {
        }

        JournalState state = scope.Store.Verify(TestRunId).State;
        Require(state.Aborted && !state.ForwardAllowed && state.RestorationRequired);
        ExpectReason(
            () => scope.Store.Append(new AppendRequest(
                TestRunId,
                "mutation-started",
                MutationStartedPayload(
                    "create-test-certificate",
                    "remove-test-certificate",
                    "retry-forbidden"))),
            Reason.TransitionRejected);

        using TempStoreScope activeScope = new();
        activeScope.Store.Initialize(TestManifestInput());
        activeScope.Store.Append(new AppendRequest(
            TestRunId,
            "mutation-started",
            MutationStartedPayload(
                "create-test-certificate",
                "remove-test-certificate",
                "active-before-rejection")));
        ExpectReason(
            () => activeScope.Store.Append(new AppendRequest(
                TestRunId,
                "post-install-probe",
                ProbePayload(1))),
            Reason.TransitionRejected);
        activeScope.Store.Append(new AppendRequest(
            TestRunId,
            "rollback-unavailable",
            StrictJson.ToElement(new Dictionary<string, object?>
            {
                ["forwardId"] = "create-test-certificate",
                ["inverseId"] = "remove-test-certificate",
                ["reasonCode"] = "selector-not-recoverable",
                ["evidenceSha256"] = Hash("active-selector-unavailable"),
            })));
        JournalState unresolved = activeScope.Store.Verify(TestRunId).State;
        Require(!unresolved.ForwardAllowed && unresolved.RestorationRequired);
    }

    private static void TestAppendIntentProtocolRejectsMalformedPairs()
    {
        JsonElement innerPayload = MutationStartedPayload(
            "create-test-certificate",
            "remove-test-certificate",
            "protocol-inner");
        byte[] innerCanonical = StrictJson.Canonicalize(innerPayload);
        string payloadSha256;
        string evidenceSha256;
        try
        {
            payloadSha256 = StrictJson.Sha256Hex(innerCanonical);
            evidenceSha256 = ReceiptStore.ComputeAppendIntentEvidenceForSelfTest(
                "mutation-started",
                innerCanonical);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(innerCanonical);
        }

        JsonElement intentPayload = StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["requestKind"] = "mutation-started",
            ["requestPayloadSha256"] = payloadSha256,
            ["evidenceSha256"] = evidenceSha256,
        });

        using (TempStoreScope orphan = new())
        {
            orphan.Store.Initialize(TestManifestInput());
            JsonElement orphanCommit = StrictJson.ToElement(new Dictionary<string, object?>
            {
                ["intentRecordSha256"] = Hash("orphan-intent"),
                ["requestKind"] = "mutation-started",
                ["requestPayloadSha256"] = payloadSha256,
                ["requestPayload"] = innerPayload,
            });
            ExpectReason(
                () => orphan.Store.AppendProtocolRecordForSelfTest("append-commit", orphanCommit),
                Reason.JournalInvalid);
        }

        using (TempStoreScope nested = new())
        {
            nested.Store.Initialize(TestManifestInput());
            nested.Store.AppendProtocolRecordForSelfTest("append-intent", intentPayload);
            ExpectReason(
                () => nested.Store.AppendProtocolRecordForSelfTest("append-intent", intentPayload),
                Reason.JournalInvalid);
        }

        using (TempStoreScope mismatch = new())
        {
            mismatch.Store.Initialize(TestManifestInput());
            mismatch.Store.AppendProtocolRecordForSelfTest("append-intent", intentPayload);
            JsonElement mismatchedCommit = StrictJson.ToElement(new Dictionary<string, object?>
            {
                ["intentRecordSha256"] = Hash("wrong-intent"),
                ["requestKind"] = "mutation-started",
                ["requestPayloadSha256"] = payloadSha256,
                ["requestPayload"] = innerPayload,
            });
            ExpectReason(
                () => mismatch.Store.AppendProtocolRecordForSelfTest("append-commit", mismatchedCommit),
                Reason.JournalInvalid);
        }

        ExpectProtocolCommitRejected(
            intentPayload,
            "mutation-complete",
            payloadSha256,
            innerPayload);
        ExpectProtocolCommitRejected(
            intentPayload,
            "mutation-started",
            Hash("wrong-payload-hash"),
            innerPayload);
        ExpectProtocolCommitRejected(
            intentPayload,
            "mutation-started",
            payloadSha256,
            AbortPayload("payload-drift"));

        JsonElement wrongEvidenceIntent = StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["requestKind"] = "mutation-started",
            ["requestPayloadSha256"] = payloadSha256,
            ["evidenceSha256"] = Hash("wrong-intent-evidence"),
        });
        ExpectProtocolCommitRejected(
            wrongEvidenceIntent,
            "mutation-started",
            payloadSha256,
            innerPayload);

        using (TempStoreScope malformedIntent = new())
        {
            malformedIntent.Store.Initialize(TestManifestInput());
            JsonElement missingEvidence = StrictJson.ToElement(new Dictionary<string, object?>
            {
                ["requestKind"] = "mutation-started",
                ["requestPayloadSha256"] = payloadSha256,
            });
            ExpectReason(
                () => malformedIntent.Store.AppendProtocolRecordForSelfTest("append-intent", missingEvidence),
                Reason.JournalInvalid);
        }

        JsonElement invalidInner = ProbePayload(1);
        byte[] invalidCanonical = StrictJson.Canonicalize(invalidInner);
        try
        {
            string invalidPayloadSha256 = StrictJson.Sha256Hex(invalidCanonical);
            string invalidEvidenceSha256 = ReceiptStore.ComputeAppendIntentEvidenceForSelfTest(
                "post-install-probe",
                invalidCanonical);
            JsonElement invalidIntent = StrictJson.ToElement(new Dictionary<string, object?>
            {
                ["requestKind"] = "post-install-probe",
                ["requestPayloadSha256"] = invalidPayloadSha256,
                ["evidenceSha256"] = invalidEvidenceSha256,
            });
            ExpectProtocolCommitRejected(
                invalidIntent,
                "post-install-probe",
                invalidPayloadSha256,
                invalidInner);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(invalidCanonical);
        }
    }

    private static void ExpectProtocolCommitRejected(
        JsonElement intentPayload,
        string requestKind,
        string requestPayloadSha256,
        JsonElement requestPayload)
    {
        using TempStoreScope scope = new();
        scope.Store.Initialize(TestManifestInput());
        scope.Store.AppendProtocolRecordForSelfTest("append-intent", intentPayload);
        byte[] intentBytes = File.ReadAllBytes(scope.RecordPath(1));
        string intentRecordSha256;
        try
        {
            intentRecordSha256 = StrictJson.Sha256Hex(intentBytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(intentBytes);
        }

        JsonElement commit = StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["intentRecordSha256"] = intentRecordSha256,
            ["requestKind"] = requestKind,
            ["requestPayloadSha256"] = requestPayloadSha256,
            ["requestPayload"] = requestPayload,
        });
        ExpectReason(
            () => scope.Store.AppendProtocolRecordForSelfTest("append-commit", commit),
            Reason.JournalInvalid);
    }

    private static void TestNearMaximumRejectedRequestLeavesReadableIntent()
    {
        using TempStoreScope scope = new();
        scope.Store.Initialize(TestManifestInput());
        Dictionary<string, object?> envelope = new()
        {
            ["schema"] = ContractConstants.AppendRequestSchema,
            ["runId"] = TestRunId,
            ["kind"] = "post-install-probe",
            ["payload"] = new Dictionary<string, object?>
            {
                ["padding"] = new string('x', ContractConstants.AppendMaximumBytes - 512),
            },
        };
        byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(envelope);
        try
        {
            Require(
                bytes.Length <= ContractConstants.AppendMaximumBytes &&
                bytes.Length > ContractConstants.AppendMaximumBytes - 2 * 1024);
            AppendRequest request = AppendRequest.Parse(bytes);
            try
            {
                scope.Store.Append(request);
                throw new InvalidOperationException();
            }
            catch (ReceiptException exception) when (
                exception.Reason == Reason.TransitionRejected &&
                exception.ReceiptStoreMutated)
            {
            }

            JournalState state = scope.Store.Verify(TestRunId).State;
            Require(state.Aborted && !state.ForwardAllowed && state.RestorationRequired);
            Require(new FileInfo(scope.RecordPath(1)).Length < ContractConstants.RecordMaximumBytes);
            AssertHashOnlyIntent(scope.RecordPath(1), "post-install-probe");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    private static void TestFailedMutationCompletionAcceptsExactSelectorEveryFamily()
    {
        foreach ((string forward, string inverse) in ContractConstants.MutationPairs)
        {
            JournalState state = NewState();
            AdvanceStateToMutationStarted(state, forward);
            JsonElement completion = FullFailedMutationCompletionPayload(
                state,
                forward,
                inverse);
            JsonElement selector = completion.GetProperty("selector");

            JsonElement wrongSchemaSelector = ReplaceProperties(
                selector,
                ("schema", "WVAC_WRONG_ROLLBACK_SELECTOR_V1"));
            JsonElement wrongSchemaCompletion = ReplaceProperties(
                completion,
                ("selector", wrongSchemaSelector),
                ("selectorSha256", CanonicalObjectHash(wrongSchemaSelector)));
            ExpectReason(
                () => state.Apply("mutation-complete", wrongSchemaCompletion),
                Reason.TransitionRejected);

            JsonElement wrongFamilySelector = ReplaceProperties(
                selector,
                ("selectorType", "wrong-family"));
            JsonElement wrongFamilyCompletion = ReplaceProperties(
                completion,
                ("selector", wrongFamilySelector),
                ("selectorSha256", CanonicalObjectHash(wrongFamilySelector)));
            ExpectReason(
                () => state.Apply("mutation-complete", wrongFamilyCompletion),
                Reason.TransitionRejected);

            if (forward is "disable-secure-boot" or "enable-testsigning")
            {
                JsonElement wrongBaselineData = ReplaceProperties(
                    selector.GetProperty("selectorData"),
                    ("baselineReadbackSha256", Hash("wrong-security-baseline")));
                JsonElement wrongBaselineSelector = ReplaceProperties(
                    selector,
                    ("selectorData", wrongBaselineData));
                JsonElement wrongBaselineCompletion = ReplaceProperties(
                    completion,
                    ("selector", wrongBaselineSelector),
                    ("selectorSha256", CanonicalObjectHash(wrongBaselineSelector)));
                ExpectReason(
                    () => state.Apply("mutation-complete", wrongBaselineCompletion),
                    Reason.TransitionRejected);
            }

            if (forward == "enable-testsigning")
            {
                JsonElement wrongBcdData = ReplaceProperties(
                    selector.GetProperty("selectorData"),
                    ("elementPresent", true),
                    ("elementValue", false));
                JsonElement wrongBcdSelector = ReplaceProperties(
                    selector,
                    ("selectorData", wrongBcdData));
                JsonElement wrongBcdCompletion = ReplaceProperties(
                    completion,
                    ("selector", wrongBcdSelector),
                    ("selectorSha256", CanonicalObjectHash(wrongBcdSelector)));
                ExpectReason(
                    () => state.Apply("mutation-complete", wrongBcdCompletion),
                    Reason.TransitionRejected);
            }

            if (forward == "disable-secure-boot")
            {
                JsonElement wrongSecureBootData = ReplaceProperties(
                    selector.GetProperty("selectorData"),
                    ("baselineEnabled", false));
                JsonElement wrongSecureBootSelector = ReplaceProperties(
                    selector,
                    ("selectorData", wrongSecureBootData));
                JsonElement wrongSecureBootCompletion = ReplaceProperties(
                    completion,
                    ("selector", wrongSecureBootSelector),
                    ("selectorSha256", CanonicalObjectHash(wrongSecureBootSelector)));
                ExpectReason(
                    () => state.Apply("mutation-complete", wrongSecureBootCompletion),
                    Reason.TransitionRejected);
            }

            state.Apply("mutation-complete", completion);
            Require(state.Phase == ForwardPhase.Rollback);
            Require(state.FailureRecorded);
            Require(!state.ForwardAllowed);
            Require(state.RestorationRequired);
            Require(state.ActiveMutationIds.Contains(forward, StringComparer.Ordinal));
            Require(state.PendingRollbackInverseOrder.Contains(inverse, StringComparer.Ordinal));
            Require(CanonicalObjectHash(state.ReadExactActiveRollbackSelector(forward)) ==
                CanonicalObjectHash(selector));
            Require(!state.ReadMutationSelectorFacts(forward).PartialRealization);
        }

        foreach ((string forward, string inverse) in ContractConstants.MutationPairs.Where(
                     static pair => pair.Forward is
                         "create-test-certificate" or "create-signed-assets"))
        {
            JournalState partial = NewState();
            AdvanceStateToMutationStarted(partial, forward);
            partial.Apply(
                "mutation-complete",
                MutationCompletedPayload(
                    forward,
                    inverse,
                    $"{forward}-partial-failure",
                    pass: false));
            Require(partial.Phase == ForwardPhase.Rollback);
            Require(partial.ReadMutationSelectorFacts(forward).PartialRealization);
        }
    }

    private static void TestTerminalMutationCompleteIntentRecoversEverySelector()
    {
        foreach ((string forward, string inverse) in ContractConstants.MutationPairs)
        {
            using TempStoreScope scope = new();
            StoreOutcome initialized = scope.Store.Initialize(TestManifestInput());
            StoredManifest manifest = initialized.State.Manifest;
            string manifestSha256 = initialized.State.ManifestSha256;
            HashSet<string> active = AdvanceStoreToMutationStarted(
                scope,
                manifest,
                manifestSha256,
                forward);
            if (forward == "create-signed-assets")
            {
                scope.AddValidAssets();
            }

            JsonElement completion = MutationCompletedPayload(
                forward,
                inverse,
                $"{forward}-terminal-selector",
                pass: true,
                manifest,
                manifestSha256);
            int intentSequence = scope.RecordCount;
            scope.Store.CrashPoint = AtomicWriteCrashPoint.BeforeCommitTempCreate;
            ExpectStorageFailureAfterMutation(
                () => scope.Store.Append(new AppendRequest(
                    TestRunId,
                    "mutation-complete",
                    completion)));

            AssertFullMutationIntent(
                scope.RecordPath(intentSequence),
                completion);
            JournalState aborted = scope.Store.Verify(TestRunId).State;
            Require(aborted.Aborted && !aborted.ForwardAllowed && aborted.RestorationRequired);

            RollbackStoreMutations(scope, active, manifest, manifestSha256);
            scope.Store.Append(new AppendRequest(
                TestRunId,
                "final-restoration",
                FinalRestorationPayload(
                    manifest,
                    active.Contains("suspend-bitlocker") &&
                    !active.Contains("disable-secure-boot")
                        ? "2026-08-22T00:00:00Z"
                        : null,
                    bitLockerSelectorPresent:
                        active.Contains("suspend-bitlocker"))));
            JournalState restored = scope.Store.Verify(TestRunId).State;
            Require(restored.PublicState == "restored" && !restored.RestorationRequired);
        }
    }

    private static void TestMutationCompleteIntentTamperAndCrashBoundaries()
    {
        using (TempStoreScope tamperedHash = new())
        {
            StoreOutcome initialized = tamperedHash.Store.Initialize(TestManifestInput());
            StoredManifest manifest = initialized.State.Manifest;
            tamperedHash.Store.Append(new AppendRequest(
                TestRunId,
                "mutation-started",
                MutationStartedPayload(
                    "create-test-certificate",
                    "remove-test-certificate",
                    "tampered-intent-started")));
            JsonElement completion = MutationCompletedPayload(
                "create-test-certificate",
                "remove-test-certificate",
                "tampered-intent-complete",
                pass: true,
                manifest,
                initialized.State.ManifestSha256);
            JsonElement intent = FullMutationIntentPayload(completion);
            JsonElement tampered = ReplaceProperties(
                intent,
                ("requestPayloadSha256", Hash("tampered-full-intent-payload")));
            ExpectReason(
                () => tamperedHash.Store.AppendProtocolRecordForSelfTest("append-intent", tampered),
                Reason.JournalInvalid);
        }

        using (TempStoreScope missingProtectedPayload = new())
        {
            missingProtectedPayload.Store.Initialize(TestManifestInput());
            JsonElement hashOnlyMutationComplete = StrictJson.ToElement(new Dictionary<string, object?>
            {
                ["requestKind"] = "mutation-complete",
                ["requestPayloadSha256"] = Hash("missing-protected-payload"),
                ["evidenceSha256"] = Hash("missing-protected-evidence"),
            });
            ExpectReason(
                () => missingProtectedPayload.Store.AppendProtocolRecordForSelfTest(
                    "append-intent",
                    hashOnlyMutationComplete),
                Reason.JournalInvalid);
        }

        using (TempStoreScope tamperedEvidence = new())
        {
            StoreOutcome initialized = tamperedEvidence.Store.Initialize(TestManifestInput());
            StoredManifest manifest = initialized.State.Manifest;
            tamperedEvidence.Store.Append(new AppendRequest(
                TestRunId,
                "mutation-started",
                MutationStartedPayload(
                    "create-test-certificate",
                    "remove-test-certificate",
                    "tampered-evidence-started")));
            JsonElement completion = MutationCompletedPayload(
                "create-test-certificate",
                "remove-test-certificate",
                "tampered-evidence-complete",
                pass: true,
                manifest,
                initialized.State.ManifestSha256);
            JsonElement tampered = ReplaceProperties(
                FullMutationIntentPayload(completion),
                ("evidenceSha256", Hash("tampered-full-intent-evidence")));
            ExpectReason(
                () => tamperedEvidence.Store.AppendProtocolRecordForSelfTest(
                    "append-intent",
                    tampered),
                Reason.JournalInvalid);
        }

        using (TempStoreScope wrongKind = new())
        {
            wrongKind.Store.Initialize(TestManifestInput());
            JsonElement started = MutationStartedPayload(
                "create-test-certificate",
                "remove-test-certificate",
                "wrong-full-intent-kind");
            JsonElement fullWrongKind = FullIntentPayload("mutation-started", started);
            ExpectReason(
                () => wrongKind.Store.AppendProtocolRecordForSelfTest(
                    "append-intent",
                    fullWrongKind),
                Reason.JournalInvalid);
        }

        using (TempStoreScope invalidSelector = new())
        {
            StoreOutcome initialized = invalidSelector.Store.Initialize(TestManifestInput());
            StoredManifest manifest = initialized.State.Manifest;
            invalidSelector.Store.Append(new AppendRequest(
                TestRunId,
                "mutation-started",
                MutationStartedPayload(
                    "create-test-certificate",
                    "remove-test-certificate",
                    "cross-run-terminal-started")));
            JsonElement completion = MutationCompletedPayload(
                "create-test-certificate",
                "remove-test-certificate",
                "cross-run-terminal-complete",
                pass: true,
                manifest,
                initialized.State.ManifestSha256);
            JsonElement selector = completion.GetProperty("selector");
            JsonElement crossRunSelector = ReplaceProperties(
                selector,
                ("runId", "a5075e8b-e606-4f56-9c92-1d879cf36910"));
            JsonElement crossRunCompletion = ReplaceProperties(
                completion,
                ("selector", crossRunSelector),
                ("selectorSha256", CanonicalObjectHash(crossRunSelector)));
            invalidSelector.Store.AppendProtocolRecordForSelfTest(
                "append-intent",
                FullMutationIntentPayload(crossRunCompletion));
            JournalState aborted = invalidSelector.Store.Verify(TestRunId).State;
            Require(aborted.Aborted && aborted.RestorationRequired);
            ExpectReason(
                () => invalidSelector.Store.Append(new AppendRequest(
                    TestRunId,
                    "rollback-attempt",
                    RollbackAttemptPayload(
                        "create-test-certificate",
                        "remove-test-certificate",
                        "must-not-use-invalid-selector",
                        manifest,
                        initialized.State.ManifestSha256))),
                Reason.TransitionRejected);
            invalidSelector.Store.Append(new AppendRequest(
                TestRunId,
                "rollback-unavailable",
                StrictJson.ToElement(new Dictionary<string, object?>
                {
                    ["forwardId"] = "create-test-certificate",
                    ["inverseId"] = "remove-test-certificate",
                    ["reasonCode"] = "selector-not-recoverable",
                    ["evidenceSha256"] = Hash("cross-run-selector-rejected"),
                })));
        }

        using (TempStoreScope commitTemp = new())
        {
            StoreOutcome initialized = commitTemp.Store.Initialize(TestManifestInput());
            StoredManifest manifest = initialized.State.Manifest;
            commitTemp.Store.Append(new AppendRequest(
                TestRunId,
                "mutation-started",
                MutationStartedPayload(
                    "create-test-certificate",
                    "remove-test-certificate",
                    "full-intent-commit-temp-started")));
            JsonElement completion = MutationCompletedPayload(
                "create-test-certificate",
                "remove-test-certificate",
                "full-intent-commit-temp-complete",
                pass: true,
                manifest,
                initialized.State.ManifestSha256);
            int intentSequence = commitTemp.RecordCount;
            commitTemp.Store.CrashPoint = AtomicWriteCrashPoint.AfterCommitTempFlush;
            ExpectStorageFailureAfterMutation(
                () => commitTemp.Store.Append(new AppendRequest(
                    TestRunId,
                    "mutation-complete",
                    completion)));
            AssertFullMutationIntent(
                commitTemp.RecordPath(intentSequence),
                completion);
            string commitTail = commitTemp.RecordPath(intentSequence + 1) + ".tmp";
            Require(File.Exists(commitTail));
            ProtectedAcl.VerifyFile(commitTail);
            ExpectReason(() => commitTemp.Store.Verify(TestRunId), Reason.JournalInvalid);
            Require(File.Exists(commitTemp.RecordPath(intentSequence)) && File.Exists(commitTail));
        }

        using (TempStoreScope failedCompletion = new())
        {
            StoreOutcome initialized = failedCompletion.Store.Initialize(TestManifestInput());
            StoredManifest manifest = initialized.State.Manifest;
            failedCompletion.Store.Append(new AppendRequest(
                TestRunId,
                "mutation-started",
                MutationStartedPayload(
                    "create-test-certificate",
                    "remove-test-certificate",
                    "failed-completion-started")));
            JsonElement completion = MutationCompletedPayload(
                "create-test-certificate",
                "remove-test-certificate",
                "failed-completion-selector-captured",
                pass: false,
                manifest,
                initialized.State.ManifestSha256);
            failedCompletion.Store.CrashPoint = AtomicWriteCrashPoint.BeforeCommitTempCreate;
            ExpectStorageFailureAfterMutation(
                () => failedCompletion.Store.Append(new AppendRequest(
                    TestRunId,
                    "mutation-complete",
                    completion)));
            JournalState aborted = failedCompletion.Store.Verify(TestRunId).State;
            Require(aborted.Aborted && aborted.FailureRecorded && aborted.RestorationRequired);
            AppendRollbackPair(
                failedCompletion.Store,
                "create-test-certificate",
                "remove-test-certificate",
                "failed-completion-exact-rollback",
                pass: true,
                manifest,
                initialized.State.ManifestSha256);
        }

        using (TempStoreScope commitRename = new())
        {
            StoreOutcome initialized = commitRename.Store.Initialize(TestManifestInput());
            StoredManifest manifest = initialized.State.Manifest;
            commitRename.Store.Append(new AppendRequest(
                TestRunId,
                "mutation-started",
                MutationStartedPayload(
                    "create-test-certificate",
                    "remove-test-certificate",
                    "full-intent-commit-rename-started")));
            JsonElement completion = MutationCompletedPayload(
                "create-test-certificate",
                "remove-test-certificate",
                "full-intent-commit-rename-complete",
                pass: true,
                manifest,
                initialized.State.ManifestSha256);
            int intentSequence = commitRename.RecordCount;
            commitRename.Store.CrashPoint = AtomicWriteCrashPoint.AfterCommitAtomicRename;
            ExpectStorageFailureAfterMutation(
                () => commitRename.Store.Append(new AppendRequest(
                    TestRunId,
                    "mutation-complete",
                    completion)));
            AssertFullMutationIntent(
                commitRename.RecordPath(intentSequence),
                completion);
            ProtectedAcl.VerifyFile(commitRename.RecordPath(intentSequence + 1));
            JournalState committedOnce = commitRename.Store.Verify(TestRunId).State;
            Require(committedOnce.ForwardAllowed && committedOnce.RestorationRequired);
            commitRename.Store.Append(new AppendRequest(
                TestRunId,
                "abort",
                AbortPayload("external-failure")));
            AppendRollbackPair(
                commitRename.Store,
                "create-test-certificate",
                "remove-test-certificate",
                "full-intent-commit-rename-rollback",
                pass: true,
                manifest,
                initialized.State.ManifestSha256);
        }
    }

    private static void TestConservativeRunDetectionFailsClosed()
    {
        using TempStoreScope scope = new();
        Require(!scope.Store.ConservativeRunExists());
        scope.Store.Initialize(TestManifestInput());
        Require(scope.Store.ConservativeRunExists());
        scope.Store.ConservativeEntryReader = static _ => throw new IOException();
        Require(scope.Store.ConservativeRunExists());
    }

    private static void TestStoreRejectsDpapiAndAclTamper()
    {
        using (TempStoreScope dpapi = new())
        {
            dpapi.Store.Initialize(TestManifestInput());
            string keyPath = Path.Combine(dpapi.RunPath, "key.dpapi");
            using (FileStream stream = new(keyPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
            {
                int first = stream.ReadByte();
                Require(first >= 0);
                stream.Position = 0;
                stream.WriteByte((byte)(first ^ 0x5a));
                stream.Flush(flushToDisk: true);
            }

            ExpectReason(() => dpapi.Store.Verify(TestRunId), Reason.DpapiFailure);
        }

        using (TempStoreScope acl = new())
        {
            acl.Store.Initialize(TestManifestInput());
            DirectoryInfo run = new(acl.RunPath);
            DirectorySecurity security = run.GetAccessControl();
            security.AddAccessRule(new FileSystemAccessRule(
                new SecurityIdentifier(WellKnownSidType.WorldSid, domainSid: null),
                FileSystemRights.ReadAndExecute,
                InheritanceFlags.None,
                PropagationFlags.None,
                AccessControlType.Allow));
            run.SetAccessControl(security);
            ExpectReason(() => acl.Store.Verify(TestRunId), Reason.UnsafeStorage);
        }
    }

    private static void TestStoreRejectsAtomicCrashAndJournalDamage()
    {
        using (TempStoreScope beforeCreate = new())
        {
            beforeCreate.Store.Initialize(TestManifestInput());
            beforeCreate.Store.CrashPoint = AtomicWriteCrashPoint.BeforeTempCreate;
            ExpectReason(
                () => beforeCreate.Store.Append(new AppendRequest(
                    TestRunId,
                    "post-install-probe",
                    ProbePayload(1))),
                Reason.StorageFailure);
            JournalState unchanged = beforeCreate.Store.Verify(TestRunId).State;
            Require(unchanged.ForwardAllowed && !unchanged.RestorationRequired);
        }

        using (TempStoreScope crash = new())
        {
            crash.Store.Initialize(TestManifestInput());
            crash.Store.CrashPoint = AtomicWriteCrashPoint.AfterTempFlush;
            ExpectReason(
                () => crash.Store.Append(new AppendRequest(
                    TestRunId,
                    "mutation-started",
                    MutationStartedPayload("create-test-certificate", "remove-test-certificate", "crash"))),
                Reason.StorageFailure);
            ExpectReason(() => crash.Store.Verify(TestRunId), Reason.JournalInvalid);
        }

        using (TempStoreScope afterRename = new())
        {
            afterRename.Store.Initialize(TestManifestInput());
            afterRename.Store.CrashPoint = AtomicWriteCrashPoint.AfterAtomicRename;
            AppendRequest append = new(
                TestRunId,
                "mutation-started",
                MutationStartedPayload("create-test-certificate", "remove-test-certificate", "after-rename"));
            ExpectReason(() => afterRename.Store.Append(append), Reason.StorageFailure);
            JournalState durable = afterRename.Store.Verify(TestRunId).State;
            Require(durable.Aborted && !durable.ForwardAllowed && durable.RestorationRequired);
            ExpectReason(() => afterRename.Store.Append(append), Reason.TransitionRejected);
        }

        using (TempStoreScope beforeCommit = new())
        {
            beforeCommit.Store.Initialize(TestManifestInput());
            beforeCommit.Store.CrashPoint = AtomicWriteCrashPoint.BeforeCommitTempCreate;
            ExpectReason(
                () => beforeCommit.Store.Append(new AppendRequest(
                    TestRunId,
                    "mutation-started",
                    MutationStartedPayload("create-test-certificate", "remove-test-certificate", "before-commit"))),
                Reason.StorageFailure);
            JournalState aborted = beforeCommit.Store.Verify(TestRunId).State;
            Require(aborted.Aborted && !aborted.ForwardAllowed && aborted.RestorationRequired);
        }

        using (TempStoreScope commitTemp = new())
        {
            commitTemp.Store.Initialize(TestManifestInput());
            commitTemp.Store.CrashPoint = AtomicWriteCrashPoint.AfterCommitTempFlush;
            ExpectReason(
                () => commitTemp.Store.Append(new AppendRequest(
                    TestRunId,
                    "mutation-started",
                    MutationStartedPayload("create-test-certificate", "remove-test-certificate", "commit-temp"))),
                Reason.StorageFailure);
            ExpectReason(() => commitTemp.Store.Verify(TestRunId), Reason.JournalInvalid);
        }

        using (TempStoreScope commitRename = new())
        {
            commitRename.Store.Initialize(TestManifestInput());
            commitRename.Store.CrashPoint = AtomicWriteCrashPoint.AfterCommitAtomicRename;
            ExpectReason(
                () => commitRename.Store.Append(new AppendRequest(
                    TestRunId,
                    "mutation-started",
                    MutationStartedPayload("create-test-certificate", "remove-test-certificate", "commit-rename"))),
                Reason.StorageFailure);
            JournalState durable = commitRename.Store.Verify(TestRunId).State;
            Require(durable.ForwardAllowed && durable.RestorationRequired);
        }

        RunJournalDamage(static scope =>
        {
            string record = scope.RecordPath(0);
            byte[] bytes = File.ReadAllBytes(record);
            bytes[bytes.Length / 2] ^= 0x01;
            File.WriteAllBytes(record, bytes);
            CryptographicOperations.ZeroMemory(bytes);
        });
        RunJournalDamage(static scope => File.Move(scope.RecordPath(0), scope.RecordPath(1)));
        RunJournalDamage(static scope =>
        {
            File.Copy(scope.RecordPath(0), scope.RecordPath(1));
            ProtectedAcl.ProtectFile(scope.RecordPath(1));
        });
        RunJournalDamage(static scope => File.WriteAllText(scope.RecordPath(0), "{", new UTF8Encoding(false)));
    }

    private static void TestStoreRejectsCrossRunReplay()
    {
        const string secondRunId = "a5075e8b-e606-4f56-9c92-1d879cf36910";
        using TempStoreScope first = new();
        using TempStoreScope second = new(secondRunId);
        first.Store.Initialize(TestManifestInput());
        second.Store.Initialize(TestManifestInput(secondRunId));
        File.Copy(first.RecordPath(0), second.RecordPath(0), overwrite: true);
        ProtectedAcl.ProtectFile(second.RecordPath(0));
        ExpectReason(() => second.Store.Verify(secondRunId), Reason.JournalInvalid);

        using TempStoreScope renamed = new();
        renamed.Store.Initialize(TestManifestInput());
        string replayPath = Path.Combine(renamed.RootPath, secondRunId);
        Directory.Move(renamed.RunPath, replayPath);
        ExpectReason(() => renamed.Store.Verify(secondRunId), Reason.JournalInvalid);
    }

    private static void TestStrictSelectorProbeAndEnvelopeBindings()
    {
        JournalState emptySelector = NewState();
        emptySelector.Apply(
            "mutation-started",
            MutationStartedPayload(
                "create-test-certificate",
                "remove-test-certificate",
                "certificate-started"));
        JsonElement invalidSelector = StrictJson.ToElement(new Dictionary<string, object?>());
        JsonElement invalidCompletion = ReplaceProperties(
            MutationCompletedPayload(
                "create-test-certificate",
                "remove-test-certificate",
                "certificate-complete",
                pass: true),
            ("selector", invalidSelector),
            ("selectorSha256", CanonicalObjectHash(invalidSelector)));
        ExpectAnyReason(
            () => emptySelector.Apply("mutation-complete", invalidCompletion),
            Reason.InvalidRequest,
            Reason.TransitionRejected);

        JournalState crossRunSelector = NewState();
        crossRunSelector.Apply(
            "mutation-started",
            MutationStartedPayload(
                "create-test-certificate",
                "remove-test-certificate",
                "certificate-started"));
        JsonElement validCompletion = MutationCompletedPayload(
            "create-test-certificate",
            "remove-test-certificate",
            "certificate-complete",
            pass: true);
        JsonElement selector = validCompletion.GetProperty("selector");
        JsonElement replayedSelector = ReplaceProperties(
            selector,
            ("runId", "a5075e8b-e606-4f56-9c92-1d879cf36910"));
        JsonElement replayedCompletion = ReplaceProperties(
            validCompletion,
            ("selector", replayedSelector),
            ("selectorSha256", CanonicalObjectHash(replayedSelector)));
        ExpectAnyReason(
            () => crossRunSelector.Apply("mutation-complete", replayedCompletion),
            Reason.InvalidRequest,
            Reason.TransitionRejected);

        foreach ((string field, string driftedValue) in new[]
        {
            ("subject", $"WVAC Test {TestRunId}"),
            ("friendlyName", $"CN=WVAC Test {TestRunId}"),
        })
        {
            JournalState certificateIdentity = NewState();
            certificateIdentity.Apply(
                "mutation-started",
                MutationStartedPayload(
                    "create-test-certificate",
                    "remove-test-certificate",
                    $"certificate-{field}-started"));
            JsonElement completion = MutationCompletedPayload(
                "create-test-certificate",
                "remove-test-certificate",
                $"certificate-{field}-complete",
                pass: true);
            JsonElement certificateSelector = completion.GetProperty("selector");
            JsonElement driftedData = ReplaceProperties(
                certificateSelector.GetProperty("selectorData"),
                (field, driftedValue));
            JsonElement driftedSelector = ReplaceProperties(
                certificateSelector,
                ("selectorData", driftedData));
            JsonElement driftedCompletion = ReplaceProperties(
                completion,
                ("selector", driftedSelector),
                ("selectorSha256", CanonicalObjectHash(driftedSelector)));
            ExpectAnyReason(
                () => certificateIdentity.Apply("mutation-complete", driftedCompletion),
                Reason.InvalidRequest,
                Reason.TransitionRejected);
        }

        JournalState installSelector = NewState();
        AdvanceToInstallSelector(installSelector);
        JsonElement validInstall = InstallSelectorPayload(installSelector.Manifest);
        JsonElement emptyInstallSelector = StrictJson.ToElement(new Dictionary<string, object?>());
        JsonElement invalidInstall = ReplaceProperties(
            validInstall,
            ("selector", emptyInstallSelector),
            ("selectorSha256", CanonicalObjectHash(emptyInstallSelector)));
        ExpectAnyReason(
            () => installSelector.Apply("install-selector", invalidInstall),
            Reason.InvalidRequest,
            Reason.TransitionRejected);

        JournalState testSigningOnBaseline = NewState();
        ApplyMutationPair(
            testSigningOnBaseline,
            "create-test-certificate",
            "remove-test-certificate");
        ApplyMutationPair(
            testSigningOnBaseline,
            "create-signed-assets",
            "remove-signed-assets");
        testSigningOnBaseline.Apply(
            "signed-assets",
            SignedAssetsPayload(testSigningOnBaseline.Manifest));
        testSigningOnBaseline.Apply(
            "security-readback",
            SecurityPayload("pre-security"));
        ApplyMutationPair(
            testSigningOnBaseline,
            "suspend-bitlocker",
            "resume-bitlocker");
        testSigningOnBaseline.Apply(
            "security-readback",
            SecurityPayload("bitlocker-suspended"));
        ApplyMutationPair(
            testSigningOnBaseline,
            "disable-secure-boot",
            "enable-secure-boot");
        testSigningOnBaseline.Apply(
            "security-readback",
            SecurityPayload("secure-boot-off"));
        testSigningOnBaseline.Apply(
            "mutation-started",
            MutationStartedPayload(
                "enable-testsigning",
                "restore-testsigning",
                "testsigning-started"));
        JsonElement testSigningCompletion = MutationCompletedPayload(
            "enable-testsigning",
            "restore-testsigning",
            "testsigning-complete",
            pass: true);
        JsonElement testSigningSelector = testSigningCompletion.GetProperty("selector");
        JsonElement testSigningData = ReplaceProperties(
            testSigningSelector.GetProperty("selectorData"),
            ("elementPresent", true),
            ("elementValue", true));
        JsonElement invalidTestSigningSelector = ReplaceProperties(
            testSigningSelector,
            ("selectorData", testSigningData));
        JsonElement invalidTestSigningCompletion = ReplaceProperties(
            testSigningCompletion,
            ("selector", invalidTestSigningSelector),
            ("selectorSha256", CanonicalObjectHash(invalidTestSigningSelector)));
        ExpectAnyReason(
            () => testSigningOnBaseline.Apply(
                "mutation-complete",
                invalidTestSigningCompletion),
            Reason.InvalidRequest,
            Reason.TransitionRejected);

        JournalState probe = NewState();
        AdvanceToInstallSelector(probe);
        probe.Apply("install-selector", InstallSelectorPayload(probe.Manifest));
        JsonElement validProbe = ProbePayload(1, probe);
        JsonElement probeReceipt = validProbe.GetProperty("probeReceipt");
        JsonElement driftedProbeReceipt = ReplaceProperties(
            probeReceipt,
            ("sourceCommit", "f".PadLeft(40, 'f')));
        JsonElement driftedProbe = ReplaceProperties(
            validProbe,
            ("probeReceipt", driftedProbeReceipt),
            ("probeReceiptSha256", CanonicalObjectHash(driftedProbeReceipt)));
        ExpectAnyReason(
            () => probe.Apply("post-install-probe", driftedProbe),
            Reason.InvalidRequest,
            Reason.TransitionRejected);

        foreach (string drift in new[]
        {
            "run",
            "source",
            "package",
            "pin",
            "baseline",
            "post-install",
            "trial",
            "public-ready",
        })
        {
            JournalState state = NewState();
            AdvanceToTrials(state);
            JsonElement payload = DriftObserverReadyPayload(
                TrialMatrix.All[0],
                state.CommonProofBindingSha256,
                drift);
            ExpectAnyReason(
                () => state.Apply("observer-ready", payload),
                Reason.InvalidRequest,
                Reason.TransitionRejected);
        }

        JournalState failInsidePassOutside = NewState();
        AdvanceToTrials(failInsidePassOutside);
        TrialDefinition first = TrialMatrix.All[0];
        failInsidePassOutside.Apply(
            "observer-ready",
            ObserverReadyPayload(first, failInsidePassOutside.CommonProofBindingSha256, pass: true));
        JsonElement verify = VerifyPayload(
            first,
            failInsidePassOutside.CommonProofBindingSha256,
            Hash("attestation"),
            "verify-fail-inside",
            pass: true);
        JsonElement verifyReceipt = verify.GetProperty("verifyReceipt");
        JsonElement failedPublic = StrictJson.ToElement(VerifyPublicResult(
            first,
            Hash("attestation"),
            "runtime_failure",
            pass: false));
        JsonElement contradictoryReceipt = ReplaceProperties(
            verifyReceipt,
            ("publicResult", failedPublic));
        JsonElement contradictoryVerify = ReplaceProperties(
            verify,
            ("verifyReceipt", contradictoryReceipt),
            ("verifyReceiptSha256", CanonicalObjectHash(contradictoryReceipt)));
        ExpectAnyReason(
            () => failInsidePassOutside.Apply("verify-complete", contradictoryVerify),
            Reason.InvalidRequest,
            Reason.TransitionRejected);

        ExpectVerifyCaseRejected(
            trialIndex: 0,
            static trialCase => RemoveProperty(trialCase, "signal_profile"));
        ExpectVerifyCaseRejected(
            trialIndex: 0,
            static trialCase =>
            {
                JsonElement metric = ReplaceProperties(
                    trialCase.GetProperty("cable_a"),
                    ("minimum_window_snr_db", 59d));
                return ReplaceProperties(trialCase, ("cable_a", metric));
            });
        ExpectVerifyCaseRejected(
            trialIndex: 0,
            static trialCase =>
            {
                JsonElement tail = ReplaceProperties(
                    trialCase.GetProperty("cable_a_tail_dynamics"),
                    ("amplification_detected", true));
                return ReplaceProperties(trialCase, ("cable_a_tail_dynamics", tail));
            });
        ExpectVerifyCaseRejected(
            trialIndex: 2,
            static trialCase => ReplaceProperties(
                trialCase,
                ("cable_a_tone_maximum_upper_frobenius_norm", 0.001d)));
        ExpectVerifyCaseRejected(
            trialIndex: 2,
            static trialCase => ReplaceProperties(
                trialCase,
                ("cable_b_tone_nonfinite_detected", true)));
    }

    private static void ExpectVerifyCaseRejected(
        int trialIndex,
        Func<JsonElement, JsonElement> transform)
    {
        JournalState state = NewState();
        AdvanceToTrials(state);
        for (int index = 0; index < trialIndex; index++)
        {
            CompleteTrial(state, index, $"case-prefix-verify-{index}", $"case-prefix-observer-{index}");
        }

        TrialDefinition trial = TrialMatrix.All[trialIndex];
        state.Apply(
            "observer-ready",
            ObserverReadyPayload(trial, state.CommonProofBindingSha256, pass: true));
        JsonElement valid = VerifyPayload(
            trial,
            state.CommonProofBindingSha256,
            Hash("attestation"),
            $"case-negative-{trialIndex}",
            pass: true);
        JsonElement receipt = valid.GetProperty("verifyReceipt");
        JsonElement publicResult = receipt.GetProperty("publicResult");
        JsonElement details = publicResult.GetProperty("details");
        JsonElement audio = details.GetProperty("audio");
        JsonElement driftedCase = transform(audio.GetProperty("cases")[0]);
        JsonElement driftedAudio = ReplaceProperties(
            audio,
            ("cases", new[] { driftedCase }));
        JsonElement driftedDetails = ReplaceProperties(
            details,
            ("audio", driftedAudio));
        JsonElement driftedPublic = ReplaceProperties(
            publicResult,
            ("details", driftedDetails));
        JsonElement driftedReceipt = ReplaceProperties(
            receipt,
            ("publicResult", driftedPublic));
        JsonElement driftedVerify = ReplaceProperties(
            valid,
            ("verifyReceipt", driftedReceipt),
            ("verifyReceiptSha256", CanonicalObjectHash(driftedReceipt)));
        ExpectAnyReason(
            () => state.Apply("verify-complete", driftedVerify),
            Reason.InvalidRequest,
            Reason.TransitionRejected);
    }

    private static JsonElement DriftObserverReadyPayload(
        TrialDefinition trial,
        string binding,
        string drift)
    {
        JsonElement payload = ObserverReadyPayload(trial, binding, pass: true);
        JsonElement receipt = payload.GetProperty("readyReceipt");
        JsonElement receiptBinding = receipt.GetProperty("binding");
        JsonElement receiptTrial = receipt.GetProperty("trial");
        JsonElement publicReady = receipt.GetProperty("publicReady");
        if (drift == "run")
        {
            receiptBinding = ReplaceProperties(
                receiptBinding,
                ("runId", "a5075e8b-e606-4f56-9c92-1d879cf36910"));
        }
        else if (drift == "source")
        {
            receiptBinding = ReplaceProperties(receiptBinding, ("sourceCommit", "f".PadLeft(40, 'f')));
        }
        else if (drift == "package")
        {
            JsonElement package = ReplaceProperties(
                receiptBinding.GetProperty("packageSha256"),
                ("inf", Hash("wrong-package")));
            receiptBinding = ReplaceProperties(receiptBinding, ("packageSha256", package));
        }
        else if (drift == "pin")
        {
            JsonElement pins = ReplaceProperties(
                receiptBinding.GetProperty("toolPins"),
                ("observer", Hash("wrong-observer")));
            receiptBinding = ReplaceProperties(receiptBinding, ("toolPins", pins));
        }
        else if (drift == "baseline")
        {
            receiptBinding = ReplaceProperties(
                receiptBinding,
                ("baselineSha256", Hash("wrong-baseline")));
        }
        else if (drift == "post-install")
        {
            receiptBinding = ReplaceProperties(
                receiptBinding,
                ("postInstallAttestationHmacSha256", Hash("wrong-attestation")));
        }
        else if (drift == "trial")
        {
            receiptTrial = ReplaceProperties(receiptTrial, ("id", TrialMatrix.All[1].TrialId));
        }
        else if (drift == "public-ready")
        {
            publicReady = ReplaceProperties(publicReady, ("status", "FAIL"));
        }
        else
        {
            throw new InvalidOperationException();
        }

        JsonElement driftedReceipt = ReplaceProperties(
            receipt,
            ("binding", receiptBinding),
            ("trial", receiptTrial),
            ("publicReady", publicReady));
        return ReplaceProperties(
            payload,
            ("readyReceipt", driftedReceipt),
            ("readyReceiptSha256", CanonicalObjectHash(driftedReceipt)));
    }

    private static void TestTransitionTrialReceiptIndexAndRestorationContract()
    {
        JournalState wrongOrder = NewState();
        AdvanceToTrials(wrongOrder);
        ExpectReason(
            () => wrongOrder.Apply(
                "observer-ready",
                ObserverReadyPayload(TrialMatrix.All[1], wrongOrder.CommonProofBindingSha256, pass: true)),
            Reason.TransitionRejected);

        JournalState observerReuse = NewState();
        AdvanceToTrials(observerReuse);
        CompleteTrial(observerReuse, 0, "observer-reuse-verify", "observer-reuse-complete");
        ExpectReason(
            () => observerReuse.Apply(
                "observer-ready",
                ObserverReadyPayload(
                    TrialMatrix.All[1],
                    observerReuse.CommonProofBindingSha256,
                    pass: true,
                    observerRunLabel: ObserverRunSetId(1))),
            Reason.TransitionRejected);
        ExpectReason(
            () => observerReuse.Apply(
                "observer-ready",
                ObserverReadyPayload(
                    TrialMatrix.All[1],
                    observerReuse.CommonProofBindingSha256,
                    pass: true,
                    readyReceiptLabel: "ready-1")),
            Reason.TransitionRejected);

        JournalState hmacDrift = NewState();
        AdvanceToTrials(hmacDrift);
        TrialDefinition firstTrial = TrialMatrix.All[0];
        hmacDrift.Apply("observer-ready", ObserverReadyPayload(firstTrial, hmacDrift.CommonProofBindingSha256, pass: true));
        JsonElement drifted = VerifyPayload(
            firstTrial,
            hmacDrift.CommonProofBindingSha256,
            Hash("wrong-attestation"),
            "verify-1",
            pass: true);
        ExpectReason(() => hmacDrift.Apply("verify-complete", drifted), Reason.TransitionRejected);

        JournalState duplicateReceipt = NewState();
        AdvanceToTrials(duplicateReceipt);
        CompleteTrial(duplicateReceipt, 0, "duplicate-verify", "observer-0");
        duplicateReceipt.Apply(
            "observer-ready",
            ObserverReadyPayload(TrialMatrix.All[1], duplicateReceipt.CommonProofBindingSha256, pass: true));
        JsonElement duplicateVerifyPayload = VerifyPayload(
            TrialMatrix.All[1],
            duplicateReceipt.CommonProofBindingSha256,
            Hash("attestation"),
            "duplicate-verify",
            pass: true);
        JsonElement reusedVerifyReceipt = VerifyReceiptObject(
            TrialMatrix.All[0],
            duplicateReceipt.CommonProofBindingSha256,
            Hash("attestation"),
            pass: true);
        duplicateVerifyPayload = ReplaceProperties(
            duplicateVerifyPayload,
            ("verifyReceipt", reusedVerifyReceipt),
            ("verifyReceiptSha256", CanonicalObjectHash(reusedVerifyReceipt)));
        ExpectReason(
            () => duplicateReceipt.Apply(
                "verify-complete",
                duplicateVerifyPayload),
            Reason.TransitionRejected);

        JournalState complete = NewState();
        AdvanceToTrials(complete);
        List<string> verifyHashes = [];
        List<string> observerHashes = [];
        for (int index = 0; index < TrialMatrix.All.Count; index++)
        {
            string verify = $"verify-{index}";
            string observer = $"observer-{index}";
            CompleteTrial(complete, index, verify, observer);
            TrialDefinition trial = TrialMatrix.All[index];
            verifyHashes.Add(CanonicalObjectHash(VerifyReceiptObject(
                trial,
                complete.CommonProofBindingSha256,
                Hash("attestation"),
                pass: true)));
            observerHashes.Add(CanonicalObjectHash(ObserverReceiptObject(
                trial,
                complete.CommonProofBindingSha256,
                ObserverRunSetId(trial.Order),
                pass: true)));
        }

        ApplyAllRollbacks(complete);
        JsonElement badRestoration = ReplaceProperties(
            FinalRestorationPayload(complete.Manifest),
            ("audioSnapshotSecondExitCode", 7));
        ExpectReason(() => complete.Apply("final-restoration", badRestoration), Reason.TransitionRejected);
        JsonElement validRestoration = FinalRestorationPayload(complete.Manifest);
        JsonElement badVolumeIdentity = ReplaceProperties(
            validRestoration,
            ("bitLockerVolumeIdentitySha256", Hash("other-volume-identity")));
        ExpectReason(
            () => complete.Apply("final-restoration", badVolumeIdentity),
            Reason.TransitionRejected);
        JsonElement ordinary = validRestoration.GetProperty("ordinaryAudioSmokeEvidence");
        JsonElement smoke = ordinary.GetProperty("smokePublic");
        JsonElement startedSmoke = ReplaceProperties(smoke, ("render_started", true));
        JsonElement invalidOrdinary = ReplaceProperties(
            ordinary, ("smokePublic", startedSmoke));
        JsonElement badSmoke = ReplaceProperties(
            validRestoration,
            ("ordinaryAudioSmokeEvidence", invalidOrdinary),
            ("ordinaryAudioSmokeEvidenceSha256", CanonicalObjectHash(invalidOrdinary)));
        ExpectReason(
            () => complete.Apply("final-restoration", badSmoke),
            Reason.TransitionRejected);
        complete.Apply("final-restoration", FinalRestorationPayload(complete.Manifest));

        JsonElement badIndex = ReceiptIndexPayload(
            complete.CommonProofBindingSha256,
            verifyHashes,
            observerHashes.Select((value, index) => index == 1 ? observerHashes[0] : value).ToList());
        ExpectReason(() => complete.Apply("receipt-index", badIndex), Reason.TransitionRejected);
        complete.Apply(
            "receipt-index",
            ReceiptIndexPayload(complete.CommonProofBindingSha256, verifyHashes, observerHashes));
        JsonElement seal = complete.CreateSealPayload();
        complete.ApplySeal(seal);
        Require(complete.Sealed && complete.SealPassed && complete.PublicState == "sealed_pass");
    }

    private static void TestFailedTrialCannotRetry()
    {
        JournalState state = NewState();
        AdvanceToTrials(state);
        TrialDefinition trial = TrialMatrix.All[0];
        state.Apply("observer-ready", ObserverReadyPayload(trial, state.CommonProofBindingSha256, pass: false));
        Require(!state.ForwardAllowed && state.RestorationRequired);
        ExpectReason(
            () => state.Apply("observer-ready", ObserverReadyPayload(trial, state.CommonProofBindingSha256, pass: true)),
            Reason.TransitionRejected);
        state.Apply("abort", AbortPayload("guard-failure"));
    }

    private static void TestRollbackFailuresDoNotBlockIndependentRestoration()
    {
        JournalState state = NewState();
        AdvanceToTrials(state);
        state.Apply("abort", AbortPayload("external-failure"));
        ApplyRollbackPair(state, "create-root-device", "remove-root-device", "device-unresolved", pass: false);
        ApplyRollbackPair(state, "install-driver-package", "delete-driver-package", "package-removed", pass: true);
        ApplyRollbackPair(state, "create-test-certificate", "remove-test-certificate", "certificate-removed", pass: true);
        ApplyRollbackPair(state, "create-signed-assets", "remove-signed-assets", "assets-removed", pass: true);
        ApplyGroupedSecurityRollback(state, testSigningReadbackPass: false);
        ApplyRollbackPair(state, "suspend-bitlocker", "resume-bitlocker", "bitlocker-restored", pass: true);
        state.Apply("security-readback", SecurityPayload("bitlocker-on"));
        ExpectReason(
            () => state.Apply(
                "rollback-attempt",
                RollbackAttemptPayload(
                    "create-root-device",
                    "remove-root-device",
                    "device-retry-removed")),
            Reason.TransitionRejected);
        Require(!state.ForwardAllowed && state.RestorationRequired);
        ExpectReason(
            () => state.Apply("final-restoration", FinalRestorationPayload(state.Manifest)),
            Reason.TransitionRejected);
    }

    private static void TestUnresolvedRootDeviceRollbackResult()
    {
        JournalState state = NewState();
        AdvanceToTrials(state);
        state.Apply("abort", AbortPayload("external-failure"));
        JsonElement selector = state.ReadExactActiveRollbackSelector(
            "create-root-device");
        state.Apply(
            "rollback-attempt",
            RollbackAttemptPayload(
                "create-root-device",
                "remove-root-device",
                "root-device-unresolved-attempt",
                selectorOverride: selector));
        state.Apply(
            "rollback-result",
            StrictJson.ToElement(new Dictionary<string, object?>
            {
                ["forwardId"] = "create-root-device",
                ["inverseId"] = "remove-root-device",
                ["selectorSha256"] = CanonicalObjectHash(selector),
                ["actionExitCode"] = 0,
                ["rebootRequired"] = true,
                ["readbackSha256"] = Hash("root-device-unresolved-readback"),
                ["outcome"] = "unresolved",
            }));

        Require(state.FailureRecorded);
        Require(state.ActiveMutationIds.Contains(
            "create-root-device",
            StringComparer.Ordinal));
        Require(state.PendingRollbackAttempts.Count == 0);
        Require(state.PendingRollbackInverseOrder[0] == "delete-driver-package");
        ExpectReason(
            () => state.Apply(
                "rollback-attempt",
                RollbackAttemptPayload(
                    "create-root-device",
                    "remove-root-device",
                    "root-device-unresolved-retry",
                    selectorOverride: selector)),
            Reason.TransitionRejected);
        ExpectReason(
            () => state.Apply("final-restoration", FinalRestorationPayload(state.Manifest)),
            Reason.TransitionRejected);
    }

    private static void TestRollbackUnavailableDoesNotBlockSecurityRestoration()
    {
        JournalState state = NewState();
        ApplyMutationPair(state, "create-test-certificate", "remove-test-certificate");
        ApplyMutationPair(state, "create-signed-assets", "remove-signed-assets");
        state.Apply("signed-assets", SignedAssetsPayload(state.Manifest));
        state.Apply("security-readback", SecurityPayload("pre-security"));
        ApplyMutationPair(state, "suspend-bitlocker", "resume-bitlocker");
        state.Apply("security-readback", SecurityPayload("bitlocker-suspended"));
        ApplyMutationPair(state, "disable-secure-boot", "enable-secure-boot");
        state.Apply("security-readback", SecurityPayload("secure-boot-off"));
        ApplyMutationPair(state, "enable-testsigning", "restore-testsigning");
        state.Apply("security-readback", SecurityPayload("testsigning-on"));
        state.Apply("install-window-start", InstallWindowStartPayload(state.Manifest));
        state.Apply(
            "mutation-started",
            MutationStartedPayload("create-root-device", "remove-root-device", "root-started"));
        state.Apply("abort", AbortPayload("external-failure"));

        JsonElement unavailable = StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["forwardId"] = "create-root-device",
            ["inverseId"] = "remove-root-device",
            ["reasonCode"] = "selector-not-recoverable",
            ["evidenceSha256"] = Hash("selector-search-exhausted"),
        });
        state.Apply("rollback-unavailable", unavailable);
        ExpectReason(
            () => state.Apply("rollback-unavailable", unavailable),
            Reason.TransitionRejected);

        ApplyRollbackPair(state, "create-test-certificate", "remove-test-certificate", "certificate-removed", pass: true);
        ApplyRollbackPair(state, "create-signed-assets", "remove-signed-assets", "assets-removed", pass: true);
        ApplyGroupedSecurityRollback(state);
        ApplyRollbackPair(state, "suspend-bitlocker", "resume-bitlocker", "bitlocker-restored", pass: true);
        state.Apply("security-readback", SecurityPayload("bitlocker-on"));
        Require(state.RestorationRequired && !state.ForwardAllowed);
        ExpectReason(
            () => state.Apply("final-restoration", FinalRestorationPayload(state.Manifest)),
            Reason.TransitionRejected);
        ExpectReason(() => state.CreateSealPayload(), Reason.TransitionRejected);
    }

    private static void TestUnresolvedDriverPackageRollbackResult()
    {
        JournalState state = NewState();
        AdvanceToTrials(state);
        state.Apply("abort", AbortPayload("external-failure"));
        ApplyRollbackPair(
            state,
            "create-root-device",
            "remove-root-device",
            "root-device-removed-before-package-unresolved",
            pass: true);
        JsonElement selector = state.ReadExactActiveRollbackSelector(
            "install-driver-package");
        state.Apply(
            "rollback-attempt",
            RollbackAttemptPayload(
                "install-driver-package",
                "delete-driver-package",
                "driver-package-unresolved-attempt",
                selectorOverride: selector));
        state.Apply(
            "rollback-result",
            StrictJson.ToElement(new Dictionary<string, object?>
            {
                ["forwardId"] = "install-driver-package",
                ["inverseId"] = "delete-driver-package",
                ["selectorSha256"] = CanonicalObjectHash(selector),
                ["actionExitCode"] = 5,
                ["rebootRequired"] = false,
                ["readbackSha256"] = Hash("driver-package-unresolved-readback"),
                ["outcome"] = "unresolved",
            }));

        Require(state.FailureRecorded);
        Require(state.ActiveMutationIds.Contains(
            "install-driver-package",
            StringComparer.Ordinal));
        Require(state.PendingRollbackAttempts.Count == 0);
        Require(state.PendingRollbackInverseOrder[0] == "remove-test-certificate");
        ExpectReason(
            () => state.Apply(
                "rollback-attempt",
                RollbackAttemptPayload(
                    "install-driver-package",
                    "delete-driver-package",
                    "driver-package-unresolved-retry",
                    selectorOverride: selector)),
            Reason.TransitionRejected);
        ExpectReason(
            () => state.Apply("final-restoration", FinalRestorationPayload(state.Manifest)),
            Reason.TransitionRejected);
    }

    private static void TestUnresolvedCertificateRollbackResult()
    {
        JournalState state = NewState();
        AdvanceToTrials(state);
        state.Apply("abort", AbortPayload("external-failure"));
        ApplyRollbackPair(
            state,
            "create-root-device",
            "remove-root-device",
            "root-device-removed-before-certificate-unresolved",
            pass: true);
        ApplyRollbackPair(
            state,
            "install-driver-package",
            "delete-driver-package",
            "driver-package-removed-before-certificate-unresolved",
            pass: true);
        JsonElement selector = state.ReadExactActiveRollbackSelector(
            "create-test-certificate");
        state.Apply(
            "rollback-attempt",
            RollbackAttemptPayload(
                "create-test-certificate",
                "remove-test-certificate",
                "certificate-unresolved-attempt",
                selectorOverride: selector));
        state.Apply(
            "rollback-result",
            StrictJson.ToElement(new Dictionary<string, object?>
            {
                ["forwardId"] = "create-test-certificate",
                ["inverseId"] = "remove-test-certificate",
                ["selectorSha256"] = CanonicalObjectHash(selector),
                ["actionExitCode"] = 5,
                ["rebootRequired"] = false,
                ["readbackSha256"] = Hash("certificate-unresolved-readback"),
                ["outcome"] = "unresolved",
            }));

        Require(state.FailureRecorded);
        Require(state.ActiveMutationIds.Contains(
            "create-test-certificate",
            StringComparer.Ordinal));
        Require(state.PendingRollbackAttempts.Count == 0);
        Require(state.PendingRollbackInverseOrder[0] == "remove-signed-assets");
        ExpectReason(
            () => state.Apply(
                "rollback-attempt",
                RollbackAttemptPayload(
                    "create-test-certificate",
                    "remove-test-certificate",
                    "certificate-unresolved-retry",
                    selectorOverride: selector)),
            Reason.TransitionRejected);
        ExpectReason(
            () => state.Apply("final-restoration", FinalRestorationPayload(state.Manifest)),
            Reason.TransitionRejected);
    }

    private static void TestInstallWindowOrderingAndRawEvidence()
    {
        JournalState state = NewState();
        ApplyMutationPair(state, "create-test-certificate", "remove-test-certificate");
        ApplyMutationPair(state, "create-signed-assets", "remove-signed-assets");
        state.Apply("signed-assets", SignedAssetsPayload(state.Manifest));
        state.Apply("security-readback", SecurityPayload("pre-security"));
        ApplyMutationPair(state, "suspend-bitlocker", "resume-bitlocker");
        state.Apply("security-readback", SecurityPayload("bitlocker-suspended"));
        ApplyMutationPair(state, "disable-secure-boot", "enable-secure-boot");
        state.Apply("security-readback", SecurityPayload("secure-boot-off"));
        ApplyMutationPair(state, "enable-testsigning", "restore-testsigning");
        state.Apply("security-readback", SecurityPayload("testsigning-on"));

        ExpectReason(
            () => state.Apply(
                "mutation-started",
                MutationStartedPayload(
                    "create-root-device", "remove-root-device", "bypass-install-start")),
            Reason.TransitionRejected);
        JsonElement badStart = InstallWindowStartPayload(state.Manifest);
        JsonElement badReady = ReplaceProperties(
            badStart.GetProperty("readyPublic"), ("status", "NOT_READY"));
        ExpectReason(
            () => state.Apply(
                "install-window-start",
                ReplaceProperties(badStart, ("readyPublic", badReady))),
            Reason.TransitionRejected);

        state.Apply("install-window-start", InstallWindowStartPayload(state.Manifest));
        ApplyMutationPair(state, "create-root-device", "remove-root-device");
        ApplyMutationPair(state, "install-driver-package", "delete-driver-package");
        state.Apply("install-selector", InstallSelectorPayload(state.Manifest));
        state.Apply("post-install-probe", ProbePayload(1, state));
        state.Apply("post-install-probe", ProbePayload(2, state));
        ExpectReason(
            () => state.Apply(
                "observer-ready",
                ObserverReadyPayload(
                    TrialMatrix.All[0], state.CommonProofBindingSha256, pass: true)),
            Reason.TransitionRejected);

        JsonElement complete = InstallWindowCompletePayload(state.Manifest);
        JsonElement driftedDiagnostic = ReplaceProperties(
            complete.GetProperty("diagnosticProbeSecond"),
            ("status", "diagnostic_endpoint_contract_failure"));
        ExpectReason(
            () => state.Apply(
                "install-window-complete",
                ReplaceProperties(
                    complete, ("diagnosticProbeSecond", driftedDiagnostic))),
            Reason.TransitionRejected);
        state.Apply("install-window-complete", complete);
        Require(state.InstallWindowStarted && state.InstallWindowCompleted);
    }

    private static void TestPendingRollbackAttemptCrashReconciliation()
    {
        JournalState state = NewState();
        AdvanceToTrials(state);
        state.Apply("abort", AbortPayload("external-failure"));
        ApplyRollbackPair(state, "create-root-device", "remove-root-device", "device", true);
        ApplyRollbackPair(state, "install-driver-package", "delete-driver-package", "package", true);
        ApplyRollbackPair(state, "create-test-certificate", "remove-test-certificate", "certificate", true);
        ApplyRollbackPair(state, "create-signed-assets", "remove-signed-assets", "assets", true);

        JsonElement testsigningAttempt = RollbackAttemptPayload(
            "enable-testsigning", "restore-testsigning", "group-testsigning-attempt");
        state.Apply("rollback-attempt", testsigningAttempt);
        state.Apply(
            "rollback-attempt",
            RollbackAttemptPayload(
                "disable-secure-boot", "enable-secure-boot", "group-secureboot-attempt"));
        RecoverySnapshot pending = state.ToRecoverySnapshot();
        Require(pending.PendingRollbackAttempts.SequenceEqual(
            new[] { "restore-testsigning", "enable-secure-boot" }, StringComparer.Ordinal));
        ExpectReason(
            () => state.Apply("rollback-attempt", testsigningAttempt),
            Reason.TransitionRejected);

        // This is the replay path after an external action/reboot completed but no
        // rollback-result was durable. Read-only semantic reconciliation consumes
        // each pending attempt; neither inverse can be retried.
        state.Apply("security-readback", SecurityPayload("testsigning-restored"));
        Require(state.PendingRollbackAttempts.SequenceEqual(
            new[] { "enable-secure-boot" }, StringComparer.Ordinal));
        state.Apply("security-readback", SecurityPayload("secure-boot-on"));
        Require(state.PendingRollbackAttempts.Count == 0);

        JsonElement physicalResult = RollbackResultPayload(
            "disable-secure-boot", "enable-secure-boot", "physical-null-exit", true);
        Require(physicalResult.GetProperty("actionExitCode").ValueKind == JsonValueKind.Null);
        Require(physicalResult.GetProperty("rebootRequired").GetBoolean());
        Require(physicalResult.GetProperty("outcome").GetString() == "reboot-pending");

        ApplyRollbackPair(state, "suspend-bitlocker", "resume-bitlocker", "bitlocker", true);
        state.Apply("security-readback", SecurityPayload("bitlocker-on"));
        state.Apply("final-restoration", FinalRestorationPayload(state.Manifest));
        Require(state.FinalRestorationRecorded && !state.RestorationRequired);
    }

    private static void TestPrivacySafeFinalEvidenceAndSealedCleanupCrashRecovery()
    {
        using (TempStoreScope scope = new())
        {
            ReceiptOperatorFacade facade = CreateSuccessfulLifecycleStore(
                scope,
                seal: true);
            PrivacySafeFinalEvidence before = facade.ReadPrivacySafeFinalEvidence();
            Require(before.Schema == PrivacySafeFinalEvidence.EvidenceSchema);
            Require(before.ProofComplete && before.RestorationVerified &&
                before.ReceiptIndexVerified && before.Sealed && before.SealPassed);
            Require(before.TrialCount == TrialMatrix.All.Count);
            Require(before.RecordCount == ContractConstants.MaximumSuccessfulLifecycleRecords);
            Require(before.JournalHeadSha256 == before.SealRecordSha256);
            Require(ContractPatterns.IsSha256(before.FinalEvidenceSha256));
            string publicJson = Encoding.UTF8.GetString(
                StrictJson.Canonicalize(before.CloneJsonElement()));
            Require(!publicJson.Contains(TestRunId, StringComparison.OrdinalIgnoreCase));
            Require(!publicJson.Contains("ROOT\\", StringComparison.OrdinalIgnoreCase));
            Require(!publicJson.Contains("oem", StringComparison.OrdinalIgnoreCase));
            Require(before.ToString() == nameof(PrivacySafeFinalEvidence));

            PrivacySafeFinalEvidence after = facade.CleanupSealedRun();
            Require(after == before);
            ExpectReason(() => facade.ReadPrivacySafeFinalEvidence(), Reason.RunNotFound);
            ExpectReason(() => facade.CleanupSealedRun(), Reason.RunNotFound);
            Require(!File.Exists(scope.RootPath + ".final-evidence.v2.json"));

            // A forged legacy marker beside an absent root is never PASS authority
            // and does not block a fresh authenticated initialization.
            string forgedMarker = scope.RootPath + ".final-evidence.v2.json";
            File.WriteAllBytes(
                forgedMarker,
                StrictJson.Canonicalize(before.CloneJsonElement()));
            ProtectedAcl.ProtectFile(forgedMarker);
            ExpectReason(() => facade.ReadPrivacySafeFinalEvidence(), Reason.RunNotFound);
            ExpectReason(() => facade.CleanupSealedRun(), Reason.RunNotFound);
            StoreOutcome fresh = scope.Store.Initialize(TestManifestInput());
            Require(fresh.Mutated && Directory.Exists(scope.RootPath));
        }

        foreach (SealedCleanupCrashPoint crashPoint in new[]
                 {
                     SealedCleanupCrashPoint.AfterIntent,
                     SealedCleanupCrashPoint.AfterRootTombstoneRename,
                 })
        {
            using TempStoreScope crashScope = new();
            ReceiptOperatorFacade crashFacade = CreateSuccessfulLifecycleStore(
                crashScope,
                seal: true);
            PrivacySafeFinalEvidence expected =
                crashFacade.ReadPrivacySafeFinalEvidence();
            crashScope.Store.CleanupCrashPoint = crashPoint;
            ExpectReason(() => crashFacade.CleanupSealedRun(), Reason.StorageFailure);
            PrivacySafeFinalEvidence resumed = crashFacade.CleanupSealedRun();
            Require(resumed == expected);
            ExpectReason(
                () => crashFacade.ReadPrivacySafeFinalEvidence(),
                Reason.RunNotFound);
        }

        using (TempStoreScope partialScope = new())
        {
            ReceiptOperatorFacade partialFacade = CreateSuccessfulLifecycleStore(
                partialScope,
                seal: true);
            partialScope.Store.CleanupCrashPoint =
                SealedCleanupCrashPoint.AfterJournalDeletion;
            ExpectReason(() => partialFacade.CleanupSealedRun(), Reason.StorageFailure);
            string tombstone = partialScope.RootPath + ".cleanup-v2";
            Require(Directory.Exists(tombstone));
            Require(!Directory.Exists(Path.Combine(tombstone, TestRunId)));

            // With authenticated journal bytes gone, cleanup may finish but it
            // must not convert the standalone intent into a replayable PASS.
            ExpectReason(() => partialFacade.CleanupSealedRun(), Reason.RunNotFound);
            Require(!Directory.Exists(tombstone) && !File.Exists(tombstone));
            ExpectReason(
                () => partialFacade.ReadPrivacySafeFinalEvidence(),
                Reason.RunNotFound);
        }
    }

    private static ReceiptOperatorFacade CreateSuccessfulLifecycleStore(
        TempStoreScope scope,
        bool seal)
    {
        byte[] privacyKey = Enumerable.Range(64, 32).Select(static value => (byte)value).ToArray();
        StoreOutcome initialized;
        try
        {
            initialized = scope.Store.InitializeWithDigestKey(TestManifestInput(), privacyKey);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(privacyKey);
        }

        JournalState state = initialized.State;
        StoredManifest manifest = state.Manifest;
        string manifestSha256 = state.ManifestSha256;
        ReceiptOperatorFacade facade = ReceiptOperatorFacade.CreateForSelfTest(scope.Store);
        void Append(string kind, JsonElement payload)
        {
            state = scope.Store.Append(new AppendRequest(TestRunId, kind, payload)).State;
        }
        void AppendMutation(string forward, string inverse)
        {
            Append(
                "mutation-started",
                MutationStartedPayload(forward, inverse, $"cleanup-{forward}-started"));
            Append(
                "mutation-complete",
                MutationCompletedPayload(
                    forward,
                    inverse,
                    $"cleanup-{forward}-complete",
                    true,
                    manifest,
                    manifestSha256));
        }

        AppendMutation("create-test-certificate", "remove-test-certificate");
        AppendMutation("create-signed-assets", "remove-signed-assets");
        CreatePartialPackageDirectoryForSelfTest(scope, "package", fileCount: 3);
        Append("signed-assets", SignedAssetsPayload(manifest));
        Append("security-readback", SecurityPayload("pre-security"));
        AppendMutation("suspend-bitlocker", "resume-bitlocker");
        Append("security-readback", SecurityPayload("bitlocker-suspended"));
        AppendMutation("disable-secure-boot", "enable-secure-boot");
        Append("security-readback", SecurityPayload("secure-boot-off"));
        AppendMutation("enable-testsigning", "restore-testsigning");
        Append("security-readback", SecurityPayload("testsigning-on"));
        Append("install-window-start", InstallWindowStartPayload(manifest));
        AppendMutation("create-root-device", "remove-root-device");
        AppendMutation("install-driver-package", "delete-driver-package");
        facade.CreateEndpointSelector(ExpectedDeviceInstanceId(TestRunId), "oem42.inf");
        Append("install-selector", InstallSelectorPayload(manifest));
        Append("post-install-probe", ProbePayload(1, state));
        Append("post-install-probe", ProbePayload(2, state));
        Append("install-window-complete", InstallWindowCompletePayload(manifest));

        List<string> verifyHashes = [];
        List<string> observerHashes = [];
        foreach (TrialDefinition trial in TrialMatrix.All)
        {
            string binding = state.CommonProofBindingSha256;
            JsonElement verifyReceipt = VerifyReceiptObject(
                trial, binding, Hash("attestation"), pass: true, manifest, manifestSha256);
            JsonElement observerReceipt = ObserverReceiptObject(
                trial, binding, ObserverRunSetId(trial.Order), pass: true, manifest, manifestSha256);
            Append(
                "observer-ready",
                ObserverReadyPayload(
                    trial,
                    binding,
                    pass: true,
                    manifest: manifest,
                    manifestSha256: manifestSha256));
            Append(
                "verify-complete",
                VerifyPayload(
                    trial,
                    binding,
                    Hash("attestation"),
                    $"cleanup-verify-{trial.Order}",
                    true,
                    manifest,
                    manifestSha256));
            Append(
                "observer-complete",
                ObserverCompletePayload(
                    trial,
                    binding,
                    $"cleanup-observer-{trial.Order}",
                    true,
                    manifest,
                    manifestSha256));
            verifyHashes.Add(CanonicalObjectHash(verifyReceipt));
            observerHashes.Add(CanonicalObjectHash(observerReceipt));
        }

        HashSet<string> allActive = ContractConstants.MutationPairs
            .Select(static pair => pair.Forward)
            .ToHashSet(StringComparer.Ordinal);
        RollbackStoreMutations(scope, allActive, manifest, manifestSha256);
        state = scope.Store.Verify(TestRunId).State;
        facade.DeleteEndpointSelector();
        facade.DeleteSignedPackage();
        Append("final-restoration", FinalRestorationPayload(manifest));
        if (!seal)
        {
            return facade;
        }

        Append(
            "receipt-index",
            ReceiptIndexPayload(state.CommonProofBindingSha256, verifyHashes, observerHashes));
        StoreOutcome sealedOutcome = scope.Store.Seal(TestRunId);
        Require(sealedOutcome.State.Sealed && sealedOutcome.State.SealPassed);
        return facade;
    }

    private static JournalState NewState()
    {
        StoredManifest manifest = TestStoredManifest();
        return new JournalState(manifest, ManifestSha256(manifest));
    }

    private static void AdvanceToTrials(JournalState state)
    {
        AdvanceToInstallSelector(state);
        state.Apply("install-selector", InstallSelectorPayload(state.Manifest));
        state.Apply("post-install-probe", ProbePayload(1, state));
        state.Apply("post-install-probe", ProbePayload(2, state));
        state.Apply("install-window-complete", InstallWindowCompletePayload(state.Manifest));
    }

    private static void AdvanceToInstallSelector(JournalState state)
    {
        ApplyMutationPair(state, "create-test-certificate", "remove-test-certificate");
        ApplyMutationPair(state, "create-signed-assets", "remove-signed-assets");
        state.Apply("signed-assets", SignedAssetsPayload(state.Manifest));
        state.Apply("security-readback", SecurityPayload("pre-security"));
        ApplyMutationPair(state, "suspend-bitlocker", "resume-bitlocker");
        state.Apply("security-readback", SecurityPayload("bitlocker-suspended"));
        ApplyMutationPair(state, "disable-secure-boot", "enable-secure-boot");
        state.Apply("security-readback", SecurityPayload("secure-boot-off"));
        ApplyMutationPair(state, "enable-testsigning", "restore-testsigning");
        state.Apply("security-readback", SecurityPayload("testsigning-on"));
        state.Apply("install-window-start", InstallWindowStartPayload(state.Manifest));
        ApplyMutationPair(state, "create-root-device", "remove-root-device");
        ApplyMutationPair(state, "install-driver-package", "delete-driver-package");
    }

    private static void ApplyMutationPair(JournalState state, string forward, string inverse)
    {
        state.Apply("mutation-started", MutationStartedPayload(forward, inverse, $"{forward}-started"));
        state.Apply("mutation-complete", MutationCompletedPayload(forward, inverse, $"{forward}-complete", pass: true));
    }

    private static void AdvanceStateToMutationStarted(JournalState state, string targetForward)
    {
        foreach ((string forward, string inverse) in ContractConstants.MutationPairs)
        {
            state.Apply(
                "mutation-started",
                MutationStartedPayload(forward, inverse, $"{forward}-failed-selector-started"));
            if (forward == targetForward)
            {
                return;
            }

            state.Apply(
                "mutation-complete",
                MutationCompletedPayload(
                    forward,
                    inverse,
                    $"{forward}-failed-selector-complete",
                    pass: true));
            switch (forward)
            {
                case "create-signed-assets":
                    state.Apply("signed-assets", SignedAssetsPayload(state.Manifest));
                    state.Apply("security-readback", SecurityPayload("pre-security"));
                    break;
                case "suspend-bitlocker":
                    state.Apply(
                        "security-readback",
                        SecurityPayload("bitlocker-suspended"));
                    break;
                case "disable-secure-boot":
                    state.Apply("security-readback", SecurityPayload("secure-boot-off"));
                    break;
                case "enable-testsigning":
                    state.Apply("security-readback", SecurityPayload("testsigning-on"));
                    state.Apply(
                        "install-window-start",
                        InstallWindowStartPayload(state.Manifest));
                    break;
            }
        }

        throw new InvalidOperationException();
    }

    private static HashSet<string> AdvanceStoreToMutationStarted(
        TempStoreScope scope,
        StoredManifest manifest,
        string manifestSha256,
        string targetForward,
        bool addAssets = true)
    {
        HashSet<string> active = new(StringComparer.Ordinal);
        foreach ((string forward, string inverse) in ContractConstants.MutationPairs)
        {
            scope.Store.Append(new AppendRequest(
                TestRunId,
                "mutation-started",
                MutationStartedPayload(forward, inverse, $"{forward}-recovery-started")));
            Require(active.Add(forward));
            if (forward == targetForward)
            {
                return active;
            }

            if (forward == "create-signed-assets" && addAssets)
            {
                scope.AddValidAssets();
            }

            scope.Store.Append(new AppendRequest(
                TestRunId,
                "mutation-complete",
                MutationCompletedPayload(
                    forward,
                    inverse,
                    $"{forward}-recovery-complete",
                    pass: true,
                    manifest,
                    manifestSha256)));
            switch (forward)
            {
                case "create-signed-assets":
                    scope.Store.Append(new AppendRequest(
                        TestRunId,
                        "signed-assets",
                        SignedAssetsPayload(manifest)));
                    scope.Store.Append(new AppendRequest(
                        TestRunId,
                        "security-readback",
                        SecurityPayload("pre-security")));
                    break;
                case "suspend-bitlocker":
                    scope.Store.Append(new AppendRequest(
                        TestRunId,
                        "security-readback",
                        SecurityPayload("bitlocker-suspended")));
                    break;
                case "disable-secure-boot":
                    scope.Store.Append(new AppendRequest(
                        TestRunId,
                        "security-readback",
                        SecurityPayload("secure-boot-off")));
                    break;
                case "enable-testsigning":
                    scope.Store.Append(new AppendRequest(
                        TestRunId,
                        "security-readback",
                        SecurityPayload("testsigning-on")));
                    scope.Store.Append(new AppendRequest(
                        TestRunId,
                        "install-window-start",
                        InstallWindowStartPayload(manifest)));
                    break;
            }
        }

        throw new InvalidOperationException();
    }

    private static void RollbackStoreMutations(
        TempStoreScope scope,
        IReadOnlySet<string> active,
        StoredManifest manifest,
        string manifestSha256)
    {
        (string Forward, string Inverse)[] ordinaryOrder =
        [
            ("create-root-device", "remove-root-device"),
            ("install-driver-package", "delete-driver-package"),
            ("create-test-certificate", "remove-test-certificate"),
            ("create-signed-assets", "remove-signed-assets"),
        ];
        foreach ((string forward, string inverse) in ordinaryOrder)
        {
            if (!active.Contains(forward))
            {
                continue;
            }

            AppendRollbackPair(
                scope.Store,
                forward,
                inverse,
                $"{inverse}-recovered-selector",
                pass: true,
                manifest,
                manifestSha256);
        }

        bool testsigning = active.Contains("enable-testsigning");
        bool secureBoot = active.Contains("disable-secure-boot");
        if (testsigning)
        {
            scope.Store.Append(new AppendRequest(
                TestRunId,
                "rollback-attempt",
                RollbackAttemptPayload(
                    "enable-testsigning", "restore-testsigning", "testsigning-attempt",
                    manifest, manifestSha256)));
        }
        if (secureBoot)
        {
            scope.Store.Append(new AppendRequest(
                TestRunId,
                "rollback-attempt",
                RollbackAttemptPayload(
                    "disable-secure-boot", "enable-secure-boot", "secureboot-attempt",
                    manifest, manifestSha256)));
        }
        if (testsigning)
        {
            scope.Store.Append(new AppendRequest(
                TestRunId,
                "rollback-result",
                RollbackResultPayload(
                    "enable-testsigning", "restore-testsigning", "testsigning-result", true,
                    manifest, manifestSha256)));
        }
        if (secureBoot)
        {
            scope.Store.Append(new AppendRequest(
                TestRunId,
                "rollback-result",
                RollbackResultPayload(
                    "disable-secure-boot", "enable-secure-boot", "secureboot-result", true,
                    manifest, manifestSha256)));
        }
        if (testsigning)
        {
            scope.Store.Append(new AppendRequest(
                TestRunId, "security-readback", SecurityPayload("testsigning-restored")));
        }
        if (secureBoot)
        {
            scope.Store.Append(new AppendRequest(
                TestRunId, "security-readback", SecurityPayload("secure-boot-on")));
        }
        if (active.Contains("suspend-bitlocker"))
        {
            AppendRollbackPair(
                scope.Store,
                "suspend-bitlocker",
                "resume-bitlocker",
                "bitlocker-restored",
                true,
                manifest,
                manifestSha256);
            scope.Store.Append(new AppendRequest(
                TestRunId,
                "security-readback",
                SecurityPayload(
                    "bitlocker-on",
                    bootTimeOverride: secureBoot
                        ? "2026-08-22T00:03:00Z"
                        : "2026-08-22T00:00:00Z")));
        }
    }

    private static JsonElement FullMutationIntentPayload(JsonElement requestPayload) =>
        FullIntentPayload("mutation-complete", requestPayload);

    private static JsonElement FullIntentPayload(string requestKind, JsonElement requestPayload)
    {
        byte[] canonical = StrictJson.Canonicalize(requestPayload);
        try
        {
            return StrictJson.ToElement(new Dictionary<string, object?>
            {
                ["requestKind"] = requestKind,
                ["requestPayloadSha256"] = StrictJson.Sha256Hex(canonical),
                ["evidenceSha256"] = ReceiptStore.ComputeAppendIntentEvidenceForSelfTest(
                    requestKind,
                    canonical),
                ["requestPayload"] = requestPayload,
            });
        }
        finally
        {
            CryptographicOperations.ZeroMemory(canonical);
        }
    }

    private static void AssertFullMutationIntent(
        string recordPath,
        JsonElement expectedRequestPayload)
    {
        Require(File.Exists(recordPath));
        Require(new FileInfo(recordPath).Length <= ContractConstants.RecordMaximumBytes);
        ProtectedAcl.VerifyFile(recordPath);
        byte[] bytes = File.ReadAllBytes(recordPath);
        byte[]? actualCanonical = null;
        byte[]? expectedCanonical = null;
        try
        {
            using JsonDocument document = JsonDocument.Parse(bytes);
            JsonElement record = document.RootElement;
            Require(record.GetProperty("kind").GetString() == "append-intent");
            JsonElement intent = record.GetProperty("payload");
            Require(intent.GetProperty("requestKind").GetString() == "mutation-complete");
            actualCanonical = StrictJson.Canonicalize(intent.GetProperty("requestPayload"));
            expectedCanonical = StrictJson.Canonicalize(expectedRequestPayload);
            Require(
                actualCanonical.Length == expectedCanonical.Length &&
                CryptographicOperations.FixedTimeEquals(actualCanonical, expectedCanonical));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
            if (actualCanonical is not null)
            {
                CryptographicOperations.ZeroMemory(actualCanonical);
            }

            if (expectedCanonical is not null)
            {
                CryptographicOperations.ZeroMemory(expectedCanonical);
            }
        }
    }

    private static void AssertHashOnlyIntent(string recordPath, string expectedRequestKind)
    {
        byte[] bytes = File.ReadAllBytes(recordPath);
        try
        {
            using JsonDocument document = JsonDocument.Parse(bytes);
            JsonElement record = document.RootElement;
            Require(record.GetProperty("kind").GetString() == "append-intent");
            JsonElement intent = record.GetProperty("payload");
            Require(intent.GetProperty("requestKind").GetString() == expectedRequestKind);
            Require(!intent.TryGetProperty("requestPayload", out _));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    private static void ExpectStorageFailureAfterMutation(Action action)
    {
        try
        {
            action();
            throw new InvalidOperationException();
        }
        catch (ReceiptException exception) when (
            exception.Reason == Reason.StorageFailure &&
            exception.ReceiptStoreMutated)
        {
        }
    }

    private static void CompleteTrial(
        JournalState state,
        int index,
        string verifyReceiptLabel,
        string observerReceiptLabel)
    {
        TrialDefinition trial = TrialMatrix.All[index];
        state.Apply("observer-ready", ObserverReadyPayload(trial, state.CommonProofBindingSha256, pass: true));
        state.Apply(
            "verify-complete",
            VerifyPayload(trial, state.CommonProofBindingSha256, Hash("attestation"), verifyReceiptLabel, pass: true));
        state.Apply(
            "observer-complete",
            ObserverCompletePayload(trial, state.CommonProofBindingSha256, observerReceiptLabel, pass: true));
    }

    private static void ApplyAllRollbacks(JournalState state)
    {
        ApplyRollbackPair(state, "create-root-device", "remove-root-device", "device-complete", true);
        ApplyRollbackPair(state, "install-driver-package", "delete-driver-package", "package-complete", true);
        ApplyRollbackPair(state, "create-test-certificate", "remove-test-certificate", "certificate-complete", true);
        ApplyRollbackPair(state, "create-signed-assets", "remove-signed-assets", "assets-complete", true);
        ApplyGroupedSecurityRollback(state);
        ApplyRollbackPair(state, "suspend-bitlocker", "resume-bitlocker", "bitlocker-complete", true);
        state.Apply("security-readback", SecurityPayload("bitlocker-on"));
    }

    private static JsonElement MutationStartedPayload(string forward, string inverse, string evidence)
    {
        return StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["forwardId"] = forward,
            ["inverseId"] = inverse,
            ["evidenceSha256"] = Hash(evidence),
            ["pass"] = true,
        });
    }

    private static JsonElement MutationCompletedPayload(
        string forward,
        string inverse,
        string evidence,
        bool pass,
        StoredManifest? manifest = null,
        string? manifestSha256 = null)
    {
        StoredManifest selectedManifest = manifest ?? TestStoredManifest();
        JsonElement selector = pass
            ? MutationSelectorObject(
                selectedManifest,
                manifestSha256 ?? ManifestSha256(selectedManifest),
                forward,
                inverse)
            : PartialMutationSelectorObject(
                selectedManifest,
                manifestSha256 ?? ManifestSha256(selectedManifest),
                forward,
                inverse);
        return StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["forwardId"] = forward,
            ["inverseId"] = inverse,
            ["selectorSha256"] = CanonicalObjectHash(selector),
            ["selector"] = selector,
            ["evidenceSha256"] = Hash(evidence),
            ["pass"] = pass,
        });
    }

    private static JsonElement FullFailedMutationCompletionPayload(
        JournalState state,
        string forward,
        string inverse)
    {
        JsonElement selector = MutationSelectorObject(
            state.Manifest,
            state.ManifestSha256,
            forward,
            inverse);
        return StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["forwardId"] = forward,
            ["inverseId"] = inverse,
            ["selectorSha256"] = CanonicalObjectHash(selector),
            ["selector"] = selector,
            ["evidenceSha256"] = Hash($"{forward}-full-failure"),
            ["pass"] = false,
        });
    }

    private static JsonElement RollbackAttemptPayload(
        string forward,
        string inverse,
        string evidence,
        StoredManifest? manifest = null,
        string? manifestSha256 = null,
        JsonElement? selectorOverride = null)
    {
        StoredManifest selectedManifest = manifest ?? TestStoredManifest();
        JsonElement selector = selectorOverride ?? MutationSelectorObject(
            selectedManifest,
            manifestSha256 ?? ManifestSha256(selectedManifest),
            forward,
            inverse);
        return StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["forwardId"] = forward,
            ["inverseId"] = inverse,
            ["selectorSha256"] = CanonicalObjectHash(selector),
            ["evidenceSha256"] = Hash(evidence),
        });
    }

    private static JsonElement RollbackResultPayload(
        string forward,
        string inverse,
        string evidence,
        bool pass,
        StoredManifest? manifest = null,
        string? manifestSha256 = null,
        JsonElement? selectorOverride = null)
    {
        StoredManifest selectedManifest = manifest ?? TestStoredManifest();
        JsonElement selector = selectorOverride ?? MutationSelectorObject(
            selectedManifest,
            manifestSha256 ?? ManifestSha256(selectedManifest),
            forward,
            inverse);
        bool rebootPending = pass && inverse is "restore-testsigning" or "enable-secure-boot";
        int? exitCode = pass
            ? inverse == "enable-secure-boot" ? null : 0
            : 1;
        return StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["forwardId"] = forward,
            ["inverseId"] = inverse,
            ["selectorSha256"] = CanonicalObjectHash(selector),
            ["actionExitCode"] = exitCode,
            ["rebootRequired"] = rebootPending,
            ["readbackSha256"] = Hash(evidence),
            ["outcome"] = !pass ? "failed" : rebootPending ? "reboot-pending" : "reconciled",
        });
    }

    private static void AppendRollbackPair(
        ReceiptStore store,
        string forward,
        string inverse,
        string evidence,
        bool pass,
        StoredManifest? manifest = null,
        string? manifestSha256 = null)
    {
        JsonElement exactSelector = store.Verify(TestRunId).State
            .ReadExactActiveRollbackSelector(forward);
        store.Append(new AppendRequest(
            TestRunId,
            "rollback-attempt",
            RollbackAttemptPayload(
                forward,
                inverse,
                $"{evidence}-attempt",
                manifest,
                manifestSha256,
                exactSelector)));
        store.Append(new AppendRequest(
            TestRunId,
            "rollback-result",
            RollbackResultPayload(
                forward,
                inverse,
                $"{evidence}-result",
                pass,
                manifest,
                manifestSha256,
                exactSelector)));
    }

    private static void ApplyRollbackPair(
        JournalState state,
        string forward,
        string inverse,
        string evidence,
        bool pass,
        StoredManifest? manifest = null,
        string? manifestSha256 = null)
    {
        JsonElement exactSelector = state.ReadExactActiveRollbackSelector(forward);
        state.Apply(
            "rollback-attempt",
            RollbackAttemptPayload(
                forward,
                inverse,
                $"{evidence}-attempt",
                manifest,
                manifestSha256,
                exactSelector));
        state.Apply(
            "rollback-result",
            RollbackResultPayload(
                forward,
                inverse,
                $"{evidence}-result",
                pass,
                manifest,
                manifestSha256,
                exactSelector));
    }

    private static void ApplyGroupedSecurityRollback(
        JournalState state,
        bool testSigningReadbackPass = true)
    {
        state.Apply(
            "rollback-attempt",
            RollbackAttemptPayload(
                "enable-testsigning", "restore-testsigning", "testsigning-attempt"));
        state.Apply(
            "rollback-attempt",
            RollbackAttemptPayload(
                "disable-secure-boot", "enable-secure-boot", "secure-boot-attempt"));
        state.Apply(
            "rollback-result",
            RollbackResultPayload(
                "enable-testsigning", "restore-testsigning", "testsigning-result", pass: true));
        state.Apply(
            "rollback-result",
            RollbackResultPayload(
                "disable-secure-boot", "enable-secure-boot", "secure-boot-result", pass: true));
        state.Apply(
            "security-readback",
            SecurityPayload("testsigning-restored", testSigningReadbackPass));
        state.Apply("security-readback", SecurityPayload("secure-boot-on"));
    }

    private static JsonElement SignedAssetsPayload(StoredManifest manifest)
    {
        return StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["canonicalPackageBindingSha256"] = BindingDigests.Package(manifest),
            ["signedInfSha256"] = Hash("signed-inf"),
            ["signedSysSha256"] = Hash("signed-sys"),
            ["signedCatSha256"] = Hash("signed-cat"),
            ["certificatePublicDerSha256"] = Hash("certificate-public"),
            ["certificateThumbprintSha256"] = Hash(new string('A', 40)),
            ["certificateKeyContainerSha256"] = Hash(
                ExpectedCertificateKeyContainerName(manifest.RunId)),
            ["certificateStoreSetSha256"] = BindingDigests.CertificateRollbackScope(),
            ["dpapiEnvelopeSha256"] = Hash("dpapi-envelope"),
            ["pass"] = true,
        });
    }

    private static JsonElement SecurityPayload(
        string phase,
        bool pass = true,
        string? bootTimeOverride = null,
        StoredManifest? manifest = null,
        string? bitLockerVolumeIdentitySha256 = null,
        bool? secureBootOverride = null,
        bool testSigningConfiguredWithoutRuntime = false,
        bool testSigningNotApplied = false)
    {
        StoredManifest selectedManifest = manifest ?? TestStoredManifest();
        JsonElement sample = TestReadinessSample(
            phase,
            drift: !pass,
            secureBootOverride,
            testSigningConfiguredWithoutRuntime,
            testSigningNotApplied);
        JsonElement pin = selectedManifest.PreflightEvidence.GetProperty("pinSamples")[0];
        string bootTime = bootTimeOverride ?? phase switch
        {
            "pre-security" or "bitlocker-suspended" => "2026-08-22T00:00:00Z",
            "secure-boot-off" => "2026-08-22T00:01:00Z",
            "testsigning-on" => "2026-08-22T00:02:00Z",
            "testsigning-restored" or "secure-boot-on" or "bitlocker-on" =>
                "2026-08-22T00:03:00Z",
            _ => throw new InvalidOperationException(),
        };
        JsonElement boot = ManifestV2.BootIdentityForSelfTest(bootTime);
        return ManifestV2.SecurityReadbackPayload(
            phase,
            selectedManifest.ApprovedPinSetSha256,
            bitLockerVolumeIdentitySha256 ?? Hash("bitlocker-volume-identity"),
            pin,
            pin,
            boot,
            boot,
            sample,
            sample);
    }

    internal static JsonElement SecurityReadbackForOperatorSelfTest(
        string phase,
        bool pass = true,
        string? bootTimeOverride = null,
        StoredManifest? manifest = null,
        string? bitLockerVolumeIdentitySha256 = null,
        bool? secureBootOverride = null,
        bool testSigningConfiguredWithoutRuntime = false,
        bool testSigningNotApplied = false) =>
        SecurityPayload(
            phase,
            pass,
            bootTimeOverride,
            manifest,
            bitLockerVolumeIdentitySha256,
            secureBootOverride,
            testSigningConfiguredWithoutRuntime,
            testSigningNotApplied);

    internal static JsonElement ReadinessForOperatorSelfTest(
        string phase,
        bool pass = true) => TestReadinessSample(phase, drift: !pass);

    internal static JsonElement FinalRestorationPayloadForOperatorSelfTest(
        StoredManifest manifest) => FinalRestorationPayload(manifest);

    private static JsonElement InstallSelectorPayload(StoredManifest manifest)
    {
        string device = ExpectedDeviceInstanceId(manifest.RunId);
        const string publishedInf = "oem42.inf";
        JsonElement selector = InstallEndpointSelector(manifest);
        return StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["selectorSha256"] = CanonicalObjectHash(selector),
            ["selector"] = selector,
            ["deviceInstanceSha256"] = Hash(device),
            ["publishedInfSha256"] = Hash(publishedInf),
            ["installedInfSha256"] = Hash("installed-inf"),
            ["sourceAndPackageBindingSha256"] = BindingDigests.SourceAndPackage(manifest),
            ["pass"] = true,
        });
    }

    private static JsonElement InstallWindowStartPayload(StoredManifest manifest)
    {
        const string runSetId = "4a5075e8-e606-4f56-9c92-1d879cf36910";
        JsonElement baseline = manifest.AudioBaseline;
        JsonElement snapshot = TestSnapshotSample(
            baseline.GetProperty("defaultDigest").GetString()!,
            baseline.GetProperty("audioInventoryDigest").GetString()!,
            baseline.GetProperty("counts"));
        return StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["schema"] = "WVAC_PROTECTED_INSTALL_WINDOW_START_V2",
            ["observerRunSetId"] = runSetId,
            ["observerRunSha256"] = Hash(runSetId),
            ["readyPublic"] = TestObserverReadyPublic(),
            ["testSigningOnReadbackSha256"] = CanonicalObjectHash(
                SecurityPayload("testsigning-on", manifest: manifest)),
            ["snapshotFirst"] = snapshot,
            ["snapshotFirstExitCode"] = 0,
            ["snapshotSecond"] = snapshot,
            ["snapshotSecondExitCode"] = 0,
        });
    }

    private static JsonElement InstallWindowCompletePayload(StoredManifest manifest)
    {
        JsonElement snapshot = TestSnapshotSample(
            manifest.AudioBaseline.GetProperty("defaultDigest").GetString()!,
            Hash("post-install-inventory"),
            TestCountVector());
        return StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["schema"] = "WVAC_PROTECTED_INSTALL_WINDOW_COMPLETE_V2",
            ["observerRunSetId"] = "4a5075e8-e606-4f56-9c92-1d879cf36910",
            ["readyPublic"] = TestObserverReadyPublic(),
            ["finalPublic"] = TestObserverFinalPublic(),
            ["processExitCode"] = 0,
            ["testSigningOnReadbackSha256"] = CanonicalObjectHash(SecurityPayload("testsigning-on")),
            ["snapshotFirst"] = snapshot,
            ["snapshotFirstExitCode"] = 0,
            ["snapshotSecond"] = snapshot,
            ["snapshotSecondExitCode"] = 0,
            ["diagnosticProbeFirst"] = TestInstalledDiagnosticProbe(),
            ["diagnosticProbeFirstExitCode"] = 0,
            ["diagnosticProbeSecond"] = TestInstalledDiagnosticProbe(),
            ["diagnosticProbeSecondExitCode"] = 0,
            ["analyzerSelftest"] = TestSourceVerification()["liveHarnessSelftest"],
        });
    }

    private static Dictionary<string, object?> TestInstalledDiagnosticProbe() => new()
    {
        ["status"] = "diagnostic_probe_pass",
        ["defaults_unchanged"] = true,
        ["details"] = new Dictionary<string, object?>
        {
            ["endpoint_contract"] = true,
            ["exact_names"] = true,
            ["exact_flows"] = true,
            ["format_supported"] = true,
            ["volume_ready"] = true,
            ["duplicate_free"] = true,
            ["visibility"] = TestEndpointVisibility(installed: true),
        },
    };

    private static JsonElement MutationSelectorObject(
        StoredManifest manifest,
        string manifestSha256,
        string forward,
        string inverse)
    {
        object data = forward switch
        {
            "create-test-certificate" => new Dictionary<string, object?>
            {
                ["subject"] = $"CN=WVAC Test {manifest.RunId}",
                ["friendlyName"] = $"WVAC Test {manifest.RunId}",
                ["thumbprint"] = new string('A', 40),
                ["publicDerSha256"] = Hash("certificate-public"),
                ["keyContainerSha256"] = Hash(ExpectedCertificateKeyContainerName(manifest.RunId)),
                ["storeSetSha256"] = BindingDigests.CertificateRollbackScope(),
            },
            "create-signed-assets" => new Dictionary<string, object?>
            {
                ["canonicalPackageBindingSha256"] = BindingDigests.Package(manifest),
                ["signedInfSha256"] = Hash("signed-inf"),
                ["signedSysSha256"] = Hash("signed-sys"),
                ["signedCatSha256"] = Hash("signed-cat"),
            },
            "suspend-bitlocker" => new Dictionary<string, object?>
            {
                ["volumeIdentitySha256"] = Hash("volume-identity"),
                ["baselineReadbackSha256"] = manifest.BaselineSha256,
                ["baselineProtection"] = "On",
            },
            "disable-secure-boot" => new Dictionary<string, object?>
            {
                ["baselineReadbackSha256"] = manifest.BaselineSha256,
                ["baselineEnabled"] = manifest.SecurityBaseline
                    .GetProperty("secureBoot").GetBoolean(),
            },
            "enable-testsigning" => new Dictionary<string, object?>
            {
                ["baselineReadbackSha256"] = manifest.BaselineSha256,
                ["elementPresent"] = manifest.SecurityBaseline
                    .GetProperty("bcdTestSigningElementPresent").GetBoolean(),
                ["elementValue"] = manifest.SecurityBaseline
                    .GetProperty("bcdTestSigningValue").ValueKind == JsonValueKind.Null
                        ? null
                        : manifest.SecurityBaseline
                            .GetProperty("bcdTestSigningValue").GetBoolean(),
            },
            "create-root-device" => new Dictionary<string, object?>
            {
                ["deviceInstanceId"] = ExpectedDeviceInstanceId(manifest.RunId),
                ["hardwareId"] = "Root\\FukaminVirtualAudioCable",
            },
            "install-driver-package" => new Dictionary<string, object?>
            {
                ["deviceInstanceId"] = ExpectedDeviceInstanceId(manifest.RunId),
                ["publishedInf"] = "oem42.inf",
                ["provider"] = "Fukamin Lab",
                ["originalInf"] = "VirtualAudioCable.inf",
                ["installedInfSha256"] = Hash("installed-inf"),
            },
            _ => throw new InvalidOperationException(),
        };
        string selectorType = forward switch
        {
            "create-test-certificate" => "certificate",
            "create-signed-assets" => "signed-assets",
            "suspend-bitlocker" => "bitlocker",
            "disable-secure-boot" => "secure-boot",
            "enable-testsigning" => "testsigning",
            "create-root-device" => "root-device",
            "install-driver-package" => "driver-package",
            _ => throw new InvalidOperationException(),
        };
        return StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["schema"] = ContractConstants.RollbackSelectorSchema,
            ["runId"] = manifest.RunId,
            ["manifestSha256"] = manifestSha256,
            ["forwardId"] = forward,
            ["inverseId"] = inverse,
            ["targetScopeSha256"] = manifest.TargetScopeSha256,
            ["sourceAndPackageBindingSha256"] = BindingDigests.SourceAndPackage(manifest),
            ["selectorType"] = selectorType,
            ["selectorData"] = data,
        });
    }

    private static JsonElement PartialMutationSelectorObject(
        StoredManifest manifest,
        string manifestSha256,
        string forward,
        string inverse)
    {
        return forward switch
        {
            "create-test-certificate" => PartialCertificateSelectorObject(
                manifest,
                manifestSha256,
                keyPresent: true,
                myPresent: false,
                rootPresent: false,
                trustedPublisherPresent: false),
            "create-signed-assets" => PartialSignedAssetsSelectorObject(
                manifest,
                manifestSha256,
                "absent",
                infSha256: null,
                sysSha256: null,
                catSha256: null),
            _ => throw new InvalidOperationException(),
        };
    }

    private static JsonElement PartialCertificateSelectorObject(
        StoredManifest manifest,
        string manifestSha256,
        bool keyPresent,
        bool myPresent,
        bool rootPresent,
        bool trustedPublisherPresent)
    {
        bool certificatePresent = myPresent || rootPresent || trustedPublisherPresent;
        string keyContainerName = ExpectedCertificateKeyContainerName(manifest.RunId);
        object? thumbprint = certificatePresent ? new string('A', 40) : null;
        object? publicDerSha256 = certificatePresent ? Hash("certificate-public") : null;
        return RollbackSelectorObject(
            manifest,
            manifestSha256,
            "create-test-certificate",
            "remove-test-certificate",
            "certificate",
            new Dictionary<string, object?>
            {
                ["realization"] = "partial",
                ["subject"] = $"CN=WVAC Test {manifest.RunId}",
                ["friendlyName"] = $"WVAC Test {manifest.RunId}",
                ["keyStorageProvider"] = "Microsoft Software Key Storage Provider",
                ["machineKey"] = true,
                ["keyContainerName"] = keyContainerName,
                ["keyContainerSha256"] = Hash(keyContainerName),
                ["keyPresent"] = keyPresent,
                ["myStorePresent"] = myPresent,
                ["rootStorePresent"] = rootPresent,
                ["trustedPublisherStorePresent"] = trustedPublisherPresent,
                ["thumbprint"] = thumbprint,
                ["publicDerSha256"] = publicDerSha256,
                ["cleanupOrder"] = new[] { "TrustedPublisher", "Root", "My", "CngKey" },
            });
    }

    private static JsonElement PartialSignedAssetsSelectorObject(
        StoredManifest manifest,
        string manifestSha256,
        string assetState,
        string? infSha256,
        string? sysSha256,
        string? catSha256)
    {
        return RollbackSelectorObject(
            manifest,
            manifestSha256,
            "create-signed-assets",
            "remove-signed-assets",
            "signed-assets",
            new Dictionary<string, object?>
            {
                ["realization"] = "partial",
                ["canonicalPackageBindingSha256"] = BindingDigests.Package(manifest),
                ["assetState"] = assetState,
                ["files"] = new Dictionary<string, object?>
                {
                    ["VirtualAudioCable.inf"] = infSha256,
                    ["wvac.sys"] = sysSha256,
                    ["wvac.cat"] = catSha256,
                },
            });
    }

    private static JsonElement RollbackSelectorObject(
        StoredManifest manifest,
        string manifestSha256,
        string forward,
        string inverse,
        string selectorType,
        object selectorData)
    {
        return StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["schema"] = ContractConstants.RollbackSelectorSchema,
            ["runId"] = manifest.RunId,
            ["manifestSha256"] = manifestSha256,
            ["forwardId"] = forward,
            ["inverseId"] = inverse,
            ["targetScopeSha256"] = manifest.TargetScopeSha256,
            ["sourceAndPackageBindingSha256"] = BindingDigests.SourceAndPackage(manifest),
            ["selectorType"] = selectorType,
            ["selectorData"] = selectorData,
        });
    }

    private static string ExpectedDeviceInstanceId(string runId) =>
        "ROOT\\FUKAMINVIRTUALAUDIOCABLE\\WVAC_" +
        runId.Replace("-", string.Empty, StringComparison.Ordinal).ToUpperInvariant();

    private static string ExpectedCertificateKeyContainerName(string runId) =>
        "WVAC_Test_Key_" + runId.Replace("-", string.Empty, StringComparison.Ordinal);

    private static JsonElement ProbePayload(int sample, JournalState? state = null, bool pass = true)
    {
        StoredManifest manifest = state?.Manifest ?? TestStoredManifest();
        string manifestSha256 = state?.ManifestSha256 ?? ManifestSha256(manifest);
        JsonElement selector = InstallEndpointSelector(manifest);
        JsonElement counts = TestCountVector();
        string attestation = Hash("attestation");
        string inventory = Hash("post-install-inventory");
        string countVector = CanonicalObjectHash(counts);
        JsonElement receipt = StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["schema"] = ContractConstants.ProbeReceiptSchema,
            ["runId"] = manifest.RunId,
            ["manifestSha256"] = manifestSha256,
            ["sourceCommit"] = manifest.SourceCommit,
            ["sourceTree"] = manifest.SourceTree,
            ["packageSha256"] = manifest.PackageSha256,
            ["toolPins"] = manifest.ToolPins,
            ["baselineSha256"] = manifest.BaselineSha256,
            ["selectorSha256"] = CanonicalObjectHash(selector),
            ["sample"] = sample,
            ["snapshotResult"] = SnapshotPublicResult(inventory, counts, pass),
            ["snapshotExitCode"] = pass ? 0 : 4,
            ["attestationResult"] = AttestationPublicResult(attestation, pass),
            ["attestationExitCode"] = pass ? 0 : 4,
            ["pass"] = pass,
        });
        return StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["sample"] = sample,
            ["probeReceiptSha256"] = CanonicalObjectHash(receipt),
            ["probeReceipt"] = receipt,
            ["attestationHmacSha256"] = attestation,
            ["audioInventorySha256"] = inventory,
            ["countVectorSha256"] = countVector,
            ["activeEndpointCount"] = 4,
            ["pass"] = pass,
        });
    }

    private static JsonElement InstallEndpointSelector(StoredManifest manifest)
    {
        return StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["schema"] = "WVAC_ENDPOINT_ATTESTATION_SELECTOR_V1",
            ["runId"] = manifest.RunId,
            ["deviceInstanceId"] = ExpectedDeviceInstanceId(manifest.RunId),
            ["publishedInf"] = "oem42.inf",
        });
    }

    private static JsonElement TestCountVector()
    {
        return StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["Render"] = new Dictionary<string, object?>
            {
                ["Active"] = 4,
                ["Disabled"] = 0,
                ["NotPresent"] = 0,
                ["Unplugged"] = 0,
                ["Total"] = 4,
            },
            ["Capture"] = new Dictionary<string, object?>
            {
                ["Active"] = 4,
                ["Disabled"] = 0,
                ["NotPresent"] = 0,
                ["Unplugged"] = 0,
                ["Total"] = 4,
            },
        });
    }

    private static JsonElement SnapshotPublicResult(
        string inventory,
        JsonElement counts,
        bool pass)
    {
        return StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["status"] = pass ? "snapshot_digest" : "runtime_failure",
            ["defaults_unchanged"] = pass,
            ["details"] = new Dictionary<string, object?>
            {
                ["defaultDigest"] = Hash("default-digest").ToUpperInvariant(),
                ["audioInventoryDigest"] = inventory.ToUpperInvariant(),
                ["counts"] = counts,
            },
        });
    }

    private static JsonElement AttestationPublicResult(string attestation, bool pass)
    {
        return StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["status"] = pass ? "attestation_probe_pass" : "endpoint_attestation_failure",
            ["defaults_unchanged"] = pass,
            ["details"] = AttestationDetails(attestation, pass),
        });
    }

    private static Dictionary<string, object?> AttestationDetails(string attestation, bool pass)
    {
        return new Dictionary<string, object?>
        {
            ["schema"] = "WVAC_ENDPOINT_ATTESTATION_V1",
            ["attested"] = pass,
            ["root_contract_matched"] = pass,
            ["target_endpoint_count"] = pass ? 4 : 0,
            ["active_target_endpoint_count"] = pass ? 4 : 0,
            ["container_binding_matched"] = pass,
            ["runtime_topology_contract_matched"] = pass,
            ["policy_format_volume_matched"] = pass,
            ["identity_stable"] = pass,
            ["evidence_hmac_sha256"] = attestation.ToUpperInvariant(),
            ["failure_reason"] = pass ? "none" : "root_not_found",
        };
    }

    private static JsonElement ObserverReadyPayload(
        TrialDefinition trial,
        string binding,
        bool pass,
        string? observerRunLabel = null,
        string? readyReceiptLabel = null,
        StoredManifest? manifest = null,
        string? manifestSha256 = null)
    {
        string runSetId = observerRunLabel ?? ObserverRunSetId(trial.Order);
        JsonElement receipt = ObserverReadyReceiptObject(
            trial,
            binding,
            runSetId,
            pass,
            manifest,
            manifestSha256);
        if (readyReceiptLabel is not null)
        {
            TrialDefinition receiptTrial = readyReceiptLabel == "ready-1"
                ? TrialMatrix.All[0]
                : trial;
            receipt = ObserverReadyReceiptObject(
                receiptTrial,
                binding,
                runSetId,
                pass,
                manifest,
                manifestSha256);
        }
        return TrialPayload(trial, new Dictionary<string, object?>
        {
            ["observerRunSha256"] = Hash(runSetId),
            ["readyReceiptSha256"] = CanonicalObjectHash(receipt),
            ["readyReceipt"] = receipt,
            ["commonBindingSha256"] = binding,
            ["ready"] = pass,
            ["pass"] = pass,
        });
    }

    private static JsonElement VerifyPayload(
        TrialDefinition trial,
        string binding,
        string attestation,
        string receiptLabel,
        bool pass,
        StoredManifest? manifest = null,
        string? manifestSha256 = null)
    {
        JsonElement receipt = VerifyReceiptObject(
            trial,
            binding,
            attestation,
            pass,
            manifest,
            manifestSha256);
        return TrialPayload(trial, new Dictionary<string, object?>
        {
            ["verifyReceiptSha256"] = CanonicalObjectHash(receipt),
            ["verifyReceipt"] = receipt,
            ["attestationHmacSha256"] = attestation,
            ["commonBindingSha256"] = binding,
            ["status"] = pass ? "verify_pass" : "runtime_failure",
            ["exitCode"] = pass ? 0 : 8,
            ["pass"] = pass,
        });
    }

    private static JsonElement ObserverCompletePayload(
        TrialDefinition trial,
        string binding,
        string receiptLabel,
        bool pass,
        StoredManifest? manifest = null,
        string? manifestSha256 = null)
    {
        string runSetId = ObserverRunSetId(trial.Order);
        JsonElement receipt = ObserverReceiptObject(
            trial,
            binding,
            runSetId,
            pass,
            manifest,
            manifestSha256);
        return TrialPayload(trial, new Dictionary<string, object?>
        {
            ["observerRunSha256"] = Hash(runSetId),
            ["observerReceiptSha256"] = CanonicalObjectHash(receipt),
            ["observerReceipt"] = receipt,
            ["commonBindingSha256"] = binding,
            ["status"] = pass ? "PASS" : "FAIL",
            ["exitCode"] = pass ? 0 : 3,
            ["pass"] = pass,
        });
    }

    private static JsonElement ObserverReadyReceiptObject(
        TrialDefinition trial,
        string binding,
        string runSetId,
        bool pass,
        StoredManifest? manifest = null,
        string? manifestSha256 = null)
    {
        return StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["schema"] = ContractConstants.ObserverReadyReceiptSchema,
            ["binding"] = TrialBindingObject(binding, manifest, manifestSha256),
            ["trial"] = ReceiptTrialObject(trial),
            ["observerRunSetId"] = runSetId,
            ["observerRunSha256"] = Hash(runSetId),
            ["publicReady"] = pass ? ObserverPublicReady() : null,
            ["ready"] = pass,
        });
    }

    private static JsonElement VerifyReceiptObject(
        TrialDefinition trial,
        string binding,
        string attestation,
        bool pass,
        StoredManifest? manifest = null,
        string? manifestSha256 = null)
    {
        string status = pass ? "verify_pass" : "runtime_failure";
        int exitCode = pass ? 0 : 8;
        return StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["schema"] = ContractConstants.VerifyReceiptSchema,
            ["binding"] = TrialBindingObject(binding, manifest, manifestSha256),
            ["trial"] = ReceiptTrialObject(trial),
            ["publicResult"] = VerifyPublicResult(trial, attestation, status, pass),
            ["processExitCode"] = exitCode,
            ["status"] = status,
            ["attestationHmacSha256"] = attestation,
        });
    }

    private static JsonElement ObserverReceiptObject(
        TrialDefinition trial,
        string binding,
        string runSetId,
        bool pass,
        StoredManifest? manifest = null,
        string? manifestSha256 = null)
    {
        string status = pass ? "PASS" : "FAIL";
        int exitCode = pass ? 0 : 3;
        JsonElement ready = ObserverReadyReceiptObject(
            trial,
            binding,
            runSetId,
            pass: true,
            manifest,
            manifestSha256);
        return StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["schema"] = ContractConstants.ObserverReceiptSchema,
            ["binding"] = TrialBindingObject(binding, manifest, manifestSha256),
            ["trial"] = ReceiptTrialObject(trial),
            ["observerRunSetId"] = runSetId,
            ["observerRunSha256"] = Hash(runSetId),
            ["readyReceiptSha256"] = CanonicalObjectHash(ready),
            ["publicReady"] = ObserverPublicReady(),
            ["publicSummary"] = ObserverPublicSummary(pass),
            ["processExitCode"] = exitCode,
            ["status"] = status,
        });
    }

    private static Dictionary<string, object?> TrialBindingObject(
        string binding,
        StoredManifest? manifestOverride = null,
        string? manifestSha256Override = null)
    {
        StoredManifest manifest = manifestOverride ?? TestStoredManifest();
        JsonElement selector = InstallEndpointSelector(manifest);
        return new Dictionary<string, object?>
        {
            ["schema"] = ContractConstants.ReceiptBindingSchema,
            ["runId"] = manifest.RunId,
            ["manifestSha256"] = manifestSha256Override ?? ManifestSha256(manifest),
            ["sourceCommit"] = manifest.SourceCommit,
            ["sourceTree"] = manifest.SourceTree,
            ["sourceClean"] = true,
            ["packageSha256"] = manifest.PackageSha256,
            ["toolPins"] = manifest.ToolPins,
            ["baselineSha256"] = manifest.BaselineSha256,
            ["initialResidueSha256"] = manifest.InitialResidueSha256,
            ["selectorSha256"] = CanonicalObjectHash(selector),
            ["postInstallAttestationHmacSha256"] = Hash("attestation"),
            ["postInstallAudioInventorySha256"] = Hash("post-install-inventory"),
            ["postInstallCountVectorSha256"] = CanonicalObjectHash(TestCountVector()),
            ["commonBindingSha256"] = binding,
        };
    }

    private static Dictionary<string, object?> ReceiptTrialObject(TrialDefinition trial)
    {
        return new Dictionary<string, object?>
        {
            ["order"] = trial.Order,
            ["id"] = trial.TrialId,
            ["stageOrder"] = trial.StageOrder,
            ["stage"] = trial.Stage,
            ["mode"] = trial.Mode,
            ["case"] = trial.Case,
            ["seconds"] = trial.Seconds,
            ["observerDurationMilliseconds"] = trial.ObserverDurationMilliseconds,
            ["verifyReceiptId"] = trial.VerifyReceiptId,
            ["observerReceiptId"] = trial.ObserverReceiptId,
        };
    }

    private static Dictionary<string, object?> ObserverPublicReady()
    {
        return new Dictionary<string, object?>
        {
            ["schemaVersion"] = 1,
            ["kind"] = "default-endpoint-observer-ready",
            ["status"] = "READY",
            ["scope"] = "read-only-default-endpoint-observer-component",
        };
    }

    private static Dictionary<string, object?> ObserverPublicSummary(bool pass)
    {
        string decision = pass ? "PASS" : "FAIL";
        string[] ids = ["continuous-heartbeat", "default-endpoint-stability", "graceful-observer-stop"];
        string[] details =
        [
            "Heartbeat coverage is evaluated from the private monotonic event chain.",
            "Default endpoint stability combines callbacks, periodic comparisons, and final comparison.",
            "A graceful stop requires callback unregistration and COM cleanup.",
        ];
        List<Dictionary<string, object?>> checks = [];
        for (int index = 0; index < ids.Length; index++)
        {
            checks.Add(new Dictionary<string, object?>
            {
                ["id"] = ids[index],
                ["status"] = pass ? "PASS" : index == 1 ? "FAIL" : "NOT_PROVEN",
                ["detail"] = details[index],
            });
        }
        return new Dictionary<string, object?>
        {
            ["schemaVersion"] = 1,
            ["kind"] = "default-endpoint-observer-public-summary",
            ["decision"] = decision,
            ["exitCode"] = pass ? 0 : 3,
            ["scope"] = "read-only-default-endpoint-observer-component",
            ["collector"] = new Dictionary<string, object?>
            {
                ["id"] = "meeting-copilot/windows-default-endpoint-observer",
                ["version"] = "1.0.0",
                ["api"] = "Core Audio IMMNotificationClient",
            },
            ["summary"] = new Dictionary<string, object?>
            {
                ["durationRequirementMet"] = pass,
                ["heartbeatCoverage"] = pass ? "FULL" : "GAPPED",
                ["defaultEndpointInstabilityObserved"] = !pass,
                ["otherDeviceEventsObserved"] = false,
                ["initialAndFinalDefaultsMatched"] = pass,
                ["gracefulStop"] = pass,
            },
            ["checks"] = checks,
            ["limitations"] = new[]
            {
                "PASS applies only to the read-only Core Audio default-endpoint observer component.",
                "This component does not prove Windows 11 x64, audio routing, browser device selection, signal delivery, meeting continuity, or the absence of recording.",
                "The observer reads endpoint identifiers and notifications in private process memory but does not capture audio.",
            },
        };
    }

    private static Dictionary<string, object?> VerifyPublicResult(
        TrialDefinition trial,
        string attestation,
        string status,
        bool pass)
    {
        long frames = checked((long)trial.Seconds * 48_000L);
        bool activeA = trial.Case is "a" or "simultaneous";
        bool activeB = trial.Case is "b" or "simultaneous";
        bool simultaneous = trial.Case == "simultaneous";
        int windows = checked(trial.Seconds / 10);
        int oppositeBlocks = checked(trial.Seconds * 10);
        Dictionary<string, object?> trialCase = new()
        {
            ["test_case"] = trial.Case,
            ["mode"] = trial.Mode,
            ["seconds"] = trial.Seconds,
            ["requested_seconds"] = trial.Seconds,
            ["streaming"] = true,
            ["signal_profile"] = simultaneous
                ? "quadrature_tone_dft_v1"
                : "independent_stereo_prbs",
            ["isolation_model"] = simultaneous
                ? "real_static_2x2_common_delay_bounded_int16_v1"
                : null,
            ["isolation_model_exclusions"] = simultaneous
                ? "nonlinear_frequency_conversion_and_fir_out_of_scope"
                : null,
            ["opposite_coefficient_semantics"] = simultaneous
                ? "maximum_100ms_block_frobenius_upper_bound"
                : null,
            ["tone_sample_rate_hz"] = simultaneous ? 48_000 : null,
            ["tone_block_frames"] = simultaneous ? 4_800 : 0,
            ["tone_cable_a_bin"] = simultaneous ? 97 : null,
            ["tone_cable_b_bin"] = simultaneous ? 211 : null,
            ["tone_amplitude"] = simultaneous ? 24_000 : null,
            ["tone_lookup_sha256"] = simultaneous
                ? "0439E4856216D524A1D2365994AE38B7304B506098E9ED5DBB784FF0A22F23E2"
                : null,
            ["tone_lookup_hash_valid"] = simultaneous ? true : null,
            ["tone_gain_1_005_headroom_valid"] = simultaneous ? true : null,
            ["tone_design_valid"] = simultaneous ? true : null,
            ["tone_gram_condition_number"] = simultaneous ? 1d : null,
            ["tone_maximum_design_coherence"] = simultaneous ? 0.001d : null,
            ["tone_assumed_conversion_error_per_sample"] = simultaneous ? 0.5d : null,
            ["tone_source_coefficient_relative_bias_upper_bound"] = simultaneous ? 0.00001d : null,
            ["tone_assumed_maximum_residual"] = simultaneous ? 1d : null,
            ["tone_assumed_residual_rms"] = simultaneous ? 0.5d : null,
            ["tone_residual_projection_maximum_amplification"] = simultaneous ? 1d : null,
            ["system_monotonic_clock"] = "Stopwatch.GetTimestamp",
            ["unbiased_clock"] = "QueryUnbiasedInterruptTime",
            ["system_monotonic_elapsed_seconds"] = pass ? (double)trial.Seconds : 0d,
            ["unbiased_elapsed_seconds"] = pass ? (double)trial.Seconds : 0d,
            ["expected_frames"] = frames,
            ["processed_frames"] = pass ? frames : 0,
            ["playback_complete"] = pass,
            ["cable_a_playback_payload_frames_supplied"] = activeA && pass ? frames : null,
            ["cable_b_playback_payload_frames_supplied"] = activeB && pass ? frames : null,
            ["cable_a_capture_processed_frames"] = activeA && pass ? frames : null,
            ["cable_b_capture_processed_frames"] = activeB && pass ? frames : null,
            ["expected_opposite_block_count"] = simultaneous ? oppositeBlocks : 0,
            ["cable_a_opposite_blocks_evaluated"] = simultaneous && pass ? oppositeBlocks : 0,
            ["cable_b_opposite_blocks_evaluated"] = simultaneous && pass ? oppositeBlocks : 0,
            ["cable_a_tone_valid_blocks"] = simultaneous && pass ? oppositeBlocks : 0,
            ["cable_b_tone_valid_blocks"] = simultaneous && pass ? oppositeBlocks : 0,
            ["cable_a_tone_model_valid"] = simultaneous ? pass : null,
            ["cable_b_tone_model_valid"] = simultaneous ? pass : null,
            ["cable_a_tone_conversion_vector_upper_bound"] = simultaneous ? 0.00001d : null,
            ["cable_b_tone_conversion_vector_upper_bound"] = simultaneous ? 0.00001d : null,
            ["cable_a_tone_maximum_observed_frobenius_norm"] = simultaneous ? 0.00001d : null,
            ["cable_b_tone_maximum_observed_frobenius_norm"] = simultaneous ? 0.00001d : null,
            ["cable_a_tone_maximum_upper_frobenius_norm"] = simultaneous
                ? pass ? 0.00002d : 0.001d
                : null,
            ["cable_b_tone_maximum_upper_frobenius_norm"] = simultaneous
                ? pass ? 0.00002d : 0.001d
                : null,
            ["cable_a_tone_maximum_observed_residual"] = simultaneous ? 0.5d : null,
            ["cable_b_tone_maximum_observed_residual"] = simultaneous ? 0.5d : null,
            ["cable_a_tone_maximum_residual_rms"] = simultaneous ? 0.25d : null,
            ["cable_b_tone_maximum_residual_rms"] = simultaneous ? 0.25d : null,
            ["cable_a_tone_clipping_detected"] = false,
            ["cable_b_tone_clipping_detected"] = false,
            ["cable_a_tone_block_length_mismatch"] = false,
            ["cable_b_tone_block_length_mismatch"] = false,
            ["cable_a_tone_nonfinite_detected"] = false,
            ["cable_b_tone_nonfinite_detected"] = false,
            ["window_count"] = pass ? windows : 0,
            ["expected_window_count"] = windows,
            ["duration_requirement_met"] = pass,
            ["sleep_gap_detected"] = false,
            ["bounded_peak_retained_pcm_bytes"] = 1,
            ["configured_case_retained_pcm_upper_bound_bytes"] = 17_643_136,
            ["configured_queue_metadata_upper_bound_bytes"] = 393_216,
            ["configured_case_retained_upper_bound_bytes"] = 18_036_352,
            ["retained_pcm_limit_bytes"] = 33_554_432,
            ["capture_complete"] = pass,
            ["integrity_pass"] = pass,
            ["isolation_pass"] = pass,
            ["cable_a"] = activeA ? SignalMetricObject(trial.Mode, pass) : null,
            ["cable_b"] = activeB ? SignalMetricObject(trial.Mode, pass) : null,
            ["cable_a_opposite_coefficient"] = simultaneous ? pass ? 0d : 0.01d : null,
            ["cable_b_opposite_coefficient"] = simultaneous ? pass ? 0d : 0.01d : null,
            ["cable_a_maximum_window_opposite_coefficient"] = simultaneous
                ? pass ? 0d : 0.01d
                : null,
            ["cable_b_maximum_window_opposite_coefficient"] = simultaneous
                ? pass ? 0d : 0.01d
                : null,
            ["cable_a_minimum_window_lag_frames"] = activeA && pass ? 0 : null,
            ["cable_a_maximum_window_lag_frames"] = activeA && pass ? 0 : null,
            ["cable_b_minimum_window_lag_frames"] = activeB && pass ? 0 : null,
            ["cable_b_maximum_window_lag_frames"] = activeB && pass ? 0 : null,
            ["cable_a_guard_silence"] = activeA ? GuardObject(pass) : null,
            ["cable_b_guard_silence"] = activeB ? GuardObject(pass) : null,
            ["cable_a_tail_dynamics"] = activeA ? TailObject(pass) : null,
            ["cable_b_tail_dynamics"] = activeB ? TailObject(pass) : null,
            ["silent_cable_a_peak"] = trial.Case == "b" ? pass ? 0 : 2 : null,
            ["silent_cable_a_rms_dbfs"] = trial.Case == "b" ? pass ? -120d : -90d : null,
            ["silent_cable_b_peak"] = trial.Case == "a" ? pass ? 0 : 2 : null,
            ["silent_cable_b_rms_dbfs"] = trial.Case == "a" ? pass ? -120d : -90d : null,
        };
        return new Dictionary<string, object?>
        {
            ["status"] = status,
            ["defaults_unchanged"] = pass,
            ["details"] = new Dictionary<string, object?>
            {
                ["endpoint_attestation"] = AttestationDetails(attestation, pass),
                ["audio"] = new Dictionary<string, object?>
                {
                    ["mode"] = trial.Mode,
                    ["seconds"] = trial.Seconds,
                    ["requested_seconds"] = trial.Seconds,
                    ["streaming"] = true,
                    ["cases"] = new[] { trialCase },
                },
            },
        };
    }

    private static Dictionary<string, object?> SignalMetricObject(string mode, bool pass)
    {
        return new Dictionary<string, object?>
        {
            ["marker_found"] = pass,
            ["exact_bytes"] = pass && mode == "exclusive",
            ["correlation"] = pass ? 1d : 0d,
            ["minimum_window_correlation"] = pass ? 1d : 0d,
            ["minimum_window_snr_db"] = pass ? 100d : 0d,
            ["gain"] = pass ? 1d : 0d,
            ["rmse"] = pass ? 0d : 1d,
            ["snr_db"] = pass ? 100d : 0d,
            ["maximum_lag_drift_frames"] = 0,
        };
    }

    private static Dictionary<string, object?> GuardObject(bool pass)
    {
        return new Dictionary<string, object?>
        {
            ["sufficient_duration"] = pass,
            ["peak"] = pass ? 0 : 2,
            ["leading_peak"] = pass ? 0 : 2,
            ["trailing_peak"] = 0,
            ["leading_rms_dbfs"] = pass ? -120d : -90d,
            ["trailing_rms_dbfs"] = -120d,
        };
    }

    private static Dictionary<string, object?> TailObject(bool pass)
    {
        return new Dictionary<string, object?>
        {
            ["sufficient_duration"] = pass,
            ["window_count"] = pass ? 6 : 0,
            ["peak"] = pass ? 0 : 2,
            ["maximum_window_rms_dbfs"] = pass ? -120d : -90d,
            ["first_active_window"] = -1,
            ["early_rms_dbfs"] = -120d,
            ["late_rms_dbfs"] = -120d,
            ["growth_db"] = 0d,
            ["slope_db_per_second"] = 0d,
            ["nondecreasing_fraction"] = 0d,
            ["maximum_self_correlation"] = 0d,
            ["amplification_detected"] = !pass,
            ["pass"] = pass,
        };
    }

    private static string ObserverRunSetId(int order) =>
        $"00000000-0000-4000-8000-{order:D12}";

    private static JsonElement TrialPayload(
        TrialDefinition trial,
        Dictionary<string, object?> additional)
    {
        Dictionary<string, object?> value = new(StringComparer.Ordinal)
        {
            ["trialId"] = trial.TrialId,
            ["order"] = trial.Order,
            ["stageOrder"] = trial.StageOrder,
            ["stage"] = trial.Stage,
            ["mode"] = trial.Mode,
            ["case"] = trial.Case,
            ["seconds"] = trial.Seconds,
            ["observerDurationMilliseconds"] = trial.ObserverDurationMilliseconds,
            ["verifyReceiptId"] = trial.VerifyReceiptId,
            ["observerReceiptId"] = trial.ObserverReceiptId,
        };
        foreach ((string key, object? child) in additional)
        {
            value.Add(key, child);
        }

        return StrictJson.ToElement(value);
    }

    private static JsonElement AbortPayload(string reason)
    {
        return StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["reasonCode"] = reason,
            ["evidenceSha256"] = Hash($"abort-{reason}"),
        });
    }

    private static JsonElement FinalRestorationPayload(
        StoredManifest manifest,
        string? bootTimeOverride = null,
        bool bitLockerSelectorPresent = true)
    {
        JsonElement snapshot = TestSnapshotSample(
            manifest.AudioBaseline.GetProperty("defaultDigest").GetString()!,
            manifest.AudioBaseline.GetProperty("audioInventoryDigest").GetString()!,
            manifest.AudioBaseline.GetProperty("counts"));
        JsonElement ordinary = TestOrdinaryAudioSmokeEvidence(snapshot);
        JsonElement pin = manifest.PreflightEvidence.GetProperty("pinSamples")[0];
        return StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["schema"] = "WVAC_PROTECTED_FINAL_RESTORATION_V2",
            ["securityReadback"] = SecurityPayload(
                "bitlocker-on",
                bootTimeOverride: bootTimeOverride),
            ["bitLockerVolumeIdentitySha256"] = bitLockerSelectorPresent
                ? Hash("volume-identity")
                : null,
            ["audioSnapshotFirst"] = snapshot,
            ["audioSnapshotFirstExitCode"] = 0,
            ["audioSnapshotSecond"] = snapshot,
            ["audioSnapshotSecondExitCode"] = 0,
            ["sourcePinSamples"] = new[] { pin, pin },
            ["ordinaryAudioSmokeEvidenceSha256"] = CanonicalObjectHash(ordinary),
            ["ordinaryAudioSmokeEvidence"] = ordinary,
        });
    }

    private static JsonElement TestOrdinaryAudioSmokeEvidence(JsonElement snapshot) =>
        StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["schema"] = ManifestV2.OrdinaryAudioSmokeEvidenceSchema,
            ["beforeSnapshot"] = snapshot,
            ["beforeSnapshotExitCode"] = 0,
            ["smokePublic"] = new Dictionary<string, object?>
            {
                ["schema"] = "WVAC_ORDINARY_AUDIO_SMOKE_V1",
                ["status"] = "ordinary_audio_smoke_pass",
                ["failure"] = "none",
                ["target_endpoint_count"] = 0,
                ["default_render_present"] = true,
                ["default_capture_present"] = true,
                ["render_client_initialized"] = true,
                ["capture_client_initialized"] = true,
                ["render_started"] = false,
                ["capture_started"] = false,
                ["rendered_frames"] = 0,
                ["captured_frames"] = 0,
                ["defaults_unchanged"] = true,
            },
            ["smokeExitCode"] = 0,
            ["afterSnapshot"] = snapshot,
            ["afterSnapshotExitCode"] = 0,
            ["observer"] = TestObserverProcessEvidence(1_500),
        });

    private static JsonElement ReceiptIndexPayload(
        string binding,
        IReadOnlyList<string> verifyHashes,
        IReadOnlyList<string> observerHashes)
    {
        List<Dictionary<string, object?>> entries = [];
        for (int index = 0; index < TrialMatrix.All.Count; index++)
        {
            entries.Add(new Dictionary<string, object?>
            {
                ["trialId"] = TrialMatrix.All[index].TrialId,
                ["verifyReceiptSha256"] = verifyHashes[index],
                ["observerReceiptSha256"] = observerHashes[index],
            });
        }

        return StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["commonBindingSha256"] = binding,
            ["entries"] = entries,
        });
    }

    private static string Hash(string value)
    {
        return StrictJson.Sha256Hex(Encoding.UTF8.GetBytes(value));
    }

    private static JsonElement ReceiptObject(string value)
    {
        return StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["schema"] = "WVAC_PROTECTED_RECEIPT_SELFTEST_EVIDENCE_V1",
            ["value"] = value,
        });
    }

    private static JsonElement ReplaceProperties(
        JsonElement element,
        params (string Name, object? Value)[] replacements)
    {
        Dictionary<string, object?> value = element.EnumerateObject().ToDictionary(
            static property => property.Name,
            static property => (object?)property.Value.Clone(),
            StringComparer.Ordinal);
        foreach ((string name, object? replacement) in replacements)
        {
            value[name] = replacement;
        }

        return StrictJson.ToElement(value);
    }

    private static JsonElement RemoveProperty(JsonElement element, string name)
    {
        Dictionary<string, object?> value = element.EnumerateObject().ToDictionary(
            static property => property.Name,
            static property => (object?)property.Value.Clone(),
            StringComparer.Ordinal);
        if (!value.Remove(name))
        {
            throw new InvalidOperationException();
        }

        return StrictJson.ToElement(value);
    }

    private static string CanonicalObjectHash(JsonElement value)
    {
        byte[] canonical = StrictJson.Canonicalize(value);
        try
        {
            return StrictJson.Sha256Hex(canonical);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(canonical);
        }
    }

    private static string ManifestSha256(StoredManifest manifest)
    {
        JsonElement element = StrictJson.ToElement(manifest);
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

    private static void RunJournalDamage(Action<TempStoreScope> damage)
    {
        using TempStoreScope scope = new();
        scope.Store.Initialize(TestManifestInput());
        damage(scope);
        ExpectReason(() => scope.Store.Verify(TestRunId), Reason.JournalInvalid);
    }

    internal static ManifestInput TestManifestInput(
        string runId = TestRunId,
        IReadOnlyDictionary<string, string>? packageSha256 = null)
    {
        string sourceCommit = new('1', 40);
        string sourceTree = new('2', 40);
        IReadOnlyDictionary<string, string> package =
            packageSha256 ?? HashMap(ContractConstants.PackageNames, 'a');
        IReadOnlyDictionary<string, string> tools = HashMap(ContractConstants.ToolPinNames, '1');
        Dictionary<string, object?> unsignedPin = new()
        {
            ["schema"] = ManifestV2.PinSetSchema,
            ["mutatesSystem"] = false,
            ["sourceCommit"] = sourceCommit,
            ["sourceTree"] = sourceTree,
            ["observerSourceCommit"] = new string('3', 40),
            ["observerSourceTree"] = new string('4', 40),
            ["packageSha256"] = package,
            ["toolPins"] = tools,
        };
        string pinSetSha256 = ManifestV2.ComputeVerifiedPinSetSha256ForSelfTest(
            StrictJson.ToElement(unsignedPin));
        Dictionary<string, object?> verifiedPin = new(unsignedPin, StringComparer.Ordinal)
        {
            ["pinSetSha256"] = pinSetSha256,
        };
        JsonElement readiness = TestReadinessSample("pre-security");
        JsonElement snapshot = TestSnapshotSample(
            Digest('5'),
            Digest('6'),
            TestCountVector());
        Dictionary<string, object?> absentProbe = TestAbsentDiagnosticProbe();
        JsonElement preflight = StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["schema"] = ManifestV2.PreflightEvidenceSchema,
            ["pinSamples"] = new[] { verifiedPin, verifiedPin },
            ["readinessSamples"] = new[] { readiness, readiness },
            ["audioSnapshots"] = new[] { snapshot, snapshot },
            ["diagnosticProbes"] = new[] { absentProbe, absentProbe },
            ["targetAbsentAttestor"] = TestAbsentAttestor(),
            ["observerPreflight"] = TestObserverProcessEvidence(1_500),
            ["ordinaryAudioSmokeEvidence"] = TestOrdinaryAudioSmokeEvidence(snapshot),
            ["sourceVerification"] = TestSourceVerification(),
            ["missingRootVerification"] = new Dictionary<string, object?>
            {
                ["schema"] = "WVAC_PROTECTED_PREFLIGHT_ROOT_ABSENT_V2",
                ["publicResult"] = new Dictionary<string, object?>
                {
                    ["code"] = ContractConstants.PublicCode,
                    ["operation"] = "root-absent",
                    ["ok"] = false,
                    ["forward_allowed"] = false,
                    ["restoration_required"] = false,
                    ["state"] = "not_found",
                    ["reason"] = "run_not_found",
                    ["receipt_store_mutated"] = false,
                    ["system_mutated"] = false,
                },
                ["processExitCode"] = 3,
            },
            ["preInitializeRootAbsence"] = new Dictionary<string, object?>
            {
                ["schema"] = "WVAC_PROTECTED_PREFLIGHT_ROOT_ABSENCE_V2",
                ["firstReadSucceeded"] = true,
                ["firstExists"] = false,
                ["secondReadSucceeded"] = true,
                ["secondExists"] = false,
            },
        });
        string targetScope = ManifestV2.ComputeTargetScope(runId);
        string plan = ManifestV2.ComputeProofPlan(
            runId,
            sourceCommit,
            sourceTree,
            package,
            tools,
            targetScope);
        return ManifestInput.Parse(StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["schema"] = ContractConstants.ManifestSchema,
            ["runId"] = runId,
            ["approvedPinSetSha256"] = pinSetSha256,
            ["proofPlanSha256"] = plan,
            ["preflightEvidence"] = preflight,
        }));
    }

    internal static StoredManifest TestStoredManifest(string runId = TestRunId)
    {
        ManifestInput input = TestManifestInput(runId);
        return new StoredManifest(
            ContractConstants.ManifestSchema,
            input.RunId,
            input.SourceCommit,
            input.SourceTree,
            true,
            Digest('e'),
            input.PackageSha256,
            input.ToolPins,
            input.ApprovedPinSetSha256,
            input.TargetScopeSha256,
            input.ProofPlanSha256,
            input.PreflightEvidenceSha256,
            input.PreflightEvidence.Clone(),
            input.SecurityBaseline.Clone(),
            input.AudioBaseline.Clone(),
            input.InitialResidue.Clone(),
            input.BaselineSha256,
            input.InitialResidueSha256,
            input.TrialMatrixSha256,
            ContractConstants.MutationPairs.Select(static pair => new RollbackPair(pair.Forward, pair.Inverse)).ToArray());
    }

    internal static Dictionary<string, object?> InitializeEnvelope(ManifestInput input)
    {
        return new Dictionary<string, object?>
        {
            ["schema"] = ContractConstants.InitializeRequestSchema,
            ["manifest"] = new Dictionary<string, object?>
            {
                ["schema"] = ContractConstants.ManifestSchema,
                ["runId"] = input.RunId,
                ["approvedPinSetSha256"] = input.ApprovedPinSetSha256,
                ["proofPlanSha256"] = input.ProofPlanSha256,
                ["preflightEvidence"] = input.PreflightEvidence,
            },
        };
    }

    private static Dictionary<string, object?> TestAbsentDiagnosticProbe() => new()
    {
        ["schema"] = "WVAC_PROTECTED_PREFLIGHT_DIAGNOSTIC_PROBE_V2",
        ["publicResult"] = new Dictionary<string, object?>
        {
            ["status"] = "diagnostic_endpoint_contract_failure",
            ["defaults_unchanged"] = true,
            ["details"] = new Dictionary<string, object?>
            {
                ["endpoint_contract"] = false,
                ["exact_names"] = false,
                ["exact_flows"] = false,
                ["format_supported"] = false,
                ["volume_ready"] = false,
                ["duplicate_free"] = true,
                ["visibility"] = TestEndpointVisibility(installed: false),
            },
        },
        ["processExitCode"] = 4,
    };

    private static Dictionary<string, object?> TestAbsentAttestor() => new()
    {
        ["schema"] = "WVAC_PROTECTED_PREFLIGHT_TARGET_ABSENT_ATTESTOR_V2",
        ["publicResult"] = new Dictionary<string, object?>
        {
            ["status"] = "endpoint_attestation_failure",
            ["defaults_unchanged"] = true,
            ["details"] = new Dictionary<string, object?>
            {
                ["schema"] = "WVAC_ENDPOINT_ATTESTATION_V1",
                ["attested"] = false,
                ["root_contract_matched"] = false,
                ["target_endpoint_count"] = 0,
                ["active_target_endpoint_count"] = 0,
                ["container_binding_matched"] = false,
                ["runtime_topology_contract_matched"] = false,
                ["policy_format_volume_matched"] = false,
                ["identity_stable"] = false,
                ["evidence_hmac_sha256"] = Digest('9'),
                ["failure_reason"] = "root_not_found",
            },
        },
        ["processExitCode"] = 4,
    };

    private static Dictionary<string, object?> TestObserverReadyPublic() => new()
    {
        ["schemaVersion"] = 1,
        ["kind"] = "default-endpoint-observer-ready",
        ["status"] = "READY",
        ["scope"] = "read-only-default-endpoint-observer-component",
    };

    private static Dictionary<string, object?> TestObserverFinalPublic() => new()
    {
        ["schemaVersion"] = 1,
        ["kind"] = "default-endpoint-observer-public-summary",
        ["decision"] = "PASS",
        ["exitCode"] = 0,
        ["scope"] = "read-only-default-endpoint-observer-component",
        ["collector"] = new Dictionary<string, object?>
        {
            ["id"] = "meeting-copilot/windows-default-endpoint-observer",
            ["version"] = "1.0.0",
            ["api"] = "Core Audio IMMNotificationClient",
        },
        ["summary"] = new Dictionary<string, object?>
        {
            ["durationRequirementMet"] = true,
            ["heartbeatCoverage"] = "FULL",
            ["defaultEndpointInstabilityObserved"] = false,
            ["otherDeviceEventsObserved"] = false,
            ["initialAndFinalDefaultsMatched"] = true,
            ["gracefulStop"] = true,
        },
        ["checks"] = new object[]
        {
            new Dictionary<string, object?>
            {
                ["id"] = "continuous-heartbeat",
                ["status"] = "PASS",
                ["detail"] = "Heartbeat coverage is evaluated from the private monotonic event chain.",
            },
            new Dictionary<string, object?>
            {
                ["id"] = "default-endpoint-stability",
                ["status"] = "PASS",
                ["detail"] = "Default endpoint stability combines callbacks, periodic comparisons, and final comparison.",
            },
            new Dictionary<string, object?>
            {
                ["id"] = "graceful-observer-stop",
                ["status"] = "PASS",
                ["detail"] = "A graceful stop requires callback unregistration and COM cleanup.",
            },
        },
        ["limitations"] = new[]
        {
            "PASS applies only to the read-only Core Audio default-endpoint observer component.",
            "This component does not prove Windows 11 x64, audio routing, browser device selection, signal delivery, meeting continuity, or the absence of recording.",
            "The observer reads endpoint identifiers and notifications in private process memory but does not capture audio.",
        },
    };

    private static Dictionary<string, object?> TestObserverProcessEvidence(int duration) => new()
    {
        ["schema"] = ManifestV2.ObserverProcessEvidenceSchema,
        ["durationMilliseconds"] = duration,
        ["heartbeatMilliseconds"] = 250,
        ["readyPublic"] = TestObserverReadyPublic(),
        ["finalPublic"] = TestObserverFinalPublic(),
        ["processExitCode"] = 0,
    };

    private static Dictionary<string, object?> TestSourceVerification() => new()
    {
        ["schema"] = "WVAC_PROTECTED_PREFLIGHT_SOURCE_VERIFICATION_V2",
        ["liveHarnessSelftest"] = new Dictionary<string, object?>
        {
            ["processExitCode"] = 0,
            ["publicResult"] = new Dictionary<string, object?>
            {
                ["status"] = "selftest_pass",
                ["defaults_unchanged"] = false,
                ["details"] = new Dictionary<string, object?> { ["selftest"] = "derived" },
            },
        },
        ["protectedReceiptsSelftest"] = new Dictionary<string, object?>
        {
            ["processExitCode"] = 0,
            ["publicResult"] = new Dictionary<string, object?>
            {
                ["code"] = ContractConstants.PublicCode,
                ["operation"] = "selftest",
                ["ok"] = true,
                ["forward_allowed"] = false,
                ["restoration_required"] = false,
                ["state"] = "selftest_pass",
                ["reason"] = "selftest_pass",
                ["receipt_store_mutated"] = false,
                ["system_mutated"] = false,
            },
        },
    };

    private static Dictionary<string, object?> TestEndpointVisibility(bool installed)
    {
        Dictionary<string, object?> flowCounts = new()
        {
            ["total_count"] = installed ? 4 : 2,
            ["active_count"] = installed ? 4 : 2,
            ["disabled_count"] = 0,
            ["not_present_count"] = 0,
            ["unplugged_count"] = 0,
        };
        Dictionary<string, object?> role = new()
        {
            ["candidate_count"] = installed ? 1 : 0,
            ["classification"] = installed ? "exact_identity" : "absent",
            ["exact_identity_count"] = installed ? 1 : 0,
            ["exact_friendly_name_only_count"] = 0,
            ["composite_friendly_name_only_count"] = 0,
            ["active_count"] = installed ? 1 : 0,
            ["disabled_count"] = 0,
            ["not_present_count"] = 0,
            ["unplugged_count"] = 0,
            ["flow_match_count"] = installed ? 1 : 0,
        };
        return new Dictionary<string, object?>
        {
            ["candidate_count"] = installed ? 4 : 0,
            ["active_count"] = installed ? 4 : 0,
            ["disabled_count"] = 0,
            ["not_present_count"] = 0,
            ["unplugged_count"] = 0,
            ["exact_device_description_count"] = installed ? 4 : 0,
            ["exact_interface_friendly_name_count"] = installed ? 4 : 0,
            ["exact_friendly_name_count"] = 0,
            ["composite_friendly_name_count"] = 0,
            ["flow_match_count"] = installed ? 4 : 0,
            ["enumerated_endpoints"] = new Dictionary<string, object?>
            {
                ["render"] = flowCounts,
                ["capture"] = flowCounts,
            },
            ["roles"] = new Dictionary<string, object?>
            {
                ["cable_a_playback"] = role,
                ["cable_a_recording"] = role,
                ["cable_b_playback"] = role,
                ["cable_b_recording"] = role,
            },
        };
    }

    private static JsonElement TestReadinessSample(
        string phase,
        bool drift = false,
        bool? secureBootOverride = null,
        bool testSigningConfiguredWithoutRuntime = false,
        bool testSigningNotApplied = false)
    {
        bool secureBoot = secureBootOverride ??
            phase is "pre-security" or "bitlocker-suspended" or
                "testsigning-restored" or "secure-boot-on" or "bitlocker-on";
        bool testSigning = phase == "testsigning-on" &&
            !testSigningConfiguredWithoutRuntime &&
            !testSigningNotApplied;
        string protection = phase is "pre-security" or "bitlocker-on" ? "On" : "Off";
        bool bcdPresent = phase == "testsigning-on" && !testSigningNotApplied;
        return StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["code"] = "WVAC_READINESS_V1",
            ["platformReady"] = true,
            ["administrator"] = true,
            ["devgenReady"] = true,
            ["inf2catReady"] = true,
            ["signtoolReady"] = true,
            ["pnputilPresent"] = true,
            ["toolsReady"] = true,
            ["packagePresent"] = true,
            ["packageMatchesX64Build"] = true,
            ["targetDeviceCount"] = 0,
            ["targetDriverPackageCount"] = 0,
            ["targetServiceCount"] = 0,
            ["targetServiceKeyPresent"] = false,
            ["targetDriverStoreFolderCount"] = 0,
            ["targetLegacyDriverBinaryPresent"] = false,
            ["targetCertificateSelectorKnown"] = false,
            ["targetCertificateCount"] = null,
            ["targetCertificatePrivateKeyCount"] = null,
            ["legacyTestCertificateFamilyReadSucceeded"] = true,
            ["legacyTestCertificateStoreEntryCount"] = 0,
            ["legacyTestCertificateUniquePublicCount"] = 0,
            ["legacyTestCertificatePrivateKeyCount"] = 0,
            ["secureBootReadSucceeded"] = true,
            ["secureBoot"] = secureBoot,
            ["hvciReadSucceeded"] = true,
            ["hvciConfigured"] = true,
            ["hvciRunning"] = true,
            ["virtualizationBasedSecurityStatus"] = 2,
            ["kernelCodeIntegrityPolicyStatus"] = 2,
            ["userModeCodeIntegrityPolicyStatus"] = 0,
            ["codeIntegrityRuntimeReadSucceeded"] = true,
            ["codeIntegrityRuntimeEnabled"] = true,
            ["testSigningRuntimeEnabled"] = testSigning,
            ["hvciKmciRuntimeEnabled"] = true,
            ["hvciKmciAuditModeEnabled"] = false,
            ["hvciKmciStrictModeEnabled"] = true,
            ["bitLockerReadSucceeded"] = true,
            ["bitLockerProtection"] = protection,
            ["bitLockerVolumeStatus"] = "FullyEncrypted",
            ["bitLockerLockStatus"] = "Unlocked",
            ["bitLockerEncryptionPercentage"] = 100,
            ["bitLockerRecoveryPasswordProtectorReadSucceeded"] = true,
            ["bitLockerRecoveryPasswordProtectorCount"] = 1,
            ["bcdReadSucceeded"] = true,
            ["bcdTestSigningElementPresent"] = bcdPresent,
            ["bcdTestSigningValue"] = bcdPresent ? true : null,
            ["bcdNoIntegrityChecksElementPresent"] = false,
            ["bcdNoIntegrityChecksValue"] = null,
            ["cbsPendingRebootReadSucceeded"] = true,
            ["cbsPendingReboot"] = false,
            ["windowsUpdatePendingRebootReadSucceeded"] = true,
            ["windowsUpdatePendingReboot"] = false,
            ["pendingFileRenameReadSucceeded"] = true,
            ["pendingFileRenameOperationCount"] = 0,
            ["pendingFileRenameMentionsTarget"] = false,
            ["pendingRebootReadSucceeded"] = true,
            ["pendingReboot"] = drift,
            ["manualSigningPrechecksStatus"] =
                "not_executed_missing_certificate_selector",
            ["installReadinessStatus"] = "not_executed",
            ["mutatesSystem"] = false,
        });
    }

    private static JsonElement TestSnapshotSample(
        string defaultDigest,
        string inventoryDigest,
        JsonElement counts) => StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["status"] = "snapshot_digest",
            ["defaults_unchanged"] = true,
            ["details"] = new Dictionary<string, object?>
            {
                ["defaultDigest"] = defaultDigest,
                ["audioInventoryDigest"] = inventoryDigest,
                ["counts"] = counts,
            },
        });

    internal static InstallWindowStartEvidenceV2
        InstallWindowStartEvidenceForOperatorSelfTest(StoredManifest manifest)
    {
        JsonElement baseline = manifest.AudioBaseline;
        JsonElement snapshot = TestSnapshotSample(
            baseline.GetProperty("defaultDigest").GetString()!,
            baseline.GetProperty("audioInventoryDigest").GetString()!,
            baseline.GetProperty("counts"));
        return new InstallWindowStartEvidenceV2(
            "4a5075e8-e606-4f56-9c92-1d879cf36910",
            StrictJson.ToElement(TestObserverReadyPublic()),
            snapshot,
            0,
            snapshot,
            0);
    }

    internal static PostInstallProbeEvidenceV2
        PostInstallProbeEvidenceForOperatorSelfTest(
            StoredManifest manifest,
            bool pass = true)
    {
        JsonElement counts = TestCountVector();
        string attestation = Hash("attestation");
        string inventory = Hash("post-install-inventory");
        return new PostInstallProbeEvidenceV2(
            pass
                ? TestSnapshotSample(
                    manifest.AudioBaseline.GetProperty("defaultDigest").GetString()!,
                    inventory,
                    counts)
                : SnapshotPublicResult(inventory, counts, pass),
            pass ? 0 : 4,
            AttestationPublicResult(attestation, pass),
            pass ? 0 : 4);
    }

    internal static InstallWindowCompleteEvidenceV2
        InstallWindowCompleteEvidenceForOperatorSelfTest(StoredManifest manifest)
    {
        JsonElement postSnapshot = TestSnapshotSample(
            manifest.AudioBaseline.GetProperty("defaultDigest").GetString()!,
            Hash("post-install-inventory"),
            TestCountVector());
        JsonElement diagnostic = StrictJson.ToElement(TestInstalledDiagnosticProbe());
        return new InstallWindowCompleteEvidenceV2(
            StrictJson.ToElement(TestObserverReadyPublic()),
            StrictJson.ToElement(TestObserverFinalPublic()),
            0,
            postSnapshot,
            0,
            postSnapshot,
            0,
            diagnostic,
            0,
            diagnostic,
            0,
            StrictJson.ToElement(
                TestSourceVerification()["liveHarnessSelftest"]));
    }

    internal static TrialObserverReadyEvidenceV2
        TrialObserverReadyEvidenceForOperatorSelfTest(
            StoredManifest manifest,
            int trialIndex = 0)
    {
        _ = manifest;
        TrialDefinition trial = TrialMatrix.All[trialIndex];
        return new TrialObserverReadyEvidenceV2(
            ObserverRunSetId(trial.Order),
            StrictJson.ToElement(ObserverPublicReady()));
    }

    internal static TrialVerifyEvidenceV2
        TrialVerifyEvidenceForOperatorSelfTest(
            StoredManifest manifest,
            int trialIndex = 0,
            bool pass = true)
    {
        _ = manifest;
        TrialDefinition trial = TrialMatrix.All[trialIndex];
        return new TrialVerifyEvidenceV2(
            StrictJson.ToElement(VerifyPublicResult(
                trial,
                Hash("attestation"),
                pass ? "verify_pass" : "runtime_failure",
                pass)),
            pass ? 0 : 8);
    }

    internal static TrialObserverCompleteEvidenceV2
        TrialObserverCompleteEvidenceForOperatorSelfTest(
            StoredManifest manifest,
            int trialIndex = 0,
            bool pass = true)
    {
        _ = manifest;
        TrialDefinition trial = TrialMatrix.All[trialIndex];
        string runSetId = ObserverRunSetId(trial.Order);
        return new TrialObserverCompleteEvidenceV2(
            runSetId,
            StrictJson.ToElement(ObserverPublicReady()),
            StrictJson.ToElement(ObserverPublicSummary(pass)),
            pass ? 0 : 3);
    }

    internal static byte[] JsonBytes<T>(T value)
    {
        return JsonSerializer.SerializeToUtf8Bytes(value);
    }

    internal static string Digest(char value) => new(value, 64);

    private static IReadOnlyDictionary<string, string> HashMap(string[] names, char start)
    {
        Dictionary<string, string> values = new(StringComparer.Ordinal);
        for (int index = 0; index < names.Length; index++)
        {
            char value = (char)(start + index);
            if (value > 'f')
            {
                value = (char)('0' + (index % 10));
            }

            values[names[index]] = Digest(value);
        }

        return values;
    }

    private static void ExpectReason(Action action, Reason expected)
    {
        try
        {
            action();
            throw new InvalidOperationException();
        }
        catch (ReceiptException exception) when (exception.Reason == expected)
        {
        }
    }

    private static void ExpectAnyReason(Action action, params Reason[] expected)
    {
        try
        {
            action();
            throw new InvalidOperationException();
        }
        catch (ReceiptException exception) when (expected.Contains(exception.Reason))
        {
        }
    }

    private static void Require(bool condition)
    {
        if (!condition)
        {
            throw new InvalidOperationException();
        }
    }

    internal static SuccessfulSealedStoreScope CreateSuccessfulSealedStoreForOperatorSelfTest()
    {
        TempStoreScope scope = new();
        try
        {
            ReceiptOperatorFacade facade = CreateSuccessfulLifecycleStore(
                scope,
                seal: true);
            return new SuccessfulSealedStoreScope(scope, facade);
        }
        catch
        {
            scope.Dispose();
            throw;
        }
    }

    internal static SuccessfulFinalRestorationStoreScope
        CreateSuccessfulFinalRestorationStoreForOperatorSelfTest()
    {
        TempStoreScope scope = new();
        try
        {
            ReceiptOperatorFacade facade = CreateSuccessfulLifecycleStore(
                scope,
                seal: false);
            return new SuccessfulFinalRestorationStoreScope(scope, facade);
        }
        catch
        {
            scope.Dispose();
            throw;
        }
    }

    internal enum OperatorJournalAbortFixture
    {
        FailureRecorded,
        InterruptedInstallWindow,
        InterruptedTrial,
    }

    internal enum OperatorAssetInvariantAbortFixture
    {
        BeforeMutation,
        Certificate,
        SignedAssets,
        BitLocker,
        SecureBoot,
        TestSigning,
    }

    internal static OperatorJournalAbortStoreScope
        CreateAssetInvariantAbortStoreForOperatorSelfTest(
            OperatorAssetInvariantAbortFixture fixture)
    {
        TempStoreScope scope = new();
        try
        {
            byte[] privacyKey = Enumerable.Range(192, 32)
                .Select(static value => (byte)value).ToArray();
            StoreOutcome initialized;
            try
            {
                initialized = scope.Store.InitializeWithDigestKey(
                    TestManifestInput(),
                    privacyKey);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(privacyKey);
            }

            JournalState state = initialized.State;
            StoredManifest manifest = state.Manifest;
            string manifestSha256 = state.ManifestSha256;
            ReceiptOperatorFacade facade = ReceiptOperatorFacade.CreateForSelfTest(scope.Store);
            void Append(string kind, JsonElement payload)
            {
                state = scope.Store.Append(new AppendRequest(TestRunId, kind, payload)).State;
            }
            void StartMutation(string forward, string inverse)
            {
                Append(
                    "mutation-started",
                    MutationStartedPayload(
                        forward,
                        inverse,
                        $"operator-asset-invariant-{forward}-started"));
            }
            void CompleteMutation(string forward, string inverse)
            {
                StartMutation(forward, inverse);
                Append(
                    "mutation-complete",
                    MutationCompletedPayload(
                        forward,
                        inverse,
                        $"operator-asset-invariant-{forward}-complete",
                        pass: true,
                        manifest,
                        manifestSha256));
            }
            void CompleteCertificate()
            {
                CompleteMutation("create-test-certificate", "remove-test-certificate");
            }
            void CompleteSignedAssets()
            {
                CompleteCertificate();
                CompleteMutation("create-signed-assets", "remove-signed-assets");
                CreatePartialPackageDirectoryForSelfTest(scope, "package", fileCount: 3);
                Append("signed-assets", SignedAssetsPayload(manifest));
            }
            void CompleteBitLocker()
            {
                CompleteSignedAssets();
                Append("security-readback", SecurityPayload("pre-security", manifest: manifest));
                CompleteMutation("suspend-bitlocker", "resume-bitlocker");
                Append(
                    "security-readback",
                    SecurityPayload("bitlocker-suspended", manifest: manifest));
            }
            void CompleteSecureBoot()
            {
                CompleteBitLocker();
                CompleteMutation("disable-secure-boot", "enable-secure-boot");
                Append(
                    "security-readback",
                    SecurityPayload("secure-boot-off", manifest: manifest));
            }

            switch (fixture)
            {
                case OperatorAssetInvariantAbortFixture.BeforeMutation:
                    break;
                case OperatorAssetInvariantAbortFixture.Certificate:
                    StartMutation("create-test-certificate", "remove-test-certificate");
                    break;
                case OperatorAssetInvariantAbortFixture.SignedAssets:
                    CompleteCertificate();
                    StartMutation("create-signed-assets", "remove-signed-assets");
                    break;
                case OperatorAssetInvariantAbortFixture.BitLocker:
                    CompleteSignedAssets();
                    Append(
                        "security-readback",
                        SecurityPayload("pre-security", manifest: manifest));
                    StartMutation("suspend-bitlocker", "resume-bitlocker");
                    break;
                case OperatorAssetInvariantAbortFixture.SecureBoot:
                    CompleteBitLocker();
                    StartMutation("disable-secure-boot", "enable-secure-boot");
                    break;
                case OperatorAssetInvariantAbortFixture.TestSigning:
                    CompleteSecureBoot();
                    StartMutation("enable-testsigning", "restore-testsigning");
                    break;
                default:
                    throw new ArgumentOutOfRangeException(nameof(fixture));
            }

            facade.DeleteDigestKey();
            return new OperatorJournalAbortStoreScope(scope, facade);
        }
        catch
        {
            scope.Dispose();
            throw;
        }
    }

    internal static OperatorJournalAbortStoreScope
        CreateJournalAbortStoreForOperatorSelfTest(OperatorJournalAbortFixture fixture)
    {
        TempStoreScope scope = new();
        try
        {
            byte[] privacyKey = Enumerable.Range(96, 32)
                .Select(static value => (byte)value).ToArray();
            StoreOutcome initialized;
            try
            {
                initialized = scope.Store.InitializeWithDigestKey(
                    TestManifestInput(),
                    privacyKey);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(privacyKey);
            }

            JournalState state = initialized.State;
            StoredManifest manifest = state.Manifest;
            string manifestSha256 = state.ManifestSha256;
            ReceiptOperatorFacade facade = ReceiptOperatorFacade.CreateForSelfTest(scope.Store);
            void Append(string kind, JsonElement payload)
            {
                state = scope.Store.Append(new AppendRequest(TestRunId, kind, payload)).State;
            }
            void AppendMutation(string forward, string inverse, bool pass = true)
            {
                Append(
                    "mutation-started",
                    MutationStartedPayload(
                        forward,
                        inverse,
                        $"operator-abort-{forward}-started"));
                Append(
                    "mutation-complete",
                    MutationCompletedPayload(
                        forward,
                        inverse,
                        $"operator-abort-{forward}-complete",
                        pass,
                        manifest,
                        manifestSha256));
            }
            void AdvanceToInstallWindowStart()
            {
                AppendMutation("create-test-certificate", "remove-test-certificate");
                AppendMutation("create-signed-assets", "remove-signed-assets");
                CreatePartialPackageDirectoryForSelfTest(scope, "package", fileCount: 3);
                Append("signed-assets", SignedAssetsPayload(manifest));
                Append("security-readback", SecurityPayload("pre-security"));
                AppendMutation("suspend-bitlocker", "resume-bitlocker");
                Append("security-readback", SecurityPayload("bitlocker-suspended"));
                AppendMutation("disable-secure-boot", "enable-secure-boot");
                Append("security-readback", SecurityPayload("secure-boot-off"));
                AppendMutation("enable-testsigning", "restore-testsigning");
                Append("security-readback", SecurityPayload("testsigning-on"));
                Append("install-window-start", InstallWindowStartPayload(manifest));
            }

            switch (fixture)
            {
                case OperatorJournalAbortFixture.FailureRecorded:
                    AppendMutation(
                        "create-test-certificate",
                        "remove-test-certificate",
                        pass: false);
                    break;
                case OperatorJournalAbortFixture.InterruptedInstallWindow:
                    AdvanceToInstallWindowStart();
                    break;
                case OperatorJournalAbortFixture.InterruptedTrial:
                    AdvanceToInstallWindowStart();
                    AppendMutation("create-root-device", "remove-root-device");
                    AppendMutation("install-driver-package", "delete-driver-package");
                    facade.CreateEndpointSelector(
                        ExpectedDeviceInstanceId(TestRunId),
                        "oem42.inf");
                    Append("install-selector", InstallSelectorPayload(manifest));
                    Append("post-install-probe", ProbePayload(1, state));
                    Append("post-install-probe", ProbePayload(2, state));
                    Append("install-window-complete", InstallWindowCompletePayload(manifest));
                    TrialDefinition trial = TrialMatrix.All[0];
                    Append(
                        "observer-ready",
                        ObserverReadyPayload(
                            trial,
                            state.CommonProofBindingSha256,
                            pass: true,
                            manifest: manifest,
                            manifestSha256: manifestSha256));
                    break;
                default:
                    throw new ArgumentOutOfRangeException(nameof(fixture));
            }

            return new OperatorJournalAbortStoreScope(scope, facade);
        }
        catch
        {
            scope.Dispose();
            throw;
        }
    }

    internal enum OperatorOrdinaryRollbackAmbiguityFixture
    {
        RootDevice,
        DriverPackage,
        Certificate,
    }

    internal static OperatorJournalAbortStoreScope
        CreateOrdinaryRollbackAmbiguityStoreForOperatorSelfTest(
            OperatorOrdinaryRollbackAmbiguityFixture fixture)
    {
        OperatorJournalAbortStoreScope scope =
            CreateJournalAbortStoreForOperatorSelfTest(
                OperatorJournalAbortFixture.InterruptedTrial);
        try
        {
            _ = scope.Facade.Append("abort", AbortPayload("guard-failure"));

            string forward;
            string inverse;
            switch (fixture)
            {
                case OperatorOrdinaryRollbackAmbiguityFixture.RootDevice:
                    forward = "create-root-device";
                    inverse = "remove-root-device";
                    break;
                case OperatorOrdinaryRollbackAmbiguityFixture.DriverPackage:
                    AppendRollbackPair(
                        scope.Store,
                        "create-root-device",
                        "remove-root-device",
                        "operator-ordinary-root-rollback",
                        pass: true);
                    forward = "install-driver-package";
                    inverse = "delete-driver-package";
                    break;
                case OperatorOrdinaryRollbackAmbiguityFixture.Certificate:
                    AppendRollbackPair(
                        scope.Store,
                        "create-root-device",
                        "remove-root-device",
                        "operator-ordinary-root-rollback",
                        pass: true);
                    AppendRollbackPair(
                        scope.Store,
                        "install-driver-package",
                        "delete-driver-package",
                        "operator-ordinary-package-rollback",
                        pass: true);
                    forward = "create-test-certificate";
                    inverse = "remove-test-certificate";
                    break;
                default:
                    throw new ArgumentOutOfRangeException(nameof(fixture));
            }

            JsonElement selector = scope.Store.Verify(TestRunId).State
                .ReadExactActiveRollbackSelector(forward);
            _ = scope.Facade.Append(
                "rollback-attempt",
                RollbackAttemptPayload(
                    forward,
                    inverse,
                    $"operator-ordinary-{inverse}-pending-attempt",
                    selectorOverride: selector));
            return scope;
        }
        catch
        {
            scope.Dispose();
            throw;
        }
    }

    internal enum OperatorSignedAssetsRollbackFixture
    {
        Ready,
        PartialDeleteFailure,
        ResultCommitAfterRename,
        PendingAttemptAfterDelete,
    }

    internal static OperatorSignedAssetsRollbackStoreScope
        CreateSecurityRestorationStoreForOperatorSelfTest()
    {
        TempStoreScope scope = new();
        try
        {
            byte[] privacyKey = Enumerable.Range(160, 32)
                .Select(static value => (byte)value).ToArray();
            StoreOutcome initialized;
            try
            {
                initialized = scope.Store.InitializeWithDigestKey(
                    TestManifestInput(),
                    privacyKey);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(privacyKey);
            }

            JournalState state = initialized.State;
            StoredManifest manifest = state.Manifest;
            string manifestSha256 = state.ManifestSha256;
            void Append(string kind, JsonElement payload)
            {
                state = scope.Store.Append(new AppendRequest(TestRunId, kind, payload)).State;
            }
            void AppendMutation(string forward, string inverse)
            {
                Append(
                    "mutation-started",
                    MutationStartedPayload(
                        forward,
                        inverse,
                        $"operator-security-{forward}-started"));
                Append(
                    "mutation-complete",
                    MutationCompletedPayload(
                        forward,
                        inverse,
                        $"operator-security-{forward}-complete",
                        pass: true,
                        manifest,
                        manifestSha256));
            }

            AppendMutation("create-test-certificate", "remove-test-certificate");
            AppendMutation("create-signed-assets", "remove-signed-assets");
            CreatePartialPackageDirectoryForSelfTest(scope, "package", fileCount: 3);
            Append("signed-assets", SignedAssetsPayload(manifest));
            Append("security-readback", SecurityPayload("pre-security", manifest: manifest));
            AppendMutation("suspend-bitlocker", "resume-bitlocker");
            Append(
                "security-readback",
                SecurityPayload("bitlocker-suspended", manifest: manifest));
            AppendMutation("disable-secure-boot", "enable-secure-boot");
            Append(
                "security-readback",
                SecurityPayload("secure-boot-off", manifest: manifest));
            AppendMutation("enable-testsigning", "restore-testsigning");
            Append(
                "security-readback",
                SecurityPayload("testsigning-on", manifest: manifest));
            Append("abort", AbortPayload("guard-failure"));
            AppendRollbackPair(
                scope.Store,
                "create-test-certificate",
                "remove-test-certificate",
                "operator-security-certificate-rollback",
                pass: true,
                manifest,
                manifestSha256);

            ReceiptOperatorFacade facade = ReceiptOperatorFacade.CreateForSelfTest(scope.Store);
            return new OperatorSignedAssetsRollbackStoreScope(scope, facade);
        }
        catch
        {
            scope.Dispose();
            throw;
        }
    }

    internal static OperatorSignedAssetsRollbackStoreScope
        CreateSignedAssetsRollbackStoreForOperatorSelfTest(
            OperatorSignedAssetsRollbackFixture fixture)
    {
        TempStoreScope scope = new();
        try
        {
            byte[] privacyKey = Enumerable.Range(128, 32)
                .Select(static value => (byte)value).ToArray();
            StoreOutcome initialized;
            try
            {
                initialized = scope.Store.InitializeWithDigestKey(
                    TestManifestInput(),
                    privacyKey);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(privacyKey);
            }

            JournalState state = initialized.State;
            StoredManifest manifest = state.Manifest;
            string manifestSha256 = state.ManifestSha256;
            void Append(string kind, JsonElement payload)
            {
                state = scope.Store.Append(new AppendRequest(TestRunId, kind, payload)).State;
            }
            void AppendMutation(string forward, string inverse)
            {
                Append(
                    "mutation-started",
                    MutationStartedPayload(
                        forward,
                        inverse,
                        $"operator-signed-assets-{forward}-started"));
                Append(
                    "mutation-complete",
                    MutationCompletedPayload(
                        forward,
                        inverse,
                        $"operator-signed-assets-{forward}-complete",
                        pass: true,
                        manifest,
                        manifestSha256));
            }

            AppendMutation("create-test-certificate", "remove-test-certificate");
            AppendMutation("create-signed-assets", "remove-signed-assets");
            CreatePartialPackageDirectoryForSelfTest(scope, "package", fileCount: 3);
            Append("abort", AbortPayload("guard-failure"));
            AppendRollbackPair(
                scope.Store,
                "create-test-certificate",
                "remove-test-certificate",
                "operator-signed-assets-certificate-rollback",
                pass: true,
                manifest,
                manifestSha256);

            ReceiptOperatorFacade facade = ReceiptOperatorFacade.CreateForSelfTest(scope.Store);
            switch (fixture)
            {
                case OperatorSignedAssetsRollbackFixture.Ready:
                    break;
                case OperatorSignedAssetsRollbackFixture.PartialDeleteFailure:
                    scope.Store.PackageCrashPoint = AtomicPackageCrashPoint.AfterFirstDelete;
                    break;
                case OperatorSignedAssetsRollbackFixture.ResultCommitAfterRename:
                    scope.Store.SetAfterSignedPackageDeleteForSelfTest(
                        () => scope.Store.CrashPoint =
                            AtomicWriteCrashPoint.AfterAtomicRename);
                    break;
                case OperatorSignedAssetsRollbackFixture.PendingAttemptAfterDelete:
                {
                    JsonElement selector = scope.Store.Verify(TestRunId).State
                        .ReadExactActiveRollbackSelector("create-signed-assets");
                    Append(
                        "rollback-attempt",
                        RollbackAttemptPayload(
                            "create-signed-assets",
                            "remove-signed-assets",
                            "operator-signed-assets-pending-attempt",
                            manifest,
                            manifestSha256,
                            selector));
                    facade.DeleteSignedPackage();
                    break;
                }
                default:
                    throw new ArgumentOutOfRangeException(nameof(fixture));
            }

            return new OperatorSignedAssetsRollbackStoreScope(scope, facade);
        }
        catch
        {
            scope.Dispose();
            throw;
        }
    }

    internal sealed class OperatorJournalAbortStoreScope : IDisposable
    {
        private readonly TempStoreScope _scope;

        internal OperatorJournalAbortStoreScope(
            TempStoreScope scope,
            ReceiptOperatorFacade facade)
        {
            _scope = scope;
            Facade = facade;
        }

        internal ReceiptOperatorFacade Facade { get; }

        internal ReceiptStore Store => _scope.Store;

        internal int RecordCount => _scope.RecordCount;

        public void Dispose() => _scope.Dispose();
    }

    internal sealed class OperatorSignedAssetsRollbackStoreScope : IDisposable
    {
        private readonly TempStoreScope _scope;

        internal OperatorSignedAssetsRollbackStoreScope(
            TempStoreScope scope,
            ReceiptOperatorFacade facade)
        {
            _scope = scope;
            Facade = facade;
        }

        internal ReceiptOperatorFacade Facade { get; }

        internal ReceiptStore Store => _scope.Store;

        internal int RecordCount => _scope.RecordCount;

        public void Dispose() => _scope.Dispose();
    }

    internal sealed class SuccessfulSealedStoreScope : IDisposable
    {
        private readonly TempStoreScope _scope;

        internal SuccessfulSealedStoreScope(
            TempStoreScope scope,
            ReceiptOperatorFacade facade)
        {
            _scope = scope;
            Facade = facade;
        }

        internal ReceiptOperatorFacade Facade { get; }

        internal ReceiptStore Store => _scope.Store;

        internal string RootPath => _scope.RootPath;

        public void Dispose() => _scope.Dispose();
    }

    internal sealed class SuccessfulFinalRestorationStoreScope : IDisposable
    {
        private readonly TempStoreScope _scope;

        internal SuccessfulFinalRestorationStoreScope(
            TempStoreScope scope,
            ReceiptOperatorFacade facade)
        {
            _scope = scope;
            Facade = facade;
        }

        internal ReceiptOperatorFacade Facade { get; }

        internal ReceiptStore Store => _scope.Store;

        internal int RecordCount => _scope.RecordCount;

        public void Dispose() => _scope.Dispose();
    }

    internal sealed class TempStoreScope : IDisposable
    {
        private readonly string _top;

        internal TempStoreScope(string runId = TestRunId)
        {
            _top = Path.Combine(
                Path.GetTempPath(),
                $"Wvac.ProtectedReceipts.SelfTest.{Guid.NewGuid():N}");
            string root = Path.Combine(_top, "manual");
            Store = new ReceiptStore(root, production: false);
            RootPath = root;
            RunPath = Path.Combine(root, runId);
        }

        internal ReceiptStore Store { get; }

        internal string RootPath { get; }

        internal string RunPath { get; }

        internal int RecordCount => Directory.GetFiles(
            Path.Combine(RunPath, "records"),
            "*.json",
            SearchOption.TopDirectoryOnly).Length;

        internal void AddValidAssets()
        {
            string assets = Path.Combine(RunPath, "assets");
            string digestKey = Path.Combine(assets, "digest-key.dpapi");
            File.WriteAllBytes(digestKey, [1, 2, 3]);
            ProtectedAcl.ProtectFile(digestKey);
            string selector = Path.Combine(assets, "endpoint-selector.v1.json");
            File.WriteAllText(selector, "{}", new UTF8Encoding(false));
            ProtectedAcl.ProtectFile(selector);
            string package = Path.Combine(assets, "package");
            Directory.CreateDirectory(package);
            ProtectedAcl.ProtectDirectory(package);
            foreach (string name in new[] { "VirtualAudioCable.inf", "wvac.sys", "wvac.cat" })
            {
                string file = Path.Combine(package, name);
                File.WriteAllBytes(file, [4, 5, 6]);
                ProtectedAcl.ProtectFile(file);
            }
        }

        internal string RecordPath(int sequence)
        {
            return Path.Combine(RunPath, "records", $"{sequence:D10}.json");
        }

        public void Dispose()
        {
            if (!Directory.Exists(_top))
            {
                return;
            }

            string temp = Path.GetFullPath(Path.GetTempPath())
                .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar) +
                Path.DirectorySeparatorChar;
            string full = Path.GetFullPath(_top);
            if (!full.StartsWith(temp, StringComparison.OrdinalIgnoreCase) ||
                !Path.GetFileName(full).StartsWith(
                    "Wvac.ProtectedReceipts.SelfTest.",
                    StringComparison.Ordinal))
            {
                throw new InvalidOperationException();
            }

            PathGuard.RequireNoReparseComponents(full);
            Directory.Delete(full, recursive: true);
            Require(!Directory.Exists(full));
        }
    }

    private static ApprovalGrantV2 ActivatedApproval(
        ManifestV2.ValidatedPreflightV2 validated)
    {
        ApprovalGrantV2 approval =
            ApprovalGrantV2.IssueForTrustedSelfTestAuthority(validated);
        Require(approval.TryActivate(validated));
        return approval;
    }

    internal const string TestRunId = "e5075e8b-e606-4f56-9c92-1d879cf36910";
}
