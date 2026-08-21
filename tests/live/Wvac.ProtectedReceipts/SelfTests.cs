using System.Security.Cryptography;
using System.Security.AccessControl;
using System.Security.Principal;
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
            TestCanonicalTrialMatrixAndRecordSizeBound();
            TestCurrentUserDpapiRoundTripAndTamper();
            TestReparseGuardSeam();
            TestExistingRootReparseRejectedBeforeAclMutation();
            TestStateMachineRejectsWrongFirstTransition();
            TestStoreRoundTripAbortSealAndConcurrentWriter();
            TestStoreDurablyClosesForwardOnRejectedAppend();
            TestNearMaximumRejectedRequestLeavesReadableIntent();
            TestAppendIntentProtocolRejectsMalformedPairs();
            TestTerminalMutationCompleteIntentRecoversEverySelector();
            TestMutationCompleteIntentTamperAndCrashBoundaries();
            TestConservativeRunDetectionFailsClosed();
            TestStoreRejectsDpapiAndAclTamper();
            TestStoreRejectsAtomicCrashAndJournalDamage();
            TestStoreRejectsCrossRunReplay();
            TestStrictSelectorProbeAndEnvelopeBindings();
            TestTransitionTrialReceiptIndexAndRestorationContract();
            TestRollbackFailuresDoNotBlockIndependentRestoration();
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
            1;
        int derivedRollbackAndSealRecords =
            ContractConstants.MutationPairs.Length + 3 + 1 + 1 + 1;
        Require(derivedForwardAppends == ContractConstants.MaximumForwardLifecycleAppends);
        Require(derivedRollbackAndSealRecords == ContractConstants.MaximumRollbackAndSealRecords);
        Require(ContractConstants.MaximumSuccessfulLifecycleRecords == 168);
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

        Dictionary<string, object?> missingPin = InitializeEnvelope(TestManifestInput());
        Dictionary<string, object?> manifest = (Dictionary<string, object?>)missingPin["manifest"]!;
        Dictionary<string, string> pins = new(
            (IReadOnlyDictionary<string, string>)manifest["toolPins"]!,
            StringComparer.Ordinal);
        pins.Remove("protectedReceipts");
        manifest["toolPins"] = pins;
        ExpectReason(() => InitializeRequest.Parse(JsonBytes(missingPin)), Reason.InvalidRequest);

        Dictionary<string, object?> wrongMatrix = InitializeEnvelope(TestManifestInput());
        ((Dictionary<string, object?>)wrongMatrix["manifest"]!)["trialMatrixSha256"] =
            Hash("wrong-trial-matrix");
        ExpectReason(() => InitializeRequest.Parse(JsonBytes(wrongMatrix)), Reason.InvalidRequest);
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
        scope.Store.Append(new AppendRequest(
            TestRunId,
            "rollback-action",
            RollbackPayload(
                "create-test-certificate",
                "remove-test-certificate",
                "certificate-removed",
                pass: true,
                initialized.State.Manifest,
                initialized.State.ManifestSha256)));
        scope.Store.Append(new AppendRequest(TestRunId, "final-restoration", FinalRestorationPayload(TestStoredManifest())));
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
                FinalRestorationPayload(manifest)));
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
                    "rollback-action",
                    RollbackPayload(
                        "create-test-certificate",
                        "remove-test-certificate",
                        "must-not-use-invalid-selector",
                        pass: true,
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
            failedCompletion.Store.Append(new AppendRequest(
                TestRunId,
                "rollback-action",
                RollbackPayload(
                    "create-test-certificate",
                    "remove-test-certificate",
                    "failed-completion-exact-rollback",
                    pass: true,
                    manifest,
                    initialized.State.ManifestSha256)));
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
            commitRename.Store.Append(new AppendRequest(
                TestRunId,
                "rollback-action",
                RollbackPayload(
                    "create-test-certificate",
                    "remove-test-certificate",
                    "full-intent-commit-rename-rollback",
                    pass: true,
                    manifest,
                    initialized.State.ManifestSha256)));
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
        JsonElement badRestoration = StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["baselineFirstSha256"] = complete.Manifest.BaselineSha256,
            ["baselineSecondSha256"] = Hash("drifted-baseline"),
            ["residueFirstSha256"] = complete.Manifest.InitialResidueSha256,
            ["residueSecondSha256"] = complete.Manifest.InitialResidueSha256,
            ["defaultAndInventoryMatch"] = true,
            ["securityMatch"] = true,
            ["residueClean"] = true,
            ["canonicalPackageBindingSha256"] = BindingDigests.Package(complete.Manifest),
            ["sourceClean"] = true,
            ["ordinaryAudioSmokeSha256"] = Hash("ordinary-audio-smoke"),
            ["ordinaryAudioSmokePass"] = true,
            ["pass"] = true,
        });
        ExpectReason(() => complete.Apply("final-restoration", badRestoration), Reason.TransitionRejected);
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
        state.Apply(
            "rollback-action",
            RollbackPayload("create-root-device", "remove-root-device", "device-unresolved", pass: false));
        state.Apply(
            "rollback-action",
            RollbackPayload("install-driver-package", "delete-driver-package", "package-removed", pass: true));
        state.Apply(
            "rollback-action",
            RollbackPayload("create-test-certificate", "remove-test-certificate", "certificate-removed", pass: true));
        state.Apply(
            "rollback-action",
            RollbackPayload("create-signed-assets", "remove-signed-assets", "assets-removed", pass: true));
        state.Apply(
            "rollback-action",
            RollbackPayload("enable-testsigning", "restore-testsigning", "testsigning-restored", pass: true));
        state.Apply("security-readback", SecurityPayload("testsigning-restored", pass: false));
        state.Apply(
            "rollback-action",
            RollbackPayload("disable-secure-boot", "enable-secure-boot", "secure-boot-restored", pass: true));
        state.Apply("security-readback", SecurityPayload("secure-boot-on"));
        state.Apply(
            "rollback-action",
            RollbackPayload("suspend-bitlocker", "resume-bitlocker", "bitlocker-restored", pass: true));
        state.Apply("security-readback", SecurityPayload("bitlocker-on"));
        ExpectReason(
            () => state.Apply(
                "rollback-action",
                RollbackPayload(
                    "create-root-device",
                    "remove-root-device",
                    "device-retry-removed",
                    pass: true)),
            Reason.TransitionRejected);
        Require(!state.ForwardAllowed && state.RestorationRequired);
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

        state.Apply(
            "rollback-action",
            RollbackPayload(
                "create-test-certificate",
                "remove-test-certificate",
                "certificate-removed",
                pass: true));
        state.Apply(
            "rollback-action",
            RollbackPayload(
                "create-signed-assets",
                "remove-signed-assets",
                "assets-removed",
                pass: true));
        state.Apply(
            "rollback-action",
            RollbackPayload(
                "enable-testsigning",
                "restore-testsigning",
                "testsigning-restored",
                pass: true));
        state.Apply("security-readback", SecurityPayload("testsigning-restored"));
        state.Apply(
            "rollback-action",
            RollbackPayload(
                "disable-secure-boot",
                "enable-secure-boot",
                "secure-boot-restored",
                pass: true));
        state.Apply("security-readback", SecurityPayload("secure-boot-on"));
        state.Apply(
            "rollback-action",
            RollbackPayload(
                "suspend-bitlocker",
                "resume-bitlocker",
                "bitlocker-restored",
                pass: true));
        state.Apply("security-readback", SecurityPayload("bitlocker-on"));
        Require(state.RestorationRequired && !state.ForwardAllowed);
        ExpectReason(
            () => state.Apply("final-restoration", FinalRestorationPayload(state.Manifest)),
            Reason.TransitionRejected);
        ExpectReason(() => state.CreateSealPayload(), Reason.TransitionRejected);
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
        ApplyMutationPair(state, "create-root-device", "remove-root-device");
        ApplyMutationPair(state, "install-driver-package", "delete-driver-package");
    }

    private static void ApplyMutationPair(JournalState state, string forward, string inverse)
    {
        state.Apply("mutation-started", MutationStartedPayload(forward, inverse, $"{forward}-started"));
        state.Apply("mutation-complete", MutationCompletedPayload(forward, inverse, $"{forward}-complete", pass: true));
    }

    private static HashSet<string> AdvanceStoreToMutationStarted(
        TempStoreScope scope,
        StoredManifest manifest,
        string manifestSha256,
        string targetForward)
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

            if (forward == "create-signed-assets")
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
        (string Forward, string Inverse, string? SecurityPhase)[] order =
        [
            ("create-root-device", "remove-root-device", null),
            ("install-driver-package", "delete-driver-package", null),
            ("create-test-certificate", "remove-test-certificate", null),
            ("create-signed-assets", "remove-signed-assets", null),
            ("enable-testsigning", "restore-testsigning", "testsigning-restored"),
            ("disable-secure-boot", "enable-secure-boot", "secure-boot-on"),
            ("suspend-bitlocker", "resume-bitlocker", "bitlocker-on"),
        ];
        foreach ((string forward, string inverse, string? securityPhase) in order)
        {
            if (!active.Contains(forward))
            {
                continue;
            }

            scope.Store.Append(new AppendRequest(
                TestRunId,
                "rollback-action",
                RollbackPayload(
                    forward,
                    inverse,
                    $"{inverse}-recovered-selector",
                    pass: true,
                    manifest,
                    manifestSha256)));
            if (securityPhase is not null)
            {
                scope.Store.Append(new AppendRequest(
                    TestRunId,
                    "security-readback",
                    SecurityPayload(securityPhase)));
            }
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
        (string Forward, string Inverse, string? SecurityPhase)[] order =
        [
            ("create-root-device", "remove-root-device", null),
            ("install-driver-package", "delete-driver-package", null),
            ("create-test-certificate", "remove-test-certificate", null),
            ("create-signed-assets", "remove-signed-assets", null),
            ("enable-testsigning", "restore-testsigning", "testsigning-restored"),
            ("disable-secure-boot", "enable-secure-boot", "secure-boot-on"),
            ("suspend-bitlocker", "resume-bitlocker", "bitlocker-on"),
        ];
        foreach ((string forward, string inverse, string? phase) in order)
        {
            state.Apply("rollback-action", RollbackPayload(forward, inverse, $"{inverse}-complete", pass: true));
            if (phase is not null)
            {
                state.Apply("security-readback", SecurityPayload(phase));
            }
        }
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
        JsonElement selector = MutationSelectorObject(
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

    private static JsonElement RollbackPayload(
        string forward,
        string inverse,
        string evidence,
        bool pass,
        StoredManifest? manifest = null,
        string? manifestSha256 = null)
    {
        StoredManifest selectedManifest = manifest ?? TestStoredManifest();
        JsonElement selector = MutationSelectorObject(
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
            ["pass"] = pass,
        });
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
            ["certificateKeyContainerSha256"] = Hash("certificate-container"),
            ["certificateStoreSetSha256"] = Hash("certificate-stores"),
            ["dpapiEnvelopeSha256"] = Hash("dpapi-envelope"),
            ["pass"] = true,
        });
    }

    private static JsonElement SecurityPayload(string phase, bool pass = true)
    {
        string digest = Hash($"security-{phase}");
        return StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["phase"] = phase,
            ["firstSha256"] = digest,
            ["secondSha256"] = digest,
            ["stable"] = true,
            ["pass"] = pass,
        });
    }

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
                ["keyContainerSha256"] = Hash("certificate-container"),
                ["storeSetSha256"] = Hash("certificate-stores"),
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
                ["baselineReadbackSha256"] = Hash("bitlocker-baseline"),
                ["baselineProtection"] = "On",
            },
            "disable-secure-boot" => new Dictionary<string, object?>
            {
                ["baselineReadbackSha256"] = Hash("secure-boot-baseline"),
                ["baselineEnabled"] = true,
            },
            "enable-testsigning" => new Dictionary<string, object?>
            {
                ["baselineReadbackSha256"] = Hash("testsigning-baseline"),
                ["elementPresent"] = false,
                ["elementValue"] = null,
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

    private static string ExpectedDeviceInstanceId(string runId) =>
        "ROOT\\FUKAMINVIRTUALAUDIOCABLE\\WVAC_" +
        runId.Replace("-", string.Empty, StringComparison.Ordinal).ToUpperInvariant();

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
        string? readyReceiptLabel = null)
    {
        string runSetId = observerRunLabel ?? ObserverRunSetId(trial.Order);
        JsonElement receipt = ObserverReadyReceiptObject(trial, binding, runSetId, pass);
        if (readyReceiptLabel is not null)
        {
            TrialDefinition receiptTrial = readyReceiptLabel == "ready-1"
                ? TrialMatrix.All[0]
                : trial;
            receipt = ObserverReadyReceiptObject(receiptTrial, binding, runSetId, pass);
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
        bool pass)
    {
        JsonElement receipt = VerifyReceiptObject(trial, binding, attestation, pass);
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
        bool pass)
    {
        string runSetId = ObserverRunSetId(trial.Order);
        JsonElement receipt = ObserverReceiptObject(trial, binding, runSetId, pass);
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
        bool pass)
    {
        return StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["schema"] = ContractConstants.ObserverReadyReceiptSchema,
            ["binding"] = TrialBindingObject(binding),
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
        bool pass)
    {
        string status = pass ? "verify_pass" : "runtime_failure";
        int exitCode = pass ? 0 : 8;
        return StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["schema"] = ContractConstants.VerifyReceiptSchema,
            ["binding"] = TrialBindingObject(binding),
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
        bool pass)
    {
        string status = pass ? "PASS" : "FAIL";
        int exitCode = pass ? 0 : 3;
        JsonElement ready = ObserverReadyReceiptObject(trial, binding, runSetId, pass: true);
        return StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["schema"] = ContractConstants.ObserverReceiptSchema,
            ["binding"] = TrialBindingObject(binding),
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

    private static Dictionary<string, object?> TrialBindingObject(string binding)
    {
        StoredManifest manifest = TestStoredManifest();
        JsonElement selector = InstallEndpointSelector(manifest);
        return new Dictionary<string, object?>
        {
            ["schema"] = ContractConstants.ReceiptBindingSchema,
            ["runId"] = manifest.RunId,
            ["manifestSha256"] = ManifestSha256(manifest),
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

    private static JsonElement FinalRestorationPayload(StoredManifest manifest)
    {
        return StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["baselineFirstSha256"] = manifest.BaselineSha256,
            ["baselineSecondSha256"] = manifest.BaselineSha256,
            ["residueFirstSha256"] = manifest.InitialResidueSha256,
            ["residueSecondSha256"] = manifest.InitialResidueSha256,
            ["defaultAndInventoryMatch"] = true,
            ["securityMatch"] = true,
            ["residueClean"] = true,
            ["canonicalPackageBindingSha256"] = BindingDigests.Package(manifest),
            ["sourceClean"] = true,
            ["ordinaryAudioSmokeSha256"] = Hash("ordinary-audio-smoke"),
            ["ordinaryAudioSmokePass"] = true,
            ["pass"] = true,
        });
    }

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

    internal static ManifestInput TestManifestInput(string runId = TestRunId)
    {
        return new ManifestInput(
            runId,
            "1".PadLeft(40, '1'),
            "2".PadLeft(40, '2'),
            HashMap(ContractConstants.PackageNames, 'a'),
            HashMap(ContractConstants.ToolPinNames, '1'),
            Digest('b'),
            Digest('c'),
            Digest('d'),
            TrialMatrix.CanonicalSha256);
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
            input.TargetScopeSha256,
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
                ["sourceCommit"] = input.SourceCommit,
                ["sourceTree"] = input.SourceTree,
                ["sourceClean"] = true,
                ["packageSha256"] = input.PackageSha256,
                ["toolPins"] = input.ToolPins,
                ["targetScopeSha256"] = input.TargetScopeSha256,
                ["baselineSha256"] = input.BaselineSha256,
                ["initialResidueSha256"] = input.InitialResidueSha256,
                ["trialMatrixSha256"] = input.TrialMatrixSha256,
            },
        };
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

    private sealed class TempStoreScope : IDisposable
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

    internal const string TestRunId = "e5075e8b-e606-4f56-9c92-1d879cf36910";
}
