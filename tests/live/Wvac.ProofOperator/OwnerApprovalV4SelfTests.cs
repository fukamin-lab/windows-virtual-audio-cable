using System.Security.Cryptography;
using System.Diagnostics;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Wvac.ProtectedReceipts;

namespace Wvac.ProofOperator;

internal static class OwnerApprovalV4SelfTests
{
    private static readonly DateTimeOffset Now = new(
        2026, 8, 29, 0, 1, 0, TimeSpan.Zero);

    internal static void Run()
    {
        StrictIssuerVerifierAndTrustRootTests();
        ProductionAuthorityWiringTests();
        ProductionAdmissionFailureTests();
        DurableSingleUseProcessRaceCrashAndRestartTests();
        CrashBurnExpiryAndRevocationTests();
        InitializationAuthorizationBoundaryTests();
        ProtectedJournalInitializationAdapterTests();
        IncompleteProtectedJournalInitializationRecoveryV4Tests();
        PinnedTrustRevocationInterleavingTests();
        AuditAbsenceTests();
        Require(ReferenceEquals(
            UnavailableApprovalAuthority.Instance,
            UnavailableApprovalAuthority.Instance));
    }

    private static void ProductionAuthorityWiringTests()
    {
        using ECDsa ownerKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] publicKey = ownerKey.ExportSubjectPublicKeyInfo();
        using TempApprovalScope approvalScope = new(publicKey);
        byte[] privacyDigestKey = Enumerable.Range(97, 32)
            .Select(static value => (byte)value)
            .ToArray();
        try
        {
            const string runId = "f1111111-1111-4111-8111-111111111111";
            const string grantId = "f2222222-2222-4222-8222-222222222222";
            ManifestInput fixture = Wvac.ProtectedReceipts.SelfTests.TestManifestInput();
            JsonElement validationRequest = StrictJson.ToElement(
                new Dictionary<string, object?>
                {
                    ["schema"] = "WVAC_PROTECTED_PREFLIGHT_VALIDATION_REQUEST_V2",
                    ["approvedPinSetSha256"] = fixture.ApprovedPinSetSha256,
                    ["preflightEvidence"] = fixture.PreflightEvidence,
                });
            ManifestV2.ValidatedPreflightV2 validated =
                ManifestV2.ValidatedPreflightV2.Parse(validationRequest);
            ManifestInput manifest = validated.Materialize(runId);
            JsonElement firstPin = manifest.PreflightEvidence.GetProperty("pinSamples")[0];
            PreapprovalEvidence preapproval = new(
                manifest.SourceCommit,
                manifest.SourceTree,
                firstPin.GetProperty("observerSourceCommit").GetString()!,
                firstPin.GetProperty("observerSourceTree").GetString()!,
                manifest.ApprovedPinSetSha256,
                manifest.TrialMatrixSha256,
                Digest('e'));
            OwnerApprovalSigningRequestV4 signingRequest =
                OwnerApprovalSigningRequestV4.Create(preapproval, runId);
            Require(signingRequest.RunId == runId);
            Require(signingRequest.TargetScopeSha256 == manifest.TargetScopeSha256);
            Require(signingRequest.PreapprovalEvidenceSha256 !=
                manifest.PreflightEvidenceSha256);

            DetachedOwnerGrantIssuanceV4 issuance = new(
                grantId,
                runId,
                Now.AddMinutes(-1),
                Now.AddMinutes(29));
            ExpectReason(
                () => DetachedOwnerGrantIssuerV4.Issue(
                    issuance with
                    {
                        RunId = "f5555555-5555-4555-8555-555555555555",
                    },
                    signingRequest,
                    approvalScope.TrustRootFile.Load(),
                    ownerKey,
                    Now),
                OperatorReason.ApprovalRequired);
            byte[] envelope = DetachedOwnerGrantIssuerV4.Issue(
                issuance,
                signingRequest,
                approvalScope.TrustRootFile.Load(),
                ownerKey,
                Now);
            try
            {
                OwnerApprovalSigningRequestV4 ingress =
                    DetachedOwnerGrantVerifierV4.ReadSigningRequest(envelope);
                Require(ingress.Matches(signingRequest));
                using TempJournalScope journalScope = new();
                TestOwnerTrustAdmissionSourceV1 admissionSource =
                    CreateAdmittedSource(
                        approvalScope.TrustRootFile,
                        publicKey);
                IApprovalAuthority authority =
                    ProductionOwnerApprovalAuthorityV4.CreateForSelfTest(
                        approvalScope.TrustRootFile,
                        admissionSource,
                        new FixedOwnerApprovalClock(Now),
                        afterAdmissionForSelfTest: () =>
                        {
                            Require(admissionSource.SharedLeaseHeld);
                            Require(!admissionSource.TryStartExclusiveMutation());
                        },
                        beforeClaimForSelfTest: () =>
                        {
                            Require(admissionSource.SharedLeaseHeld);
                            Require(!admissionSource.TryStartExclusiveMutation());
                        },
                        configureLeaseForSelfTest: lease =>
                            lease.BeforeInitializationForSelfTest = () =>
                            {
                                Require(admissionSource.SharedLeaseHeld);
                                Require(!admissionSource.TryStartExclusiveMutation());
                            });
                RecordingNoMutationWorkflowDriver workflow = new();
                FixedRawPreflightCollector collector = new(
                    validationRequest,
                    privacyDigestKey);
                ProofOperatorService service = new(
                    journalScope.Facade,
                    collector,
                    workflow,
                    SafeProcessReader.Instance,
                    authority);
                using PreflightRequest request = new(
                    fixture.ApprovedPinSetSha256,
                    envelope);
                OperatorPublicResult result = service.PreflightAsync(
                    request,
                    CancellationToken.None).GetAwaiter().GetResult();
                Require(result.Ok && result.GatePassed && result.ForwardAllowed);
                Require(!result.SystemMutated);
                Require(workflow.CallCount == 0);
                Require(collector.CallCount == 1);
                Require(collector.KeyReference.All(static value => value == 0));
                Require(journalScope.Facade.Verify().RunId == runId);
                Require(!admissionSource.SharedLeaseHeld);
                Require(admissionSource.ExclusiveMutationAttempts == 3);
                Require(admissionSource.MutationsStarted == 0);
                Require(new OwnerGrantConsumptionStoreV1(
                    approvalScope.TrustRootFile,
                    new FixedOwnerApprovalClock(Now)).ReadAuditStatus(grantId) ==
                        OwnerGrantAuditStatus.ConsumedAudited);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(envelope);
            }

            byte[] oversized = new byte[DetachedOwnerGrantVerifierV4.MaximumEnvelopeBytes + 1];
            try
            {
                ExpectReason(
                    () => DetachedOwnerGrantVerifierV4.ReadSigningRequest(oversized),
                    OperatorReason.InvalidRequest);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(oversized);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(privacyDigestKey);
            CryptographicOperations.ZeroMemory(publicKey);
        }

        using ECDsa recoveryKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] recoveryPublicKey = recoveryKey.ExportSubjectPublicKeyInfo();
        using TempApprovalScope recoveryApprovalScope = new(recoveryPublicKey);
        using TempJournalScope recoveryJournalScope = new();
        byte[] recoveryPrivacyKey = Enumerable.Repeat((byte)0x5a, 32).ToArray();
        try
        {
            const string recoveryGrantId = "f3333333-3333-4333-8333-333333333333";
            const string recoveryRunId = "f4444444-4444-4444-8444-444444444444";
            ManifestInput fixture = Wvac.ProtectedReceipts.SelfTests.TestManifestInput();
            ManifestV2.ValidatedPreflightV2 validated =
                ManifestV2.ValidatedPreflightV2.Parse(StrictJson.ToElement(
                    new Dictionary<string, object?>
                    {
                        ["schema"] = "WVAC_PROTECTED_PREFLIGHT_VALIDATION_REQUEST_V2",
                        ["approvedPinSetSha256"] = fixture.ApprovedPinSetSha256,
                        ["preflightEvidence"] = fixture.PreflightEvidence,
                    }));
            DetachedOwnerGrantExpectationV4 expected = new(
                fixture.SourceCommit,
                fixture.SourceTree,
                fixture.PreflightEvidence.GetProperty("pinSamples")[0]
                    .GetProperty("observerSourceCommit").GetString()!,
                fixture.PreflightEvidence.GetProperty("pinSamples")[0]
                    .GetProperty("observerSourceTree").GetString()!,
                fixture.ApprovedPinSetSha256,
                Digest('e'),
                fixture.TrialMatrixSha256);
            byte[] envelope = Issue(
                recoveryApprovalScope,
                recoveryKey,
                expected,
                new DetachedOwnerGrantIssuanceV4(
                    recoveryGrantId,
                    recoveryRunId,
                    Now.AddMinutes(-1),
                    Now.AddMinutes(29)));
            try
            {
                FixedOwnerApprovalClock initialClock = new(Now);
                IApprovalAuthority authority =
                    ProductionOwnerApprovalAuthorityV4.CreateForSelfTest(
                        recoveryApprovalScope.TrustRootFile,
                        CreateAdmittedSource(
                            recoveryApprovalScope.TrustRootFile,
                            recoveryPublicKey),
                        initialClock);
                recoveryJournalScope.Store.AssetCrashPoint =
                    AtomicAssetCrashPoint.AfterAtomicRename;
                ExpectReceiptReason(
                    () => authority.InitializeOrRecover(
                        recoveryJournalScope.Facade,
                        validated,
                        recoveryPrivacyKey,
                    envelope),
                    Reason.StorageFailure);
                string incompleteFingerprint = DirectoryFingerprint(
                    recoveryJournalScope.RootPath);

                OwnerApprovalTrustRootV1 recoveryTrust =
                    recoveryApprovalScope.TrustRootFile.Load();
                VerifiedDetachedOwnerGrantV4 preparedGrant =
                    new DetachedOwnerGrantVerifierV4(
                        recoveryTrust,
                        new FixedOwnerApprovalClock(Now)).Verify(
                            envelope,
                            expected);
                OwnerGrantConsumptionStoreV1 preparedStore = new(
                    recoveryApprovalScope.TrustRootFile,
                    new FixedOwnerApprovalClock(Now));
                OwnerApprovalProtectedJournalInitializationRecoveryV4 preparedRecovery = new(
                    ReceiptOperatorFacade.CreateForSelfTest(new ReceiptStore(
                        recoveryJournalScope.RootPath,
                        production: false)),
                    validated,
                    preparedStore);
                DurablyConsumedOwnerGrantV4 preparedConsumed =
                    preparedRecovery.PrepareForAuthorizedRecovery(preparedGrant);
                ExpectReason(
                    () => preparedStore.Resume(
                        preparedGrant,
                        preparedConsumed with { ClaimSha256 = Digest('f') }),
                    OperatorReason.ApprovalRequired);
                Require(DirectoryFingerprint(recoveryJournalScope.RootPath) ==
                    incompleteFingerprint);

                FixedOwnerApprovalClock expiryRaceClock = new(Now);
                IApprovalAuthority expiryRaceAuthority =
                    ProductionOwnerApprovalAuthorityV4.CreateForSelfTest(
                        recoveryApprovalScope.TrustRootFile,
                        CreateAdmittedSource(
                            recoveryApprovalScope.TrustRootFile,
                            recoveryPublicKey),
                        expiryRaceClock,
                        afterVerifyBeforeAuthorizationForSelfTest: () =>
                            expiryRaceClock.Set(Now.AddMinutes(29), 2_000));
                ExpectReason(
                    () => expiryRaceAuthority.InitializeOrRecover(
                        ReceiptOperatorFacade.CreateForSelfTest(new ReceiptStore(
                            recoveryJournalScope.RootPath,
                            production: false)),
                        validated,
                        recoveryPrivacyKey,
                        envelope),
                    OperatorReason.ApprovalRequired);
                Require(DirectoryFingerprint(recoveryJournalScope.RootPath) ==
                    incompleteFingerprint);

                string currentTrustDigest = recoveryApprovalScope.TrustRootFile
                    .Load().TrustDocumentSha256;
                byte[] revokedTrust = recoveryApprovalScope.CreateTrustRootBytes(
                    recoveryPublicKey,
                    OwnerApprovalTrustRootV1.ActiveStatus,
                    [recoveryGrantId]);
                try
                {
                    OwnerApprovalTrustRootUpdateStatus? updateStatus = null;
                    TestOwnerTrustAdmissionSourceV1 recoveryAdmissionSource =
                        CreateAdmittedSource(
                            recoveryApprovalScope.TrustRootFile,
                            recoveryPublicKey);
                    IApprovalAuthority recoveryAuthority =
                        ProductionOwnerApprovalAuthorityV4.CreateForSelfTest(
                            recoveryApprovalScope.TrustRootFile,
                            recoveryAdmissionSource,
                            new FixedOwnerApprovalClock(Now),
                            configureLeaseForSelfTest: lease =>
                                lease.BeforeInitializationForSelfTest = () =>
                                {
                                    Require(recoveryAdmissionSource.SharedLeaseHeld);
                                    Require(!recoveryAdmissionSource
                                        .TryStartExclusiveMutation());
                                    updateStatus = OwnerApprovalTrustRootUpdaterV1.TryUpdate(
                                        recoveryApprovalScope.TrustRootFile,
                                        revokedTrust,
                                        currentTrustDigest);
                                });
                    RecoverySnapshot recovered = recoveryAuthority.InitializeOrRecover(
                        ReceiptOperatorFacade.CreateForSelfTest(new ReceiptStore(
                            recoveryJournalScope.RootPath,
                            production: false)),
                        validated,
                        recoveryPrivacyKey,
                        envelope);
                    Require(recovered.RunId == recoveryRunId);
                    Require(updateStatus ==
                        OwnerApprovalTrustRootUpdateStatus.BlockedByActiveLease);
                    Require(recoveryApprovalScope.TrustRootFile.Load()
                        .TrustDocumentSha256 == currentTrustDigest);
                    Require(!recoveryAdmissionSource.SharedLeaseHeld);
                    Require(recoveryAdmissionSource.ExclusiveMutationAttempts == 1);
                    Require(recoveryAdmissionSource.MutationsStarted == 0);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(revokedTrust);
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(envelope);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(recoveryPrivacyKey);
            CryptographicOperations.ZeroMemory(recoveryPublicKey);
        }
    }

    private static void ProductionAdmissionFailureTests()
    {
        using ECDsa ownerKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] publicKey = ownerKey.ExportSubjectPublicKeyInfo();
        using TempApprovalScope approvalScope = new(publicKey);
        byte[] privacyDigestKey = Enumerable.Repeat((byte)0x42, 32).ToArray();
        try
        {
            const string runId = "d1111111-1111-4111-8111-111111111111";
            const string grantId = "d2222222-2222-4222-8222-222222222222";
            ManifestInput fixture = Wvac.ProtectedReceipts.SelfTests.TestManifestInput();
            ManifestV2.ValidatedPreflightV2 validated =
                ManifestV2.ValidatedPreflightV2.Parse(StrictJson.ToElement(
                    new Dictionary<string, object?>
                    {
                        ["schema"] =
                            "WVAC_PROTECTED_PREFLIGHT_VALIDATION_REQUEST_V2",
                        ["approvedPinSetSha256"] = fixture.ApprovedPinSetSha256,
                        ["preflightEvidence"] = fixture.PreflightEvidence,
                    }));
            DetachedOwnerGrantExpectationV4 expected =
                CreateManifestExpectation(validated.Materialize(runId)) with
                {
                    PreapprovalEvidenceSha256 = Digest('e'),
                };
            byte[] envelope = Issue(
                approvalScope,
                ownerKey,
                expected,
                new DetachedOwnerGrantIssuanceV4(
                    grantId,
                    runId,
                    Now.AddMinutes(-1),
                    Now.AddMinutes(29)));
            try
            {
                TestOwnerTrustAdmissionSourceV1 validSource =
                    CreateAdmittedSource(approvalScope.TrustRootFile, publicKey);
                OwnerTrustMutationSnapshotV1 valid = validSource.Snapshot;
                OwnerTrustEnvironmentSnapshotV1 environment = valid.Environment;
                var cases = new List<(
                    IOwnerTrustAdmissionSourceV1 Source,
                    OperatorReason Reason)>
                {
                    (UnavailableOwnerTrustAdmissionSourceV1.Instance,
                        OperatorReason.StateUnavailable),
                    (new TestOwnerTrustAdmissionSourceV1(valid with
                    {
                        Environment = environment with
                        {
                            RetirementAnchorReadSucceeded = false,
                        },
                    }), OperatorReason.ApprovalRequired),
                    (new TestOwnerTrustAdmissionSourceV1(valid with
                    {
                        Environment = environment with
                        {
                            TrustRootPresent = false,
                            TrustRootValid = false,
                            KeyPresent = false,
                            KeyMatchesTrust = false,
                        },
                        Trust = null,
                        Key = null,
                    }), OperatorReason.ApprovalRequired),
                    (new TestOwnerTrustAdmissionSourceV1(valid with
                    {
                        PendingRequestSha256 = Digest('8'),
                        Stage = OwnerTrustTransitionStageV1.Prepared,
                    }), OperatorReason.ApprovalRequired),
                    (new TestOwnerTrustAdmissionSourceV1(valid with
                    {
                        LastCompletedEpoch = 0,
                    }), OperatorReason.ApprovalRequired),
                    (new TestOwnerTrustAdmissionSourceV1(valid with
                    {
                        LastCompletedEpoch = 2,
                    }), OperatorReason.ApprovalRequired),
                    (new TestOwnerTrustAdmissionSourceV1(valid with
                    {
                        RetiredTrustRootIds = [valid.Trust!.TrustRootId],
                    }), OperatorReason.ApprovalRequired),
                    (new TestOwnerTrustAdmissionSourceV1(valid with
                    {
                        Trust = valid.Trust! with
                        {
                            TrustDocumentSha256 = Digest('f'),
                        },
                    }), OperatorReason.ApprovalRequired),
                    (new TestOwnerTrustAdmissionSourceV1(valid with
                    {
                        Key = valid.Key! with
                        {
                            VerificationKeyIdSha256 = Digest('f'),
                        },
                    }), OperatorReason.ApprovalRequired),
                    (new TestOwnerTrustAdmissionSourceV1(valid with
                    {
                        RetirementEpoch = 2,
                    }), OperatorReason.ApprovalRequired),
                    (new TestOwnerTrustAdmissionSourceV1(valid with
                    {
                        LastCompletedRequestSha256 = Digest('9'),
                    }), OperatorReason.ApprovalRequired),
                    (new TestOwnerTrustAdmissionSourceV1(valid with
                    {
                        RetirementEpoch = 2,
                        PendingRequestSha256 = Digest('8'),
                        Stage = OwnerTrustTransitionStageV1.Prepared,
                    }), OperatorReason.ApprovalRequired),
                    (new TestOwnerTrustAdmissionSourceV1(valid with
                    {
                        RetirementEpoch = 2,
                        PendingRequestSha256 = Digest('8'),
                        Stage = OwnerTrustTransitionStageV1.Retiring,
                    }), OperatorReason.ApprovalRequired),
                };

                string claimPath = Path.Combine(
                    approvalScope.RootPath,
                    OwnerApprovalTrustRootFileV1.ClaimsDirectoryName,
                    grantId + ".claim.json");
                foreach ((IOwnerTrustAdmissionSourceV1 source,
                    OperatorReason reason) in cases)
                {
                    using TempJournalScope journalScope = new();
                    IApprovalAuthority authority =
                        ProductionOwnerApprovalAuthorityV4.CreateForSelfTest(
                            approvalScope.TrustRootFile,
                            source,
                            new FixedOwnerApprovalClock(Now));
                    ExpectReason(
                        () => authority.InitializeOrRecover(
                            journalScope.Facade,
                            validated,
                            privacyDigestKey,
                            envelope),
                        reason);
                    Require(!File.Exists(claimPath));
                    Require(!Directory.Exists(journalScope.RootPath));
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(envelope);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(privacyDigestKey);
            CryptographicOperations.ZeroMemory(publicKey);
        }
    }

    private static void ProtectedJournalInitializationAdapterTests()
    {
        using ECDsa ownerKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] publicKey = ownerKey.ExportSubjectPublicKeyInfo();
        using TempApprovalScope approvalScope = new(publicKey);
        using TempJournalScope journalScope = new();
        byte[] privacyDigestKey = Enumerable.Range(1, 32)
            .Select(static value => (byte)value)
            .ToArray();
        try
        {
            const string grantId = "e1111111-1111-4111-8111-111111111111";
            const string runId = "e2222222-2222-4222-8222-222222222222";
            ManifestInput fixture = Wvac.ProtectedReceipts.SelfTests.TestManifestInput();
            ManifestV2.ValidatedPreflightV2 validated =
                ManifestV2.ValidatedPreflightV2.Parse(StrictJson.ToElement(
                    new Dictionary<string, object?>
                    {
                        ["schema"] = "WVAC_PROTECTED_PREFLIGHT_VALIDATION_REQUEST_V2",
                        ["approvedPinSetSha256"] = fixture.ApprovedPinSetSha256,
                        ["preflightEvidence"] = fixture.PreflightEvidence,
                    }));
            ManifestInput expectedManifest = validated.Materialize(runId);
            DetachedOwnerGrantExpectationV4 expected =
                CreateManifestExpectation(expectedManifest);
            DetachedOwnerGrantIssuanceV4 issuance = new(
                grantId,
                runId,
                Now.AddMinutes(-1),
                Now.AddMinutes(29));
            byte[] envelope = Issue(approvalScope, ownerKey, expected, issuance);
            try
            {
                FixedOwnerApprovalClock clock = new(Now);
                VerifiedDetachedOwnerGrantV4 verified = Verify(
                    approvalScope,
                    envelope,
                    expected,
                    clock);
                using OwnerApprovalProtectedJournalInitializationCommitterV4 committer =
                    new(
                        journalScope.Facade,
                        validated,
                        privacyDigestKey,
                        verified);
                using OwnerApprovalInitializationLeaseV4 lease =
                    new OwnerGrantConsumptionStoreV1(
                        approvalScope.TrustRootFile,
                        clock).Consume(verified);

                Require(!Directory.Exists(journalScope.RootPath));
                Require(new OwnerGrantConsumptionStoreV1(
                    approvalScope.TrustRootFile,
                    clock).ReadAuditStatus(grantId) ==
                        OwnerGrantAuditStatus.ConsumedAudited);
                lease.Redeem(committer);

                RecoverySnapshot initialized = journalScope.Facade.Verify();
                StoredManifest stored = journalScope.Facade.ReadManifest();
                Require(initialized.RunId == runId);
                Require(stored.RunId == runId);
                Require(stored.TargetScopeSha256 ==
                    ManifestV2.ComputeTargetScope(runId));
                Require(stored.SourceCommit == expected.SourceCommit);
                Require(stored.SourceTree == expected.SourceTree);
                Require(stored.ApprovedPinSetSha256 == expected.PinSetSha256);
                Require(stored.TrialMatrixSha256 == expected.ProofOperationsSha256);
                Require(committer.CommitCount == 1);
                Require(privacyDigestKey.Any(static value => value != 0));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(envelope);
            }

            DetachedOwnerGrantExpectationV4 mismatchedExpected = expected with
            {
                SourceCommit = Digest('9')[..40],
            };
            DetachedOwnerGrantIssuanceV4 mismatchedIssuance = new(
                "e3333333-3333-4333-8333-333333333333",
                "e4444444-4444-4444-8444-444444444444",
                Now.AddMinutes(-1),
                Now.AddMinutes(29));
            byte[] mismatchedEnvelope = Issue(
                approvalScope,
                ownerKey,
                mismatchedExpected,
                mismatchedIssuance);
            try
            {
                VerifiedDetachedOwnerGrantV4 mismatched = Verify(
                    approvalScope,
                    mismatchedEnvelope,
                    mismatchedExpected,
                    new FixedOwnerApprovalClock(Now));
                ExpectReason(
                    () => new OwnerApprovalProtectedJournalInitializationCommitterV4(
                        journalScope.Facade,
                        validated,
                        privacyDigestKey,
                        mismatched).Dispose(),
                    OperatorReason.BindingMismatch);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(mismatchedEnvelope);
            }

            Require(Program.CreateProductionApprovalAuthority() is
                ProductionOwnerApprovalAuthorityV4);

            Type committerType =
                typeof(OwnerApprovalProtectedJournalInitializationCommitterV4);
            System.Reflection.ConstructorInfo constructor =
                committerType.GetConstructors(
                    System.Reflection.BindingFlags.Instance |
                    System.Reflection.BindingFlags.NonPublic).Single();
            Require(constructor.GetParameters().Select(parameter => parameter.ParameterType)
                .SequenceEqual([
                    typeof(ReceiptOperatorFacade),
                    typeof(ManifestV2.ValidatedPreflightV2),
                    typeof(ReadOnlySpan<byte>),
                    typeof(VerifiedDetachedOwnerGrantV4),
                ]));
            Require(committerType.GetFields(
                    System.Reflection.BindingFlags.Instance |
                    System.Reflection.BindingFlags.NonPublic)
                .All(field => field.FieldType == typeof(ReceiptOperatorFacade) ||
                    field.FieldType == typeof(ManifestV2.ValidatedPreflightV2) ||
                    field.FieldType == typeof(VerifiedDetachedOwnerGrantV4) ||
                    field.FieldType == typeof(byte[]) ||
                    field.FieldType == typeof(int)));
            Require(committerType.GetMethods(
                    System.Reflection.BindingFlags.Instance |
                    System.Reflection.BindingFlags.Public |
                    System.Reflection.BindingFlags.NonPublic |
                    System.Reflection.BindingFlags.DeclaredOnly)
                .Where(method => !method.IsSpecialName)
                .Select(method => method.Name)
                .Order(StringComparer.Ordinal)
                .SequenceEqual([
                    nameof(IOwnerApprovalInitializationCommitterV4
                        .CommitProtectedJournalInitialization),
                    nameof(IDisposable.Dispose),
                ], StringComparer.Ordinal));

            System.Reflection.MethodInfo facadeMethod =
                typeof(ReceiptOperatorFacade).GetMethod(
                    "InitializeForConsumedGrantV4",
                    System.Reflection.BindingFlags.Instance |
                    System.Reflection.BindingFlags.NonPublic) ??
                throw new InvalidOperationException();
            Require(facadeMethod.GetParameters().Select(parameter => parameter.ParameterType)
                .SequenceEqual([
                    typeof(ManifestV2.ValidatedPreflightV2),
                    typeof(ReadOnlySpan<byte>),
                    typeof(ConsumedGrantInitializationBindingV4),
                ]));
            Require(!facadeMethod.GetParameters().Any(parameter =>
                parameter.ParameterType == typeof(ApprovalGrantV2)));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(privacyDigestKey);
            CryptographicOperations.ZeroMemory(publicKey);
        }
    }

    private static void IncompleteProtectedJournalInitializationRecoveryV4Tests()
    {
        using ECDsa ownerKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] publicKey = ownerKey.ExportSubjectPublicKeyInfo();
        using TempApprovalScope approvalScope = new(publicKey);
        try
        {
            RunInitializationRecoveryV4Case(
                approvalScope,
                ownerKey,
                "a1111111-1111-4111-8111-111111111111",
                "a2222222-2222-4222-8222-222222222222",
                static store => store.InitializationIntentCrashPointV4 =
                    InitializationIntentCrashPointV4.AfterStagingDirectoryCreate,
                OwnerApprovalInitializationRecoveryOutcomeV4.Cleaned);
            RunInitializationRecoveryV4Case(
                approvalScope,
                ownerKey,
                "d1111111-1111-4111-8111-111111111111",
                "d2222222-2222-4222-8222-222222222222",
                static store => store.AssetCrashPoint =
                    AtomicAssetCrashPoint.AfterAtomicRename,
                OwnerApprovalInitializationRecoveryOutcomeV4.Recovered,
                expectedRecoveryChildExitCode: 0);
            RunInitializationRecoveryV4Case(
                approvalScope,
                ownerKey,
                "d3111111-1111-4111-8111-111111111111",
                "d4222222-2222-4222-8222-222222222222",
                static store => store.InitializationIntentCrashPointV4 =
                    InitializationIntentCrashPointV4.AfterAtomicRename,
                OwnerApprovalInitializationRecoveryOutcomeV4.Cleaned,
                expectedRecoveryChildExitCode: 5);
            RunInitializationRecoveryV4Case(
                approvalScope,
                ownerKey,
                "e1111111-1111-4111-8111-111111111111",
                "e2222222-2222-4222-8222-222222222222",
                static store => store.InitializationIntentCrashPointV4 =
                    InitializationIntentCrashPointV4.BeforeTempCreate,
                OwnerApprovalInitializationRecoveryOutcomeV4.Cleaned);
            RunInitializationRecoveryV4Case(
                approvalScope,
                ownerKey,
                "e3111111-1111-4111-8111-111111111111",
                "e4222222-2222-4222-8222-222222222222",
                static store => store.InitializationIntentCrashPointV4 =
                    InitializationIntentCrashPointV4.AfterTempFlush,
                OwnerApprovalInitializationRecoveryOutcomeV4.Cleaned);
            RunInitializationRecoveryV4Case(
                approvalScope,
                ownerKey,
                "a3111111-1111-4111-8111-111111111111",
                "a4222222-2222-4222-8222-222222222222",
                static store => store.InitializationIntentCrashPointV4 =
                    InitializationIntentCrashPointV4.AfterStagingRename,
                OwnerApprovalInitializationRecoveryOutcomeV4.Cleaned);
            RunInitializationRecoveryV4Case(
                approvalScope,
                ownerKey,
                "a5111111-1111-4111-8111-111111111111",
                "a6222222-2222-4222-8222-222222222222",
                static store => store.InitializationIntentCrashPointV4 =
                    InitializationIntentCrashPointV4.AfterManifestCreate,
                OwnerApprovalInitializationRecoveryOutcomeV4.Cleaned);
            RunInitializationRecoveryV4Case(
                approvalScope,
                ownerKey,
                "a7111111-1111-4111-8111-111111111111",
                "a8222222-2222-4222-8222-222222222222",
                static store => store.InitializationIntentCrashPointV4 =
                    InitializationIntentCrashPointV4.AfterManifestFlush,
                OwnerApprovalInitializationRecoveryOutcomeV4.Cleaned);
            RunInitializationRecoveryV4Case(
                approvalScope,
                ownerKey,
                "a9111111-1111-4111-8111-111111111111",
                "aa222222-2222-4222-8222-222222222222",
                static store => store.CrashPoint =
                    AtomicWriteCrashPoint.AfterTempFlush,
                OwnerApprovalInitializationRecoveryOutcomeV4.Cleaned);
            RunInitializationRecoveryV4Case(
                approvalScope,
                ownerKey,
                "d5111111-1111-4111-8111-111111111111",
                "d6222222-2222-4222-8222-222222222222",
                static store => store.AssetCrashPoint =
                    AtomicAssetCrashPoint.BeforeTempCreate,
                OwnerApprovalInitializationRecoveryOutcomeV4.Cleaned,
                IncompleteInitializationCleanupCrashPoint.AfterRootTombstoneRename);
            RunInitializationRecoveryV4Case(
                approvalScope,
                ownerKey,
                "d7111111-1111-4111-8111-111111111111",
                "d8222222-2222-4222-8222-222222222222",
                static store => store.AssetCrashPoint =
                    AtomicAssetCrashPoint.BeforeTempCreate,
                OwnerApprovalInitializationRecoveryOutcomeV4.Cleaned,
                IncompleteInitializationCleanupCrashPoint.AfterRunDeletion);
            RunInitializationRecoveryV4Case(
                approvalScope,
                ownerKey,
                "d9111111-1111-4111-8111-111111111111",
                "da222222-2222-4222-8222-222222222222",
                static store => store.AssetCrashPoint =
                    AtomicAssetCrashPoint.BeforeTempCreate,
                OwnerApprovalInitializationRecoveryOutcomeV4.Cleaned,
                IncompleteInitializationCleanupCrashPoint.AfterIntentDeletion);
            RunInitializationRecoveryV4Case(
                approvalScope,
                ownerKey,
                "db111111-1111-4111-8111-111111111111",
                "dc222222-2222-4222-8222-222222222222",
                static store => store.AssetCrashPoint =
                    AtomicAssetCrashPoint.BeforeTempCreate,
                OwnerApprovalInitializationRecoveryOutcomeV4.Cleaned,
                tamperIntent: true);
            RunInitializationRecoveryV4Case(
                approvalScope,
                ownerKey,
                "ad111111-1111-4111-8111-111111111111",
                "ae222222-2222-4222-8222-222222222222",
                static store => store.AssetCrashPoint =
                    AtomicAssetCrashPoint.BeforeTempCreate,
                OwnerApprovalInitializationRecoveryOutcomeV4.Cleaned,
                tamperClaim: true);
            RunInitializationRecoveryV4Case(
                approvalScope,
                ownerKey,
                "af111111-1111-4111-8111-111111111111",
                "b0222222-2222-4222-8222-222222222222",
                static store => store.AssetCrashPoint =
                    AtomicAssetCrashPoint.BeforeTempCreate,
                OwnerApprovalInitializationRecoveryOutcomeV4.Cleaned,
                rewriteClaimBinding: true);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(publicKey);
        }
    }

    private static void RunInitializationRecoveryV4Case(
        TempApprovalScope approvalScope,
        ECDsa ownerKey,
        string grantId,
        string runId,
        Action<ReceiptStore> configureInitializationCrash,
        OwnerApprovalInitializationRecoveryOutcomeV4 expectedOutcome,
        IncompleteInitializationCleanupCrashPoint cleanupCrashPoint =
            IncompleteInitializationCleanupCrashPoint.None,
        bool tamperIntent = false,
        bool tamperClaim = false,
        bool rewriteClaimBinding = false,
        int? expectedRecoveryChildExitCode = null)
    {
        using TempJournalScope journalScope = new();
        byte[] privacyDigestKey = Enumerable.Range(33, 32)
            .Select(static value => (byte)value)
            .ToArray();
        ManifestInput fixture = Wvac.ProtectedReceipts.SelfTests.TestManifestInput();
        ManifestV2.ValidatedPreflightV2 validated =
            ManifestV2.ValidatedPreflightV2.Parse(StrictJson.ToElement(
                new Dictionary<string, object?>
                {
                    ["schema"] = "WVAC_PROTECTED_PREFLIGHT_VALIDATION_REQUEST_V2",
                    ["approvedPinSetSha256"] = fixture.ApprovedPinSetSha256,
                    ["preflightEvidence"] = fixture.PreflightEvidence,
                }));
        ManifestInput expectedManifest = validated.Materialize(runId);
        DetachedOwnerGrantExpectationV4 expected =
            CreateManifestExpectation(expectedManifest);
        DetachedOwnerGrantIssuanceV4 issuance = new(
            grantId,
            runId,
            Now.AddMinutes(-1),
            Now.AddMinutes(29));
        byte[] envelope = Issue(approvalScope, ownerKey, expected, issuance);
        try
        {
            FixedOwnerApprovalClock clock = new(Now);
            VerifiedDetachedOwnerGrantV4 verified = Verify(
                approvalScope,
                envelope,
                expected,
                clock);
            configureInitializationCrash(journalScope.Store);
            using OwnerApprovalProtectedJournalInitializationCommitterV4 committer =
                new(journalScope.Facade, validated, privacyDigestKey, verified);
            using OwnerApprovalInitializationLeaseV4 lease =
                new OwnerGrantConsumptionStoreV1(
                    approvalScope.TrustRootFile,
                    clock).Consume(verified);
            ExpectReceiptReason(
                () => lease.Redeem(committer),
                Reason.StorageFailure);
            OwnerGrantConsumptionStoreV1 restartedConsumptionStore = new(
                approvalScope.TrustRootFile,
                clock);
            Require(restartedConsumptionStore.ReadAuditStatus(grantId) ==
                OwnerGrantAuditStatus.ConsumedAudited);

            if (tamperClaim || rewriteClaimBinding)
            {
                string claimPath = Path.Combine(
                    approvalScope.TrustRootFile.ClaimsPath,
                    grantId + ".claim.json");
                if (rewriteClaimBinding)
                {
                    RewriteClaimSourceBinding(claimPath);
                }
                else
                {
                    byte[] bytes = File.ReadAllBytes(claimPath);
                    try
                    {
                        bytes[^1] ^= 0x01;
                        File.WriteAllBytes(claimPath, bytes);
                        ProtectedAcl.ProtectFile(claimPath);
                    }
                    finally
                    {
                        CryptographicOperations.ZeroMemory(bytes);
                    }
                }
                OwnerApprovalProtectedJournalInitializationRecoveryV4 rejected = new(
                    ReceiptOperatorFacade.CreateForSelfTest(
                        new ReceiptStore(journalScope.RootPath, production: false)),
                    validated,
                    restartedConsumptionStore);
                ExpectReason(
                    () => rejected.RecoverOrCleanup(),
                    OperatorReason.ApprovalRequired);
                Require(Directory.Exists(journalScope.RootPath));
                return;
            }

            if (tamperIntent)
            {
                string intentPath = Path.Combine(
                    journalScope.RootPath,
                    "initialization-intent.v4.dpapi");
                byte[] bytes = File.ReadAllBytes(intentPath);
                try
                {
                    bytes[^1] ^= 0x01;
                    File.WriteAllBytes(intentPath, bytes);
                    ProtectedAcl.ProtectFile(intentPath);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(bytes);
                }
                ReceiptOperatorFacade tamperedFacade =
                    ReceiptOperatorFacade.CreateForSelfTest(
                        new ReceiptStore(journalScope.RootPath, production: false));
                ExpectAnyReceiptReason(
                    () => new OwnerApprovalProtectedJournalInitializationRecoveryV4(
                        tamperedFacade,
                        validated,
                        restartedConsumptionStore).RecoverOrCleanup(),
                    Reason.DpapiFailure,
                    Reason.JournalInvalid);
                ExpectReceiptReason(
                    tamperedFacade.CleanupIncompleteInitialization,
                    Reason.UnsafeStorage);
                Require(Directory.Exists(journalScope.RootPath));
                return;
            }

            ReceiptStore restartedStore = new(
                journalScope.RootPath,
                production: false)
            {
                IncompleteInitializationCleanupCrashPoint = cleanupCrashPoint,
            };
            ReceiptOperatorFacade restartedFacade =
                ReceiptOperatorFacade.CreateForSelfTest(restartedStore);
            OwnerApprovalInitializationRecoveryOutcomeV4 actualOutcome;
            if (expectedRecoveryChildExitCode is not null)
            {
                using Process child = StartRecoveryProcessChild(
                    approvalScope,
                    journalScope.RootPath,
                    Now);
                Require(WaitForExit(child));
                Require(child.ExitCode == expectedRecoveryChildExitCode.Value);
                actualOutcome = child.ExitCode == 0
                    ? OwnerApprovalInitializationRecoveryOutcomeV4.Recovered
                    : OwnerApprovalInitializationRecoveryOutcomeV4.Cleaned;
            }
            else
            {
                OwnerApprovalProtectedJournalInitializationRecoveryV4 recovery = new(
                    restartedFacade,
                    validated,
                    restartedConsumptionStore);
                if (cleanupCrashPoint != IncompleteInitializationCleanupCrashPoint.None)
                {
                    ExpectReceiptReason(
                        () => recovery.RecoverOrCleanup(),
                        Reason.StorageFailure);
                    restartedFacade = ReceiptOperatorFacade.CreateForSelfTest(
                        new ReceiptStore(journalScope.RootPath, production: false));
                    recovery = new OwnerApprovalProtectedJournalInitializationRecoveryV4(
                        restartedFacade,
                        validated,
                        restartedConsumptionStore);
                }
                actualOutcome = recovery.RecoverOrCleanup();
            }

            Require(actualOutcome == expectedOutcome);
            if (expectedOutcome == OwnerApprovalInitializationRecoveryOutcomeV4.Recovered)
            {
                Require(restartedFacade.Verify().RunId == runId);
            }
            else
            {
                Require(!Directory.Exists(journalScope.RootPath));
                string parent = Path.GetDirectoryName(journalScope.RootPath) ??
                    throw new InvalidOperationException();
                Require(Directory.GetFileSystemEntries(
                    parent,
                    Path.GetFileName(journalScope.RootPath) + "*").Length == 0);
            }
            VerifiedDetachedOwnerGrantV4 replay = Verify(
                approvalScope,
                envelope,
                expected,
                clock);
            ExpectReason(
                () => restartedConsumptionStore.Consume(replay).Dispose(),
                OperatorReason.ApprovalRequired);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(envelope);
            CryptographicOperations.ZeroMemory(privacyDigestKey);
        }
    }

    private static void RewriteClaimSourceBinding(string claimPath)
    {
        byte[] original = File.ReadAllBytes(claimPath);
        byte[]? payload = null;
        byte[]? rewritten = null;
        try
        {
            JsonObject claim = JsonNode.Parse(original)?.AsObject() ??
                throw new InvalidOperationException();
            claim["sourceCommit"] = new string('f', 40);
            claim.Remove("claimSha256");
            payload = StrictJson.Canonicalize(
                JsonSerializer.SerializeToElement(claim));
            claim["claimSha256"] = StrictJson.Sha256Hex(payload);
            rewritten = StrictJson.Canonicalize(
                JsonSerializer.SerializeToElement(claim));
            File.WriteAllBytes(claimPath, rewritten);
            ProtectedAcl.ProtectFile(claimPath);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(original);
            if (payload is not null)
            {
                CryptographicOperations.ZeroMemory(payload);
            }
            if (rewritten is not null)
            {
                CryptographicOperations.ZeroMemory(rewritten);
            }
        }
    }

    private static void StrictIssuerVerifierAndTrustRootTests()
    {
        using ECDsa ownerKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] publicKey = ownerKey.ExportSubjectPublicKeyInfo();
        using TempApprovalScope scope = new(publicKey);
        try
        {
            OwnerApprovalTrustRootV1 trustRoot = scope.TrustRootFile.Load();
            DetachedOwnerGrantExpectationV4 expected = CreateExpectation('1');
            DetachedOwnerGrantIssuanceV4 issuance = CreateIssuance(
                "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
                "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb");
            byte[] envelope = DetachedOwnerGrantIssuerV4.Issue(
                issuance,
                expected,
                trustRoot,
                ownerKey,
                Now);
            try
            {
                FixedOwnerApprovalClock clock = new(Now);
                DetachedOwnerGrantVerifierV4 verifier = new(trustRoot, clock);
                VerifiedDetachedOwnerGrantV4 verified = verifier.Verify(
                    envelope,
                    expected);
                Require(verified.GrantId == issuance.GrantId);
                Require(verified.RunId == issuance.RunId);
                Require(verified.TargetScopeSha256 ==
                    ManifestV2.ComputeTargetScope(issuance.RunId));
                Require(verified.ExpiresAtUtc == issuance.ExpiresAtUtc);
                Require(verified.BindingSha256.Length == 64);

                ExpectReason(
                    () => verifier.Verify(
                        envelope,
                        expected with { SourceTree = Digest('9')[..40] }),
                    OperatorReason.ApprovalRequired);
                clock.Set(issuance.ExpiresAtUtc, 2_000);
                ExpectReason(
                    () => verifier.Verify(
                        envelope,
                        expected),
                    OperatorReason.ApprovalRequired);
                clock.Set(Now, 3_000);

                byte[] tampered = envelope.ToArray();
                int runIndex = FindAscii(tampered, issuance.RunId);
                Require(runIndex >= 0);
                tampered[runIndex] = tampered[runIndex] == (byte)'b'
                    ? (byte)'c'
                    : (byte)'b';
                try
                {
                    ExpectReason(
                        () => verifier.Verify(tampered, expected),
                        OperatorReason.ApprovalRequired);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(tampered);
                }

                using ECDsa wrongKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
                ExpectReason(
                    () => DetachedOwnerGrantIssuerV4.Issue(
                        issuance,
                        expected,
                        trustRoot,
                        wrongKey,
                        Now),
                    OperatorReason.ApprovalRequired);

                using ECDsa wrongCurve = ECDsa.Create(
                    ECCurve.CreateFromValue("1.3.132.0.10"));
                byte[] wrongCurvePublic = wrongCurve.ExportSubjectPublicKeyInfo();
                using TempApprovalScope wrongCurveScope = new(wrongCurvePublic);
                try
                {
                    ExpectReason(
                        () => wrongCurveScope.TrustRootFile.Load(),
                        OperatorReason.ApprovalRequired);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(wrongCurvePublic);
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(envelope);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(publicKey);
        }
    }

    private static void DurableSingleUseProcessRaceCrashAndRestartTests()
    {
        using ECDsa ownerKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] publicKey = ownerKey.ExportSubjectPublicKeyInfo();
        using TempApprovalScope scope = new(publicKey);
        try
        {
            DetachedOwnerGrantExpectationV4 expected = CreateExpectation('2');
            DetachedOwnerGrantIssuanceV4 issuance = CreateIssuance(
                "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
                "dddddddd-dddd-4ddd-8ddd-dddddddddddd");
            byte[] envelope = Issue(scope, ownerKey, expected, issuance);
            try
            {
                string envelopePath = scope.WriteProtected(
                    "process-race-grant.json",
                    envelope);
                using ProcessRaceSync sync = new();
                using Process first = StartProcessChild(
                    scope, envelopePath, expected, Now,
                    OwnerApprovalV4ProcessSelfTest.ConsumeMode, sync);
                using Process second = StartProcessChild(
                    scope, envelopePath, expected, Now,
                    OwnerApprovalV4ProcessSelfTest.ConsumeMode, sync);
                bool firstReady = sync.WaitReady();
                bool secondReady = sync.WaitReady();
                if (!firstReady || !secondReady)
                {
                    first.WaitForExit();
                    second.WaitForExit();
                    throw new InvalidOperationException(
                        $"children={first.ExitCode},{second.ExitCode};" +
                        first.StandardError.ReadToEnd() + second.StandardError.ReadToEnd());
                }
                sync.Start.Set();
                Require(WaitForExit(first) && WaitForExit(second));
                int[] exits = [first.ExitCode, second.ExitCode];
                Array.Sort(exits);
                Require(exits.SequenceEqual([0, 3]));

                OwnerGrantConsumptionStoreV1 auditStore = new(
                    scope.TrustRootFile,
                    new FixedOwnerApprovalClock(Now));
                Require(auditStore.ReadAuditStatus(issuance.GrantId) ==
                    OwnerGrantAuditStatus.ConsumedAudited);
                using Process restarted = StartProcessChild(
                    scope, envelopePath, expected, Now,
                    OwnerApprovalV4ProcessSelfTest.ConsumeMode, sync);
                Require(WaitForExit(restarted) && restarted.ExitCode == 3);

                DetachedOwnerGrantIssuanceV4 crashIssuance = CreateIssuance(
                    "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee",
                    "ffffffff-ffff-4fff-8fff-ffffffffffff");
                byte[] crashEnvelope = Issue(
                    scope, ownerKey, expected, crashIssuance);
                try
                {
                    string crashPath = scope.WriteProtected(
                        "process-crash-grant.json",
                        crashEnvelope);
                    using ProcessRaceSync crashSync = new();
                    using Process crashing = StartProcessChild(
                        scope, crashPath, expected, Now,
                        OwnerApprovalV4ProcessSelfTest.CrashAfterCreateMode,
                        crashSync);
                    Require(crashSync.WaitReady());
                    crashSync.Start.Set();
                    Require(WaitForExit(crashing) && crashing.ExitCode != 0);
                    Require(auditStore.ReadAuditStatus(crashIssuance.GrantId) ==
                        OwnerGrantAuditStatus.ConsumedOutcomeUnknown);
                    using Process crashRestart = StartProcessChild(
                        scope, crashPath, expected, Now,
                        OwnerApprovalV4ProcessSelfTest.ConsumeMode,
                        crashSync);
                    Require(WaitForExit(crashRestart) && crashRestart.ExitCode == 3);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(crashEnvelope);
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(envelope);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(publicKey);
        }
    }

    private static void CrashBurnExpiryAndRevocationTests()
    {
        using ECDsa ownerKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] publicKey = ownerKey.ExportSubjectPublicKeyInfo();
        using TempApprovalScope scope = new(publicKey);
        try
        {
            DetachedOwnerGrantExpectationV4 expected = CreateExpectation('3');
            DetachedOwnerGrantIssuanceV4 crashIssuance = CreateIssuance(
                "11111111-1111-4111-8111-111111111111",
                "22222222-2222-4222-8222-222222222222");
            byte[] crashEnvelope = Issue(
                scope, ownerKey, expected, crashIssuance);
            try
            {
                FixedOwnerApprovalClock crashClock = new(Now);
                OwnerGrantConsumptionStoreV1 crashingStore = new(
                    scope.TrustRootFile,
                    crashClock)
                {
                    CrashPoint = OwnerGrantClaimCrashPoint.AfterCreate,
                };
                VerifiedDetachedOwnerGrantV4 crashGrant = Verify(
                    scope, crashEnvelope, expected, Now);
                ExpectReason(
                    () => crashingStore.Consume(crashGrant),
                    OperatorReason.StateUnavailable);
                Require(crashingStore.ReadAuditStatus(crashIssuance.GrantId) ==
                    OwnerGrantAuditStatus.ConsumedOutcomeUnknown);

                VerifiedDetachedOwnerGrantV4 restarted = Verify(
                    scope, crashEnvelope, expected, Now);
                ExpectReason(
                    () => new OwnerGrantConsumptionStoreV1(
                            scope.TrustRootFile,
                            new FixedOwnerApprovalClock(Now))
                        .Consume(restarted),
                    OperatorReason.ApprovalRequired);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(crashEnvelope);
            }

            DetachedOwnerGrantIssuanceV4 expiring = new(
                "33333333-3333-4333-8333-333333333333",
                "44444444-4444-4444-8444-444444444444",
                Now.AddMinutes(-1),
                Now.AddSeconds(1));
            byte[] expiringEnvelope = Issue(scope, ownerKey, expected, expiring);
            try
            {
                FixedOwnerApprovalClock expiryClock = new(Now);
                VerifiedDetachedOwnerGrantV4 verified = Verify(
                    scope, expiringEnvelope, expected, expiryClock);
                OwnerGrantConsumptionStoreV1 expiryStore = new(
                    scope.TrustRootFile,
                    expiryClock);
                expiryStore.AfterClaimFlushedForSelfTest = () => expiryClock.Set(
                    expiring.ExpiresAtUtc,
                    1_000 + TimeSpan.FromSeconds(1).Ticks);
                ExpectReason(
                    () => expiryStore.Consume(verified),
                    OperatorReason.ApprovalRequired);
                Require(expiryStore.ReadAuditStatus(expiring.GrantId) ==
                    OwnerGrantAuditStatus.ConsumedAudited);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(expiringEnvelope);
            }

            ExpiryBoundaryAndBackwardClockTests(scope, ownerKey, expected);

            DetachedOwnerGrantIssuanceV4 revoked = CreateIssuance(
                "55555555-5555-4555-8555-555555555555",
                "66666666-6666-4666-8666-666666666666");
            byte[] revokedEnvelope = Issue(scope, ownerKey, expected, revoked);
            try
            {
                VerifiedDetachedOwnerGrantV4 verifiedBeforeRevocation = Verify(
                    scope, revokedEnvelope, expected, Now);
                scope.WriteTrustRoot(
                    publicKey,
                    OwnerApprovalTrustRootV1.ActiveStatus,
                    revokedGrantIds: [revoked.GrantId]);
                ExpectReason(
                    () => new OwnerGrantConsumptionStoreV1(
                            scope.TrustRootFile,
                            new FixedOwnerApprovalClock(Now))
                        .Consume(verifiedBeforeRevocation),
                    OperatorReason.ApprovalRequired);
                ExpectReason(
                    () => Verify(scope, revokedEnvelope, expected, Now),
                    OperatorReason.ApprovalRequired);

                scope.WriteTrustRoot(
                    publicKey,
                    OwnerApprovalTrustRootV1.RevokedStatus,
                    revokedGrantIds: []);
                ExpectReason(
                    () => Verify(scope, revokedEnvelope, expected, Now),
                    OperatorReason.ApprovalRequired);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(revokedEnvelope);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(publicKey);
        }
    }

    private static void ExpiryBoundaryAndBackwardClockTests(
        TempApprovalScope scope,
        ECDsa ownerKey,
        DetachedOwnerGrantExpectationV4 expected)
    {
        string[] grantIds =
        [
            "71111111-1111-4111-8111-111111111111",
            "72222222-2222-4222-8222-222222222222",
            "73333333-3333-4333-8333-333333333333",
        ];
        string[] runIds =
        [
            "81111111-1111-4111-8111-111111111111",
            "82222222-2222-4222-8222-222222222222",
            "83333333-3333-4333-8333-333333333333",
        ];
        int[] offsets = [-1, 0, 1];
        for (int index = 0; index < offsets.Length; index++)
        {
            DetachedOwnerGrantIssuanceV4 issuance = new(
                grantIds[index],
                runIds[index],
                Now.AddSeconds(-1),
                Now.AddSeconds(10));
            byte[] envelope = Issue(scope, ownerKey, expected, issuance);
            try
            {
                FixedOwnerApprovalClock clock = new(Now);
                VerifiedDetachedOwnerGrantV4 grant = Verify(
                    scope, envelope, expected, clock);
                clock.Set(
                    issuance.ExpiresAtUtc.AddSeconds(offsets[index]),
                    1_000 + TimeSpan.FromSeconds(10 + offsets[index]).Ticks);
                OwnerGrantConsumptionStoreV1 store = new(
                    scope.TrustRootFile,
                    clock);
                if (offsets[index] < 0)
                {
                    using OwnerApprovalInitializationLeaseV4 lease =
                        store.Consume(grant);
                    RecordingInitializationCommitter committer = new();
                    lease.Redeem(committer);
                    Require(committer.LastGrantId == issuance.GrantId &&
                        committer.CallCount == 1);
                }
                else
                {
                    ExpectReason(
                        () => store.Consume(grant),
                        OperatorReason.ApprovalRequired);
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(envelope);
            }
        }

        DetachedOwnerGrantIssuanceV4 backward = new(
            "74444444-4444-4444-8444-444444444444",
            "84444444-4444-4444-8444-444444444444",
            Now.AddSeconds(-1),
            Now.AddSeconds(120));
        byte[] backwardEnvelope = Issue(scope, ownerKey, expected, backward);
        try
        {
            FixedOwnerApprovalClock clock = new(Now);
            VerifiedDetachedOwnerGrantV4 grant = Verify(
                scope, backwardEnvelope, expected, clock);
            clock.Set(
                Now.AddHours(-1),
                1_000 + TimeSpan.FromSeconds(121).Ticks);
            ExpectReason(
                () => new OwnerGrantConsumptionStoreV1(scope.TrustRootFile, clock)
                    .Consume(grant),
                OperatorReason.ApprovalRequired);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(backwardEnvelope);
        }
    }

    private static void PinnedTrustRevocationInterleavingTests()
    {
        using ECDsa ownerKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] publicKey = ownerKey.ExportSubjectPublicKeyInfo();
        using TempApprovalScope scope = new(publicKey);
        try
        {
            DetachedOwnerGrantExpectationV4 expected = CreateExpectation('4');
            DetachedOwnerGrantIssuanceV4 issuance = CreateIssuance(
                "91111111-1111-4111-8111-111111111111",
                "92222222-2222-4222-8222-222222222222");
            byte[] envelope = Issue(scope, ownerKey, expected, issuance);
            try
            {
                string currentTrustDigest = scope.TrustRootFile.Load()
                    .TrustDocumentSha256;
                byte[] revokedTrust = scope.CreateTrustRootBytes(
                    publicKey,
                    OwnerApprovalTrustRootV1.ActiveStatus,
                    [issuance.GrantId]);
                byte[] oversizedTrust = new byte[
                    OwnerApprovalTrustRootFileV1.MaximumBytes + 1];
                Array.Fill(oversizedTrust, (byte)' ');
                Buffer.BlockCopy(
                    revokedTrust,
                    0,
                    oversizedTrust,
                    0,
                    revokedTrust.Length);
                try
                {
                    ExpectReason(
                        () => OwnerApprovalTrustRootUpdaterV1.TryUpdate(
                            scope.TrustRootFile,
                            oversizedTrust,
                            currentTrustDigest),
                        OperatorReason.ApprovalRequired);
                    Require(scope.TrustRootFile.Load().TrustDocumentSha256 ==
                        currentTrustDigest);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(oversizedTrust);
                }
                string envelopePath = scope.WriteProtected(
                    "lease-race-grant.json",
                    envelope);
                using ProcessRaceSync sync = new();
                using Process child = StartProcessChild(
                    scope, envelopePath, expected, Now,
                    OwnerApprovalV4ProcessSelfTest.LeaseRaceMode, sync);
                try
                {
                    Require(sync.WaitReady());
                    sync.Start.Set();
                    Require(sync.AfterClaimReady.WaitOne(TimeSpan.FromSeconds(20)));
                    Require(OwnerApprovalTrustRootUpdaterV1.TryUpdate(
                        scope.TrustRootFile,
                        revokedTrust,
                        currentTrustDigest) ==
                        OwnerApprovalTrustRootUpdateStatus.BlockedByActiveLease);
                    ExpectBlockedTrustUpdate(() => scope.WriteTrustRoot(
                    publicKey,
                    OwnerApprovalTrustRootV1.ActiveStatus,
                    [issuance.GrantId]));
                ExpectBlockedTrustUpdate(() => File.Delete(scope.TrustPath));
                string replace = scope.WriteProtected(
                    "replace-attempt.json",
                    scope.CreateTrustRootBytes(
                        publicKey,
                        OwnerApprovalTrustRootV1.ActiveStatus,
                        [issuance.GrantId]));
                ExpectBlockedTrustUpdate(() => File.Replace(
                    replace,
                    scope.TrustPath,
                    destinationBackupFileName: null));
                string move = scope.WriteProtected(
                    "move-attempt.json",
                    scope.CreateTrustRootBytes(
                        publicKey,
                        OwnerApprovalTrustRootV1.ActiveStatus,
                        [issuance.GrantId]));
                ExpectBlockedTrustUpdate(() => File.Move(
                    move,
                    scope.TrustPath,
                    overwrite: true));
                sync.AfterClaimContinue.Set();
                Require(sync.BeforeInitReady.WaitOne(TimeSpan.FromSeconds(20)));
                ExpectBlockedTrustUpdate(() => scope.WriteTrustRoot(
                    publicKey,
                    OwnerApprovalTrustRootV1.ActiveStatus,
                    [issuance.GrantId]));
                sync.BeforeInitContinue.Set();
                Require(WaitForExit(child) && child.ExitCode == 0);

                Require(OwnerApprovalTrustRootUpdaterV1.TryUpdate(
                        scope.TrustRootFile,
                        revokedTrust,
                        currentTrustDigest) ==
                    OwnerApprovalTrustRootUpdateStatus.Updated);
                using Process restarted = StartProcessChild(
                    scope, envelopePath, expected, Now,
                    OwnerApprovalV4ProcessSelfTest.ConsumeMode, sync);
                    Require(WaitForExit(restarted) && restarted.ExitCode == 3);
                }
                finally
                {
                    sync.Start.Set();
                    sync.AfterClaimContinue.Set();
                    sync.BeforeInitContinue.Set();
                    if (!child.HasExited)
                    {
                        if (!child.WaitForExit(milliseconds: 2_000))
                        {
                            child.Kill(entireProcessTree: true);
                            child.WaitForExit();
                        }
                    }
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(envelope);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(publicKey);
        }
    }

    private static void AuditAbsenceTests()
    {
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] publicKey = key.ExportSubjectPublicKeyInfo();
        using TempApprovalScope scope = new(publicKey);
        try
        {
            OwnerGrantConsumptionStoreV1 store = new(
                scope.TrustRootFile,
                new FixedOwnerApprovalClock(Now));
            const string grantId = "a1111111-1111-4111-8111-111111111111";
            Require(store.ReadAuditStatus(grantId) ==
                OwnerGrantAuditStatus.NotConsumed);
            string ambiguous = Path.Combine(
                scope.TrustRootFile.ClaimsPath,
                grantId + ".claim.json");
            Directory.CreateDirectory(ambiguous);
            ProtectedAcl.ProtectDirectory(ambiguous);
            Require(store.ReadAuditStatus(grantId) ==
                OwnerGrantAuditStatus.ConsumedOutcomeUnknown);

            const string caseGrantId =
                "b1111111-1111-4111-8111-111111111111";
            string caseVariant = Path.Combine(
                scope.TrustRootFile.ClaimsPath,
                caseGrantId.ToUpperInvariant() + ".CLAIM.JSON");
            File.WriteAllText(caseVariant, "{}");
            ProtectedAcl.ProtectFile(caseVariant);
            Require(store.ReadAuditStatus(caseGrantId) ==
                OwnerGrantAuditStatus.ConsumedOutcomeUnknown);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(publicKey);
        }
    }

    private static void InitializationAuthorizationBoundaryTests()
    {
        using ECDsa ownerKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] publicKey = ownerKey.ExportSubjectPublicKeyInfo();
        using TempApprovalScope scope = new(publicKey);
        try
        {
            DetachedOwnerGrantExpectationV4 expected = CreateExpectation('0');
            DetachedOwnerGrantIssuanceV4 expiring = new(
                "c1111111-1111-4111-8111-111111111111",
                "c2222222-2222-4222-8222-222222222222",
                Now.AddSeconds(-1),
                Now.AddSeconds(10));
            byte[] envelope = Issue(scope, ownerKey, expected, expiring);
            try
            {
                FixedOwnerApprovalClock clock = new(Now);
                VerifiedDetachedOwnerGrantV4 grant = Verify(
                    scope, envelope, expected, clock);
                OwnerGrantConsumptionStoreV1 store = new(
                    scope.TrustRootFile,
                    clock);
                using OwnerApprovalInitializationLeaseV4 lease =
                    store.Consume(grant);
                RecordingInitializationCommitter committer = new();
                lease.BeforeInitializationForSelfTest = () => clock.Set(
                    expiring.ExpiresAtUtc,
                    1_000 + TimeSpan.FromSeconds(10).Ticks);
                ExpectReason(
                    () => lease.Redeem(committer),
                    OperatorReason.ApprovalRequired);
                Require(committer.CallCount == 0);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(envelope);
            }

            DetachedOwnerGrantIssuanceV4 disposeAttempt = CreateIssuance(
                "d1111111-1111-4111-8111-111111111111",
                "d2222222-2222-4222-8222-222222222222");
            byte[] disposeEnvelope = Issue(
                scope, ownerKey, expected, disposeAttempt);
            try
            {
                FixedOwnerApprovalClock clock = new(Now);
                VerifiedDetachedOwnerGrantV4 grant = Verify(
                    scope, disposeEnvelope, expected, clock);
                OwnerApprovalInitializationLeaseV4? activeLease =
                    new OwnerGrantConsumptionStoreV1(
                        scope.TrustRootFile,
                        clock).Consume(grant);
                try
                {
                    ActionInitializationCommitter committer = new(() =>
                    {
                        activeLease.Dispose();
                        ExpectBlockedTrustUpdate(() => scope.WriteTrustRoot(
                            publicKey,
                            OwnerApprovalTrustRootV1.ActiveStatus,
                            revokedGrantIds: []));
                    });
                    activeLease.Redeem(committer);
                    Require(committer.CallCount == 1);
                    scope.WriteTrustRoot(
                        publicKey,
                        OwnerApprovalTrustRootV1.ActiveStatus,
                        revokedGrantIds: []);
                }
                finally
                {
                    activeLease?.Dispose();
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(disposeEnvelope);
            }

            System.Reflection.MethodInfo[] committerMethods =
                typeof(IOwnerApprovalInitializationCommitterV4).GetMethods();
            Require(committerMethods.Length == 1 &&
                committerMethods[0].Name ==
                    nameof(IOwnerApprovalInitializationCommitterV4
                        .CommitProtectedJournalInitialization) &&
                committerMethods[0].ReturnType == typeof(void) &&
                committerMethods[0].GetParameters().Length == 1 &&
                committerMethods[0].GetParameters()[0].ParameterType ==
                    typeof(DurablyConsumedOwnerGrantV4));
            System.Reflection.MethodInfo redeem =
                typeof(OwnerApprovalInitializationLeaseV4).GetMethod(
                    "Redeem",
                    System.Reflection.BindingFlags.Instance |
                    System.Reflection.BindingFlags.NonPublic) ??
                throw new InvalidOperationException();
            Require(!redeem.IsGenericMethod &&
                redeem.ReturnType == typeof(void) &&
                redeem.GetParameters().Length == 1 &&
                redeem.GetParameters()[0].ParameterType ==
                    typeof(IOwnerApprovalInitializationCommitterV4));
            Require(typeof(DurablyConsumedOwnerGrantV4).GetProperties()
                .Select(property => property.Name)
                .SequenceEqual([
                    "GrantId",
                    "RunId",
                    "TargetScopeSha256",
                    "GrantBindingSha256",
                    "ClaimSha256",
                    "TrustRootId",
                    "VerificationKeyIdSha256",
                    "TrustRevision",
                    "TrustDocumentSha256",
                    "SourceCommit",
                    "SourceTree",
                    "ObserverSourceCommit",
                    "ObserverSourceTree",
                    "PinSetSha256",
                    "PreapprovalEvidenceSha256",
                    "ProofOperationsSha256",
                ]));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(publicKey);
        }
    }

    private static void ExpectBlockedTrustUpdate(Action action)
    {
        try
        {
            action();
        }
        catch (Exception exception) when (
            exception is IOException or UnauthorizedAccessException)
        {
            return;
        }
        throw new InvalidOperationException();
    }

    private static byte[] Issue(
        TempApprovalScope scope,
        ECDsa ownerKey,
        DetachedOwnerGrantExpectationV4 expected,
        DetachedOwnerGrantIssuanceV4 issuance) =>
        DetachedOwnerGrantIssuerV4.Issue(
            issuance,
            expected,
            scope.TrustRootFile.Load(),
            ownerKey,
            Now);

    private static VerifiedDetachedOwnerGrantV4 Verify(
        TempApprovalScope scope,
        byte[] envelope,
        DetachedOwnerGrantExpectationV4 expected,
        DateTimeOffset now) => Verify(
            scope,
            envelope,
            expected,
            new FixedOwnerApprovalClock(now));

    private static VerifiedDetachedOwnerGrantV4 Verify(
        TempApprovalScope scope,
        byte[] envelope,
        DetachedOwnerGrantExpectationV4 expected,
        IOwnerApprovalClock clock) =>
        new DetachedOwnerGrantVerifierV4(scope.TrustRootFile.Load(), clock)
            .Verify(envelope, expected);

    private static TestOwnerTrustAdmissionSourceV1 CreateAdmittedSource(
        OwnerApprovalTrustRootFileV1 trustRootFile,
        byte[] subjectPublicKeyInfo)
    {
        OwnerApprovalTrustRootV1 trustRoot = trustRootFile.Load();
        string completedRequestSha256 = Digest('7');
        OwnerTrustEnvironmentSnapshotV1 environment = new(
            InspectionComplete: true,
            Administrator: true,
            StorageSafe: true,
            Tpm20Present: true,
            PlatformCryptoProviderPresent: true,
            PlatformCryptoProviderP256Supported: true,
            RetirementAnchorReadSucceeded: true,
            RetirementAnchorSupported: true,
            TrustRootStateKnown: true,
            TrustRootPresent: true,
            TrustRootValid: true,
            KeyStateKnown: true,
            KeyPresent: true,
            KeyMatchesTrust: true,
            ActiveLeasePresent: false,
            ConsumedClaimPresent: false,
            ProductionRunRootPresent: false,
            AmbiguousResidue: false);
        OwnerTrustMutationSnapshotV1 snapshot = new(
            environment,
            RetirementEpoch: 1,
            LastCompletedEpoch: 1,
            LastCompletedRequestSha256: completedRequestSha256,
            PendingRequestSha256: null,
            OwnerTrustTransitionStageV1.Complete,
            new OwnerTrustDurableTrustV1(
                trustRoot.TrustRootId,
                trustRoot.VerificationKeyIdSha256,
                trustRoot.TrustDocumentSha256,
                completedRequestSha256,
                RetirementEpoch: 1,
                Active: true),
            new OwnerTrustDurableKeyV1(
                trustRoot.VerificationKeyIdSha256,
                subjectPublicKeyInfo.ToArray()),
            RetiredTrustRootIds: []);
        return new TestOwnerTrustAdmissionSourceV1(snapshot);
    }

    private static DetachedOwnerGrantExpectationV4 CreateExpectation(char seed) => new(
        Digest(seed)[..40],
        Digest((char)(seed + 1))[..40],
        Digest((char)(seed + 2))[..40],
        Digest((char)(seed + 3))[..40],
        Digest((char)(seed + 4)),
        Digest((char)(seed + 5)),
        TrialMatrix.CanonicalSha256);

    private static DetachedOwnerGrantExpectationV4 CreateManifestExpectation(
        ManifestInput manifest)
    {
        JsonElement firstPin = manifest.PreflightEvidence
            .GetProperty("pinSamples")[0];
        return new DetachedOwnerGrantExpectationV4(
            manifest.SourceCommit,
            manifest.SourceTree,
            firstPin.GetProperty("observerSourceCommit").GetString()!,
            firstPin.GetProperty("observerSourceTree").GetString()!,
            manifest.ApprovedPinSetSha256,
            Digest('e'),
            manifest.TrialMatrixSha256);
    }

    private static DetachedOwnerGrantIssuanceV4 CreateIssuance(
        string grantId,
        string runId) => new(
            grantId,
            runId,
            Now.AddMinutes(-1),
            Now.AddMinutes(29));

    private static Process StartProcessChild(
        TempApprovalScope scope,
        string envelopePath,
        DetachedOwnerGrantExpectationV4 expected,
        DateTimeOffset now,
        string mode,
        ProcessRaceSync sync)
    {
        string executable = Environment.ProcessPath ??
            throw new InvalidOperationException();
        ProcessStartInfo start = new()
        {
            FileName = executable,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        start.ArgumentList.Add(OwnerApprovalV4ProcessSelfTest.Command);
        start.ArgumentList.Add(mode);
        start.Environment.Clear();
        AddEnvironmentIfPresent(start, "SystemRoot");
        AddEnvironmentIfPresent(start, "DOTNET_ROOT");
        AddEnvironmentIfPresent(start, "DOTNET_ROOT_X64");
        AddChildEnvironment(start, "ROOT", scope.RootPath);
        AddChildEnvironment(start, "TEMP_ROOT", Path.GetTempPath());
        AddChildEnvironment(start, "ENVELOPE", envelopePath);
        AddChildEnvironment(start, "SOURCE_COMMIT", expected.SourceCommit);
        AddChildEnvironment(start, "SOURCE_TREE", expected.SourceTree);
        AddChildEnvironment(start, "OBSERVER_COMMIT", expected.ObserverSourceCommit);
        AddChildEnvironment(start, "OBSERVER_TREE", expected.ObserverSourceTree);
        AddChildEnvironment(start, "PIN", expected.PinSetSha256);
        AddChildEnvironment(start, "PREAPPROVAL", expected.PreapprovalEvidenceSha256);
        AddChildEnvironment(start, "PROOF", expected.ProofOperationsSha256);
        AddChildEnvironment(start, "NOW", OwnerApprovalTime.FormatUtc(now));
        AddChildEnvironment(start, "READY", sync.ReadyName);
        AddChildEnvironment(start, "START", sync.StartName);
        AddChildEnvironment(start, "AFTER_CLAIM_READY", sync.AfterClaimReadyName);
        AddChildEnvironment(start, "AFTER_CLAIM_CONTINUE", sync.AfterClaimContinueName);
        AddChildEnvironment(start, "BEFORE_INIT_READY", sync.BeforeInitReadyName);
        AddChildEnvironment(start, "BEFORE_INIT_CONTINUE", sync.BeforeInitContinueName);
        return Process.Start(start) ?? throw new InvalidOperationException();
    }

    private static Process StartRecoveryProcessChild(
        TempApprovalScope scope,
        string journalRoot,
        DateTimeOffset now)
    {
        string executable = Environment.ProcessPath ??
            throw new InvalidOperationException();
        ProcessStartInfo start = new()
        {
            FileName = executable,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        start.ArgumentList.Add(OwnerApprovalV4ProcessSelfTest.Command);
        start.ArgumentList.Add(
            OwnerApprovalV4ProcessSelfTest.RecoverInitializationMode);
        start.Environment.Clear();
        AddEnvironmentIfPresent(start, "SystemRoot");
        AddEnvironmentIfPresent(start, "DOTNET_ROOT");
        AddEnvironmentIfPresent(start, "DOTNET_ROOT_X64");
        AddChildEnvironment(start, "ROOT", scope.RootPath);
        AddChildEnvironment(start, "TEMP_ROOT", Path.GetTempPath());
        AddChildEnvironment(start, "JOURNAL_ROOT", journalRoot);
        AddChildEnvironment(start, "NOW", OwnerApprovalTime.FormatUtc(now));
        return Process.Start(start) ?? throw new InvalidOperationException();
    }

    private static void AddEnvironmentIfPresent(
        ProcessStartInfo start,
        string name)
    {
        string? value = Environment.GetEnvironmentVariable(name);
        if (!string.IsNullOrWhiteSpace(value))
        {
            start.Environment[name] = value;
        }
    }

    private static void AddChildEnvironment(
        ProcessStartInfo start,
        string suffix,
        string value) => start.Environment[
            OwnerApprovalV4ProcessSelfTest.EnvironmentName(suffix)] = value;

    private static bool WaitForExit(Process process)
    {
        if (!process.WaitForExit(milliseconds: 20_000))
        {
            try
            {
                process.Kill(entireProcessTree: true);
                process.WaitForExit();
            }
            catch
            {
            }
            return false;
        }
        string stdout = process.StandardOutput.ReadToEnd();
        string stderr = process.StandardError.ReadToEnd();
        return stdout.Length == 0 && stderr.Length == 0;
    }

    private static int FindAscii(byte[] bytes, string value)
    {
        byte[] pattern = System.Text.Encoding.ASCII.GetBytes(value);
        try
        {
            return bytes.AsSpan().IndexOf(pattern);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(pattern);
        }
    }

    private static string Digest(char value) => new(value, 64);

    private static string DirectoryFingerprint(string rootPath)
    {
        if (!Directory.Exists(rootPath))
        {
            return "absent";
        }
        List<string> entries = [];
        foreach (string path in Directory.EnumerateFileSystemEntries(
                     rootPath,
                     "*",
                     SearchOption.AllDirectories).Order(StringComparer.Ordinal))
        {
            string relative = Path.GetRelativePath(rootPath, path).Replace('\\', '/');
            if (Directory.Exists(path))
            {
                entries.Add("d:" + relative);
                continue;
            }
            byte[] bytes = File.ReadAllBytes(path);
            try
            {
                entries.Add("f:" + relative + ":" + StrictJson.Sha256Hex(bytes));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(bytes);
            }
        }
        byte[] canonical = Encoding.UTF8.GetBytes(string.Join("\n", entries));
        try
        {
            return StrictJson.Sha256Hex(canonical);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(canonical);
        }
    }

    private static void ExpectReason(Action action, OperatorReason reason)
    {
        try
        {
            action();
        }
        catch (OperatorException exception) when (exception.Reason == reason)
        {
            return;
        }
        throw new InvalidOperationException();
    }

    private static void ExpectReceiptReason(Action action, Reason reason)
    {
        try
        {
            action();
        }
        catch (ReceiptException exception) when (exception.Reason == reason)
        {
            return;
        }
        throw new InvalidOperationException();
    }

    private static void ExpectAnyReceiptReason(
        Action action,
        params Reason[] reasons)
    {
        try
        {
            action();
        }
        catch (ReceiptException exception) when (reasons.Contains(exception.Reason))
        {
            return;
        }
        throw new InvalidOperationException();
    }

    private static void Require(bool condition)
    {
        if (!condition)
        {
            throw new InvalidOperationException();
        }
    }

    private sealed class TestOwnerTrustAdmissionSourceV1 :
        IOwnerTrustAdmissionSourceV1
    {
        private int _sharedLeaseHeld;

        internal TestOwnerTrustAdmissionSourceV1(
            OwnerTrustMutationSnapshotV1 snapshot)
        {
            Snapshot = snapshot;
        }

        internal OwnerTrustMutationSnapshotV1 Snapshot { get; set; }

        internal bool SharedLeaseHeld => Volatile.Read(ref _sharedLeaseHeld) != 0;

        internal int ExclusiveMutationAttempts { get; private set; }

        internal int MutationsStarted { get; private set; }

        public IOwnerTrustAdmissionLeaseV1 AcquireSharedAdmissionLeaseAndRead()
        {
            if (Interlocked.CompareExchange(ref _sharedLeaseHeld, 1, 0) != 0)
            {
                throw new OperatorException(OperatorReason.StateUnavailable);
            }
            return new TestAdmissionLease(this, Snapshot);
        }

        internal bool TryStartExclusiveMutation()
        {
            ExclusiveMutationAttempts++;
            if (SharedLeaseHeld)
            {
                return false;
            }
            MutationsStarted++;
            return true;
        }

        private sealed class TestAdmissionLease : IOwnerTrustAdmissionLeaseV1
        {
            private TestOwnerTrustAdmissionSourceV1? _owner;

            internal TestAdmissionLease(
                TestOwnerTrustAdmissionSourceV1 owner,
                OwnerTrustMutationSnapshotV1 snapshot)
            {
                _owner = owner;
                Snapshot = snapshot;
            }

            public OwnerTrustMutationSnapshotV1 Snapshot { get; }

            public void Dispose()
            {
                TestOwnerTrustAdmissionSourceV1? owner =
                    Interlocked.Exchange(ref _owner, null);
                if (owner is not null)
                {
                    Interlocked.Exchange(ref owner._sharedLeaseHeld, 0);
                }
            }
        }
    }

    private sealed class TempApprovalScope : IDisposable
    {
        private readonly string _root;
        private int _revision;

        internal TempApprovalScope(byte[] publicKey)
        {
            _root = Path.Combine(
                Path.GetTempPath(),
                "wvac-owner-approval-v4-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(_root);
            ProtectedAcl.ProtectDirectory(_root);
            string claims = Path.Combine(
                _root,
                OwnerApprovalTrustRootFileV1.ClaimsDirectoryName);
            Directory.CreateDirectory(claims);
            ProtectedAcl.ProtectDirectory(claims);
            TrustRootFile = OwnerApprovalTrustRootFileV1.CreateForSelfTest(_root);
            WriteTrustRoot(
                publicKey,
                OwnerApprovalTrustRootV1.ActiveStatus,
                revokedGrantIds: []);
        }

        internal OwnerApprovalTrustRootFileV1 TrustRootFile { get; }

        internal string RootPath => _root;

        internal string TrustPath => Path.Combine(
            _root,
            OwnerApprovalTrustRootFileV1.TrustRootFileName);

        internal string WriteProtected(string name, byte[] bytes)
        {
            if (Path.GetFileName(name) != name)
            {
                throw new InvalidOperationException();
            }
            string path = Path.Combine(_root, name);
            File.WriteAllBytes(path, bytes);
            ProtectedAcl.ProtectFile(path);
            return path;
        }

        internal byte[] CreateTrustRootBytes(
            byte[] publicKey,
            string status,
            string[] revokedGrantIds)
        {
            string keyId = StrictJson.Sha256Hex(publicKey);
            return StrictJson.Canonicalize(StrictJson.ToElement(
                new Dictionary<string, object?>
                {
                    ["schema"] = OwnerApprovalTrustRootV1.Schema,
                    ["trustRootId"] =
                        "77777777-7777-4777-8777-777777777777",
                    ["revision"] = checked(_revision + 1),
                    ["status"] = status,
                    ["signatureAlgorithm"] =
                        DetachedOwnerGrantVerifierV4.SignatureAlgorithm,
                    ["verificationKeyIdSha256"] = keyId,
                    ["subjectPublicKeyInfoBase64"] =
                        Convert.ToBase64String(publicKey),
                    ["validFromUtc"] = "2026-08-28T00:00:00Z",
                    ["validUntilUtc"] = "2027-08-28T00:00:00Z",
                    ["revokedBeforeUtc"] = null,
                    ["revokedGrantIds"] = revokedGrantIds
                        .Order(StringComparer.Ordinal)
                        .ToArray(),
                }));
        }

        internal void WriteTrustRoot(
            byte[] publicKey,
            string status,
            string[] revokedGrantIds)
        {
            byte[] bytes = CreateTrustRootBytes(
                publicKey,
                status,
                revokedGrantIds);
            try
            {
                File.WriteAllBytes(TrustPath, bytes);
                ProtectedAcl.ProtectFile(TrustPath);
                _revision = checked(_revision + 1);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(bytes);
            }
        }

        public void Dispose()
        {
            Directory.Delete(_root, recursive: true);
        }
    }

    private sealed class RecordingInitializationCommitter :
        IOwnerApprovalInitializationCommitterV4
    {
        internal int CallCount { get; private set; }

        internal string? LastGrantId { get; private set; }

        public void CommitProtectedJournalInitialization(
            DurablyConsumedOwnerGrantV4 consumedGrant)
        {
            ArgumentNullException.ThrowIfNull(consumedGrant);
            CallCount++;
            LastGrantId = consumedGrant.GrantId;
        }
    }

    private sealed class TempJournalScope : IDisposable
    {
        private readonly string _top;

        internal TempJournalScope()
        {
            _top = Path.Combine(
                Path.GetTempPath(),
                "wvac-owner-approval-v4-journal-" + Guid.NewGuid().ToString("N"));
            RootPath = Path.Combine(_top, "manual");
            Store = new ReceiptStore(RootPath, production: false);
            Facade = ReceiptOperatorFacade.CreateForSelfTest(Store);
        }

        internal string RootPath { get; }

        internal ReceiptStore Store { get; }

        internal ReceiptOperatorFacade Facade { get; }

        public void Dispose()
        {
            if (!Directory.Exists(_top))
            {
                return;
            }
            string tempPrefix = Path.GetFullPath(Path.GetTempPath()).TrimEnd(
                Path.DirectorySeparatorChar,
                Path.AltDirectorySeparatorChar) + Path.DirectorySeparatorChar;
            string full = Path.GetFullPath(_top);
            if (!full.StartsWith(tempPrefix, StringComparison.OrdinalIgnoreCase) ||
                !Path.GetFileName(full).StartsWith(
                    "wvac-owner-approval-v4-journal-",
                    StringComparison.Ordinal))
            {
                throw new InvalidOperationException();
            }
            Directory.Delete(full, recursive: true);
        }
    }

    private sealed class ActionInitializationCommitter :
        IOwnerApprovalInitializationCommitterV4
    {
        private readonly Action _action;

        internal ActionInitializationCommitter(Action action)
        {
            _action = action;
        }

        internal int CallCount { get; private set; }

        public void CommitProtectedJournalInitialization(
            DurablyConsumedOwnerGrantV4 consumedGrant)
        {
            ArgumentNullException.ThrowIfNull(consumedGrant);
            CallCount++;
            _action();
        }
    }

    private sealed class FixedRawPreflightCollector : IPreflightEvidenceCollector
    {
        private readonly JsonElement _validationRequest;
        private readonly byte[] _key;

        internal FixedRawPreflightCollector(
            JsonElement validationRequest,
            byte[] privacyDigestKey)
        {
            _validationRequest = validationRequest.Clone();
            _key = privacyDigestKey.ToArray();
            KeyReference = _key;
        }

        internal int CallCount { get; private set; }

        internal byte[] KeyReference { get; }

        public ValueTask<RawPreflightCollectionResult> CollectAsync(
            string expectedPinSetSha256,
            CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            CallCount++;
            return ValueTask.FromResult(RawPreflightCollectionResult.Success(
                _validationRequest,
                _key));
        }
    }

    private sealed class RecordingNoMutationWorkflowDriver : IProofWorkflowDriver
    {
        internal int CallCount { get; private set; }

        public ValueTask<WorkflowStepResult> AdvanceAsync(
            ReceiptOperatorFacade receiptAuthority,
            RecoverySnapshot authenticatedSnapshot,
            CancellationToken cancellationToken)
        {
            CallCount++;
            throw new InvalidOperationException();
        }
    }

    private sealed class SafeProcessReader : IEphemeralProcessSafetyReader
    {
        internal static readonly SafeProcessReader Instance = new();

        public EphemeralProcessSafetyState Read() => new(
            ReadSucceeded: true,
            MutationMayHaveOccurred: false,
            ProcessMayBeAlive: false);
    }

    private sealed class ProcessRaceSync : IDisposable
    {
        private readonly Semaphore _ready;

        internal ProcessRaceSync()
        {
            string suffix = Guid.NewGuid().ToString("N");
            ReadyName = "Local\\wvac-owner-v4-ready-" + suffix;
            StartName = "Local\\wvac-owner-v4-start-" + suffix;
            AfterClaimReadyName = "Local\\wvac-owner-v4-claim-ready-" + suffix;
            AfterClaimContinueName = "Local\\wvac-owner-v4-claim-go-" + suffix;
            BeforeInitReadyName = "Local\\wvac-owner-v4-init-ready-" + suffix;
            BeforeInitContinueName = "Local\\wvac-owner-v4-init-go-" + suffix;
            _ready = new Semaphore(0, 4, ReadyName);
            Start = new EventWaitHandle(false, EventResetMode.ManualReset, StartName);
            AfterClaimReady = new EventWaitHandle(
                false, EventResetMode.ManualReset, AfterClaimReadyName);
            AfterClaimContinue = new EventWaitHandle(
                false, EventResetMode.ManualReset, AfterClaimContinueName);
            BeforeInitReady = new EventWaitHandle(
                false, EventResetMode.ManualReset, BeforeInitReadyName);
            BeforeInitContinue = new EventWaitHandle(
                false, EventResetMode.ManualReset, BeforeInitContinueName);
        }

        internal string ReadyName { get; }
        internal string StartName { get; }
        internal string AfterClaimReadyName { get; }
        internal string AfterClaimContinueName { get; }
        internal string BeforeInitReadyName { get; }
        internal string BeforeInitContinueName { get; }
        internal EventWaitHandle Start { get; }
        internal EventWaitHandle AfterClaimReady { get; }
        internal EventWaitHandle AfterClaimContinue { get; }
        internal EventWaitHandle BeforeInitReady { get; }
        internal EventWaitHandle BeforeInitContinue { get; }

        internal bool WaitReady() => _ready.WaitOne(TimeSpan.FromSeconds(20));

        public void Dispose()
        {
            _ready.Dispose();
            Start.Dispose();
            AfterClaimReady.Dispose();
            AfterClaimContinue.Dispose();
            BeforeInitReady.Dispose();
            BeforeInitContinue.Dispose();
        }
    }
}
