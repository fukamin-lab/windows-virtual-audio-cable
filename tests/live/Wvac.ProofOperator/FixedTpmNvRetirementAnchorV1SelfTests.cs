using System.Buffers.Binary;
using System.Security.Cryptography;

namespace Wvac.ProofOperator;

internal static class FixedTpmNvRetirementAnchorV1SelfTests
{
    private const string RequestA =
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    private const string RequestB =
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    internal static void Run()
    {
        ExactCommandShapesAreFixed();
        CounterUsesOpaqueInitialValue();
        WrongIndexIsRejected();
        TruncatedResponseIsUnknown();
        TpmErrorIsSeparatedFromTbsSuccess();
        MalformedTpmErrorsAreUnknown();
        HandleErrorsRequireCapabilityProof();
        ProcessCrashDoesNotDoubleIncrement();
        DoubleIncrementIsRejected();
        MutationGuardIsRequired();
        GuardLossDuringDefineDoesNotSubmit();
        UndefineAmbiguityIsUnknown();
    }

    private static void ExactCommandShapesAreFixed()
    {
        byte[] ownerAuthorization = Enumerable.Repeat((byte)0x5A, 32).ToArray();
        try
        {
            RequireCommand(
                FixedTpmNvCodecV1.ReadPublicProduction(),
                "80010000000e0000016901b3d20f");
            RequireCommand(
                FixedTpmNvCodecV1.ReadProductionHandleCapability(),
                "8001000000160000017a0000000101b3d20f00000001");
            RequireCommand(
                FixedTpmNvCodecV1.ReadProduction(),
                "8002000000230000014e01b3d20f01b3d20f00000009" +
                "40000009000000000000080000");
            RequireCommand(
                FixedTpmNvCodecV1.DefineProduction(ownerAuthorization),
                "80020000004d0000012a4000000100000029400000090000000020" +
                string.Concat(Enumerable.Repeat("5a", 32)) +
                "0000000e01b3d20f000b0204001200000008");
            RequireCommand(
                FixedTpmNvCodecV1.IncrementProduction(ownerAuthorization),
                "80020000003f000001344000000101b3d20f0000002940000009" +
                "0000000020" + string.Concat(Enumerable.Repeat("5a", 32)));
            RequireCommand(
                FixedTpmNvCodecV1.UndefineProbe(ownerAuthorization),
                "80020000003f0000012240000001018ecdb70000002940000009" +
                "0000000020" + string.Concat(Enumerable.Repeat("5a", 32)));
            RequireCommand(
                FixedTpmNvCodecV1.ReadPublicProbe(),
                "80010000000e00000169018ecdb7");
            RequireCommand(
                FixedTpmNvCodecV1.ReadProbeHandleCapability(),
                "8001000000160000017a00000001018ecdb700000001");
            RequireCommand(
                FixedTpmNvCodecV1.ReadProbe(),
                "8002000000230000014e018ecdb7018ecdb700000009" +
                "40000009000000000000080000");
            RequireCommand(
                FixedTpmNvCodecV1.DefineProbe(ownerAuthorization),
                "80020000004d0000012a4000000100000029400000090000000020" +
                string.Concat(Enumerable.Repeat("5a", 32)) +
                "0000000e018ecdb7000b0204001200000008");
            RequireCommand(
                FixedTpmNvCodecV1.IncrementProbe(ownerAuthorization),
                "80020000003f0000013440000001018ecdb70000002940000009" +
                "0000000020" + string.Concat(Enumerable.Repeat("5a", 32)));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(ownerAuthorization);
        }
    }

    private static void CounterUsesOpaqueInitialValue()
    {
        const ulong opaqueInitial = 0xFEDCBA9876543210UL;
        var channel = new StatefulChannel(opaqueInitial);
        var prepared = new ExactPreparedRequest(RequestA);
        var anchor = new FixedTpmNvRetirementAnchorV1(
            new FixedTpmNvTransportV1(channel), prepared, new ExactMutationGuard());
        FixedTpmNvResultV1 initialized = anchor.InitializeExactPreparedRequest(
            new FixedTpmNvAdvanceRequestV1(0, RequestA));
        Require(initialized.Status == FixedTpmNvStatusV1.Success);
        Require(initialized.CounterValue == opaqueInitial);
        Require(channel.DefineCount == 1);
        Require(channel.IncrementCount == 1);
    }

    private static void WrongIndexIsRejected()
    {
        var channel = new ScriptedChannel
        {
            ProductionPublic = SuccessPublic(
                FixedTpmNvPolicyV1.ProbeIndex,
                FixedTpmNvPolicyV1.RequiredAttributes |
                    FixedTpmNvPolicyV1.TPMA_NV_WRITTEN),
        };
        FixedTpmNvResultV1 result =
            new FixedTpmNvTransportV1(channel).ReadProductionCounter();
        Require(result.Status == FixedTpmNvStatusV1.IndexConflict);
        Require(channel.ProductionCounterCalls == 0);
    }

    private static void TruncatedResponseIsUnknown()
    {
        byte[] truncated = SuccessPublic(
            FixedTpmNvPolicyV1.ProductionIndex,
            FixedTpmNvPolicyV1.RequiredAttributes |
                FixedTpmNvPolicyV1.TPMA_NV_WRITTEN).Response[..20];
        var channel = new ScriptedChannel
        {
            ProductionPublic = new(TpmV1.TBS_SUCCESS, truncated, true),
        };
        FixedTpmNvResultV1 result =
            new FixedTpmNvTransportV1(channel).ReadProductionCounter();
        Require(result.Status == FixedTpmNvStatusV1.TransportUnavailable);
        Require(!result.CounterValue.HasValue);
    }

    private static void TpmErrorIsSeparatedFromTbsSuccess()
    {
        var channel = new ScriptedChannel
        {
            ProductionIncrement = TpmError(TpmV1.TPM_RC_NV_AUTHORIZATION),
        };
        FixedTpmNvResultV1 result =
            new FixedTpmNvTransportV1(channel).IncrementProductionCounter();
        Require(result.Status == FixedTpmNvStatusV1.AuthorizationFailed);
        Require(result.TbsResult == TpmV1.TBS_SUCCESS);
        Require(result.TpmResponseCode == TpmV1.TPM_RC_NV_AUTHORIZATION);
    }

    private static void MalformedTpmErrorsAreUnknown()
    {
        byte[] wrongTag = TpmError(TpmV1.TPM_RC_NV_AUTHORIZATION).Response;
        BinaryPrimitives.WriteUInt16BigEndian(wrongTag, TpmV1.TPM_ST_SESSIONS);
        var channel = new ScriptedChannel
        {
            ProductionIncrement = new(TpmV1.TBS_SUCCESS, wrongTag, true),
        };
        Require(new FixedTpmNvTransportV1(channel)
            .IncrementProductionCounter().Status == FixedTpmNvStatusV1.OutcomeUnknown);

        byte[] trailing = new byte[11];
        TpmError(TpmV1.TPM_RC_NV_AUTHORIZATION).Response.CopyTo(trailing, 0);
        BinaryPrimitives.WriteUInt32BigEndian(trailing.AsSpan(2), 11);
        channel.ProductionIncrement = new(TpmV1.TBS_SUCCESS, trailing, true);
        Require(new FixedTpmNvTransportV1(channel)
            .IncrementProductionCounter().Status == FixedTpmNvStatusV1.OutcomeUnknown);

        byte[] successShape = SuccessMutation().Response;
        BinaryPrimitives.WriteUInt32BigEndian(
            successShape.AsSpan(6), TpmV1.TPM_RC_NV_AUTHORIZATION);
        channel.ProductionIncrement = new(TpmV1.TBS_SUCCESS, successShape, true);
        Require(new FixedTpmNvTransportV1(channel)
            .IncrementProductionCounter().Status == FixedTpmNvStatusV1.OutcomeUnknown);

        channel.ProductionPublic = new(TpmV1.TBS_SUCCESS, wrongTag, true);
        Require(new FixedTpmNvTransportV1(channel)
            .ReadProductionCounter().Status == FixedTpmNvStatusV1.TransportUnavailable);
    }

    private static void HandleErrorsRequireCapabilityProof()
    {
        int capabilityCalls = 0;
        int counterCalls = 0;
        FixedTpmNvResultV1 absent = FixedTpmNvTransportV1.ReadCounter(
            FixedTpmNvPolicyV1.ProbeIndex,
            () => TpmError(TpmV1.TPM_RC_HANDLE),
            () =>
            {
                capabilityCalls++;
                return SuccessHandleCapability([]);
            },
            () =>
            {
                counterCalls++;
                return SuccessCounter(1);
            });
        Require(absent.Status == FixedTpmNvStatusV1.Absent);
        Require(absent.TpmResponseCode == TpmV1.TPM_RC_HANDLE);
        Require(capabilityCalls == 1);
        Require(counterCalls == 0);

        FixedTpmNvResultV1 hiddenExisting = FixedTpmNvTransportV1.ReadCounter(
            FixedTpmNvPolicyV1.ProbeIndex,
            () => TpmError(TpmV1.TPM_RC_HANDLE_1),
            () => SuccessHandleCapability([FixedTpmNvPolicyV1.ProbeIndex]),
            () => SuccessCounter(1));
        Require(hiddenExisting.Status == FixedTpmNvStatusV1.IndexConflict);
        Require(hiddenExisting.TpmResponseCode == TpmV1.TPM_RC_HANDLE_1);

        FixedTpmNvResultV1 nextHigher = FixedTpmNvTransportV1.ReadCounter(
            FixedTpmNvPolicyV1.ProbeIndex,
            () => TpmError(TpmV1.TPM_RC_HANDLE),
            () => SuccessHandleCapability(
                [FixedTpmNvPolicyV1.ProbeIndex + 1]),
            () => SuccessCounter(1));
        Require(nextHigher.Status == FixedTpmNvStatusV1.Absent);

        FixedTpmNvResultV1 malformed = FixedTpmNvTransportV1.ReadCounter(
            FixedTpmNvPolicyV1.ProbeIndex,
            () => TpmError(TpmV1.TPM_RC_HANDLE),
            () => SuccessHandleCapability([], moreData: 1),
            () => SuccessCounter(1));
        Require(malformed.Status == FixedTpmNvStatusV1.TransportUnavailable);

        int unrelatedCapabilityCalls = 0;
        FixedTpmNvResultV1 unrelatedError = FixedTpmNvTransportV1.ReadCounter(
            FixedTpmNvPolicyV1.ProbeIndex,
            () => TpmError(TpmV1.TPM_RC_NV_AUTHORIZATION),
            () =>
            {
                unrelatedCapabilityCalls++;
                return SuccessHandleCapability([]);
            },
            () => SuccessCounter(1));
        Require(unrelatedError.Status == FixedTpmNvStatusV1.AuthorizationFailed);
        Require(unrelatedCapabilityCalls == 0);

        int successfulCapabilityCalls = 0;
        FixedTpmNvResultV1 successfulPublic = FixedTpmNvTransportV1.ReadCounter(
            FixedTpmNvPolicyV1.ProbeIndex,
            () => SuccessPublic(
                FixedTpmNvPolicyV1.ProbeIndex,
                FixedTpmNvPolicyV1.RequiredAttributes |
                    FixedTpmNvPolicyV1.TPMA_NV_WRITTEN),
            () =>
            {
                successfulCapabilityCalls++;
                return SuccessHandleCapability([]);
            },
            () => SuccessCounter(7));
        Require(successfulPublic.Status == FixedTpmNvStatusV1.Success);
        Require(successfulPublic.CounterValue == 7);
        Require(successfulCapabilityCalls == 0);

        int defineCalls = 0;
        FixedTpmNvResultV1 hiddenDefine = FixedTpmNvTransportV1.DefineCounter(
            FixedTpmNvPolicyV1.ProbeIndex,
            () => TpmError(TpmV1.TPM_RC_HANDLE),
            () => SuccessHandleCapability([FixedTpmNvPolicyV1.ProbeIndex]),
            () =>
            {
                defineCalls++;
                return SuccessMutation();
            },
            static () => true);
        Require(hiddenDefine.Status == FixedTpmNvStatusV1.IndexConflict);
        Require(defineCalls == 0);

        FixedTpmNvResultV1 capabilityError = FixedTpmNvTransportV1.ReadCounter(
            FixedTpmNvPolicyV1.ProbeIndex,
            () => TpmError(TpmV1.TPM_RC_HANDLE),
            () => TpmError(TpmV1.TPM_RC_NV_UNAVAILABLE),
            () => SuccessCounter(1));
        Require(capabilityError.Status == FixedTpmNvStatusV1.RetryForbidden);
        Require(capabilityError.TpmResponseCode == TpmV1.TPM_RC_NV_UNAVAILABLE);
    }

    private static void ProcessCrashDoesNotDoubleIncrement()
    {
        var channel = new StatefulChannel(100);
        channel.SeedWritten(100);
        var crash = new OneShotCrashBoundary("increment-production-counter");
        var anchor = new FixedTpmNvRetirementAnchorV1(
            new FixedTpmNvTransportV1(channel),
            new ExactPreparedRequest(RequestA),
            new ExactMutationGuard(),
            crash);
        var request = new FixedTpmNvAdvanceRequestV1(100, RequestA);
        bool crashed = false;
        try
        {
            anchor.AdvanceExactPreparedRequest(request);
        }
        catch (InjectedProcessCrashException)
        {
            crashed = true;
        }
        Require(crashed);
        FixedTpmNvResultV1 resumed = anchor.AdvanceExactPreparedRequest(request);
        Require(resumed.Status == FixedTpmNvStatusV1.Success);
        Require(resumed.CounterValue == 101);
        Require(channel.IncrementCount == 1);
    }

    private static void DoubleIncrementIsRejected()
    {
        var channel = new StatefulChannel(7);
        channel.SeedWritten(7);
        var prepared = new ExactPreparedRequest(RequestA);
        var anchor = new FixedTpmNvRetirementAnchorV1(
            new FixedTpmNvTransportV1(channel), prepared, new ExactMutationGuard());
        var exact = new FixedTpmNvAdvanceRequestV1(7, RequestA);
        Require(anchor.AdvanceExactPreparedRequest(exact).CounterValue == 8);
        Require(anchor.AdvanceExactPreparedRequest(exact).CounterValue == 8);
        Require(channel.IncrementCount == 1);

        FixedTpmNvResultV1 foreign = anchor.AdvanceExactPreparedRequest(
            new FixedTpmNvAdvanceRequestV1(7, RequestB));
        Require(foreign.Status == FixedTpmNvStatusV1.IndexConflict);
        Require(channel.IncrementCount == 1);
    }

    private static void MutationGuardIsRequired()
    {
        var channel = new StatefulChannel(10);
        channel.SeedWritten(10);
        var request = new FixedTpmNvAdvanceRequestV1(10, RequestA);
        var anchor = new FixedTpmNvRetirementAnchorV1(
            new FixedTpmNvTransportV1(channel),
            new ExactPreparedRequest(RequestA),
            new DeniedMutationGuard());
        Require(anchor.AdvanceExactPreparedRequest(request).Status ==
            FixedTpmNvStatusV1.IndexConflict);
        Require(channel.IncrementCount == 0);
    }

    private static void GuardLossDuringDefineDoesNotSubmit()
    {
        var productionGuard = new MutableMutationGuard();
        int productionPublicReads = 0;
        var productionChannel = new StatefulChannel(10)
        {
            OnProductionPublicRead = () =>
            {
                productionPublicReads++;
                if (productionPublicReads == 2)
                {
                    productionGuard.Allowed = false;
                }
            },
        };
        var production = new FixedTpmNvRetirementAnchorV1(
            new FixedTpmNvTransportV1(productionChannel),
            new ExactPreparedRequest(RequestA), productionGuard);
        Require(production.InitializeExactPreparedRequest(
            new FixedTpmNvAdvanceRequestV1(0, RequestA)).Status ==
                FixedTpmNvStatusV1.IndexConflict);
        Require(productionChannel.DefineCount == 0);

        var probeGuard = new MutableProbeGuard();
        var probeChannel = new ScriptedChannel
        {
            OnProbePublicRead = () => probeGuard.Allowed = false,
        };
        FixedTpmNvResultV1 probe = new FixedTpmNvOwnedProbeMutationV1(
            probeChannel, probeGuard).Define(
                new FixedTpmNvProbeMutationRequestV1(RequestA));
        Require(probe.Status == FixedTpmNvStatusV1.IndexConflict);
        Require(probeChannel.ProbeDefineCalls == 0);
    }

    private static void UndefineAmbiguityIsUnknown()
    {
        var channel = new ScriptedChannel
        {
            ProbePublic = SuccessPublic(
                FixedTpmNvPolicyV1.ProbeIndex,
                FixedTpmNvPolicyV1.RequiredAttributes |
                    FixedTpmNvPolicyV1.TPMA_NV_WRITTEN),
            ProbeUndefine = new(0x80284006, [], SubmitAttempted: true),
        };
        FixedTpmNvResultV1 result = new FixedTpmNvOwnedProbeMutationV1(
            channel, new ExactProbeGuard()).Undefine(
                new FixedTpmNvProbeMutationRequestV1(RequestA));
        Require(result.Status == FixedTpmNvStatusV1.OutcomeUnknown);
        Require(!result.TpmResponseCode.HasValue);

        channel.ProbeUndefineCalls = 0;
        FixedTpmNvResultV1 foreign = new FixedTpmNvOwnedProbeMutationV1(
            channel, new DeniedProbeGuard()).Undefine(
                new FixedTpmNvProbeMutationRequestV1(RequestA));
        Require(foreign.Status == FixedTpmNvStatusV1.IndexConflict);
        Require(channel.ProbeUndefineCalls == 0);
    }

    private static void RequireCommand(
        byte[] command,
        string expectedHex)
    {
        try
        {
            Require(Convert.ToHexString(command).Equals(
                expectedHex, StringComparison.OrdinalIgnoreCase));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(command);
        }
    }

    private static TbsFixedCommandResultV1 SuccessPublic(
        uint index,
        uint attributes)
    {
        byte[] response = new byte[62];
        WriteHeader(response, TpmV1.TPM_ST_NO_SESSIONS, TpmV1.TPM_RC_SUCCESS);
        int offset = 10;
        WriteU16(response, ref offset, 14);
        int publicStart = offset;
        WriteU32(response, ref offset, index);
        WriteU16(response, ref offset, FixedTpmNvPolicyV1.TPM_ALG_SHA256);
        WriteU32(response, ref offset, attributes);
        WriteU16(response, ref offset, 0);
        WriteU16(response, ref offset, FixedTpmNvPolicyV1.CounterSize);
        WriteU16(response, ref offset, 34);
        WriteU16(response, ref offset, FixedTpmNvPolicyV1.TPM_ALG_SHA256);
        byte[] digest = SHA256.HashData(response.AsSpan(publicStart, 14));
        digest.CopyTo(response.AsSpan(offset));
        CryptographicOperations.ZeroMemory(digest);
        return new(TpmV1.TBS_SUCCESS, response, SubmitAttempted: true);
    }

    private static TbsFixedCommandResultV1 SuccessCounter(ulong value)
    {
        byte[] response = new byte[29];
        WriteHeader(response, TpmV1.TPM_ST_SESSIONS, TpmV1.TPM_RC_SUCCESS);
        int offset = 10;
        WriteU32(response, ref offset, 10);
        WriteU16(response, ref offset, 8);
        BinaryPrimitives.WriteUInt64BigEndian(response.AsSpan(offset), value);
        offset += 8;
        WriteEmptyAuthResponse(response, ref offset);
        return new(TpmV1.TBS_SUCCESS, response, SubmitAttempted: true);
    }

    private static TbsFixedCommandResultV1 SuccessHandleCapability(
        uint[] handles,
        byte moreData = 0)
    {
        byte[] response = new byte[19 + checked(handles.Length * 4)];
        WriteHeader(response, TpmV1.TPM_ST_NO_SESSIONS, TpmV1.TPM_RC_SUCCESS);
        int offset = 10;
        response[offset++] = moreData;
        WriteU32(response, ref offset, TpmV1.TPM_CAP_HANDLES);
        WriteU32(response, ref offset, checked((uint)handles.Length));
        foreach (uint handle in handles)
        {
            WriteU32(response, ref offset, handle);
        }
        return new(TpmV1.TBS_SUCCESS, response, SubmitAttempted: true);
    }

    private static TbsFixedCommandResultV1 SuccessMutation()
    {
        byte[] response = new byte[19];
        WriteHeader(response, TpmV1.TPM_ST_SESSIONS, TpmV1.TPM_RC_SUCCESS);
        int offset = 10;
        WriteU32(response, ref offset, 0);
        WriteEmptyAuthResponse(response, ref offset);
        return new(TpmV1.TBS_SUCCESS, response, SubmitAttempted: true);
    }

    private static TbsFixedCommandResultV1 TpmError(uint responseCode)
    {
        byte[] response = new byte[10];
        WriteHeader(response, TpmV1.TPM_ST_NO_SESSIONS, responseCode);
        return new(TpmV1.TBS_SUCCESS, response, SubmitAttempted: true);
    }

    private static void WriteHeader(byte[] target, ushort tag, uint responseCode)
    {
        BinaryPrimitives.WriteUInt16BigEndian(target, tag);
        BinaryPrimitives.WriteUInt32BigEndian(target.AsSpan(2),
            checked((uint)target.Length));
        BinaryPrimitives.WriteUInt32BigEndian(target.AsSpan(6), responseCode);
    }

    private static void WriteEmptyAuthResponse(byte[] target, ref int offset)
    {
        WriteU16(target, ref offset, 0);
        target[offset++] = 0;
        WriteU16(target, ref offset, 0);
    }

    private static void WriteU16(byte[] target, ref int offset, ushort value)
    {
        BinaryPrimitives.WriteUInt16BigEndian(target.AsSpan(offset), value);
        offset += 2;
    }

    private static void WriteU32(byte[] target, ref int offset, uint value)
    {
        BinaryPrimitives.WriteUInt32BigEndian(target.AsSpan(offset), value);
        offset += 4;
    }

    private static void Require(bool condition)
    {
        if (!condition)
        {
            throw new InvalidOperationException("fixed TPM NV selftest failed");
        }
    }

    private sealed class ExactPreparedRequest : IFixedTpmNvPreparedRequestV1
    {
        private readonly string _requestSha256;
        internal ExactPreparedRequest(string requestSha256) =>
            _requestSha256 = requestSha256;
        public bool IsExactPreparedRequest(FixedTpmNvAdvanceRequestV1 request) =>
            string.Equals(request.RequestSha256, _requestSha256,
                StringComparison.Ordinal);
    }

    private sealed class ExactMutationGuard : IFixedTpmNvProductionMutationGuardV1
    {
        public bool IsHeldForExactPreparedRequest(FixedTpmNvAdvanceRequestV1 request) =>
            string.Equals(request.RequestSha256, RequestA, StringComparison.Ordinal);
    }

    private sealed class DeniedMutationGuard : IFixedTpmNvProductionMutationGuardV1
    {
        public bool IsHeldForExactPreparedRequest(FixedTpmNvAdvanceRequestV1 request) =>
            false;
    }

    private sealed class MutableMutationGuard : IFixedTpmNvProductionMutationGuardV1
    {
        internal bool Allowed { get; set; } = true;
        public bool IsHeldForExactPreparedRequest(FixedTpmNvAdvanceRequestV1 request) =>
            Allowed;
    }

    private sealed class ExactProbeGuard : IFixedTpmNvProbeMutationGuardV1
    {
        public bool IsHeldAndRunOwned(FixedTpmNvProbeMutationRequestV1 request) =>
            string.Equals(request.RequestSha256, RequestA, StringComparison.Ordinal);
    }

    private sealed class DeniedProbeGuard : IFixedTpmNvProbeMutationGuardV1
    {
        public bool IsHeldAndRunOwned(FixedTpmNvProbeMutationRequestV1 request) =>
            false;
    }

    private sealed class MutableProbeGuard : IFixedTpmNvProbeMutationGuardV1
    {
        internal bool Allowed { get; set; } = true;
        public bool IsHeldAndRunOwned(FixedTpmNvProbeMutationRequestV1 request) =>
            Allowed;
    }

    private sealed class OneShotCrashBoundary : IFixedTpmNvCrashBoundaryV1
    {
        private readonly string _operation;
        private bool _thrown;
        internal OneShotCrashBoundary(string operation) => _operation = operation;
        public void AfterAcceptedMutation(string operation)
        {
            if (!_thrown && string.Equals(operation, _operation,
                    StringComparison.Ordinal))
            {
                _thrown = true;
                throw new InjectedProcessCrashException();
            }
        }
    }

    private sealed class StatefulChannel : IFixedTpmNvCommandChannelV1
    {
        private readonly ulong _opaqueInitial;
        private bool _defined;
        private bool _written;
        private ulong _value;

        internal StatefulChannel(ulong opaqueInitial) =>
            _opaqueInitial = opaqueInitial;

        internal int DefineCount { get; private set; }
        internal int IncrementCount { get; private set; }
        internal Action? OnProductionPublicRead { get; init; }

        internal void SeedWritten(ulong value)
        {
            _defined = true;
            _written = true;
            _value = value;
        }

        public TbsFixedCommandResultV1 ReadProductionPublic()
        {
            TbsFixedCommandResultV1 result = !_defined
            ? TpmError(TpmV1.TPM_RC_HANDLE_1)
            : SuccessPublic(
                FixedTpmNvPolicyV1.ProductionIndex,
                FixedTpmNvPolicyV1.RequiredAttributes |
                    (_written ? FixedTpmNvPolicyV1.TPMA_NV_WRITTEN : 0));
            OnProductionPublicRead?.Invoke();
            return result;
        }

        public TbsFixedCommandResultV1 ReadProductionCounter() =>
            _written ? SuccessCounter(_value) : TpmError(0x0000014A);

        public TbsFixedCommandResultV1 ReadProductionHandleCapability() =>
            SuccessHandleCapability(_defined
                ? [FixedTpmNvPolicyV1.ProductionIndex]
                : []);

        public TbsFixedCommandResultV1 DefineProductionCounter()
        {
            if (_defined)
            {
                return TpmError(TpmV1.TPM_RC_NV_DEFINED);
            }
            _defined = true;
            DefineCount++;
            return SuccessMutation();
        }

        public TbsFixedCommandResultV1 IncrementProductionCounter()
        {
            if (!_defined)
            {
                return TpmError(TpmV1.TPM_RC_HANDLE_1);
            }
            _value = _written ? checked(_value + 1UL) : _opaqueInitial;
            _written = true;
            IncrementCount++;
            return SuccessMutation();
        }

        public TbsFixedCommandResultV1 ReadProbePublic() =>
            TpmError(TpmV1.TPM_RC_HANDLE_1);
        public TbsFixedCommandResultV1 ReadProbeHandleCapability() =>
            SuccessHandleCapability([]);
        public TbsFixedCommandResultV1 ReadProbeCounter() =>
            TpmError(TpmV1.TPM_RC_HANDLE_1);
        public TbsFixedCommandResultV1 DefineProbeCounter() => SuccessMutation();
        public TbsFixedCommandResultV1 IncrementProbeCounter() => SuccessMutation();
        public TbsFixedCommandResultV1 UndefineProbeCounter() => SuccessMutation();
    }

    private sealed class ScriptedChannel : IFixedTpmNvCommandChannelV1
    {
        internal TbsFixedCommandResultV1 ProductionPublic { get; set; } =
            TpmError(TpmV1.TPM_RC_HANDLE_1);
        internal TbsFixedCommandResultV1 ProductionHandleCapability { get; set; } =
            SuccessHandleCapability([]);
        internal TbsFixedCommandResultV1 ProductionIncrement { get; set; } =
            SuccessMutation();
        internal TbsFixedCommandResultV1 ProbeUndefine { get; set; } =
            SuccessMutation();
        internal TbsFixedCommandResultV1 ProbePublic { get; set; } =
            TpmError(TpmV1.TPM_RC_HANDLE_1);
        internal TbsFixedCommandResultV1 ProbeHandleCapability { get; set; } =
            SuccessHandleCapability([]);
        internal int ProductionCounterCalls { get; private set; }
        internal int ProbeUndefineCalls { get; set; }
        internal int ProbeDefineCalls { get; private set; }
        internal Action? OnProbePublicRead { get; init; }

        public TbsFixedCommandResultV1 ReadProductionPublic() => ProductionPublic;
        public TbsFixedCommandResultV1 ReadProductionHandleCapability() =>
            ProductionHandleCapability;
        public TbsFixedCommandResultV1 ReadProductionCounter()
        {
            ProductionCounterCalls++;
            return SuccessCounter(1);
        }
        public TbsFixedCommandResultV1 DefineProductionCounter() => SuccessMutation();
        public TbsFixedCommandResultV1 IncrementProductionCounter() =>
            ProductionIncrement;
        public TbsFixedCommandResultV1 ReadProbePublic()
        {
            TbsFixedCommandResultV1 result = ProbePublic;
            OnProbePublicRead?.Invoke();
            return result;
        }
        public TbsFixedCommandResultV1 ReadProbeHandleCapability() =>
            ProbeHandleCapability;
        public TbsFixedCommandResultV1 ReadProbeCounter() => SuccessCounter(1);
        public TbsFixedCommandResultV1 DefineProbeCounter()
        {
            ProbeDefineCalls++;
            return SuccessMutation();
        }
        public TbsFixedCommandResultV1 IncrementProbeCounter() => SuccessMutation();
        public TbsFixedCommandResultV1 UndefineProbeCounter()
        {
            ProbeUndefineCalls++;
            return ProbeUndefine;
        }
    }

    private sealed class InjectedProcessCrashException : Exception;
}
