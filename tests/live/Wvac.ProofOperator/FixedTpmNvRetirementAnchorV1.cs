using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;

namespace Wvac.ProofOperator;

internal enum FixedTpmNvStatusV1
{
    Success,
    Absent,
    Uninitialized,
    IndexConflict,
    AuthorizationFailed,
    RetryForbidden,
    TpmRejected,
    TransportUnavailable,
    OutcomeUnknown,
}

internal sealed record FixedTpmNvResultV1(
    FixedTpmNvStatusV1 Status,
    ulong? CounterValue,
    uint TbsResult,
    uint? TpmResponseCode)
{
    internal static FixedTpmNvResultV1 Success(ulong? counterValue = null) =>
        new(FixedTpmNvStatusV1.Success, counterValue, 0, 0);
}

internal sealed record TbsFixedCommandResultV1(
    uint TbsResult,
    byte[] Response,
    bool SubmitAttempted);

internal interface IFixedTpmNvCommandChannelV1
{
    TbsFixedCommandResultV1 ReadProductionPublic();
    TbsFixedCommandResultV1 ReadProductionHandleCapability();
    TbsFixedCommandResultV1 ReadProductionCounter();
    TbsFixedCommandResultV1 DefineProductionCounter();
    TbsFixedCommandResultV1 IncrementProductionCounter();

    TbsFixedCommandResultV1 ReadProbePublic();
    TbsFixedCommandResultV1 ReadProbeHandleCapability();
    TbsFixedCommandResultV1 ReadProbeCounter();
    TbsFixedCommandResultV1 DefineProbeCounter();
    TbsFixedCommandResultV1 IncrementProbeCounter();
    TbsFixedCommandResultV1 UndefineProbeCounter();
}

internal interface IFixedTpmNvTransportV1
{
    FixedTpmNvResultV1 ReadProductionCounter();
    FixedTpmNvResultV1 DefineProductionCounter(
        FixedTpmNvAdvanceRequestV1 request,
        IFixedTpmNvProductionMutationGuardV1 mutationGuard);
    FixedTpmNvResultV1 IncrementProductionCounter();

    FixedTpmNvResultV1 ReadProbeCounter();
}

internal static class FixedTpmNvPolicyV1
{
    // TCG Reserved Handles Registry v1.2 assigns 0x01800000-0x01BFFFFF
    // to the Owner. These two values are the first 22 bits of SHA-256 over
    // the documented symbolic names, mapped into that Owner range.
    internal const uint ProductionIndex = 0x01B3D20F;
    internal const uint ProbeIndex = 0x018ECDB7;

    internal const ushort TPM_ALG_SHA256 = 0x000B;
    internal const uint TPMA_NV_OWNERWRITE = 1u << 1;
    internal const uint TPM_NT_COUNTER = 1u << 4;
    internal const uint TPMA_NV_AUTHREAD = 1u << 18;
    internal const uint TPMA_NV_NO_DA = 1u << 25;
    internal const uint TPMA_NV_WRITTEN = 1u << 29;
    internal const uint RequiredAttributes =
        TPMA_NV_OWNERWRITE | TPM_NT_COUNTER | TPMA_NV_AUTHREAD | TPMA_NV_NO_DA;
    internal const ushort CounterSize = 8;

    internal static bool IsExactAttributes(uint attributes) =>
        attributes == RequiredAttributes ||
        attributes == (RequiredAttributes | TPMA_NV_WRITTEN);
}

internal sealed class FixedTpmNvTransportV1 : IFixedTpmNvTransportV1
{
    private readonly IFixedTpmNvCommandChannelV1 _channel;

    internal FixedTpmNvTransportV1(IFixedTpmNvCommandChannelV1 channel)
    {
        _channel = channel ?? throw new ArgumentNullException(nameof(channel));
    }

    public FixedTpmNvResultV1 ReadProductionCounter() => ReadCounter(
        FixedTpmNvPolicyV1.ProductionIndex,
        _channel.ReadProductionPublic,
        _channel.ReadProductionHandleCapability,
        _channel.ReadProductionCounter);

    public FixedTpmNvResultV1 DefineProductionCounter(
        FixedTpmNvAdvanceRequestV1 request,
        IFixedTpmNvProductionMutationGuardV1 mutationGuard) => DefineCounter(
            FixedTpmNvPolicyV1.ProductionIndex,
            _channel.ReadProductionPublic,
            _channel.ReadProductionHandleCapability,
            _channel.DefineProductionCounter,
            () => mutationGuard.IsHeldForExactPreparedRequest(request));

    public FixedTpmNvResultV1 IncrementProductionCounter() => ParseMutation(
        _channel.IncrementProductionCounter());

    public FixedTpmNvResultV1 ReadProbeCounter() => ReadCounter(
        FixedTpmNvPolicyV1.ProbeIndex,
        _channel.ReadProbePublic,
        _channel.ReadProbeHandleCapability,
        _channel.ReadProbeCounter);

    internal static FixedTpmNvResultV1 ReadCounter(
        uint expectedIndex,
        Func<TbsFixedCommandResultV1> readPublic,
        Func<TbsFixedCommandResultV1> readHandleCapability,
        Func<TbsFixedCommandResultV1> readCounter)
    {
        FixedTpmNvPublicResultV1 publicResult = ParsePublic(
            readPublic(), expectedIndex, readHandleCapability);
        if (publicResult.Result.Status != FixedTpmNvStatusV1.Success)
        {
            return publicResult.Result;
        }
        if (!publicResult.Written)
        {
            return new FixedTpmNvResultV1(
                FixedTpmNvStatusV1.Uninitialized, null,
                publicResult.Result.TbsResult,
                publicResult.Result.TpmResponseCode);
        }
        return ParseCounter(readCounter());
    }

    internal static FixedTpmNvResultV1 DefineCounter(
        uint expectedIndex,
        Func<TbsFixedCommandResultV1> readPublic,
        Func<TbsFixedCommandResultV1> readHandleCapability,
        Func<TbsFixedCommandResultV1> define,
        Func<bool> canSubmit)
    {
        FixedTpmNvPublicResultV1 before = ParsePublic(
            readPublic(), expectedIndex, readHandleCapability);
        if (before.Result.Status == FixedTpmNvStatusV1.Success)
        {
            return new FixedTpmNvResultV1(
                FixedTpmNvStatusV1.IndexConflict, null,
                before.Result.TbsResult,
                before.Result.TpmResponseCode);
        }
        if (before.Result.Status != FixedTpmNvStatusV1.Absent)
        {
            return before.Result;
        }
        if (!canSubmit())
        {
            return new(FixedTpmNvStatusV1.IndexConflict, null, 0, null);
        }
        return ParseMutation(define());
    }

    private static FixedTpmNvPublicResultV1 ParsePublic(
        TbsFixedCommandResultV1 call,
        uint expectedIndex,
        Func<TbsFixedCommandResultV1> readHandleCapability)
    {
        FixedTpmNvResultV1? transportFailure = ParseTransportFailure(call, mutation: false);
        if (transportFailure is not null)
        {
            return new(transportFailure, Written: false);
        }

        ReadOnlySpan<byte> response = call.Response;
        if (!TryReadHeader(response, out ushort tag, out uint responseCode))
        {
            return new(Unknown(call, mutation: false), Written: false);
        }
        if (responseCode != TpmV1.TPM_RC_SUCCESS)
        {
            if (!IsExactErrorResponse(tag, response))
            {
                return new(Unknown(call, mutation: false), Written: false);
            }
            if (responseCode is TpmV1.TPM_RC_HANDLE or TpmV1.TPM_RC_HANDLE_1)
            {
                return ConfirmHandleAbsence(
                    readHandleCapability(), expectedIndex, responseCode);
            }
            return new(ClassifyTpmFailure(call, responseCode), Written: false);
        }
        if (tag != TpmV1.TPM_ST_NO_SESSIONS || response.Length != 62)
        {
            return new(Unknown(call, mutation: false), Written: false);
        }

        int offset = 10;
        ushort publicSize = ReadU16(response, ref offset);
        if (publicSize != 14 || offset + publicSize > response.Length)
        {
            return new(Unknown(call, mutation: false), Written: false);
        }
        int publicStart = offset;
        uint actualIndex = ReadU32(response, ref offset);
        ushort nameAlgorithm = ReadU16(response, ref offset);
        uint attributes = ReadU32(response, ref offset);
        ushort policySize = ReadU16(response, ref offset);
        ushort dataSize = ReadU16(response, ref offset);
        if (offset != publicStart + publicSize || actualIndex != expectedIndex ||
            nameAlgorithm != FixedTpmNvPolicyV1.TPM_ALG_SHA256 || policySize != 0 ||
            dataSize != FixedTpmNvPolicyV1.CounterSize ||
            !FixedTpmNvPolicyV1.IsExactAttributes(attributes))
        {
            return new(new FixedTpmNvResultV1(
                FixedTpmNvStatusV1.IndexConflict, null,
                call.TbsResult, responseCode), Written: false);
        }

        ushort nameSize = ReadU16(response, ref offset);
        if (nameSize != 34 || ReadU16(response, ref offset) != nameAlgorithm ||
            offset + 32 != response.Length)
        {
            return new(Unknown(call, mutation: false), Written: false);
        }
        byte[] expectedName = SHA256.HashData(
            response.Slice(publicStart, publicSize));
        try
        {
            if (!CryptographicOperations.FixedTimeEquals(
                    expectedName, response.Slice(offset, 32)))
            {
                return new(new FixedTpmNvResultV1(
                    FixedTpmNvStatusV1.IndexConflict, null,
                    call.TbsResult, responseCode), Written: false);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(expectedName);
        }

        return new(FixedTpmNvResultV1.Success(),
            (attributes & FixedTpmNvPolicyV1.TPMA_NV_WRITTEN) != 0);
    }

    private static FixedTpmNvPublicResultV1 ConfirmHandleAbsence(
        TbsFixedCommandResultV1 call,
        uint expectedIndex,
        uint originalHandleResponseCode)
    {
        FixedTpmNvResultV1? transportFailure = ParseTransportFailure(
            call, mutation: false);
        if (transportFailure is not null)
        {
            return new(transportFailure, Written: false);
        }

        ReadOnlySpan<byte> response = call.Response;
        if (!TryReadHeader(response, out ushort tag, out uint responseCode))
        {
            return new(Unknown(call, mutation: false), Written: false);
        }
        if (responseCode != TpmV1.TPM_RC_SUCCESS)
        {
            return !IsExactErrorResponse(tag, response)
                ? new(Unknown(call, mutation: false), Written: false)
                : new(ClassifyTpmFailure(call, responseCode), Written: false);
        }
        if (tag != TpmV1.TPM_ST_NO_SESSIONS || response.Length < 19)
        {
            return new(Unknown(call, mutation: false), Written: false);
        }

        int offset = 10;
        byte moreData = response[offset++];
        uint capability = ReadU32(response, ref offset);
        uint count = ReadU32(response, ref offset);
        if (moreData > 1 || capability != TpmV1.TPM_CAP_HANDLES || count > 1 ||
            response.Length != 19 + checked((int)count * 4))
        {
            return new(Unknown(call, mutation: false), Written: false);
        }
        if (count == 0)
        {
            return moreData == 0
                ? new(new FixedTpmNvResultV1(
                    FixedTpmNvStatusV1.Absent, null,
                    call.TbsResult, originalHandleResponseCode),
                    Written: false)
                : new(Unknown(call, mutation: false), Written: false);
        }

        uint firstHandle = ReadU32(response, ref offset);
        if (offset != response.Length || (firstHandle >> 24) != 0x01 ||
            firstHandle < expectedIndex)
        {
            return new(Unknown(call, mutation: false), Written: false);
        }
        FixedTpmNvStatusV1 status = firstHandle == expectedIndex
            ? FixedTpmNvStatusV1.IndexConflict
            : FixedTpmNvStatusV1.Absent;
        return new(new FixedTpmNvResultV1(
            status, null, call.TbsResult, originalHandleResponseCode),
            Written: false);
    }

    private static FixedTpmNvResultV1 ParseCounter(TbsFixedCommandResultV1 call)
    {
        FixedTpmNvResultV1? transportFailure = ParseTransportFailure(call, mutation: false);
        if (transportFailure is not null)
        {
            return transportFailure;
        }
        ReadOnlySpan<byte> response = call.Response;
        if (!TryReadHeader(response, out ushort tag, out uint responseCode))
        {
            return Unknown(call, mutation: false);
        }
        if (responseCode != TpmV1.TPM_RC_SUCCESS)
        {
            if (!IsExactErrorResponse(tag, response))
            {
                return Unknown(call, mutation: false);
            }
            return ClassifyTpmFailure(call, responseCode);
        }
        if (tag != TpmV1.TPM_ST_SESSIONS || response.Length != 29)
        {
            return Unknown(call, mutation: false);
        }
        int offset = 10;
        uint parameterSize = ReadU32(response, ref offset);
        ushort valueSize = ReadU16(response, ref offset);
        if (parameterSize != 10 || valueSize != 8 || offset + 8 + 5 != response.Length)
        {
            return Unknown(call, mutation: false);
        }
        ulong value = ReadU64(response, ref offset);
        if (!TryReadEmptyAuthResponse(response, ref offset) || offset != response.Length)
        {
            return Unknown(call, mutation: false);
        }
        return FixedTpmNvResultV1.Success(value);
    }

    internal static FixedTpmNvResultV1 ParseMutation(TbsFixedCommandResultV1 call)
    {
        FixedTpmNvResultV1? transportFailure = ParseTransportFailure(call, mutation: true);
        if (transportFailure is not null)
        {
            return transportFailure;
        }
        ReadOnlySpan<byte> response = call.Response;
        if (!TryReadHeader(response, out ushort tag, out uint responseCode))
        {
            return Unknown(call, mutation: true);
        }
        if (responseCode != TpmV1.TPM_RC_SUCCESS)
        {
            if (!IsExactErrorResponse(tag, response))
            {
                return Unknown(call, mutation: true);
            }
            return ClassifyTpmFailure(call, responseCode);
        }
        int offset = 10;
        if (tag != TpmV1.TPM_ST_SESSIONS || response.Length != 19 ||
            ReadU32(response, ref offset) != 0 ||
            !TryReadEmptyAuthResponse(response, ref offset) || offset != response.Length)
        {
            return Unknown(call, mutation: true);
        }
        return FixedTpmNvResultV1.Success();
    }

    private static FixedTpmNvResultV1? ParseTransportFailure(
        TbsFixedCommandResultV1 call,
        bool mutation)
    {
        if (call.TbsResult == TpmV1.TBS_SUCCESS)
        {
            return null;
        }
        return new FixedTpmNvResultV1(
            mutation && call.SubmitAttempted
                ? FixedTpmNvStatusV1.OutcomeUnknown
                : FixedTpmNvStatusV1.TransportUnavailable,
            null,
            call.TbsResult,
            null);
    }

    private static FixedTpmNvResultV1 ClassifyTpmFailure(
        TbsFixedCommandResultV1 call,
        uint responseCode)
    {
        FixedTpmNvStatusV1 status = responseCode switch
        {
            TpmV1.TPM_RC_NV_DEFINED => FixedTpmNvStatusV1.IndexConflict,
            TpmV1.TPM_RC_NV_AUTHORIZATION or
                TpmV1.TPM_RC_BAD_AUTH_SESSION_1 or
                TpmV1.TPM_RC_AUTH_FAIL_SESSION_1 =>
                    FixedTpmNvStatusV1.AuthorizationFailed,
            TpmV1.TPM_RC_RETRY or TpmV1.TPM_RC_YIELDED or
                TpmV1.TPM_RC_NV_RATE or TpmV1.TPM_RC_NV_UNAVAILABLE =>
                    FixedTpmNvStatusV1.RetryForbidden,
            _ => FixedTpmNvStatusV1.TpmRejected,
        };
        return new FixedTpmNvResultV1(status, null, call.TbsResult, responseCode);
    }

    private static FixedTpmNvResultV1 Unknown(
        TbsFixedCommandResultV1 call,
        bool mutation) => new(
            mutation ? FixedTpmNvStatusV1.OutcomeUnknown :
                FixedTpmNvStatusV1.TransportUnavailable,
            null,
            call.TbsResult,
            null);

    private static bool TryReadHeader(
        ReadOnlySpan<byte> response,
        out ushort tag,
        out uint responseCode)
    {
        tag = 0;
        responseCode = uint.MaxValue;
        if (response.Length < 10)
        {
            return false;
        }
        int offset = 0;
        tag = ReadU16(response, ref offset);
        uint responseSize = ReadU32(response, ref offset);
        responseCode = ReadU32(response, ref offset);
        return responseSize == response.Length &&
            tag is TpmV1.TPM_ST_NO_SESSIONS or TpmV1.TPM_ST_SESSIONS;
    }

    private static bool TryReadEmptyAuthResponse(
        ReadOnlySpan<byte> response,
        ref int offset)
    {
        if (offset + 5 > response.Length || ReadU16(response, ref offset) != 0)
        {
            return false;
        }
        byte attributes = response[offset++];
        return attributes == 0 && ReadU16(response, ref offset) == 0;
    }

    private static bool IsExactErrorResponse(
        ushort tag,
        ReadOnlySpan<byte> response) =>
        tag == TpmV1.TPM_ST_NO_SESSIONS && response.Length == 10;

    private static ushort ReadU16(ReadOnlySpan<byte> value, ref int offset)
    {
        if (offset + 2 > value.Length)
        {
            offset = value.Length;
            return ushort.MaxValue;
        }
        ushort result = BinaryPrimitives.ReadUInt16BigEndian(value[offset..]);
        offset += 2;
        return result;
    }

    private static uint ReadU32(ReadOnlySpan<byte> value, ref int offset)
    {
        if (offset + 4 > value.Length)
        {
            offset = value.Length;
            return uint.MaxValue;
        }
        uint result = BinaryPrimitives.ReadUInt32BigEndian(value[offset..]);
        offset += 4;
        return result;
    }

    private static ulong ReadU64(ReadOnlySpan<byte> value, ref int offset)
    {
        if (offset + 8 > value.Length)
        {
            offset = value.Length;
            return ulong.MaxValue;
        }
        ulong result = BinaryPrimitives.ReadUInt64BigEndian(value[offset..]);
        offset += 8;
        return result;
    }

    private sealed record FixedTpmNvPublicResultV1(
        FixedTpmNvResultV1 Result,
        bool Written);
}

internal sealed record FixedTpmNvAdvanceRequestV1(
    ulong ExpectedCounter,
    string RequestSha256);

internal interface IFixedTpmNvPreparedRequestV1
{
    bool IsExactPreparedRequest(FixedTpmNvAdvanceRequestV1 request);
}

internal interface IFixedTpmNvProductionMutationGuardV1
{
    bool IsHeldForExactPreparedRequest(FixedTpmNvAdvanceRequestV1 request);
}

internal interface IFixedTpmNvCrashBoundaryV1
{
    void AfterAcceptedMutation(string operation);
}

internal sealed class NoopFixedTpmNvCrashBoundaryV1 : IFixedTpmNvCrashBoundaryV1
{
    internal static readonly NoopFixedTpmNvCrashBoundaryV1 Instance = new();
    private NoopFixedTpmNvCrashBoundaryV1() { }
    public void AfterAcceptedMutation(string operation) { }
}

internal sealed class FixedTpmNvRetirementAnchorV1
{
    private readonly IFixedTpmNvTransportV1 _transport;
    private readonly IFixedTpmNvPreparedRequestV1 _preparedRequest;
    private readonly IFixedTpmNvProductionMutationGuardV1 _mutationGuard;
    private readonly IFixedTpmNvCrashBoundaryV1 _crashBoundary;

    internal FixedTpmNvRetirementAnchorV1(
        IFixedTpmNvTransportV1 transport,
        IFixedTpmNvPreparedRequestV1 preparedRequest,
        IFixedTpmNvProductionMutationGuardV1 mutationGuard,
        IFixedTpmNvCrashBoundaryV1? crashBoundary = null)
    {
        _transport = transport ?? throw new ArgumentNullException(nameof(transport));
        _preparedRequest = preparedRequest ??
            throw new ArgumentNullException(nameof(preparedRequest));
        _mutationGuard = mutationGuard ??
            throw new ArgumentNullException(nameof(mutationGuard));
        _crashBoundary = crashBoundary ?? NoopFixedTpmNvCrashBoundaryV1.Instance;
    }

    internal FixedTpmNvResultV1 Read() => _transport.ReadProductionCounter();

    internal FixedTpmNvResultV1 InitializeExactPreparedRequest(
        FixedTpmNvAdvanceRequestV1 request)
    {
        RequireRequest(request);
        if (!_preparedRequest.IsExactPreparedRequest(request) ||
            !_mutationGuard.IsHeldForExactPreparedRequest(request))
        {
            return Conflict();
        }
        FixedTpmNvResultV1 before = _transport.ReadProductionCounter();
        if (before.Status == FixedTpmNvStatusV1.Success)
        {
            // The first TPM counter value is opaque and may not be 1. A written
            // counter can only be resumed for the same protected PREPARED request.
            return before;
        }
        if (before.Status == FixedTpmNvStatusV1.Absent)
        {
            if (!_mutationGuard.IsHeldForExactPreparedRequest(request))
            {
                return Conflict();
            }
            FixedTpmNvResultV1 defined = _transport.DefineProductionCounter(
                request, _mutationGuard);
            if (defined.Status != FixedTpmNvStatusV1.Success)
            {
                return defined;
            }
            _crashBoundary.AfterAcceptedMutation("define-production-counter");
            before = _transport.ReadProductionCounter();
        }
        if (before.Status != FixedTpmNvStatusV1.Uninitialized)
        {
            return before;
        }
        if (!_mutationGuard.IsHeldForExactPreparedRequest(request))
        {
            return Conflict();
        }
        FixedTpmNvResultV1 incremented = _transport.IncrementProductionCounter();
        if (incremented.Status != FixedTpmNvStatusV1.Success)
        {
            return incremented;
        }
        _crashBoundary.AfterAcceptedMutation("increment-production-counter");
        FixedTpmNvResultV1 after = _transport.ReadProductionCounter();
        return after.Status == FixedTpmNvStatusV1.Success &&
            after.CounterValue.HasValue
            ? after
            : new FixedTpmNvResultV1(
                FixedTpmNvStatusV1.OutcomeUnknown, null,
                after.TbsResult, after.TpmResponseCode);
    }

    internal FixedTpmNvResultV1 AdvanceExactPreparedRequest(
        FixedTpmNvAdvanceRequestV1 request)
    {
        RequireRequest(request);
        if (!_preparedRequest.IsExactPreparedRequest(request) ||
            !_mutationGuard.IsHeldForExactPreparedRequest(request) ||
            request.ExpectedCounter == ulong.MaxValue)
        {
            return Conflict();
        }
        FixedTpmNvResultV1 before = _transport.ReadProductionCounter();
        if (before.Status != FixedTpmNvStatusV1.Success ||
            !before.CounterValue.HasValue)
        {
            return before;
        }
        ulong expectedAdvanced = checked(request.ExpectedCounter + 1UL);
        if (before.CounterValue.Value == expectedAdvanced)
        {
            return before;
        }
        if (before.CounterValue.Value != request.ExpectedCounter)
        {
            return Conflict();
        }
        if (!_mutationGuard.IsHeldForExactPreparedRequest(request))
        {
            return Conflict();
        }
        FixedTpmNvResultV1 incremented = _transport.IncrementProductionCounter();
        if (incremented.Status != FixedTpmNvStatusV1.Success)
        {
            return incremented;
        }
        _crashBoundary.AfterAcceptedMutation("increment-production-counter");
        FixedTpmNvResultV1 after = _transport.ReadProductionCounter();
        if (after.Status != FixedTpmNvStatusV1.Success ||
            after.CounterValue != expectedAdvanced)
        {
            return new FixedTpmNvResultV1(
                FixedTpmNvStatusV1.OutcomeUnknown, null,
                after.TbsResult, after.TpmResponseCode);
        }
        return after;
    }

    private static void RequireRequest(FixedTpmNvAdvanceRequestV1 request)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (!ContractPatterns.IsSha256(request.RequestSha256))
        {
            throw new OperatorException(OperatorReason.InvalidRequest);
        }
    }

    private static FixedTpmNvResultV1 Conflict() => new(
        FixedTpmNvStatusV1.IndexConflict, null, 0, null);
}

internal sealed record FixedTpmNvProbeMutationRequestV1(string RequestSha256);

internal interface IFixedTpmNvProbeMutationGuardV1
{
    bool IsHeldAndRunOwned(FixedTpmNvProbeMutationRequestV1 request);
}

internal sealed class FixedTpmNvOwnedProbeMutationV1
{
    private readonly IFixedTpmNvCommandChannelV1 _channel;
    private readonly IFixedTpmNvProbeMutationGuardV1 _guard;

    internal FixedTpmNvOwnedProbeMutationV1(
        IFixedTpmNvCommandChannelV1 channel,
        IFixedTpmNvProbeMutationGuardV1 guard)
    {
        _channel = channel ?? throw new ArgumentNullException(nameof(channel));
        _guard = guard ?? throw new ArgumentNullException(nameof(guard));
    }

    internal FixedTpmNvResultV1 Define(FixedTpmNvProbeMutationRequestV1 request) =>
        Mutate(request, requireExisting: false, () =>
            FixedTpmNvTransportV1.DefineCounter(
                FixedTpmNvPolicyV1.ProbeIndex,
                _channel.ReadProbePublic,
                _channel.ReadProbeHandleCapability,
                _channel.DefineProbeCounter,
                () => _guard.IsHeldAndRunOwned(request)));

    internal FixedTpmNvResultV1 Increment(FixedTpmNvProbeMutationRequestV1 request) =>
        Mutate(request, requireExisting: true, () =>
            FixedTpmNvTransportV1.ParseMutation(
                _channel.IncrementProbeCounter()));

    internal FixedTpmNvResultV1 Undefine(FixedTpmNvProbeMutationRequestV1 request) =>
        Mutate(request, requireExisting: true, () =>
            FixedTpmNvTransportV1.ParseMutation(
                _channel.UndefineProbeCounter()));

    private FixedTpmNvResultV1 Mutate(
        FixedTpmNvProbeMutationRequestV1 request,
        bool requireExisting,
        Func<FixedTpmNvResultV1> mutation)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (!ContractPatterns.IsSha256(request.RequestSha256) ||
            !_guard.IsHeldAndRunOwned(request))
        {
            return new(FixedTpmNvStatusV1.IndexConflict, null, 0, null);
        }
        if (requireExisting)
        {
            var transport = new FixedTpmNvTransportV1(_channel);
            FixedTpmNvResultV1 before = transport.ReadProbeCounter();
            if (before.Status is not FixedTpmNvStatusV1.Success and
                not FixedTpmNvStatusV1.Uninitialized)
            {
                return before;
            }
        }
        if (!_guard.IsHeldAndRunOwned(request))
        {
            return new(FixedTpmNvStatusV1.IndexConflict, null, 0, null);
        }
        return mutation();
    }
}

internal sealed class WindowsTbsFixedTpmNvCommandChannelV1 :
    IFixedTpmNvCommandChannelV1
{
    public TbsFixedCommandResultV1 ReadProductionPublic() =>
        SubmitReadOnly(FixedTpmNvCodecV1.ReadPublicProduction());
    public TbsFixedCommandResultV1 ReadProductionHandleCapability() =>
        SubmitReadOnly(FixedTpmNvCodecV1.ReadProductionHandleCapability());
    public TbsFixedCommandResultV1 ReadProductionCounter() =>
        SubmitReadOnly(FixedTpmNvCodecV1.ReadProduction());
    public TbsFixedCommandResultV1 DefineProductionCounter() =>
        SubmitOwnerMutation(FixedTpmNvCodecV1.DefineProduction);
    public TbsFixedCommandResultV1 IncrementProductionCounter() =>
        SubmitOwnerMutation(FixedTpmNvCodecV1.IncrementProduction);
    public TbsFixedCommandResultV1 ReadProbePublic() =>
        SubmitReadOnly(FixedTpmNvCodecV1.ReadPublicProbe());
    public TbsFixedCommandResultV1 ReadProbeHandleCapability() =>
        SubmitReadOnly(FixedTpmNvCodecV1.ReadProbeHandleCapability());
    public TbsFixedCommandResultV1 ReadProbeCounter() =>
        SubmitReadOnly(FixedTpmNvCodecV1.ReadProbe());
    public TbsFixedCommandResultV1 DefineProbeCounter() =>
        new(TpmV1.TBS_E_ACCESS_DENIED, [], SubmitAttempted: false);
    public TbsFixedCommandResultV1 IncrementProbeCounter() =>
        new(TpmV1.TBS_E_ACCESS_DENIED, [], SubmitAttempted: false);
    public TbsFixedCommandResultV1 UndefineProbeCounter() =>
        new(TpmV1.TBS_E_ACCESS_DENIED, [], SubmitAttempted: false);

    private static TbsFixedCommandResultV1 SubmitReadOnly(byte[] command)
    {
        try
        {
            return Submit(command);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(command);
        }
    }

    private static TbsFixedCommandResultV1 SubmitOwnerMutation(
        Func<ReadOnlySpan<byte>, byte[]> commandFactory)
        => SubmitOwnerMutation(commandFactory, beforeSubmit: null);

    internal static TbsFixedCommandResultV1 SubmitOwnerMutation(
        Func<ReadOnlySpan<byte>, byte[]> commandFactory,
        Func<bool>? beforeSubmit)
    {
        if (!OperatingSystem.IsWindows() || !IsAdministrator())
        {
            return new(TpmV1.TBS_E_ACCESS_DENIED, [], SubmitAttempted: false);
        }
        if (!TryCreateContext(out nint context, out uint contextResult))
        {
            return new(contextResult, [], SubmitAttempted: false);
        }
        byte[]? ownerAuthorization = null;
        byte[]? command = null;
        try
        {
            uint ownerResult = ReadStorageOwnerAuthorization(
                context, out ownerAuthorization);
            if (ownerResult != TpmV1.TBS_SUCCESS || ownerAuthorization is null)
            {
                return new(ownerResult, [], SubmitAttempted: false);
            }
            command = commandFactory(ownerAuthorization);
            if (beforeSubmit is not null && !beforeSubmit())
            {
                return new(TpmV1.TBS_E_ACCESS_DENIED, [], SubmitAttempted: false);
            }
            return Submit(context, command);
        }
        finally
        {
            if (command is not null)
            {
                CryptographicOperations.ZeroMemory(command);
            }
            if (ownerAuthorization is not null)
            {
                CryptographicOperations.ZeroMemory(ownerAuthorization);
            }
            TbsNativeV1.Tbsip_Context_Close(context);
        }
    }

    private static TbsFixedCommandResultV1 Submit(byte[] command)
    {
        if (!OperatingSystem.IsWindows())
        {
            return new(TpmV1.TBS_E_ACCESS_DENIED, [], SubmitAttempted: false);
        }
        if (!TryCreateContext(out nint context, out uint contextResult))
        {
            return new(contextResult, [], SubmitAttempted: false);
        }
        try
        {
            return Submit(context, command);
        }
        finally
        {
            TbsNativeV1.Tbsip_Context_Close(context);
        }
    }

    private static TbsFixedCommandResultV1 Submit(nint context, byte[] command)
    {
        byte[] response = new byte[4096];
        uint responseSize = checked((uint)response.Length);
        uint result = TbsNativeV1.Tbsip_Submit_Command(
            context,
            TpmV1.TBS_COMMAND_LOCALITY_ZERO,
            TpmV1.TBS_COMMAND_PRIORITY_NORMAL,
            command,
            checked((uint)command.Length),
            response,
            ref responseSize);
        if (result != TpmV1.TBS_SUCCESS || responseSize > response.Length)
        {
            CryptographicOperations.ZeroMemory(response);
            return new(result, [], SubmitAttempted: true);
        }
        byte[] exact = response.AsSpan(0, checked((int)responseSize)).ToArray();
        CryptographicOperations.ZeroMemory(response);
        return new(result, exact, SubmitAttempted: true);
    }

    private static uint ReadStorageOwnerAuthorization(
        nint context,
        out byte[]? authorization)
    {
        authorization = null;
        uint size = 0;
        uint first = TbsNativeV1.Tbsi_Get_OwnerAuth(
            context,
            TpmV1.TBS_OWNERAUTH_TYPE_STORAGE_20,
            null,
            ref size);
        if (first is not TpmV1.TBS_SUCCESS and not TpmV1.TBS_E_INSUFFICIENT_BUFFER ||
            size is 0 or > 64)
        {
            return first == TpmV1.TBS_SUCCESS ? TpmV1.TBS_E_BAD_PARAMETER : first;
        }
        byte[] buffer = new byte[size];
        uint exactSize = size;
        uint second = TbsNativeV1.Tbsi_Get_OwnerAuth(
            context,
            TpmV1.TBS_OWNERAUTH_TYPE_STORAGE_20,
            buffer,
            ref exactSize);
        if (second != TpmV1.TBS_SUCCESS || exactSize != size)
        {
            CryptographicOperations.ZeroMemory(buffer);
            return second == TpmV1.TBS_SUCCESS ? TpmV1.TBS_E_BAD_PARAMETER : second;
        }
        authorization = buffer;
        return TpmV1.TBS_SUCCESS;
    }

    private static bool TryCreateContext(out nint context, out uint result)
    {
        var parameters = new TbsContextParams2V1
        {
            Version = TpmV1.TBS_CONTEXT_VERSION_TWO,
            Flags = TpmV1.TBS_CONTEXT_INCLUDE_TPM20,
        };
        result = TbsNativeV1.Tbsi_Context_Create(ref parameters, out context);
        return result == TpmV1.TBS_SUCCESS && context != 0;
    }

    internal static bool IsAdministrator()
    {
        try
        {
            using WindowsIdentity identity = WindowsIdentity.GetCurrent();
            return new WindowsPrincipal(identity)
                .IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch (Exception exception) when (
            exception is UnauthorizedAccessException or SystemException)
        {
            return false;
        }
    }
}

internal static class FixedTpmNvCodecV1
{
    internal static byte[] ReadPublicProduction() =>
        ReadPublic(FixedTpmNvPolicyV1.ProductionIndex);
    internal static byte[] ReadProductionHandleCapability() =>
        ReadHandleCapability(FixedTpmNvPolicyV1.ProductionIndex);
    internal static byte[] ReadProduction() =>
        Read(FixedTpmNvPolicyV1.ProductionIndex);
    internal static byte[] ReadPublicProbe() =>
        ReadPublic(FixedTpmNvPolicyV1.ProbeIndex);
    internal static byte[] ReadProbeHandleCapability() =>
        ReadHandleCapability(FixedTpmNvPolicyV1.ProbeIndex);
    internal static byte[] ReadProbe() => Read(FixedTpmNvPolicyV1.ProbeIndex);
    internal static byte[] DefineProduction(ReadOnlySpan<byte> ownerAuthorization) =>
        Define(FixedTpmNvPolicyV1.ProductionIndex, ownerAuthorization);
    internal static byte[] IncrementProduction(ReadOnlySpan<byte> ownerAuthorization) =>
        Increment(FixedTpmNvPolicyV1.ProductionIndex, ownerAuthorization);
    internal static byte[] DefineProbe(ReadOnlySpan<byte> ownerAuthorization) =>
        Define(FixedTpmNvPolicyV1.ProbeIndex, ownerAuthorization);
    internal static byte[] IncrementProbe(ReadOnlySpan<byte> ownerAuthorization) =>
        Increment(FixedTpmNvPolicyV1.ProbeIndex, ownerAuthorization);
    internal static byte[] UndefineProbe(ReadOnlySpan<byte> ownerAuthorization) =>
        Undefine(FixedTpmNvPolicyV1.ProbeIndex, ownerAuthorization);

    private static byte[] ReadPublic(uint index)
    {
        byte[] command = new byte[14];
        WriteHeader(command, TpmV1.TPM_ST_NO_SESSIONS,
            TpmV1.TPM_CC_NV_READ_PUBLIC);
        BinaryPrimitives.WriteUInt32BigEndian(command.AsSpan(10), index);
        return command;
    }

    private static byte[] ReadHandleCapability(uint index)
    {
        byte[] command = new byte[22];
        WriteHeader(command, TpmV1.TPM_ST_NO_SESSIONS,
            TpmV1.TPM_CC_GET_CAPABILITY);
        int offset = 10;
        WriteU32(command, ref offset, TpmV1.TPM_CAP_HANDLES);
        WriteU32(command, ref offset, index);
        WriteU32(command, ref offset, 1);
        return command;
    }

    private static byte[] Read(uint index)
    {
        byte[] command = new byte[35];
        WriteHeader(command, TpmV1.TPM_ST_SESSIONS, TpmV1.TPM_CC_NV_READ);
        int offset = 10;
        WriteU32(command, ref offset, index);
        WriteU32(command, ref offset, index);
        WritePasswordArea(command, ref offset, ReadOnlySpan<byte>.Empty);
        WriteU16(command, ref offset, FixedTpmNvPolicyV1.CounterSize);
        WriteU16(command, ref offset, 0);
        return command;
    }

    private static byte[] Define(uint index, ReadOnlySpan<byte> ownerAuthorization)
    {
        RequireOwnerAuthorization(ownerAuthorization);
        byte[] command = new byte[45 + ownerAuthorization.Length];
        WriteHeader(command, TpmV1.TPM_ST_SESSIONS, TpmV1.TPM_CC_NV_DEFINE_SPACE);
        int offset = 10;
        WriteU32(command, ref offset, TpmV1.TPM_RH_OWNER);
        WritePasswordArea(command, ref offset, ownerAuthorization);
        WriteU16(command, ref offset, 0); // empty index authValue
        WriteU16(command, ref offset, 14);
        WriteU32(command, ref offset, index);
        WriteU16(command, ref offset, FixedTpmNvPolicyV1.TPM_ALG_SHA256);
        WriteU32(command, ref offset, FixedTpmNvPolicyV1.RequiredAttributes);
        WriteU16(command, ref offset, 0); // empty authPolicy
        WriteU16(command, ref offset, FixedTpmNvPolicyV1.CounterSize);
        return command;
    }

    private static byte[] Increment(uint index, ReadOnlySpan<byte> ownerAuthorization)
    {
        RequireOwnerAuthorization(ownerAuthorization);
        byte[] command = new byte[31 + ownerAuthorization.Length];
        WriteHeader(command, TpmV1.TPM_ST_SESSIONS, TpmV1.TPM_CC_NV_INCREMENT);
        int offset = 10;
        WriteU32(command, ref offset, TpmV1.TPM_RH_OWNER);
        WriteU32(command, ref offset, index);
        WritePasswordArea(command, ref offset, ownerAuthorization);
        return command;
    }

    private static byte[] Undefine(uint index, ReadOnlySpan<byte> ownerAuthorization)
    {
        RequireOwnerAuthorization(ownerAuthorization);
        byte[] command = new byte[31 + ownerAuthorization.Length];
        WriteHeader(command, TpmV1.TPM_ST_SESSIONS,
            TpmV1.TPM_CC_NV_UNDEFINE_SPACE);
        int offset = 10;
        WriteU32(command, ref offset, TpmV1.TPM_RH_OWNER);
        WriteU32(command, ref offset, index);
        WritePasswordArea(command, ref offset, ownerAuthorization);
        return command;
    }

    private static void RequireOwnerAuthorization(ReadOnlySpan<byte> value)
    {
        if (value.IsEmpty || value.Length > 64)
        {
            throw new OperatorException(OperatorReason.StateUnavailable);
        }
    }

    private static void WriteHeader(byte[] command, ushort tag, uint commandCode)
    {
        BinaryPrimitives.WriteUInt16BigEndian(command, tag);
        BinaryPrimitives.WriteUInt32BigEndian(command.AsSpan(2),
            checked((uint)command.Length));
        BinaryPrimitives.WriteUInt32BigEndian(command.AsSpan(6), commandCode);
    }

    private static void WritePasswordArea(
        byte[] command,
        ref int offset,
        ReadOnlySpan<byte> authorization)
    {
        WriteU32(command, ref offset, checked((uint)(9 + authorization.Length)));
        WriteU32(command, ref offset, TpmV1.TPM_RS_PW);
        WriteU16(command, ref offset, 0);
        command[offset++] = 0;
        WriteU16(command, ref offset, checked((ushort)authorization.Length));
        authorization.CopyTo(command.AsSpan(offset));
        offset += authorization.Length;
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
}

internal static class TpmV1
{
    internal const uint TBS_SUCCESS = 0;
    internal const uint TBS_E_BAD_PARAMETER = 0x80284002;
    internal const uint TBS_E_INSUFFICIENT_BUFFER = 0x80284005;
    internal const uint TBS_E_ACCESS_DENIED = 0x80284012;
    internal const uint TBS_CONTEXT_VERSION_TWO = 2;
    internal const uint TBS_CONTEXT_INCLUDE_TPM20 = 1u << 2;
    internal const uint TBS_COMMAND_LOCALITY_ZERO = 0;
    internal const uint TBS_COMMAND_PRIORITY_NORMAL = 200;
    internal const uint TBS_OWNERAUTH_TYPE_STORAGE_20 = 13;

    internal const ushort TPM_ST_NO_SESSIONS = 0x8001;
    internal const ushort TPM_ST_SESSIONS = 0x8002;
    internal const uint TPM_RH_OWNER = 0x40000001;
    internal const uint TPM_RS_PW = 0x40000009;
    internal const uint TPM_CC_NV_UNDEFINE_SPACE = 0x00000122;
    internal const uint TPM_CC_NV_DEFINE_SPACE = 0x0000012A;
    internal const uint TPM_CC_NV_INCREMENT = 0x00000134;
    internal const uint TPM_CC_NV_READ = 0x0000014E;
    internal const uint TPM_CC_NV_READ_PUBLIC = 0x00000169;
    internal const uint TPM_CC_GET_CAPABILITY = 0x0000017A;
    internal const uint TPM_CAP_HANDLES = 0x00000001;

    internal const uint TPM_RC_SUCCESS = 0;
    internal const uint TPM_RC_HANDLE = 0x0000008B;
    internal const uint TPM_RC_YIELDED = 0x00000908;
    internal const uint TPM_RC_RETRY = 0x00000922;
    internal const uint TPM_RC_NV_RATE = 0x00000920;
    internal const uint TPM_RC_NV_UNAVAILABLE = 0x00000923;
    internal const uint TPM_RC_HANDLE_1 = 0x0000018B;
    internal const uint TPM_RC_NV_AUTHORIZATION = 0x00000149;
    internal const uint TPM_RC_NV_DEFINED = 0x0000014C;
    internal const uint TPM_RC_BAD_AUTH_SESSION_1 = 0x000009A2;
    internal const uint TPM_RC_AUTH_FAIL_SESSION_1 = 0x0000098E;
}

[StructLayout(LayoutKind.Sequential)]
internal struct TbsContextParams2V1
{
    internal uint Version;
    internal uint Flags;
}

internal static class TbsNativeV1
{
    [DllImport("tbs.dll")]
    internal static extern uint Tbsi_Context_Create(
        ref TbsContextParams2V1 contextParams,
        out nint context);

    [DllImport("tbs.dll")]
    internal static extern uint Tbsip_Context_Close(nint context);

    [DllImport("tbs.dll")]
    internal static extern uint Tbsip_Submit_Command(
        nint context,
        uint locality,
        uint priority,
        byte[] command,
        uint commandSize,
        byte[] response,
        ref uint responseSize);

    [DllImport("tbs.dll")]
    internal static extern uint Tbsi_Get_OwnerAuth(
        nint context,
        uint ownerAuthorizationType,
        byte[]? output,
        ref uint outputSize);
}
