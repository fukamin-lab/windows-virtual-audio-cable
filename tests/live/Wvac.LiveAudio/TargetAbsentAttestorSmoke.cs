using System.Security.Cryptography;
using System.Text.Json;

namespace Wvac.LiveAudio;

internal sealed record TargetAbsentAttestorCollection(
    bool Opened,
    EndpointAttestationOutcome Outcome);

internal interface ITargetAbsentAttestorCollector
{
    TargetAbsentAttestorCollection Collect(
        EndpointAttestationSelector selector,
        ReadOnlySpan<byte> key);
}

internal sealed class WindowsTargetAbsentAttestorCollector : ITargetAbsentAttestorCollector
{
    public TargetAbsentAttestorCollection Collect(
        EndpointAttestationSelector selector,
        ReadOnlySpan<byte> key)
    {
        if (!WindowsEndpointAttestationCollector.TryOpen(
                selector, key, out var lease, out var failure))
        {
            return new TargetAbsentAttestorCollection(false, failure);
        }

        using (lease)
        {
            // A successfully opened target is unexpected for this smoke. Do not revalidate it,
            // start audio, or turn this result into a PASS.
            return new TargetAbsentAttestorCollection(true, lease.Outcome);
        }
    }
}

internal sealed record TargetAbsentAttestorSmokeResult(
    int ExitCode,
    string Status,
    bool DefaultsUnchanged,
    bool ExpectedAbsenceObserved,
    object PublicDetails);

internal static class TargetAbsentAttestorSmokeRunner
{
    public static TargetAbsentAttestorSmokeResult Run(
        ITargetAbsentAttestorCollector collector,
        ReadOnlySpan<byte> key,
        Func<bool> defaultsUnchanged)
    {
        ArgumentNullException.ThrowIfNull(collector);
        ArgumentNullException.ThrowIfNull(defaultsUnchanged);
        if (key.Length != 32)
        {
            throw new ArgumentException("The attestation key must contain 32 bytes.", nameof(key));
        }

        var selector = EndpointAttestationSelectorCodec.CreateTargetAbsentSmokeSelector();
        var collection = collector.Collect(selector, key);
        var unchanged = defaultsUnchanged();
        var expectedAbsence = !collection.Opened &&
            collection.Outcome.CurrentFailure == AttestationFailureReason.RootNotFound &&
            collection.Outcome.Evaluation.FailureReason ==
                AttestationFailureReason.RootNotFound &&
            !collection.Outcome.Passed;

        return new TargetAbsentAttestorSmokeResult(
            unchanged ? ExitCode.PrerequisiteFailure : ExitCode.DefaultEndpointChanged,
            unchanged ? "endpoint_attestation_failure" : "defaults_changed",
            unchanged,
            expectedAbsence,
            collection.Outcome.PublicDetails);
    }
}

internal sealed record TargetAbsentAttestorSmokeSelfTestResult(bool Passed, object PublicDetails);

internal static class TargetAbsentAttestorSmokeSelfTests
{
    public static TargetAbsentAttestorSmokeSelfTestResult Run()
    {
        var key = Enumerable.Repeat((byte)0x6b, 32).ToArray();
        try
        {
            var absentCollector = new FakeCollector(
                opened: false,
                AttestationFailureReason.RootNotFound);
            var absent = TargetAbsentAttestorSmokeRunner.Run(
                absentCollector, key, () => true);
            var absentJson = JsonSerializer.Serialize(absent.PublicDetails);
            using var absentDocument = JsonDocument.Parse(absentJson);
            var evidenceHmac = absentDocument.RootElement
                .GetProperty("evidence_hmac_sha256").GetString();
            var absentWire = Program.SerializePublicWire(
                absent.Status, absent.DefaultsUnchanged, absent.PublicDetails);
            var expectedWire =
                "{\"status\":\"endpoint_attestation_failure\"," +
                "\"defaults_unchanged\":true,\"details\":{" +
                "\"schema\":\"WVAC_ENDPOINT_ATTESTATION_V1\",\"attested\":false," +
                "\"root_contract_matched\":false,\"target_endpoint_count\":0," +
                "\"active_target_endpoint_count\":0," +
                "\"container_binding_matched\":false," +
                "\"runtime_topology_contract_matched\":false," +
                "\"policy_format_volume_matched\":false,\"identity_stable\":false," +
                "\"evidence_hmac_sha256\":\"" + evidenceHmac + "\"," +
                "\"failure_reason\":\"root_not_found\"}}";
            var rawCliWireDirectDetails = evidenceHmac is { Length: 64 } &&
                StringComparer.Ordinal.Equals(absentWire, expectedWire);
            var selector = EndpointAttestationSelectorCodec.CreateTargetAbsentSmokeSelector();
            var expectedAbsence = absentCollector.CallCount == 1 &&
                absentCollector.SelectorMatched && absentCollector.KeyLength == 32 &&
                absent.ExitCode == ExitCode.PrerequisiteFailure &&
                absent.Status == "endpoint_attestation_failure" &&
                absent.DefaultsUnchanged && absent.ExpectedAbsenceObserved &&
                absentJson.Contains("\"schema\":\"WVAC_ENDPOINT_ATTESTATION_V1\"",
                    StringComparison.Ordinal) &&
                absentJson.Contains("\"failure_reason\":\"root_not_found\"",
                    StringComparison.Ordinal) &&
                !absentJson.Contains(selector.RunId, StringComparison.OrdinalIgnoreCase) &&
                !absentJson.Contains(selector.DeviceInstanceId,
                    StringComparison.OrdinalIgnoreCase) &&
                !absentJson.Contains(selector.PublishedInf,
                    StringComparison.OrdinalIgnoreCase);

            var locateNoSuchDeviceNodeMapsRootNotFound =
                WindowsEndpointAttestationCollector.ClassifyLocateResult(0x0000000d) ==
                AttestationFailureReason.RootNotFound;
            var locateAccessDeniedMapsRootQueryFailure =
                WindowsEndpointAttestationCollector.ClassifyLocateResult(0x00000033) ==
                AttestationFailureReason.RootQueryFailure;
            var locateSuccessMapsNone =
                WindowsEndpointAttestationCollector.ClassifyLocateResult(0) ==
                AttestationFailureReason.None;

            var presentCollector = new FakeCollector(opened: true,
                AttestationFailureReason.None);
            var present = TargetAbsentAttestorSmokeRunner.Run(
                presentCollector, key, () => true);
            var unexpectedPresenceFailsClosed = presentCollector.CallCount == 1 &&
                present.ExitCode == ExitCode.PrerequisiteFailure &&
                present.Status == "endpoint_attestation_failure" &&
                present.DefaultsUnchanged && !present.ExpectedAbsenceObserved;

            var ambiguousCollector = new FakeCollector(
                opened: false,
                AttestationFailureReason.TargetEndpointCountInvalid);
            var ambiguous = TargetAbsentAttestorSmokeRunner.Run(
                ambiguousCollector, key, () => true);
            var ambiguityFailsClosed = ambiguousCollector.CallCount == 1 &&
                ambiguous.ExitCode == ExitCode.PrerequisiteFailure &&
                ambiguous.Status == "endpoint_attestation_failure" &&
                ambiguous.DefaultsUnchanged && !ambiguous.ExpectedAbsenceObserved;

            var driftCollector = new FakeCollector(
                opened: false,
                AttestationFailureReason.IdentityChanged);
            var drift = TargetAbsentAttestorSmokeRunner.Run(
                driftCollector, key, () => true);
            var driftFailsClosed = driftCollector.CallCount == 1 &&
                drift.ExitCode == ExitCode.PrerequisiteFailure &&
                drift.Status == "endpoint_attestation_failure" &&
                drift.DefaultsUnchanged && !drift.ExpectedAbsenceObserved;

            var changedCollector = new FakeCollector(
                opened: false,
                AttestationFailureReason.RootNotFound);
            var changed = TargetAbsentAttestorSmokeRunner.Run(
                changedCollector, key, () => false);
            var defaultDriftFailsClosed = changedCollector.CallCount == 1 &&
                changed.ExitCode == ExitCode.DefaultEndpointChanged &&
                changed.Status == "defaults_changed" && !changed.DefaultsUnchanged;

            var passed = expectedAbsence && rawCliWireDirectDetails &&
                locateNoSuchDeviceNodeMapsRootNotFound &&
                locateAccessDeniedMapsRootQueryFailure && locateSuccessMapsNone &&
                unexpectedPresenceFailsClosed && ambiguityFailsClosed &&
                driftFailsClosed && defaultDriftFailsClosed;
            return new TargetAbsentAttestorSmokeSelfTestResult(passed, new
            {
                fixed_selector_root_not_found = expectedAbsence,
                raw_cli_wire_direct_details = rawCliWireDirectDetails,
                locate_no_such_devnode_maps_root_not_found =
                    locateNoSuchDeviceNodeMapsRootNotFound,
                locate_other_configret_maps_root_query_failure =
                    locateAccessDeniedMapsRootQueryFailure,
                locate_success_maps_none = locateSuccessMapsNone,
                unexpected_presence_fails_closed = unexpectedPresenceFailsClosed,
                ambiguity_fails_closed = ambiguityFailsClosed,
                drift_fails_closed = driftFailsClosed,
                defaults_drift_fails_closed = defaultDriftFailsClosed,
                collector_called_once = absentCollector.CallCount == 1,
                no_audio_started = true,
                virtual_evidence_not_machine_smoke = true
            });
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    private sealed class FakeCollector(
        bool opened,
        AttestationFailureReason failure) : ITargetAbsentAttestorCollector
    {
        public int CallCount { get; private set; }
        public int KeyLength { get; private set; }
        public bool SelectorMatched { get; private set; }

        public TargetAbsentAttestorCollection Collect(
            EndpointAttestationSelector selector,
            ReadOnlySpan<byte> key)
        {
            CallCount++;
            KeyLength = key.Length;
            var expected = EndpointAttestationSelectorCodec.CreateTargetAbsentSmokeSelector();
            SelectorMatched = selector == expected;

            EndpointAttestationEvaluation evaluation;
            bool identityStable;
            AttestationFailureReason currentFailure;
            if (opened)
            {
                evaluation = new EndpointAttestationEvaluation(
                    true,
                    AttestationFailureReason.None,
                    true,
                    EndpointAttestationContract.Roles.Count,
                    EndpointAttestationContract.Roles.Count,
                    true,
                    true,
                    true,
                    Array.Empty<EndpointAttestationSnapshot>());
                identityStable = true;
                currentFailure = AttestationFailureReason.None;
            }
            else
            {
                evaluation = EndpointAttestationEvaluation.Fail(failure);
                identityStable = false;
                currentFailure = failure;
            }

            var hmac = EndpointAttestationEvidence.CreateHmac(
                selector,
                null,
                evaluation,
                key,
                EndpointAttestationEvidenceStage.InitialCapture,
                identityStable,
                currentFailure,
                false,
                false);
            return new TargetAbsentAttestorCollection(
                opened,
                new EndpointAttestationOutcome(
                    evaluation, identityStable, currentFailure, hmac));
        }
    }
}
