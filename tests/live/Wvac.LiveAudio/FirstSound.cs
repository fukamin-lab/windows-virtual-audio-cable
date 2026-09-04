using System.Text.Json;
using NAudio.CoreAudioApi;

namespace Wvac.LiveAudio;

internal sealed record FirstSoundStepResult(
    string Step,
    double SystemMonotonicElapsedSeconds,
    double UnbiasedElapsedSeconds,
    long Frames,
    string Verdict,
    string Reason)
{
    public bool Passed => StringComparer.Ordinal.Equals(Verdict, "PASS");

    public object PublicDetails => new
    {
        step = Step,
        system_monotonic_elapsed_seconds = Finite(SystemMonotonicElapsedSeconds),
        unbiased_elapsed_seconds = Finite(UnbiasedElapsedSeconds),
        frames = Frames,
        verdict = Verdict,
        reason = Reason
    };

    public static FirstSoundStepResult Pass(string step, ProofElapsed elapsed, long frames,
        string reason) => new(step, elapsed.SystemMonotonicElapsedSeconds,
        elapsed.UnbiasedElapsedSeconds, frames, "PASS", reason);

    public static FirstSoundStepResult Fail(string step, ProofElapsed elapsed, long frames,
        string reason) => new(step, elapsed.SystemMonotonicElapsedSeconds,
        elapsed.UnbiasedElapsedSeconds, frames, "FAIL", reason);

    public static FirstSoundStepResult Pass(string step, long frames, string reason,
        double systemMonotonicElapsedSeconds, double unbiasedElapsedSeconds) =>
        new(step, systemMonotonicElapsedSeconds, unbiasedElapsedSeconds, frames, "PASS", reason);

    public static FirstSoundStepResult Fail(string step, long frames, string reason,
        double systemMonotonicElapsedSeconds = 0,
        double unbiasedElapsedSeconds = 0) =>
        new(step, systemMonotonicElapsedSeconds, unbiasedElapsedSeconds, frames, "FAIL", reason);

    private static double? Finite(double value) => double.IsFinite(value) ? value : null;
}

internal enum FirstSoundRoleFailure
{
    None,
    AttestationRejected,
    PackageOwnership,
    Missing,
    Duplicate,
    Ambiguous,
    WrongFlow,
    WrongState,
    CrossRoleReuse,
    FriendlyNameOnly
}

internal sealed record FirstSoundRoleCandidate(
    string OpaqueIdentity,
    bool PackageOwned,
    StrictProperty<string> ReferenceString,
    DataFlow Flow,
    DeviceState State,
    StrictProperty<string> DeviceDescription,
    StrictProperty<string> InterfaceFriendlyName,
    string FriendlyName);

internal sealed record FirstSoundRoleResolution(
    bool Passed,
    FirstSoundRoleFailure Failure,
    IReadOnlyDictionary<EndpointRole, string> Identities)
{
    public static FirstSoundRoleResolution Fail(FirstSoundRoleFailure failure) =>
        new(false, failure, new Dictionary<EndpointRole, string>());
}

internal static class FirstSoundRoleResolver
{
    public static FirstSoundRoleResolution ResolveAttested(
        EndpointAttestationEvaluation evaluation)
    {
        if (!evaluation.Passed)
        {
            return FirstSoundRoleResolution.Fail(FirstSoundRoleFailure.AttestationRejected);
        }

        var candidates = evaluation.TargetEndpoints.Select(snapshot =>
            new FirstSoundRoleCandidate(
                snapshot.EndpointId,
                true,
                snapshot.ReferenceString,
                snapshot.Flow,
                snapshot.State,
                snapshot.DeviceDescription,
                snapshot.InterfaceFriendlyName,
                snapshot.FriendlyName)).ToArray();
        return Resolve(candidates);
    }

    internal static FirstSoundRoleResolution Resolve(
        IReadOnlyList<FirstSoundRoleCandidate> candidates)
    {
        if (candidates.Any(candidate => !candidate.PackageOwned))
        {
            return FirstSoundRoleResolution.Fail(FirstSoundRoleFailure.PackageOwnership);
        }
        if (candidates.Count < EndpointAttestationContract.Roles.Count)
        {
            return FirstSoundRoleResolution.Fail(FirstSoundRoleFailure.Missing);
        }
        if (candidates.Count > EndpointAttestationContract.Roles.Count)
        {
            return FirstSoundRoleResolution.Fail(FirstSoundRoleFailure.Duplicate);
        }

        var matched = new List<(EndpointRole Role, string Identity)>();
        foreach (var candidate in candidates)
        {
            var strongRoles = new HashSet<EndpointRole>();
            if (candidate.DeviceDescription.Present && candidate.DeviceDescription.TypeExact)
            {
                foreach (var contract in EndpointAttestationContract.Roles.Where(contract =>
                             StringComparer.Ordinal.Equals(contract.FriendlyName,
                                 candidate.DeviceDescription.Value)))
                {
                    strongRoles.Add(contract.Role);
                }
            }
            if (candidate.InterfaceFriendlyName.Present &&
                candidate.InterfaceFriendlyName.TypeExact)
            {
                foreach (var contract in EndpointAttestationContract.Roles.Where(contract =>
                             StringComparer.Ordinal.Equals(contract.InterfaceFriendlyName,
                                 candidate.InterfaceFriendlyName.Value)))
                {
                    strongRoles.Add(contract.Role);
                }
            }

            if (strongRoles.Count == 0)
            {
                var friendlyNameMatches = EndpointAttestationContract.Roles.Any(contract =>
                    StringComparer.Ordinal.Equals(contract.FriendlyName, candidate.FriendlyName));
                if (friendlyNameMatches)
                {
                    return FirstSoundRoleResolution.Fail(FirstSoundRoleFailure.FriendlyNameOnly);
                }
                continue;
            }
            if (strongRoles.Count != 1 || string.IsNullOrWhiteSpace(candidate.OpaqueIdentity) ||
                !candidate.ReferenceString.Present || !candidate.ReferenceString.TypeExact)
            {
                return FirstSoundRoleResolution.Fail(FirstSoundRoleFailure.Ambiguous);
            }

            var strongRole = strongRoles.Single();
            var resolvedContract = EndpointAttestationContract.Roles.SingleOrDefault(contract =>
                StringComparer.Ordinal.Equals(contract.ReferenceString,
                    candidate.ReferenceString.Value));
            if (resolvedContract is null || resolvedContract.Role != strongRole)
            {
                return FirstSoundRoleResolution.Fail(FirstSoundRoleFailure.Ambiguous);
            }
            if (candidate.State != DeviceState.Active)
            {
                return FirstSoundRoleResolution.Fail(FirstSoundRoleFailure.WrongState);
            }
            if (candidate.Flow != resolvedContract.Flow)
            {
                return FirstSoundRoleResolution.Fail(FirstSoundRoleFailure.WrongFlow);
            }
            matched.Add((strongRole, candidate.OpaqueIdentity));
        }

        var reused = matched.GroupBy(item => item.Identity, StringComparer.OrdinalIgnoreCase)
            .Any(group => group.Select(item => item.Role).Distinct().Count() > 1);
        if (reused)
        {
            return FirstSoundRoleResolution.Fail(FirstSoundRoleFailure.CrossRoleReuse);
        }

        var groups = matched.GroupBy(item => item.Role).ToDictionary(
            group => group.Key, group => group.ToArray());
        if (EndpointAttestationContract.Roles.Any(contract => !groups.ContainsKey(contract.Role)))
        {
            return FirstSoundRoleResolution.Fail(FirstSoundRoleFailure.Missing);
        }
        if (groups.Values.Any(group => group.Length != 1))
        {
            return FirstSoundRoleResolution.Fail(FirstSoundRoleFailure.Duplicate);
        }

        return new FirstSoundRoleResolution(true, FirstSoundRoleFailure.None,
            groups.ToDictionary(pair => pair.Key, pair => pair.Value[0].Identity));
    }
}

internal sealed record FirstSoundReport(
    bool Passed,
    string Reason,
    IReadOnlyList<FirstSoundStepResult> Steps)
{
    public object PublicDetails => new
    {
        schema = "WVAC_FIRST_SOUND_V1",
        fixed_sequence = true,
        public_wire_excludes_raw_identity = true,
        steps = Steps.Select(step => step.PublicDetails).ToArray(),
        verdict = Passed ? "PASS" : "FAIL",
        reason = Reason
    };

    public static FirstSoundReport Failure(
        IReadOnlyList<FirstSoundStepResult> completed,
        FirstSoundStepResult failed)
    {
        var steps = completed.Append(failed).ToArray();
        return new FirstSoundReport(false, failed.Reason, steps);
    }

    public static FirstSoundReport SingleFailure(string step, string reason) =>
        new(false, reason, [FirstSoundStepResult.Fail(step, 0, reason)]);
}

internal interface IFirstSoundOperations
{
    FirstSoundStepResult ResolveRoles();
    Task<FirstSoundStepResult> OpenSharedCableAAsync(CancellationToken cancellationToken);
    Task<FirstSoundStepResult> OpenSharedCableBAsync(CancellationToken cancellationToken);
    Task<FirstSoundStepResult> RunShortCableAAsync(CancellationToken cancellationToken);
    Task<FirstSoundStepResult> RunShortCableBAsync(CancellationToken cancellationToken);
    Task<FirstSoundStepResult> RunShortSimultaneousAsync(CancellationToken cancellationToken);
    Task<FirstSoundStepResult> RunFiveMinuteSimultaneousAsync(
        CancellationToken cancellationToken);
    FirstSoundStepResult ConfirmStopResidual();
}

internal static class FirstSoundCoordinator
{
    internal const int ShortSeconds = 10;
    internal const int FiveMinuteSeconds = 300;

    public static async Task<FirstSoundReport> RunAsync(
        IFirstSoundOperations operations,
        CancellationToken cancellationToken)
    {
        var steps = new List<FirstSoundStepResult>();

        var result = operations.ResolveRoles();
        if (!result.Passed)
            return FirstSoundReport.Failure(steps, result);
        steps.Add(result);

        result = await operations.OpenSharedCableAAsync(cancellationToken).ConfigureAwait(false);
        if (!result.Passed)
            return FirstSoundReport.Failure(steps, result);
        steps.Add(result);

        result = await operations.OpenSharedCableBAsync(cancellationToken).ConfigureAwait(false);
        if (!result.Passed)
            return FirstSoundReport.Failure(steps, result);
        steps.Add(result);

        result = await operations.RunShortCableAAsync(cancellationToken).ConfigureAwait(false);
        if (!result.Passed)
            return FirstSoundReport.Failure(steps, result);
        steps.Add(result);

        result = await operations.RunShortCableBAsync(cancellationToken).ConfigureAwait(false);
        if (!result.Passed)
            return FirstSoundReport.Failure(steps, result);
        steps.Add(result);

        result = await operations.RunShortSimultaneousAsync(cancellationToken)
            .ConfigureAwait(false);
        if (!result.Passed)
            return FirstSoundReport.Failure(steps, result);
        steps.Add(result);

        result = await operations.RunFiveMinuteSimultaneousAsync(cancellationToken)
            .ConfigureAwait(false);
        if (!result.Passed)
            return FirstSoundReport.Failure(steps, result);
        steps.Add(result);

        result = operations.ConfirmStopResidual();
        if (!result.Passed)
            return FirstSoundReport.Failure(steps, result);
        steps.Add(result);

        return new FirstSoundReport(true, "first_sound_sequence_pass", steps);
    }
}

internal static class SharedPlaybackOpenProbe
{
    public static void Open(MMDevice device)
    {
        using var client = device.AudioClient;
        client.Initialize(
            AudioClientShareMode.Shared,
            AudioClientStreamFlags.NoPersist,
            0,
            0,
            EndpointSet.CanonicalFormat,
            Guid.Empty);
    }
}

internal sealed class WindowsFirstSoundOperations : IFirstSoundOperations
{
    private readonly AttestedEndpointLease _lease;
    private readonly DefaultEndpointSnapshot _defaults;
    private IReadOnlyDictionary<EndpointRole, string>? _initialIdentities;
    private LiveAudioReport? _fiveMinuteReport;

    public WindowsFirstSoundOperations(
        AttestedEndpointLease lease,
        DefaultEndpointSnapshot defaults)
    {
        _lease = lease;
        _defaults = defaults;
    }

    public FirstSoundStepResult ResolveRoles()
    {
        ProofClock? clock = null;
        try
        {
            clock = ProofClock.Start();
            var passed = TryValidateRoles(setInitial: true, out var reason);
            var elapsed = Stop(clock);
            return passed
                ? FirstSoundStepResult.Pass("role_bind", elapsed, 0, "roles_bound")
                : FirstSoundStepResult.Fail("role_bind", elapsed, 0, reason);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            return FirstSoundStepResult.Fail("role_bind", Stop(clock), 0,
                "role_binding_runtime_failure");
        }
    }

    public Task<FirstSoundStepResult> OpenSharedCableAAsync(
        CancellationToken cancellationToken) =>
        Task.FromResult(OpenShared(
            "open_shared_cable_a", EndpointRole.CableAPlayback, cancellationToken));

    public Task<FirstSoundStepResult> OpenSharedCableBAsync(
        CancellationToken cancellationToken) =>
        Task.FromResult(OpenShared(
            "open_shared_cable_b", EndpointRole.CableBPlayback, cancellationToken));

    public Task<FirstSoundStepResult> RunShortCableAAsync(
        CancellationToken cancellationToken) =>
        RunAudioAsync("short_cable_a", "a", FirstSoundCoordinator.ShortSeconds,
            cancellationToken);

    public Task<FirstSoundStepResult> RunShortCableBAsync(
        CancellationToken cancellationToken) =>
        RunAudioAsync("short_cable_b", "b", FirstSoundCoordinator.ShortSeconds,
            cancellationToken);

    public Task<FirstSoundStepResult> RunShortSimultaneousAsync(
        CancellationToken cancellationToken) =>
        RunAudioAsync("short_simultaneous", "simultaneous",
            FirstSoundCoordinator.ShortSeconds, cancellationToken);

    public Task<FirstSoundStepResult> RunFiveMinuteSimultaneousAsync(
        CancellationToken cancellationToken) =>
        RunAudioAsync("five_minute_simultaneous", "simultaneous",
            FirstSoundCoordinator.FiveMinuteSeconds, cancellationToken);

    public FirstSoundStepResult ConfirmStopResidual()
    {
        ProofClock? clock = null;
        try
        {
            clock = ProofClock.Start();
            var reason = "endpoint_attestation_failure";
            var passed = _fiveMinuteReport is { ExitCode: ExitCode.Success,
                StopResidualPassed: true } &&
                TryValidateRoles(setInitial: false, out reason);
            var elapsed = Stop(clock);
            if (!passed)
            {
                reason = _fiveMinuteReport is null
                    ? "five_minute_result_missing"
                    : !_fiveMinuteReport.StopResidualPassed
                        ? "stop_residual_failure"
                        : reason;
                return FirstSoundStepResult.Fail("stop_residual", elapsed,
                    _fiveMinuteReport?.ProcessedFrames ?? 0, reason);
            }
            return FirstSoundStepResult.Pass("stop_residual", elapsed,
                _fiveMinuteReport!.ProcessedFrames, "stop_residual_clean");
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            return FirstSoundStepResult.Fail("stop_residual", Stop(clock),
                _fiveMinuteReport?.ProcessedFrames ?? 0, "stop_residual_runtime_failure");
        }
    }

    private FirstSoundStepResult OpenShared(
        string step,
        EndpointRole role,
        CancellationToken cancellationToken)
    {
        ProofClock? clock = null;
        try
        {
            clock = ProofClock.Start();
            cancellationToken.ThrowIfCancellationRequested();
            if (!TryValidateRoles(setInitial: false, out var reason))
            {
                return FirstSoundStepResult.Fail(step, Stop(clock), 0, reason);
            }
            SharedPlaybackOpenProbe.Open(_lease.Endpoints[role]);
            if (!TryValidateRoles(setInitial: false, out reason))
            {
                return FirstSoundStepResult.Fail(step, Stop(clock), 0, reason);
            }
            return FirstSoundStepResult.Pass(step, Stop(clock), 0, "shared_open_only_pass");
        }
        catch (OperationCanceledException)
        {
            return FirstSoundStepResult.Fail(step, Stop(clock), 0, "cancelled");
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            return FirstSoundStepResult.Fail(step, Stop(clock), 0, "shared_open_failure");
        }
    }

    private async Task<FirstSoundStepResult> RunAudioAsync(
        string step,
        string requestedCase,
        int seconds,
        CancellationToken cancellationToken)
    {
        try
        {
            if (!TryValidateRoles(setInitial: false, out var reason))
            {
                return FirstSoundStepResult.Fail(step, 0, reason);
            }
            var options = new VerifyOptions("shared", [requestedCase], seconds, true);
            var report = await LiveAudioRunner.RunAsync(
                _lease.Endpoints,
                _defaults,
                options,
                cancellationToken,
                () => TryValidateRoles(setInitial: false, out _)).ConfigureAwait(false);
            if (report.ExitCode != ExitCode.Success)
            {
                return FirstSoundStepResult.Fail(step, report.ProcessedFrames, report.Status,
                    report.SystemMonotonicElapsedSeconds,
                    report.UnbiasedElapsedSeconds);
            }
            if (!TryValidateRoles(setInitial: false, out reason))
            {
                return FirstSoundStepResult.Fail(step, report.ProcessedFrames, reason,
                    report.SystemMonotonicElapsedSeconds,
                    report.UnbiasedElapsedSeconds);
            }
            if (seconds == FirstSoundCoordinator.FiveMinuteSeconds &&
                StringComparer.Ordinal.Equals(requestedCase, "simultaneous"))
            {
                _fiveMinuteReport = report;
            }
            return FirstSoundStepResult.Pass(step, report.ProcessedFrames, "audio_case_pass",
                report.SystemMonotonicElapsedSeconds,
                report.UnbiasedElapsedSeconds);
        }
        catch (OperationCanceledException)
        {
            return FirstSoundStepResult.Fail(step, 0, "cancelled");
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            return FirstSoundStepResult.Fail(step, 0, "audio_runtime_failure");
        }
    }

    private bool TryValidateRoles(bool setInitial, out string reason)
    {
        try
        {
            return TryValidateRolesCore(setInitial, out reason);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            reason = "endpoint_attestation_failure";
            return false;
        }
    }

    private bool TryValidateRolesCore(bool setInitial, out string reason)
    {
        reason = "endpoint_attestation_failure";
        if (!_lease.Revalidate())
        {
            return false;
        }
        var resolution = FirstSoundRoleResolver.ResolveAttested(_lease.Outcome.Evaluation);
        if (!resolution.Passed || !_lease.Endpoints.MatchesResolvedIdentities(
                resolution.Identities))
        {
            reason = RoleFailureReason(resolution.Failure);
            return false;
        }
        if (setInitial)
        {
            _initialIdentities = new Dictionary<EndpointRole, string>(resolution.Identities);
        }
        else if (_initialIdentities is null ||
                 !_initialIdentities.All(pair =>
                     resolution.Identities.TryGetValue(pair.Key, out var current) &&
                     StringComparer.OrdinalIgnoreCase.Equals(pair.Value, current)))
        {
            reason = "role_identity_changed";
            return false;
        }
        if (!_defaults.IsUnchangedStrict())
        {
            reason = "defaults_changed";
            return false;
        }
        reason = "roles_bound";
        return true;
    }

    private static string RoleFailureReason(FirstSoundRoleFailure failure) => failure switch
    {
        FirstSoundRoleFailure.PackageOwnership => "package_ownership_failure",
        FirstSoundRoleFailure.Missing => "role_missing",
        FirstSoundRoleFailure.Duplicate => "role_duplicate",
        FirstSoundRoleFailure.Ambiguous => "role_ambiguous",
        FirstSoundRoleFailure.WrongFlow => "role_wrong_flow",
        FirstSoundRoleFailure.WrongState => "role_wrong_state",
        FirstSoundRoleFailure.CrossRoleReuse => "role_cross_reuse",
        FirstSoundRoleFailure.FriendlyNameOnly => "friendly_name_only",
        _ => "endpoint_attestation_failure"
    };

    private static ProofElapsed Stop(ProofClock? clock) =>
        clock is { } started ? started.Stop() : new ProofElapsed(0, 0);
}

internal sealed record FirstSoundSelfTestResult(bool Passed, object PublicDetails);

internal static class FirstSoundSelfTests
{
    public static FirstSoundSelfTestResult Run()
    {
        var allFour = GoodCandidates();
        var roleAllFourPositive = FirstSoundRoleResolver.Resolve(allFour).Passed;
        var roleMissingRejected =
            FirstSoundRoleResolver.Resolve(allFour[..^1]).Failure == FirstSoundRoleFailure.Missing;
        var roleDuplicateRejected = FirstSoundRoleResolver.Resolve(
            allFour.Append(allFour[0] with { OpaqueIdentity = "opaque-duplicate" }).ToArray())
            .Failure == FirstSoundRoleFailure.Duplicate;
        var roleAmbiguousRejected = FirstSoundRoleResolver.Resolve(
            Mutate(allFour, 0, candidate => candidate with
            {
                InterfaceFriendlyName = allFour[1].InterfaceFriendlyName
            })).Failure == FirstSoundRoleFailure.Ambiguous;
        var roleWrongFlowRejected = FirstSoundRoleResolver.Resolve(
            Mutate(allFour, 0, candidate => candidate with { Flow = DataFlow.Capture }))
            .Failure == FirstSoundRoleFailure.WrongFlow;
        var roleWrongStateRejected = FirstSoundRoleResolver.Resolve(
            Mutate(allFour, 0, candidate => candidate with { State = DeviceState.Disabled }))
            .Failure == FirstSoundRoleFailure.WrongState;
        var roleCrossRoleReuseRejected = FirstSoundRoleResolver.Resolve(
            Mutate(allFour, 1, candidate => candidate with
            {
                OpaqueIdentity = allFour[0].OpaqueIdentity
            })).Failure == FirstSoundRoleFailure.CrossRoleReuse;
        var roleFriendlyNameOnlyRejected = FirstSoundRoleResolver.Resolve(
            Mutate(allFour, 0, candidate => candidate with
            {
                DeviceDescription = StrictProperty<string>.Missing(),
                InterfaceFriendlyName = StrictProperty<string>.Missing()
            })).Failure == FirstSoundRoleFailure.FriendlyNameOnly;
        var packageOwnershipRejected = FirstSoundRoleResolver.Resolve(
            Mutate(allFour, 0, candidate => candidate with { PackageOwned = false }))
            .Failure == FirstSoundRoleFailure.PackageOwnership;

        var expectedOrder = new[]
        {
            "role_bind", "open_shared_cable_a", "open_shared_cable_b", "short_cable_a",
            "short_cable_b", "short_simultaneous", "five_minute_simultaneous", "stop_residual"
        };
        var passingOperations = new FakeFirstSoundOperations(expectedOrder);
        var passReport = FirstSoundCoordinator.RunAsync(passingOperations, CancellationToken.None)
            .GetAwaiter().GetResult();
        var fixedOrder = passReport.Passed &&
            passingOperations.Calls.SequenceEqual(expectedOrder, StringComparer.Ordinal);

        var failOperations = new FakeFirstSoundOperations(expectedOrder, failAt: 2);
        var failReport = FirstSoundCoordinator.RunAsync(failOperations, CancellationToken.None)
            .GetAwaiter().GetResult();
        var firstFailureStops = !failReport.Passed &&
            failOperations.Calls.SequenceEqual(expectedOrder[..3], StringComparer.Ordinal);
        var retained = FirstSoundReport.Failure(
            passReport.Steps,
            FirstSoundStepResult.Fail("defaults_unchanged", 0, "defaults_changed"));
        var failureRetainsCompletedSteps = !retained.Passed &&
            retained.Steps.Count == passReport.Steps.Count + 1 &&
            retained.Steps[^1].Step == "defaults_unchanged";

        var publicJson = JsonSerializer.Serialize(passReport.PublicDetails);
        var publicWireExcludesRawIdentity =
            !publicJson.Contains("opaque-", StringComparison.Ordinal) &&
            !publicJson.Contains("Virtual Cable", StringComparison.Ordinal) &&
            !publicJson.Contains("TopologyCable", StringComparison.Ordinal);

        var checks = new Dictionary<string, bool>(StringComparer.Ordinal)
        {
            ["role_all_four_positive"] = roleAllFourPositive,
            ["role_missing_rejected"] = roleMissingRejected,
            ["role_duplicate_rejected"] = roleDuplicateRejected,
            ["role_ambiguous_rejected"] = roleAmbiguousRejected,
            ["role_wrong_flow_rejected"] = roleWrongFlowRejected,
            ["role_wrong_state_rejected"] = roleWrongStateRejected,
            ["role_cross_role_reuse_rejected"] = roleCrossRoleReuseRejected,
            ["role_friendly_name_only_rejected"] = roleFriendlyNameOnlyRejected,
            ["package_ownership_rejected"] = packageOwnershipRejected,
            ["fixed_sequence_order"] = fixedOrder,
            ["first_failure_stops"] = firstFailureStops,
            ["failure_retains_completed_steps"] = failureRetainsCompletedSteps,
            ["public_wire_excludes_raw_identity"] = publicWireExcludesRawIdentity
        };
        return new FirstSoundSelfTestResult(checks.Values.All(value => value), checks);
    }

    private static FirstSoundRoleCandidate[] GoodCandidates() =>
        EndpointAttestationContract.Roles.Select((contract, index) =>
            new FirstSoundRoleCandidate(
                $"opaque-{index}",
                true,
                StrictProperty<string>.Exact(contract.ReferenceString),
                contract.Flow,
                DeviceState.Active,
                StrictProperty<string>.Exact(contract.FriendlyName),
                StrictProperty<string>.Exact(contract.InterfaceFriendlyName),
                contract.FriendlyName)).ToArray();

    private static FirstSoundRoleCandidate[] Mutate(
        FirstSoundRoleCandidate[] source,
        int index,
        Func<FirstSoundRoleCandidate, FirstSoundRoleCandidate> mutation)
    {
        var copy = (FirstSoundRoleCandidate[])source.Clone();
        copy[index] = mutation(copy[index]);
        return copy;
    }

    private sealed class FakeFirstSoundOperations : IFirstSoundOperations
    {
        private readonly IReadOnlyList<string> _steps;
        private readonly int _failAt;
        private int _index;

        public FakeFirstSoundOperations(IReadOnlyList<string> steps, int failAt = -1)
        {
            _steps = steps;
            _failAt = failAt;
        }

        public List<string> Calls { get; } = [];

        public FirstSoundStepResult ResolveRoles() => Next();
        public Task<FirstSoundStepResult> OpenSharedCableAAsync(
            CancellationToken cancellationToken) => Task.FromResult(Next());
        public Task<FirstSoundStepResult> OpenSharedCableBAsync(
            CancellationToken cancellationToken) => Task.FromResult(Next());
        public Task<FirstSoundStepResult> RunShortCableAAsync(
            CancellationToken cancellationToken) => Task.FromResult(Next());
        public Task<FirstSoundStepResult> RunShortCableBAsync(
            CancellationToken cancellationToken) => Task.FromResult(Next());
        public Task<FirstSoundStepResult> RunShortSimultaneousAsync(
            CancellationToken cancellationToken) => Task.FromResult(Next());
        public Task<FirstSoundStepResult> RunFiveMinuteSimultaneousAsync(
            CancellationToken cancellationToken) => Task.FromResult(Next());
        public FirstSoundStepResult ConfirmStopResidual() => Next();

        private FirstSoundStepResult Next()
        {
            var step = _steps[_index];
            Calls.Add(step);
            var failed = _index++ == _failAt;
            return failed
                ? FirstSoundStepResult.Fail(step, 0, "fixture_failure")
                : FirstSoundStepResult.Pass(step, new ProofElapsed(1, 1), 0, "fixture_pass");
        }
    }
}
