using System.Buffers;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Threading.Channels;
using NAudio.CoreAudioApi;
using NAudio.Wave;

namespace Wvac.LiveAudio;

internal sealed record LiveAudioReport(
    int ExitCode,
    string Status,
    object PublicDetails,
    long ProcessedFrames = 0,
    double SystemMonotonicElapsedSeconds = 0,
    double UnbiasedElapsedSeconds = 0,
    bool StopResidualPassed = false);

internal static class LiveAudioRunner
{
    private const long RetainedPcmLimitBytes = StreamingSignalAnalysis.RetainedPcmLimitBytes;
    private const long MaximumConfiguredCaseRetainedPcmBytes = 2 *
        (StreamingSignalAnalysis.MaximumActiveRetainedPcmBytes +
         CaptureSession.MaximumQueuedPcmBytes) +
        QuadratureToneSignal.RetainedLookupPcmBytes;
    private const long MaximumConfiguredCaseRetainedBytes =
        MaximumConfiguredCaseRetainedPcmBytes +
        2 * CaptureSession.MaximumQueueMetadataBytes;

    public static async Task<LiveAudioReport> RunAsync(EndpointSet endpoints,
        DefaultEndpointSnapshot defaults, VerifyOptions options, CancellationToken cancellationToken,
        Func<bool>? endpointAttestationGuard = null)
    {
        var results = new List<object>();
        var lastProcessedFrames = 0L;
        var lastSystemMonotonicElapsedSeconds = 0d;
        var lastUnbiasedElapsedSeconds = 0d;
        var lastStopResidualPassed = false;
        foreach (var requestedCase in options.Cases)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (endpointAttestationGuard is not null && !endpointAttestationGuard())
            {
                return AttestationFailure(options, results);
            }
            LiveAudioReport result;
            try
            {
                result = await RunCaseAsync(
                    endpoints, options, requestedCase, cancellationToken).ConfigureAwait(false);
            }
            catch (TimeoutException)
            {
                return new LiveAudioReport(ExitCode.RuntimeFailure, "playback_timeout", new
                {
                    mode = options.Mode,
                    seconds = options.Seconds,
                    requested_seconds = options.Seconds,
                    streaming = true,
                    timed_out_case = requestedCase,
                    playback_deadline_seconds = PlaybackDeadline(options.Seconds).TotalSeconds,
                    cases = results
                });
            }
            lastProcessedFrames = result.ProcessedFrames;
            lastSystemMonotonicElapsedSeconds = result.SystemMonotonicElapsedSeconds;
            lastUnbiasedElapsedSeconds = result.UnbiasedElapsedSeconds;
            lastStopResidualPassed = result.StopResidualPassed;
            results.Add(result.PublicDetails);
            if (endpointAttestationGuard is not null && !endpointAttestationGuard())
            {
                return AttestationFailure(options, results,
                    lastProcessedFrames, lastSystemMonotonicElapsedSeconds,
                    lastUnbiasedElapsedSeconds, lastStopResidualPassed);
            }
            var defaultsUnchanged = TryReadDefaultsUnchanged(defaults);
            if (defaultsUnchanged is null)
            {
                return new LiveAudioReport(ExitCode.RuntimeFailure,
                    "defaults_readback_failure",
                    new { mode = options.Mode, seconds = options.Seconds,
                        requested_seconds = options.Seconds, streaming = true, cases = results },
                    lastProcessedFrames, lastSystemMonotonicElapsedSeconds,
                    lastUnbiasedElapsedSeconds, lastStopResidualPassed);
            }
            if (!defaultsUnchanged.Value)
            {
                return new LiveAudioReport(ExitCode.DefaultEndpointChanged, "defaults_changed",
                    new { mode = options.Mode, seconds = options.Seconds,
                        requested_seconds = options.Seconds, streaming = true, cases = results },
                    lastProcessedFrames, lastSystemMonotonicElapsedSeconds,
                    lastUnbiasedElapsedSeconds, lastStopResidualPassed);
            }
            if (result.ExitCode != ExitCode.Success)
            {
                return new LiveAudioReport(result.ExitCode, result.Status,
                    new { mode = options.Mode, seconds = options.Seconds,
                        requested_seconds = options.Seconds, streaming = true, cases = results },
                    lastProcessedFrames, lastSystemMonotonicElapsedSeconds,
                    lastUnbiasedElapsedSeconds, lastStopResidualPassed);
            }
        }

        if (endpointAttestationGuard is not null && !endpointAttestationGuard())
        {
            return AttestationFailure(options, results,
                lastProcessedFrames, lastSystemMonotonicElapsedSeconds,
                lastUnbiasedElapsedSeconds, lastStopResidualPassed);
        }

        return new LiveAudioReport(ExitCode.Success, "verify_pass",
            new { mode = options.Mode, seconds = options.Seconds,
                requested_seconds = options.Seconds, streaming = true, cases = results },
            lastProcessedFrames, lastSystemMonotonicElapsedSeconds,
            lastUnbiasedElapsedSeconds, lastStopResidualPassed);
    }

    private static LiveAudioReport AttestationFailure(VerifyOptions options,
        IReadOnlyList<object> results, long processedFrames = 0,
        double systemMonotonicElapsedSeconds = 0,
        double unbiasedElapsedSeconds = 0, bool stopResidualPassed = false) =>
        new(ExitCode.PrerequisiteFailure,
        "endpoint_attestation_failure", new
        {
            mode = options.Mode,
            seconds = options.Seconds,
            requested_seconds = options.Seconds,
            streaming = true,
            endpoint_attestation_stable = false,
            cases = results
        }, processedFrames, systemMonotonicElapsedSeconds,
        unbiasedElapsedSeconds, stopResidualPassed);

    private static bool? TryReadDefaultsUnchanged(DefaultEndpointSnapshot defaults)
    {
        try
        {
            return defaults.IsUnchangedStrict();
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            return null;
        }
    }

    private static async Task<LiveAudioReport> RunCaseAsync(EndpointSet endpoints,
        VerifyOptions options, string requestedCase, CancellationToken cancellationToken)
    {
        var expectedFrames = checked((long)options.Seconds * EndpointSet.SampleRate);
        var shareMode = options.Exclusive
            ? AudioClientShareMode.Exclusive
            : AudioClientShareMode.Shared;
        var activeA = requestedCase is "a" or "simultaneous";
        var activeB = requestedCase is "b" or "simultaneous";
        var simultaneous = requestedCase == "simultaneous";
        var signalProfile = simultaneous ? SignalProfile.QuadratureTone :
            SignalProfile.IndependentStereo;

        using var analysisA = new StreamingSignalAnalysis(activeA ? 1 : null,
            simultaneous ? 2 : null, expectedFrames, options.Exclusive,
            signalProfile: signalProfile);
        using var analysisB = new StreamingSignalAnalysis(activeB ? 2 : null,
            simultaneous ? 1 : null, expectedFrames, options.Exclusive,
            signalProfile: signalProfile);
        using var captureA = new CaptureSession(endpoints[EndpointRole.CableARecording],
            shareMode, analysisA);
        using var captureB = new CaptureSession(endpoints[EndpointRole.CableBRecording],
            shareMode, analysisB);
        using var playbackA = activeA ? new PlaybackSession(
            endpoints[EndpointRole.CableAPlayback], shareMode, 1, expectedFrames,
            signalProfile) : null;
        using var playbackB = activeB ? new PlaybackSession(
            endpoints[EndpointRole.CableBPlayback], shareMode, 2, expectedFrames,
            signalProfile) : null;

        captureA.Start();
        captureB.Start();
        await Task.Delay(TimeSpan.FromMilliseconds(250), cancellationToken).ConfigureAwait(false);

        var clock = ProofClock.Start();
        playbackA?.Start();
        playbackB?.Start();
        var playbacks = new[] { playbackA?.Completion, playbackB?.Completion }
            .Where(task => task is not null).Cast<Task>().ToArray();
        await WaitForPlaybackCompletionAsync(
            playbacks, options.Seconds, cancellationToken).ConfigureAwait(false);
        await Task.Delay(TimeSpan.FromMilliseconds(250), cancellationToken).ConfigureAwait(false);
        await captureA.StopAsync(cancellationToken).ConfigureAwait(false);
        await captureB.StopAsync(cancellationToken).ConfigureAwait(false);
        var elapsed = clock.Stop();

        var resultA = analysisA.Complete();
        var resultB = analysisB.Complete();
        var activeResults = new List<StreamingSignalResult>(2);
        if (activeA) activeResults.Add(resultA);
        if (activeB) activeResults.Add(resultB);
        var processedFrames = activeResults.Min(result => result.ProcessedFrames);
        var windowCount = activeResults.Min(result => result.WindowCount);
        var expectedWindowCount = checked((int)((expectedFrames +
            StreamingSignalAnalysis.DefaultWindowFrames - 1) /
            StreamingSignalAnalysis.DefaultWindowFrames));
        var playbackFramesA = playbackA?.PayloadFramesSupplied;
        var playbackFramesB = playbackB?.PayloadFramesSupplied;
        var playbackCompleted = (playbackA is null || playbackA.PayloadCompleted &&
                playbackFramesA == expectedFrames) &&
            (playbackB is null || playbackB.PayloadCompleted &&
                playbackFramesB == expectedFrames) &&
            playbackA?.Failed != true && playbackB?.Failed != true;
        var duration = DurationEvidence.Assess(options.Seconds, expectedFrames,
            processedFrames, expectedWindowCount, windowCount, playbackCompleted,
            elapsed.SystemMonotonicElapsedSeconds, elapsed.UnbiasedElapsedSeconds);
        var peakRetainedBytes = checked(captureA.PeakRetainedPcmBytes +
            captureB.PeakRetainedPcmBytes +
            (simultaneous ? QuadratureToneSignal.RetainedLookupPcmBytes : 0));
        var runtimePass = !captureA.Failed && !captureB.Failed && playbackCompleted &&
            MaximumConfiguredCaseRetainedPcmBytes <= RetainedPcmLimitBytes &&
            MaximumConfiguredCaseRetainedBytes <= RetainedPcmLimitBytes &&
            peakRetainedBytes <= RetainedPcmLimitBytes && duration.DurationRequirementMet;

        return Evaluate(requestedCase, options, resultA, resultB, runtimePass,
            duration, expectedFrames, processedFrames, windowCount,
            expectedWindowCount, peakRetainedBytes, playbackCompleted,
            playbackFramesA, playbackFramesB);
    }

    internal static TimeSpan PlaybackDeadline(int requestedSeconds)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(requestedSeconds);
        var proportionalMargin = Math.Max(15, (int)Math.Ceiling(requestedSeconds * 0.05));
        return TimeSpan.FromSeconds(checked(requestedSeconds + proportionalMargin));
    }

    internal static Task WaitForPlaybackCompletionAsync(
        IReadOnlyList<Task> playbacks,
        int requestedSeconds,
        CancellationToken cancellationToken,
        TimeSpan? testDeadline = null)
    {
        ArgumentNullException.ThrowIfNull(playbacks);
        var deadline = testDeadline ?? PlaybackDeadline(requestedSeconds);
        if (deadline <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(testDeadline));
        }
        return Task.WhenAll(playbacks).WaitAsync(deadline, cancellationToken);
    }

    private static LiveAudioReport Evaluate(string requestedCase, VerifyOptions options,
        StreamingSignalResult resultA, StreamingSignalResult resultB, bool runtimePass,
        DurationEvidence duration, long expectedFrames, long processedFrames,
        int windowCount, int expectedWindowCount, long peakRetainedBytes,
        bool playbackCompleted, long? playbackFramesA, long? playbackFramesB)
    {
        var activeA = requestedCase is "a" or "simultaneous";
        var activeB = requestedCase is "b" or "simultaneous";
        var simultaneous = requestedCase == "simultaneous";
        var metricsA = activeA ? resultA.Signal : null;
        var metricsB = activeB ? resultB.Signal : null;
        var guardA = activeA ? resultA.Guard : null;
        var guardB = activeB ? resultB.Guard : null;
        var tailA = activeA ? resultA.Tail : null;
        var tailB = activeB ? resultB.Tail : null;

        var integrityA = !activeA || resultA.Completed && resultA.IntegrityPass;
        var integrityB = !activeB || resultB.Completed && resultB.IntegrityPass;
        var stopResidual = (!activeA ||
                guardA is { } aGuard && PassesGuardSilence(aGuard) &&
                tailA is { } aTail && PassesTailDynamics(aTail)) &&
            (!activeB ||
                guardB is { } bGuard && PassesGuardSilence(bGuard) &&
                tailB is { } bTail && PassesTailDynamics(bTail));
        var isolation = stopResidual &&
            (!activeA || resultA.IsolationPass) &&
            (!activeB || resultB.IsolationPass);
        double? oppositeA = null;
        double? oppositeB = null;
        double? maximumWindowOppositeA = null;
        double? maximumWindowOppositeB = null;
        IsolationMetrics? silenceA = null;
        IsolationMetrics? silenceB = null;
        if (requestedCase == "a")
        {
            silenceB = resultB.Silence;
            isolation &= resultB.Completed && silenceB is { } measured && PassesSilence(measured);
        }
        else if (requestedCase == "b")
        {
            silenceA = resultA.Silence;
            isolation &= resultA.Completed && silenceA is { } measured && PassesSilence(measured);
        }
        else
        {
            oppositeA = resultA.Mix?.Opposite;
            oppositeB = resultB.Mix?.Opposite;
            maximumWindowOppositeA = resultA.MaximumWindowOppositeCoefficient;
            maximumWindowOppositeB = resultB.MaximumWindowOppositeCoefficient;
            isolation &= IsAcceptableOpposite(oppositeA) && IsAcceptableOpposite(oppositeB) &&
                IsAcceptableOpposite(maximumWindowOppositeA) &&
                IsAcceptableOpposite(maximumWindowOppositeB);
        }

        var integrity = integrityA && integrityB;
        var exitCode = !runtimePass ? ExitCode.RuntimeFailure :
            !integrity ? ExitCode.IntegrityFailure :
            !isolation ? ExitCode.IsolationFailure : ExitCode.Success;
        var status = exitCode switch
        {
            ExitCode.Success => "case_pass",
            ExitCode.RuntimeFailure => duration.DurationRequirementMet
                ? "audio_runtime_failure"
                : "duration_requirement_failure",
            ExitCode.IntegrityFailure => "integrity_failure",
            _ => "isolation_failure"
        };

        return new LiveAudioReport(exitCode, status, new
        {
            test_case = requestedCase,
            mode = options.Mode,
            seconds = options.Seconds,
            requested_seconds = options.Seconds,
            streaming = true,
            signal_profile = simultaneous ?
                "quadrature_tone_dft_v1" : "independent_stereo_prbs",
            isolation_model = simultaneous ?
                "real_static_2x2_common_delay_bounded_int16_v1" : null,
            isolation_model_exclusions = simultaneous ?
                "nonlinear_frequency_conversion_and_fir_out_of_scope" : null,
            opposite_coefficient_semantics = simultaneous ?
                "maximum_100ms_block_frobenius_upper_bound" : null,
            tone_sample_rate_hz = simultaneous ? EndpointSet.SampleRate : (int?)null,
            tone_block_frames = simultaneous ? QuadratureToneSignal.BlockFrames : 0,
            tone_cable_a_bin = simultaneous ? QuadratureToneSignal.CableABin : (int?)null,
            tone_cable_b_bin = simultaneous ? QuadratureToneSignal.CableBBin : (int?)null,
            tone_amplitude = simultaneous ? QuadratureToneSignal.Amplitude : (int?)null,
            tone_lookup_sha256 = simultaneous ? QuadratureToneSignal.LookupHash : null,
            tone_lookup_hash_valid = simultaneous ? QuadratureToneSignal.LookupHashValid :
                (bool?)null,
            tone_gain_1_005_headroom_valid = simultaneous ?
                QuadratureToneSignal.GainHeadroomValid : (bool?)null,
            tone_design_valid = simultaneous ? QuadratureToneLeastSquares.DesignValid :
                (bool?)null,
            tone_gram_condition_number = simultaneous ?
                Finite(QuadratureToneLeastSquares.GramConditionNumber) : null,
            tone_maximum_design_coherence = simultaneous ?
                Finite(QuadratureToneLeastSquares.DesignCoherence) : null,
            tone_assumed_conversion_error_per_sample = simultaneous ?
                QuadratureToneSignal.ConversionErrorPerSample : (double?)null,
            tone_source_coefficient_relative_bias_upper_bound = simultaneous ?
                QuadratureToneLeastSquares.MaximumSourceCoefficientRelativeBias :
                (double?)null,
            tone_assumed_maximum_residual = simultaneous ?
                QuadratureToneLeastSquares.AssumedMaximumResidual : (double?)null,
            tone_assumed_residual_rms = simultaneous ?
                QuadratureToneLeastSquares.AssumedResidualRms : (double?)null,
            tone_residual_projection_maximum_amplification = simultaneous ?
                QuadratureToneLeastSquares.ResidualProjectionMaximumAmplification :
                (double?)null,
            system_monotonic_clock = "Stopwatch.GetTimestamp",
            unbiased_clock = "QueryUnbiasedInterruptTime",
            system_monotonic_elapsed_seconds = Finite(duration.SystemMonotonicElapsedSeconds),
            unbiased_elapsed_seconds = Finite(duration.UnbiasedElapsedSeconds),
            expected_frames = expectedFrames,
            processed_frames = processedFrames,
            playback_complete = playbackCompleted,
            cable_a_playback_payload_frames_supplied = activeA ? playbackFramesA : null,
            cable_b_playback_payload_frames_supplied = activeB ? playbackFramesB : null,
            cable_a_capture_processed_frames = activeA ? (long?)resultA.ProcessedFrames : null,
            cable_b_capture_processed_frames = activeB ? (long?)resultB.ProcessedFrames : null,
            expected_opposite_block_count = simultaneous ?
                checked((int)((expectedFrames + StreamingSignalAnalysis.OppositeLeakBlockFrames - 1) /
                    StreamingSignalAnalysis.OppositeLeakBlockFrames)) : 0,
            cable_a_opposite_blocks_evaluated = simultaneous ?
                resultA.OppositeBlockCount : 0,
            cable_b_opposite_blocks_evaluated = simultaneous ?
                resultB.OppositeBlockCount : 0,
            cable_a_tone_valid_blocks = simultaneous ?
                resultA.ToneEvidence?.ValidBlockCount ?? 0 : 0,
            cable_b_tone_valid_blocks = simultaneous ?
                resultB.ToneEvidence?.ValidBlockCount ?? 0 : 0,
            cable_a_tone_model_valid = simultaneous ? resultA.ToneEvidence?.ModelValid : null,
            cable_b_tone_model_valid = simultaneous ? resultB.ToneEvidence?.ModelValid : null,
            cable_a_tone_conversion_vector_upper_bound = simultaneous ?
                Finite(resultA.ToneEvidence?.ConversionVectorUpperBound) : null,
            cable_b_tone_conversion_vector_upper_bound = simultaneous ?
                Finite(resultB.ToneEvidence?.ConversionVectorUpperBound) : null,
            cable_a_tone_maximum_observed_frobenius_norm = simultaneous ?
                Finite(resultA.ToneEvidence?.MaximumObservedOppositeFrobeniusNorm) : null,
            cable_b_tone_maximum_observed_frobenius_norm = simultaneous ?
                Finite(resultB.ToneEvidence?.MaximumObservedOppositeFrobeniusNorm) : null,
            cable_a_tone_maximum_upper_frobenius_norm = simultaneous ?
                Finite(resultA.ToneEvidence?.MaximumUpperOppositeFrobeniusNorm) : null,
            cable_b_tone_maximum_upper_frobenius_norm = simultaneous ?
                Finite(resultB.ToneEvidence?.MaximumUpperOppositeFrobeniusNorm) : null,
            cable_a_tone_maximum_observed_residual = simultaneous ?
                Finite(resultA.ToneEvidence?.MaximumObservedResidual) : null,
            cable_b_tone_maximum_observed_residual = simultaneous ?
                Finite(resultB.ToneEvidence?.MaximumObservedResidual) : null,
            cable_a_tone_maximum_residual_rms = simultaneous ?
                Finite(resultA.ToneEvidence?.MaximumResidualRms) : null,
            cable_b_tone_maximum_residual_rms = simultaneous ?
                Finite(resultB.ToneEvidence?.MaximumResidualRms) : null,
            cable_a_tone_clipping_detected = simultaneous &&
                resultA.ToneEvidence?.ClippingDetected == true,
            cable_b_tone_clipping_detected = simultaneous &&
                resultB.ToneEvidence?.ClippingDetected == true,
            cable_a_tone_block_length_mismatch = simultaneous &&
                resultA.ToneEvidence?.BlockLengthMismatch == true,
            cable_b_tone_block_length_mismatch = simultaneous &&
                resultB.ToneEvidence?.BlockLengthMismatch == true,
            cable_a_tone_nonfinite_detected = simultaneous &&
                resultA.ToneEvidence?.NonFiniteDetected == true,
            cable_b_tone_nonfinite_detected = simultaneous &&
                resultB.ToneEvidence?.NonFiniteDetected == true,
            window_count = windowCount,
            expected_window_count = expectedWindowCount,
            duration_requirement_met = duration.DurationRequirementMet,
            sleep_gap_detected = duration.SleepGapDetected,
            bounded_peak_retained_pcm_bytes = peakRetainedBytes,
            configured_case_retained_pcm_upper_bound_bytes =
                MaximumConfiguredCaseRetainedPcmBytes,
            configured_queue_metadata_upper_bound_bytes =
                2 * CaptureSession.MaximumQueueMetadataBytes,
            configured_case_retained_upper_bound_bytes =
                MaximumConfiguredCaseRetainedBytes,
            retained_pcm_limit_bytes = RetainedPcmLimitBytes,
            capture_complete = resultA.Completed && resultB.Completed,
            integrity_pass = integrity,
            isolation_pass = isolation,
            cable_a = PublicMetric(metricsA),
            cable_b = PublicMetric(metricsB),
            cable_a_opposite_coefficient = Finite(oppositeA),
            cable_b_opposite_coefficient = Finite(oppositeB),
            cable_a_maximum_window_opposite_coefficient = Finite(maximumWindowOppositeA),
            cable_b_maximum_window_opposite_coefficient = Finite(maximumWindowOppositeB),
            cable_a_minimum_window_lag_frames = activeA ? resultA.MinimumWindowLagFrames : null,
            cable_a_maximum_window_lag_frames = activeA ? resultA.MaximumWindowLagFrames : null,
            cable_b_minimum_window_lag_frames = activeB ? resultB.MinimumWindowLagFrames : null,
            cable_b_maximum_window_lag_frames = activeB ? resultB.MaximumWindowLagFrames : null,
            cable_a_guard_silence = PublicGuard(guardA),
            cable_b_guard_silence = PublicGuard(guardB),
            cable_a_tail_dynamics = PublicTailDynamics(tailA),
            cable_b_tail_dynamics = PublicTailDynamics(tailB),
            silent_cable_a_peak = silenceA?.Peak,
            silent_cable_a_rms_dbfs = Finite(silenceA?.RmsDbfs),
            silent_cable_b_peak = silenceB?.Peak,
            silent_cable_b_rms_dbfs = Finite(silenceB?.RmsDbfs)
        }, processedFrames, duration.SystemMonotonicElapsedSeconds,
            duration.UnbiasedElapsedSeconds, stopResidual);
    }

    private static bool IsAcceptableOpposite(double? value)
        => value is { } coefficient && double.IsFinite(coefficient) &&
            Math.Abs(coefficient) <= 0.0001;

    private static bool PassesSilence(IsolationMetrics metrics)
        => metrics.Peak <= 1 && (double.IsNegativeInfinity(metrics.RmsDbfs) ||
            metrics.RmsDbfs <= -100);

    private static bool PassesGuardSilence(GuardSilenceMetrics metrics)
        => metrics.SufficientDuration && metrics.Peak <= 1 &&
            (double.IsNegativeInfinity(metrics.LeadingRmsDbfs) ||
             metrics.LeadingRmsDbfs <= -100) &&
            (double.IsNegativeInfinity(metrics.TrailingRmsDbfs) ||
             metrics.TrailingRmsDbfs <= -100);

    internal static bool PassesTailDynamics(TailDynamicsMetrics metrics)
        => metrics.SufficientDuration && metrics.Peak <= 1 && !metrics.AmplificationDetected &&
            (double.IsNegativeInfinity(metrics.MaximumWindowRmsDbfs) ||
             metrics.MaximumWindowRmsDbfs <= -100);

    private static object? PublicMetric(SignalMetrics? metrics) => metrics is null ? null : new
    {
        marker_found = metrics.Value.MarkerFound,
        exact_bytes = metrics.Value.ExactBytes,
        correlation = Finite(metrics.Value.Correlation),
        minimum_window_correlation = Finite(metrics.Value.MinimumWindowCorrelation),
        minimum_window_snr_db = Finite(metrics.Value.MinimumWindowSnrDb),
        gain = Finite(metrics.Value.Gain),
        rmse = Finite(metrics.Value.Rmse),
        snr_db = Finite(metrics.Value.SnrDb),
        maximum_lag_drift_frames = metrics.Value.MaximumWindowLagDriftFrames
    };

    private static object? PublicGuard(GuardSilenceMetrics? metrics) => metrics is null ? null : new
    {
        sufficient_duration = metrics.Value.SufficientDuration,
        peak = metrics.Value.Peak,
        leading_peak = metrics.Value.LeadingPeak,
        trailing_peak = metrics.Value.TrailingPeak,
        leading_rms_dbfs = Finite(metrics.Value.LeadingRmsDbfs),
        trailing_rms_dbfs = Finite(metrics.Value.TrailingRmsDbfs)
    };

    private static object? PublicTailDynamics(TailDynamicsMetrics? metrics) => metrics is null ? null : new
    {
        sufficient_duration = metrics.Value.SufficientDuration,
        window_count = metrics.Value.WindowCount,
        peak = metrics.Value.Peak,
        maximum_window_rms_dbfs = Finite(metrics.Value.MaximumWindowRmsDbfs),
        first_active_window = metrics.Value.FirstActiveWindow,
        early_rms_dbfs = Finite(metrics.Value.EarlyRmsDbfs),
        late_rms_dbfs = Finite(metrics.Value.LateRmsDbfs),
        growth_db = Finite(metrics.Value.GrowthDb),
        slope_db_per_second = Finite(metrics.Value.SlopeDbPerSecond),
        nondecreasing_fraction = Finite(metrics.Value.NondecreasingFraction),
        maximum_self_correlation = Finite(metrics.Value.MaximumSelfCorrelation),
        amplification_detected = metrics.Value.AmplificationDetected,
        pass = PassesTailDynamics(metrics.Value)
    };

    private static double? Finite(double? value)
        => value is not null && double.IsFinite(value.Value) ? value : null;
}

internal sealed class DeterministicSignalProvider : IWaveProvider
{
    private readonly int _cable;
    private readonly SignalProfile _signalProfile;
    private readonly long _payloadFrames;
    private readonly long _leadingBytes = EndpointSet.BytesPerSecond / 2;
    private readonly long _trailingBytes = EndpointSet.BytesPerSecond * 3L / 4L;
    private long _position;
    private long _payloadBytesSupplied;

    public DeterministicSignalProvider(int cable, long payloadFrames,
        SignalProfile signalProfile = SignalProfile.IndependentStereo)
    {
        if (cable is not (1 or 2)) throw new ArgumentOutOfRangeException(nameof(cable));
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(payloadFrames);
        _cable = cable;
        _signalProfile = signalProfile;
        _payloadFrames = payloadFrames;
        WaveFormat = EndpointSet.CanonicalFormat;
    }

    public WaveFormat WaveFormat { get; }
    public long PayloadFramesSupplied => Volatile.Read(ref _payloadBytesSupplied) /
        EndpointSet.BytesPerFrame;
    public bool PayloadCompleted => Volatile.Read(ref _payloadBytesSupplied) ==
        checked(_payloadFrames * EndpointSet.BytesPerFrame);

    public int Read(byte[] buffer, int offset, int count)
    {
        ArgumentNullException.ThrowIfNull(buffer);
        if (offset < 0 || count < 0 || offset > buffer.Length - count)
            throw new ArgumentOutOfRangeException(nameof(offset));
        var payloadBytes = checked(_payloadFrames * EndpointSet.BytesPerFrame);
        var total = checked(_leadingBytes + payloadBytes + _trailingBytes);
        if (_position >= total) return 0;

        var supplied = checked((int)Math.Min(count, total - _position));
        buffer.AsSpan(offset, supplied).Clear();
        var readStart = _position;
        var readEnd = _position + supplied;
        var payloadStart = _leadingBytes;
        var payloadEnd = payloadStart + payloadBytes;
        var copyStart = Math.Max(readStart, payloadStart);
        var copyEnd = Math.Min(readEnd, payloadEnd);
        if (copyEnd > copyStart)
        {
            FillPayloadBytes(buffer.AsSpan(offset + checked((int)(copyStart - readStart)),
                checked((int)(copyEnd - copyStart))), copyStart - payloadStart);
            Interlocked.Add(ref _payloadBytesSupplied, copyEnd - copyStart);
        }
        _position += supplied;
        return supplied;
    }

    private void FillPayloadBytes(Span<byte> destination, long payloadByteOffset)
    {
        if (payloadByteOffset % EndpointSet.BytesPerFrame == 0 &&
            destination.Length % EndpointSet.BytesPerFrame == 0)
        {
            DeterministicSignal.Fill(_cable, payloadByteOffset / EndpointSet.BytesPerFrame,
                destination, _signalProfile);
            return;
        }

        Span<byte> frame = stackalloc byte[EndpointSet.BytesPerFrame];
        try
        {
            var destinationOffset = 0;
            while (destinationOffset < destination.Length)
            {
                var absoluteByte = payloadByteOffset + destinationOffset;
                var frameIndex = absoluteByte / EndpointSet.BytesPerFrame;
                var withinFrame = checked((int)(absoluteByte % EndpointSet.BytesPerFrame));
                DeterministicSignal.Fill(_cable, frameIndex, frame, _signalProfile);
                var copy = Math.Min(EndpointSet.BytesPerFrame - withinFrame,
                    destination.Length - destinationOffset);
                frame.Slice(withinFrame, copy).CopyTo(destination[destinationOffset..]);
                destinationOffset += copy;
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(frame);
        }
    }
}

internal sealed class PlaybackSession : IDisposable
{
    private readonly WasapiOut _output;
    private readonly DeterministicSignalProvider _provider;
    private readonly TaskCompletionSource _completion =
        new(TaskCreationOptions.RunContinuationsAsynchronously);

    public PlaybackSession(MMDevice device, AudioClientShareMode shareMode, int cable,
        long payloadFrames, SignalProfile signalProfile)
    {
        _provider = new DeterministicSignalProvider(cable, payloadFrames, signalProfile);
        _output = new WasapiOut(device, shareMode, true, 20);
        _output.PlaybackStopped += (_, args) =>
        {
            Failed |= args.Exception is not null;
            _completion.TrySetResult();
        };
        _output.Init(_provider);
    }

    public bool Failed { get; private set; }
    public bool PayloadCompleted => _provider.PayloadCompleted;
    public long PayloadFramesSupplied => _provider.PayloadFramesSupplied;
    public Task Completion => _completion.Task;
    public void Start() => _output.Play();

    public void Dispose()
    {
        try { _output.Stop(); }
        catch { Failed = true; }
        _output.Dispose();
    }
}

internal delegate void PcmBlockProcessor(ReadOnlySpan<byte> pcm,
    CancellationToken cancellationToken);

internal interface IPcmBufferPool
{
    byte[] Rent(int minimumLength);
    void Return(byte[] buffer);
}

internal sealed class SharedPcmBufferPool : IPcmBufferPool
{
    public static SharedPcmBufferPool Instance { get; } = new();
    private SharedPcmBufferPool() { }
    public byte[] Rent(int minimumLength) => ArrayPool<byte>.Shared.Rent(minimumLength);
    public void Return(byte[] buffer) => ArrayPool<byte>.Shared.Return(buffer, clearArray: true);
}

internal sealed class PooledCapturePipeline : IDisposable
{
    private readonly PcmBlockProcessor _processor;
    private readonly IPcmBufferPool _pool;
    private readonly int _maximumBlockBytes;
    private readonly Channel<CapturedBlock> _queue;
    private readonly BoundedPcmQueueGuard _queueGuard;
    private readonly CaptureSequenceGuard _sequenceGuard = new();
    private readonly CancellationTokenSource _processorCancellation = new();
    private readonly object _processorCancellationGate = new();
    private readonly Task _consumer;
    private readonly TimeSpan _disposeTimeout;
    private long _nextSequence;
    private int _failed;
    private int _completionStarted;
    private bool _processorCancellationDisposed;
    private bool _disposed;

    public PooledCapturePipeline(PcmBlockProcessor processor, int maximumItems,
        int maximumQueuedBytes, int maximumBlockBytes, IPcmBufferPool? pool = null,
        TimeSpan? disposeTimeout = null)
    {
        ArgumentNullException.ThrowIfNull(processor);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maximumItems);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maximumQueuedBytes);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maximumBlockBytes);
        if (disposeTimeout is { } configuredTimeout && configuredTimeout <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(disposeTimeout));
        }
        _processor = processor;
        _pool = pool ?? SharedPcmBufferPool.Instance;
        _maximumBlockBytes = maximumBlockBytes;
        _disposeTimeout = disposeTimeout ?? TimeSpan.FromSeconds(5);
        _queueGuard = new BoundedPcmQueueGuard(maximumItems, maximumQueuedBytes);
        _queue = Channel.CreateBounded<CapturedBlock>(new BoundedChannelOptions(maximumItems)
        {
            SingleReader = true,
            SingleWriter = false,
            FullMode = BoundedChannelFullMode.Wait,
            AllowSynchronousContinuations = false
        });
        _consumer = ConsumeAsync();
    }

    public bool Failed => Volatile.Read(ref _failed) != 0 ||
        _queueGuard.Failed || _sequenceGuard.Failed;
    public long PeakRetainedPcmBytes => _queueGuard.PeakBytes;
    public long OutstandingBytes => _queueGuard.OutstandingBytes;
    public int OutstandingItems => _queueGuard.OutstandingItems;
    public bool DisposeTimedOut { get; private set; }

    public bool TrySubmit(byte[] source, int count)
    {
        byte[]? rented = null;
        var reserved = false;
        try
        {
            ArgumentNullException.ThrowIfNull(source);
            if (Failed) return false;
            if (count == 0) return true;
            if (count < 0 || count > source.Length || count > _maximumBlockBytes ||
                count % EndpointSet.BytesPerFrame != 0)
            {
                MarkFailed();
                return false;
            }

            rented = _pool.Rent(count);
            if (rented.Length < count || !_queueGuard.TryReserve(rented.Length))
            {
                MarkFailed();
                return false;
            }
            reserved = true;
            source.AsSpan(0, count).CopyTo(rented);
            var sequence = Interlocked.Increment(ref _nextSequence) - 1;
            if (!_queue.Writer.TryWrite(new CapturedBlock(rented, count, sequence)))
            {
                _queueGuard.Release(rented.Length);
                reserved = false;
                MarkFailed();
                return false;
            }
            rented = null;
            return true;
        }
        catch
        {
            MarkFailed();
            return false;
        }
        finally
        {
            if (rented is not null)
            {
                if (reserved) _queueGuard.Release(rented.Length);
                CryptographicOperations.ZeroMemory(rented);
                _pool.Return(rented);
            }
        }
    }

    public async Task CompleteAsync(CancellationToken cancellationToken)
    {
        CompleteWriter();
        using var registration = cancellationToken.UnsafeRegister(
            static state => ((PooledCapturePipeline)state!).CancelProcessing(), this);
        await _consumer.WaitAsync(cancellationToken).ConfigureAwait(false);
    }

    internal void CancelProcessing()
    {
        lock (_processorCancellationGate)
        {
            if (!_processorCancellationDisposed)
                _processorCancellation.Cancel();
        }
    }

    private void CompleteWriter()
    {
        if (Interlocked.Exchange(ref _completionStarted, 1) == 0)
            _queue.Writer.TryComplete();
    }

    private async Task ConsumeAsync()
    {
        try
        {
            await foreach (var block in _queue.Reader.ReadAllAsync().ConfigureAwait(false))
            {
                try
                {
                    if (!_sequenceGuard.Accept(block.Sequence))
                    {
                        MarkFailed();
                        continue;
                    }
                    _processor(block.Buffer.AsSpan(0, block.Count),
                        _processorCancellation.Token);
                }
                catch { MarkFailed(); }
                finally
                {
                    CryptographicOperations.ZeroMemory(block.Buffer);
                    _queueGuard.Release(block.Buffer.Length);
                    _pool.Return(block.Buffer);
                }
            }
        }
        catch { MarkFailed(); }
        finally
        {
            while (_queue.Reader.TryRead(out var block))
            {
                CryptographicOperations.ZeroMemory(block.Buffer);
                _queueGuard.Release(block.Buffer.Length);
                _pool.Return(block.Buffer);
            }
        }
    }

    private void MarkFailed() => Interlocked.Exchange(ref _failed, 1);

    private void DisposeProcessorCancellation()
    {
        lock (_processorCancellationGate)
        {
            if (_processorCancellationDisposed) return;
            _processorCancellation.Dispose();
            _processorCancellationDisposed = true;
        }
    }

    private async Task DisposeProcessorCancellationWhenCompleteAsync()
    {
        try { await _consumer.ConfigureAwait(false); }
        catch { }
        DisposeProcessorCancellation();
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        CancelProcessing();
        CompleteWriter();
        try
        {
            if (!_consumer.Wait(_disposeTimeout))
            {
                DisposeTimedOut = true;
                MarkFailed();
            }
        }
        catch { MarkFailed(); }
        finally
        {
            if (_consumer.IsCompleted) DisposeProcessorCancellation();
            else _ = DisposeProcessorCancellationWhenCompleteAsync();
        }
    }

    private sealed record CapturedBlock(byte[] Buffer, int Count, long Sequence);
}

internal sealed class CaptureSession : IDisposable
{
    internal const int QueueItemCapacity = 1_024;
    internal const int MaximumBlockBytes = 256 * 1024;
    internal const int MaximumQueuedPcmBytes = 4 * 1024 * 1024;
    // Includes a conservative per-block object/reference allowance and the channel ring.
    internal const long MaximumQueueMetadataBytes = QueueItemCapacity * 128L + 64 * 1024;

    private readonly WasapiCapture _capture;
    private readonly StreamingSignalAnalysis _analysis;
    private readonly PooledCapturePipeline _pipeline;
    private readonly TaskCompletionSource _stopped =
        new(TaskCreationOptions.RunContinuationsAsynchronously);
    private int _failed;
    private int _stopStarted;
    private bool _disposed;

    public CaptureSession(MMDevice device, AudioClientShareMode shareMode,
        StreamingSignalAnalysis analysis)
    {
        _analysis = analysis;
        _capture = new WasapiCapture(device, true, 20)
        {
            ShareMode = shareMode,
            WaveFormat = EndpointSet.CanonicalFormat
        };
        try
        {
            _pipeline = new PooledCapturePipeline(analysis.Process, QueueItemCapacity,
                MaximumQueuedPcmBytes, MaximumBlockBytes);
            _capture.DataAvailable += OnDataAvailable;
            _capture.RecordingStopped += (_, args) =>
            {
                if (args.Exception is not null || Volatile.Read(ref _stopStarted) == 0)
                    MarkFailed();
                _stopped.TrySetResult();
            };
        }
        catch
        {
            _capture.Dispose();
            throw;
        }
    }

    public bool Failed => Volatile.Read(ref _failed) != 0 || _pipeline.Failed;
    public long PeakRetainedPcmBytes => checked(_pipeline.PeakRetainedPcmBytes +
        _analysis.PeakRetainedPcmBytes);
    public void Start() => _capture.StartRecording();

    public async Task StopAsync(CancellationToken cancellationToken)
    {
        try
        {
            if (Interlocked.Exchange(ref _stopStarted, 1) == 0)
                _capture.StopRecording();
            await _stopped.Task.WaitAsync(TimeSpan.FromSeconds(5), cancellationToken)
                .ConfigureAwait(false);
            await _pipeline.CompleteAsync(cancellationToken)
                .WaitAsync(TimeSpan.FromSeconds(5), cancellationToken)
                .ConfigureAwait(false);
        }
        catch (TimeoutException)
        {
            _pipeline.CancelProcessing();
            MarkFailed();
            throw;
        }
    }

    private void OnDataAvailable(object? sender, WaveInEventArgs args)
    {
        if (!_pipeline.TrySubmit(args.Buffer, args.BytesRecorded))
            MarkFailed();
    }

    private void MarkFailed() => Interlocked.Exchange(ref _failed, 1);

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        try
        {
            if (Interlocked.Exchange(ref _stopStarted, 1) == 0)
                _capture.StopRecording();
        }
        catch { MarkFailed(); }
        _pipeline.Dispose();
        _capture.Dispose();
    }
}

internal readonly record struct ProofElapsed(
    double SystemMonotonicElapsedSeconds,
    double UnbiasedElapsedSeconds);

internal readonly record struct ProofClock(long StopwatchStart, ulong UnbiasedStart)
{
    public static ProofClock Start()
    {
        if (!OperatingSystem.IsWindows() ||
            !NativeClock.QueryUnbiasedInterruptTime(out var unbiasedStart))
            throw new InvalidOperationException("Unbiased system clock is unavailable.");
        return new ProofClock(Stopwatch.GetTimestamp(), unbiasedStart);
    }

    public ProofElapsed Stop()
    {
        var stopwatchEnd = Stopwatch.GetTimestamp();
        if (!NativeClock.QueryUnbiasedInterruptTime(out var unbiasedEnd) ||
            unbiasedEnd < UnbiasedStart)
            return new ProofElapsed(double.NaN, double.NaN);
        return new ProofElapsed(
            (double)(stopwatchEnd - StopwatchStart) / Stopwatch.Frequency,
            (unbiasedEnd - UnbiasedStart) / 10_000_000d);
    }
}

internal static class NativeClock
{
    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool QueryUnbiasedInterruptTime(out ulong unbiasedTime);
}
