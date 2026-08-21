using NAudio.CoreAudioApi;
using NAudio.Wave;

namespace Wvac.LiveAudio;

internal sealed record LiveAudioReport(int ExitCode, string Status, object PublicDetails);

internal static class LiveAudioRunner
{
    public static async Task<LiveAudioReport> RunAsync(EndpointSet endpoints,
        DefaultEndpointSnapshot defaults, VerifyOptions options, CancellationToken cancellationToken)
    {
        var results = new List<object>();
        foreach (var requestedCase in options.Cases)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var result = await RunCaseAsync(endpoints, options, requestedCase, cancellationToken)
                .ConfigureAwait(false);
            results.Add(result.PublicDetails);
            if (!defaults.IsUnchanged())
            {
                return new LiveAudioReport(ExitCode.DefaultEndpointChanged, "defaults_changed",
                    new { mode = options.Mode, seconds = options.Seconds, cases = results });
            }
            if (result.ExitCode != ExitCode.Success)
            {
                return new LiveAudioReport(result.ExitCode, result.Status,
                    new { mode = options.Mode, seconds = options.Seconds, cases = results });
            }
        }

        return new LiveAudioReport(ExitCode.Success, "verify_pass",
            new { mode = options.Mode, seconds = options.Seconds, cases = results });
    }

    private static async Task<LiveAudioReport> RunCaseAsync(EndpointSet endpoints,
        VerifyOptions options, string requestedCase, CancellationToken cancellationToken)
    {
        var frames = checked(options.Seconds * EndpointSet.SampleRate);
        byte[]? expectedA = null;
        byte[]? expectedB = null;
        byte[]? capturedA = null;
        byte[]? capturedB = null;
        var maximumCaptureBytes = checked((options.Seconds + 3) * EndpointSet.BytesPerSecond);
        var shareMode = options.Exclusive ? AudioClientShareMode.Exclusive : AudioClientShareMode.Shared;

        try
        {
            if (requestedCase is "a" or "simultaneous")
            {
                expectedA = DeterministicSignal.Create(1, frames);
            }
            if (requestedCase is "b" or "simultaneous")
            {
                expectedB = DeterministicSignal.Create(2, frames);
            }

            using var captureA = new CaptureSession(endpoints[EndpointRole.CableARecording],
                shareMode, maximumCaptureBytes);
            using var captureB = new CaptureSession(endpoints[EndpointRole.CableBRecording],
                shareMode, maximumCaptureBytes);
            captureA.Start();
            captureB.Start();
            await Task.Delay(TimeSpan.FromMilliseconds(250), cancellationToken).ConfigureAwait(false);

            using var playbackA = expectedA is null ? null : new PlaybackSession(
                endpoints[EndpointRole.CableAPlayback], shareMode, expectedA);
            using var playbackB = expectedB is null ? null : new PlaybackSession(
                endpoints[EndpointRole.CableBPlayback], shareMode, expectedB);
            playbackA?.Start();
            playbackB?.Start();

            var playbacks = new[] { playbackA?.Completion, playbackB?.Completion }
                .Where(task => task is not null).Cast<Task>().ToArray();
            await Task.WhenAll(playbacks)
                .WaitAsync(TimeSpan.FromSeconds(options.Seconds + 8), cancellationToken)
                .ConfigureAwait(false);
            await Task.Delay(TimeSpan.FromMilliseconds(250), cancellationToken).ConfigureAwait(false);

            await captureA.StopAsync(cancellationToken).ConfigureAwait(false);
            await captureB.StopAsync(cancellationToken).ConfigureAwait(false);
            if (captureA.Failed || captureB.Failed || playbackA?.Failed == true || playbackB?.Failed == true)
            {
                return new LiveAudioReport(ExitCode.RuntimeFailure, "audio_runtime_failure",
                    new { test_case = requestedCase, capture_complete = false });
            }

            capturedA = captureA.CopyCapturedBytes();
            capturedB = captureB.CopyCapturedBytes();
            var evaluation = Evaluate(requestedCase, options.Exclusive,
                capturedA, capturedB, expectedA, expectedB);
            return new LiveAudioReport(evaluation.ExitCode, evaluation.Status, evaluation.PublicDetails);
        }
        finally
        {
            Clear(expectedA);
            Clear(expectedB);
            Clear(capturedA);
            Clear(capturedB);
        }
    }

    private static LiveAudioReport Evaluate(string requestedCase, bool exclusive,
        byte[] capturedA, byte[] capturedB, byte[]? expectedA, byte[]? expectedB)
    {
        SignalMetrics? metricsA = expectedA is null ? null : SignalAnalyzer.Analyze(capturedA, expectedA);
        SignalMetrics? metricsB = expectedB is null ? null : SignalAnalyzer.Analyze(capturedB, expectedB);
        var integrityA = metricsA is null || PassesIntegrity(metricsA.Value, exclusive);
        var integrityB = metricsB is null || PassesIntegrity(metricsB.Value, exclusive);

        GuardSilenceMetrics? guardA = metricsA is { MarkerFound: true } && expectedA is not null
            ? SignalAnalyzer.MeasureGuardSilence(capturedA, metricsA.Value.AlignmentFrames, expectedA.Length)
            : null;
        GuardSilenceMetrics? guardB = metricsB is { MarkerFound: true } && expectedB is not null
            ? SignalAnalyzer.MeasureGuardSilence(capturedB, metricsB.Value.AlignmentFrames, expectedB.Length)
            : null;
        TailDynamicsMetrics? tailA = metricsA is { MarkerFound: true } && expectedA is not null
            ? SignalAnalyzer.MeasureTailDynamics(capturedA, expectedA, metricsA.Value.AlignmentFrames)
            : null;
        TailDynamicsMetrics? tailB = metricsB is { MarkerFound: true } && expectedB is not null
            ? SignalAnalyzer.MeasureTailDynamics(capturedB, expectedB, metricsB.Value.AlignmentFrames)
            : null;

        var isolation = (guardA is null || PassesGuardSilence(guardA.Value)) &&
                        (guardB is null || PassesGuardSilence(guardB.Value)) &&
                        (tailA is null || PassesTailDynamics(tailA.Value)) &&
                        (tailB is null || PassesTailDynamics(tailB.Value));
        double? oppositeA = null;
        double? oppositeB = null;
        IsolationMetrics? silenceA = null;
        IsolationMetrics? silenceB = null;
        if (requestedCase == "a")
        {
            silenceB = SignalAnalyzer.MeasureSilence(capturedB);
            isolation &= PassesSilence(silenceB.Value);
        }
        else if (requestedCase == "b")
        {
            silenceA = SignalAnalyzer.MeasureSilence(capturedA);
            isolation &= PassesSilence(silenceA.Value);
        }
        else if (expectedA is not null && expectedB is not null && metricsA is not null && metricsB is not null)
        {
            var mixA = SignalAnalyzer.EstimateMix(capturedA, expectedA, expectedB,
                metricsA.Value.AlignmentFrames);
            var mixB = SignalAnalyzer.EstimateMix(capturedB, expectedB, expectedA,
                metricsB.Value.AlignmentFrames);
            oppositeA = mixA.Opposite;
            oppositeB = mixB.Opposite;
            isolation &= Math.Abs(mixA.Opposite) <= 0.0001 && Math.Abs(mixB.Opposite) <= 0.0001;
        }

        var integrity = integrityA && integrityB;
        var exitCode = !integrity ? ExitCode.IntegrityFailure :
            !isolation ? ExitCode.IsolationFailure : ExitCode.Success;
        var status = exitCode switch
        {
            ExitCode.Success => "case_pass",
            ExitCode.IntegrityFailure => "integrity_failure",
            _ => "isolation_failure"
        };

        return new LiveAudioReport(exitCode, status, new
        {
            test_case = requestedCase,
            integrity_pass = integrity,
            isolation_pass = isolation,
            cable_a = PublicMetric(metricsA),
            cable_b = PublicMetric(metricsB),
            cable_a_opposite_coefficient = oppositeA,
            cable_b_opposite_coefficient = oppositeB,
            cable_a_guard_silence = PublicGuard(guardA),
            cable_b_guard_silence = PublicGuard(guardB),
            cable_a_tail_dynamics = PublicTailDynamics(tailA),
            cable_b_tail_dynamics = PublicTailDynamics(tailB),
            silent_cable_a_peak = silenceA?.Peak,
            silent_cable_a_rms_dbfs = Finite(silenceA?.RmsDbfs),
            silent_cable_b_peak = silenceB?.Peak,
            silent_cable_b_rms_dbfs = Finite(silenceB?.RmsDbfs)
        });
    }

    private static bool PassesIntegrity(SignalMetrics metrics, bool exclusive)
    {
        if (!metrics.MarkerFound || metrics.MaximumWindowLagDriftFrames > (exclusive ? 1 : 2))
        {
            return false;
        }
        if (exclusive)
        {
            return metrics.ExactBytes && metrics.Correlation == 1 && metrics.Gain == 1 && metrics.Rmse == 0;
        }
        return metrics.Correlation >= 0.999 && metrics.MinimumWindowCorrelation >= 0.999 &&
               metrics.MinimumWindowSnrDb >= 60 &&
               metrics.Gain is >= 0.995 and <= 1.005 && metrics.SnrDb >= 60;
    }

    private static bool PassesSilence(IsolationMetrics metrics)
        => metrics.Peak <= 1 && (double.IsNegativeInfinity(metrics.RmsDbfs) || metrics.RmsDbfs <= -100);

    private static bool PassesGuardSilence(GuardSilenceMetrics metrics)
        => metrics.SufficientDuration && metrics.Peak <= 1 &&
           (double.IsNegativeInfinity(metrics.LeadingRmsDbfs) || metrics.LeadingRmsDbfs <= -100) &&
           (double.IsNegativeInfinity(metrics.TrailingRmsDbfs) || metrics.TrailingRmsDbfs <= -100);

    internal static bool PassesTailDynamics(TailDynamicsMetrics metrics)
        => metrics.SufficientDuration && metrics.Peak <= 1 && !metrics.AmplificationDetected &&
           (double.IsNegativeInfinity(metrics.MaximumWindowRmsDbfs) ||
            metrics.MaximumWindowRmsDbfs <= -100);

    private static object? PublicMetric(SignalMetrics? metrics) => metrics is null ? null : new
    {
        marker_found = metrics.Value.MarkerFound,
        exact_bytes = metrics.Value.ExactBytes,
        correlation = metrics.Value.Correlation,
        minimum_window_correlation = metrics.Value.MinimumWindowCorrelation,
        minimum_window_snr_db = metrics.Value.MinimumWindowSnrDb,
        gain = metrics.Value.Gain,
        rmse = metrics.Value.Rmse,
        snr_db = metrics.Value.SnrDb,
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
        growth_db = metrics.Value.GrowthDb,
        slope_db_per_second = metrics.Value.SlopeDbPerSecond,
        nondecreasing_fraction = metrics.Value.NondecreasingFraction,
        maximum_self_correlation = metrics.Value.MaximumSelfCorrelation,
        amplification_detected = metrics.Value.AmplificationDetected,
        pass = PassesTailDynamics(metrics.Value)
    };

    private static double? Finite(double? value)
        => value is not null && double.IsFinite(value.Value) ? value : null;

    private static void Clear(byte[]? bytes)
    {
        if (bytes is not null)
        {
            Array.Clear(bytes, 0, bytes.Length);
        }
    }
}

internal sealed class DeterministicSignalProvider : IWaveProvider
{
    private readonly byte[] _payload;
    private readonly long _leadingBytes = EndpointSet.BytesPerSecond / 2;
    private readonly long _trailingBytes = EndpointSet.BytesPerSecond * 3L / 4L;
    private long _position;

    public DeterministicSignalProvider(byte[] payload)
    {
        _payload = payload;
        WaveFormat = EndpointSet.CanonicalFormat;
    }

    public WaveFormat WaveFormat { get; }

    public int Read(byte[] buffer, int offset, int count)
    {
        var total = _leadingBytes + _payload.Length + _trailingBytes;
        if (_position >= total)
        {
            return 0;
        }

        var supplied = (int)Math.Min(count, total - _position);
        Array.Clear(buffer, offset, supplied);
        var payloadStart = _leadingBytes;
        var payloadEnd = payloadStart + _payload.Length;
        var readStart = _position;
        var readEnd = _position + supplied;
        var copyStart = Math.Max(readStart, payloadStart);
        var copyEnd = Math.Min(readEnd, payloadEnd);
        if (copyEnd > copyStart)
        {
            Buffer.BlockCopy(_payload, checked((int)(copyStart - payloadStart)), buffer,
                checked(offset + (int)(copyStart - readStart)), checked((int)(copyEnd - copyStart)));
        }
        _position += supplied;
        return supplied;
    }
}

internal sealed class PlaybackSession : IDisposable
{
    private readonly WasapiOut _output;
    private readonly TaskCompletionSource _completion =
        new(TaskCreationOptions.RunContinuationsAsynchronously);

    public PlaybackSession(MMDevice device, AudioClientShareMode shareMode, byte[] payload)
    {
        _output = new WasapiOut(device, shareMode, true, 20);
        _output.PlaybackStopped += (_, args) =>
        {
            Failed |= args.Exception is not null;
            _completion.TrySetResult();
        };
        _output.Init(new DeterministicSignalProvider(payload));
    }

    public bool Failed { get; private set; }
    public Task Completion => _completion.Task;
    public void Start() => _output.Play();

    public void Dispose()
    {
        try
        {
            _output.Stop();
        }
        catch
        {
            Failed = true;
        }
        _output.Dispose();
    }
}

internal sealed class CaptureSession : IDisposable
{
    private readonly WasapiCapture _capture;
    private readonly MemoryStream _buffer;
    private readonly int _maximumBytes;
    private readonly TaskCompletionSource _stopped =
        new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly object _sync = new();

    public CaptureSession(MMDevice device, AudioClientShareMode shareMode, int maximumBytes)
    {
        _maximumBytes = maximumBytes;
        _buffer = new MemoryStream(Math.Min(maximumBytes, EndpointSet.BytesPerSecond * 4));
        _capture = new WasapiCapture(device, true, 20)
        {
            ShareMode = shareMode,
            WaveFormat = EndpointSet.CanonicalFormat
        };
        _capture.DataAvailable += OnDataAvailable;
        _capture.RecordingStopped += (_, args) =>
        {
            Failed |= args.Exception is not null;
            _stopped.TrySetResult();
        };
    }

    public bool Failed { get; private set; }

    public void Start() => _capture.StartRecording();

    public async Task StopAsync(CancellationToken cancellationToken)
    {
        _capture.StopRecording();
        await _stopped.Task.WaitAsync(TimeSpan.FromSeconds(5), cancellationToken).ConfigureAwait(false);
    }

    public byte[] CopyCapturedBytes()
    {
        lock (_sync)
        {
            return _buffer.ToArray();
        }
    }

    private void OnDataAvailable(object? sender, WaveInEventArgs args)
    {
        lock (_sync)
        {
            if (Failed || args.BytesRecorded < 0 ||
                _buffer.Length + args.BytesRecorded > _maximumBytes)
            {
                Failed = true;
                return;
            }
            _buffer.Write(args.Buffer, 0, args.BytesRecorded);
        }
    }

    public void Dispose()
    {
        try
        {
            _capture.StopRecording();
        }
        catch
        {
            Failed = true;
        }
        _capture.Dispose();
        lock (_sync)
        {
            if (_buffer.TryGetBuffer(out var segment) && segment.Array is not null)
            {
                Array.Clear(segment.Array, 0, segment.Array.Length);
            }
            _buffer.Dispose();
        }
    }
}
