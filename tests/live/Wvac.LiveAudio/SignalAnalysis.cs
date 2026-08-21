using System.Buffers.Binary;
using System.Security.Cryptography;
using NAudio.CoreAudioApi;

namespace Wvac.LiveAudio;

internal enum SignalProfile
{
    IndependentStereo,
    QuadratureTone
}

internal static class DeterministicSignal
{
    public static byte[] Create(int cable, int frames)
        => Create(cable, frames, SignalProfile.IndependentStereo);

    public static byte[] Create(int cable, int frames, SignalProfile profile)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(frames);
        if (cable is not (1 or 2))
        {
            throw new ArgumentOutOfRangeException(nameof(cable));
        }

        var bytes = new byte[checked(frames * EndpointSet.BytesPerFrame)];
        Fill(cable, 0, bytes, profile);
        return bytes;
    }

    public static void Fill(int cable, long startFrame, Span<byte> destination)
        => Fill(cable, startFrame, destination, SignalProfile.IndependentStereo);

    public static void Fill(int cable, long startFrame, Span<byte> destination,
        SignalProfile profile)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(startFrame);
        if (cable is not (1 or 2))
        {
            throw new ArgumentOutOfRangeException(nameof(cable));
        }
        if (destination.Length % EndpointSet.BytesPerFrame != 0)
        {
            throw new ArgumentException("PCM destination must contain whole frames.",
                nameof(destination));
        }
        if (profile is not (SignalProfile.IndependentStereo or SignalProfile.QuadratureTone))
            throw new ArgumentOutOfRangeException(nameof(profile));
        if (profile == SignalProfile.QuadratureTone)
        {
            QuadratureToneSignal.Fill(cable, startFrame, destination);
            return;
        }

        var frames = destination.Length / EndpointSet.BytesPerFrame;
        for (var relativeFrame = 0; relativeFrame < frames; relativeFrame++)
        {
            var frame = checked(startFrame + relativeFrame);
            var offset = relativeFrame * EndpointSet.BytesPerFrame;
            for (var channel = 0; channel < EndpointSet.Channels; channel++)
            {
                var state = unchecked((ulong)(uint)frame
                    ^ ((ulong)(uint)cable << 48)
                    ^ ((ulong)(uint)channel << 56)
                    ^ 0x9E3779B97F4A7C15UL);
                state += 0x9E3779B97F4A7C15UL;
                state = (state ^ (state >> 30)) * 0xBF58476D1CE4E5B9UL;
                state = (state ^ (state >> 27)) * 0x94D049BB133111EBUL;
                state ^= state >> 31;
                BinaryPrimitives.WriteInt16LittleEndian(destination[(offset + channel * 2)..],
                    unchecked((short)(state >> 48)));
            }
        }
    }

    public static byte[] MixHalf(ReadOnlySpan<byte> first, ReadOnlySpan<byte> second)
    {
        var output = new byte[Math.Min(first.Length, second.Length)];
        output = output[..(output.Length - output.Length % 2)];
        for (var offset = 0; offset < output.Length; offset += 2)
        {
            var a = BinaryPrimitives.ReadInt16LittleEndian(first[offset..]);
            var b = BinaryPrimitives.ReadInt16LittleEndian(second[offset..]);
            BinaryPrimitives.WriteInt16LittleEndian(output.AsSpan(offset),
                (short)Math.Clamp(a / 2 + b / 2, short.MinValue, short.MaxValue));
        }
        return output;
    }
}

internal static class QuadratureToneSignal
{
    public const int BlockFrames = EndpointSet.SampleRate / 10;
    public const int CableABin = 97;
    public const int CableBBin = 211;
    public const int Amplitude = 24_000;
    public const double ConversionErrorPerSample = 0.5;
    // Pinned by selftest after serializing cable A then cable B as little-endian PCM16.
    public const string ExpectedLookupHash =
        "0439E4856216D524A1D2365994AE38B7304B506098E9ED5DBB784FF0A22F23E2";
    public const long RetainedLookupPcmBytes = 2L * BlockFrames *
        EndpointSet.Channels * sizeof(short);

    private static readonly short[] CableALookup = CreateLookup(CableABin);
    private static readonly short[] CableBLookup = CreateLookup(CableBBin);
    public static string LookupHash { get; } = ComputeLookupHash();
    public static bool LookupHashValid => LookupHash == ExpectedLookupHash;
    public static bool GainHeadroomValid => Amplitude * 1.005 < short.MaxValue;

    public static void Fill(int cable, long startFrame, Span<byte> destination)
    {
        if (cable is not (1 or 2)) throw new ArgumentOutOfRangeException(nameof(cable));
        ArgumentOutOfRangeException.ThrowIfNegative(startFrame);
        if (destination.Length % EndpointSet.BytesPerFrame != 0)
            throw new ArgumentException("PCM destination must contain whole frames.",
                nameof(destination));
        var lookup = cable == 1 ? CableALookup : CableBLookup;
        var phase = checked((int)(startFrame % BlockFrames));
        var frames = destination.Length / EndpointSet.BytesPerFrame;
        for (var relativeFrame = 0; relativeFrame < frames; relativeFrame++)
        {
            var sourceFrame = (phase + relativeFrame) % BlockFrames;
            var source = sourceFrame * EndpointSet.Channels;
            var destinationOffset = relativeFrame * EndpointSet.BytesPerFrame;
            BinaryPrimitives.WriteInt16LittleEndian(destination[destinationOffset..],
                lookup[source]);
            BinaryPrimitives.WriteInt16LittleEndian(destination[(destinationOffset + 2)..],
                lookup[source + 1]);
        }
    }

    public static short GetDesignSample(int column, int frame)
    {
        if (column is < 0 or > 3) throw new ArgumentOutOfRangeException(nameof(column));
        if (frame is < 0 or >= BlockFrames)
            throw new ArgumentOutOfRangeException(nameof(frame));
        var lookup = column < 2 ? CableALookup : CableBLookup;
        return lookup[frame * EndpointSet.Channels + column % 2];
    }

    private static short[] CreateLookup(int bin)
    {
        var lookup = new short[BlockFrames * EndpointSet.Channels];
        for (var frame = 0; frame < BlockFrames; frame++)
        {
            var phase = 2 * Math.PI * bin * frame / BlockFrames;
            lookup[frame * EndpointSet.Channels] = Quantize(Math.Cos(phase));
            lookup[frame * EndpointSet.Channels + 1] = Quantize(Math.Sin(phase));
        }
        return lookup;
    }

    private static short Quantize(double value) => checked((short)Math.Round(
        Amplitude * value, MidpointRounding.AwayFromZero));

    private static string ComputeLookupHash()
    {
        var bytes = new byte[checked((CableALookup.Length + CableBLookup.Length) *
            sizeof(short))];
        try
        {
            var offset = 0;
            foreach (var sample in CableALookup)
            {
                BinaryPrimitives.WriteInt16LittleEndian(bytes.AsSpan(offset), sample);
                offset += sizeof(short);
            }
            foreach (var sample in CableBLookup)
            {
                BinaryPrimitives.WriteInt16LittleEndian(bytes.AsSpan(offset), sample);
                offset += sizeof(short);
            }
            return Convert.ToHexString(SHA256.HashData(bytes));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }
}

internal readonly record struct SignalMetrics(
    bool MarkerFound,
    int AlignmentFrames,
    double Correlation,
    double MinimumWindowCorrelation,
    double MinimumWindowSnrDb,
    double Gain,
    double Rmse,
    double SnrDb,
    int MaximumWindowLagDriftFrames,
    bool ExactBytes);

internal readonly record struct IsolationMetrics(int Peak, double RmsDbfs);

internal readonly record struct GuardSilenceMetrics(
    bool SufficientDuration,
    int LeadingPeak,
    int TrailingPeak,
    double LeadingRmsDbfs,
    double TrailingRmsDbfs)
{
    public int Peak => Math.Max(LeadingPeak, TrailingPeak);
}

internal readonly record struct TailDynamicsMetrics(
    bool SufficientDuration,
    int WindowCount,
    int Peak,
    double MaximumWindowRmsDbfs,
    int FirstActiveWindow,
    double EarlyRmsDbfs,
    double LateRmsDbfs,
    double GrowthDb,
    double SlopeDbPerSecond,
    double NondecreasingFraction,
    double MaximumSelfCorrelation,
    bool AmplificationDetected);

internal readonly record struct MixCoefficients(double Own, double Opposite);

internal static class SignalAnalyzer
{
    private const int MarkerFrames = 256;
    private const int TailWindowFrames = EndpointSet.SampleRate / 10;
    private const int MinimumTailWindows = 6;
    private const int MaximumTailWindows = 10;
    private const int MaximumFeedbackDelayFrames = EndpointSet.SampleRate / 4;
    private const double TailGrowthThresholdDb = 6;
    private const double TailSlopeThresholdDbPerSecond = 6;
    private const double TailNondecreasingThreshold = 0.75;

    private readonly record struct ChannelTailTrend(
        int LoudestWindow,
        double MaximumRmsDbfs,
        int FirstActiveWindow,
        double EarlyRmsDbfs,
        double LateRmsDbfs,
        double GrowthDb,
        double SlopeDbPerSecond,
        double NondecreasingFraction,
        bool AmplificationDetected);

    public static SignalMetrics Analyze(ReadOnlySpan<byte> captured, ReadOnlySpan<byte> expected)
    {
        if (captured.Length % EndpointSet.BytesPerFrame != 0 ||
            expected.Length % EndpointSet.BytesPerFrame != 0 || expected.IsEmpty ||
            captured.Length < expected.Length)
        {
            return default;
        }

        var alignment = FindAlignment(captured, expected, EndpointSet.SampleRate * 3);
        if (alignment < 0)
        {
            return default;
        }

        var aligned = captured.Slice(alignment * EndpointSet.BytesPerFrame, expected.Length);
        var aggregate = Correlate(aligned, expected);
        var exact = CryptographicOperations.FixedTimeEquals(
            SHA256.HashData(aligned), SHA256.HashData(expected));

        var windowFrames = Math.Min(expected.Length / EndpointSet.BytesPerFrame,
            EndpointSet.SampleRate * 10);
        var minimumWindow = 1d;
        var minimumWindowSnr = double.PositiveInfinity;
        var minimumLag = 0;
        var maximumLag = 0;
        var totalFrames = expected.Length / EndpointSet.BytesPerFrame;
        for (var start = 0; start < totalFrames; start += windowFrames)
        {
            var count = Math.Min(windowFrames, totalFrames - start);
            var local = FindLocalWindow(captured, expected, alignment, start, count);
            minimumWindow = Math.Min(minimumWindow, local.Correlation);
            minimumWindowSnr = Math.Min(minimumWindowSnr, local.SnrDb);
            minimumLag = Math.Min(minimumLag, local.LagDelta);
            maximumLag = Math.Max(maximumLag, local.LagDelta);
        }

        return new SignalMetrics(true, alignment, aggregate.Correlation, minimumWindow, minimumWindowSnr,
            aggregate.Gain, aggregate.Rmse, aggregate.SnrDb,
            maximumLag - minimumLag, exact);
    }

    public static IsolationMetrics MeasureSilence(ReadOnlySpan<byte> captured)
    {
        if (captured.Length < 2)
        {
            return new IsolationMetrics(0, double.NegativeInfinity);
        }

        var peak = 0;
        double energy = 0;
        var samples = captured.Length / 2;
        for (var offset = 0; offset + 1 < captured.Length; offset += 2)
        {
            var value = BinaryPrimitives.ReadInt16LittleEndian(captured[offset..]);
            peak = Math.Max(peak, Math.Abs((int)value));
            energy += (double)value * value;
        }
        var rms = Math.Sqrt(energy / Math.Max(1, samples));
        var dbfs = rms == 0 ? double.NegativeInfinity : 20 * Math.Log10(rms / short.MaxValue);
        return new IsolationMetrics(peak, dbfs);
    }

    public static GuardSilenceMetrics MeasureGuardSilence(ReadOnlySpan<byte> captured,
        int alignmentFrames, int payloadBytes)
    {
        var payloadStart = checked(alignmentFrames * EndpointSet.BytesPerFrame);
        var payloadEnd = checked(payloadStart + payloadBytes);
        if (payloadStart < 0 || payloadEnd > captured.Length)
        {
            return default;
        }

        var leading = MeasureSilence(captured[..payloadStart]);
        var trailing = MeasureSilence(captured[payloadEnd..]);
        var minimumGuardBytes = EndpointSet.BytesPerSecond / 10;
        return new GuardSilenceMetrics(
            payloadStart >= minimumGuardBytes && captured.Length - payloadEnd >= minimumGuardBytes,
            leading.Peak,
            trailing.Peak,
            leading.RmsDbfs,
            trailing.RmsDbfs);
    }

    public static TailDynamicsMetrics MeasureTailDynamics(ReadOnlySpan<byte> captured,
        ReadOnlySpan<byte> expected, int alignmentFrames)
    {
        var payloadStart = checked(alignmentFrames * EndpointSet.BytesPerFrame);
        var payloadEnd = checked(payloadStart + expected.Length);
        if (payloadStart < 0 || payloadEnd > captured.Length || expected.IsEmpty)
        {
            return default;
        }

        var tail = captured[payloadEnd..];
        var overall = MeasureSilence(tail);
        var availableWindows = tail.Length / (TailWindowFrames * EndpointSet.BytesPerFrame);
        var windowCount = Math.Min(availableWindows, MaximumTailWindows);
        var left = AnalyzeChannelTail(tail, windowCount, 0);
        var right = AnalyzeChannelTail(tail, windowCount, 1);
        var selected = left.AmplificationDetected ? left :
            right.AmplificationDetected ? right :
            left.GrowthDb >= right.GrowthDb ? left : right;
        var loudestWindow = left.MaximumRmsDbfs >= right.MaximumRmsDbfs
            ? left.LoudestWindow
            : right.LoudestWindow;
        var maximumSelfCorrelation = loudestWindow < 0 ? 0 :
            Math.Max(
                FindMaximumRecentSelfCorrelation(
                    tail.Slice(loudestWindow * TailWindowFrames * EndpointSet.BytesPerFrame,
                        TailWindowFrames * EndpointSet.BytesPerFrame),
                    expected,
                    0),
                FindMaximumRecentSelfCorrelation(
                    tail.Slice(loudestWindow * TailWindowFrames * EndpointSet.BytesPerFrame,
                        TailWindowFrames * EndpointSet.BytesPerFrame),
                    expected,
                    1));
        return new TailDynamicsMetrics(
            availableWindows >= MinimumTailWindows,
            windowCount,
            overall.Peak,
            Math.Max(left.MaximumRmsDbfs, right.MaximumRmsDbfs),
            selected.FirstActiveWindow,
            selected.EarlyRmsDbfs,
            selected.LateRmsDbfs,
            selected.GrowthDb,
            selected.SlopeDbPerSecond,
            selected.NondecreasingFraction,
            maximumSelfCorrelation,
            left.AmplificationDetected || right.AmplificationDetected);
    }

    public static MixCoefficients EstimateMix(ReadOnlySpan<byte> captured, ReadOnlySpan<byte> own,
        ReadOnlySpan<byte> opposite, int alignmentFrames)
    {
        var bytes = Math.Min(Math.Min(own.Length, opposite.Length),
            captured.Length - alignmentFrames * EndpointSet.BytesPerFrame);
        if (bytes < EndpointSet.BytesPerFrame)
        {
            return new MixCoefficients(double.NaN, double.NaN);
        }

        double xx = 0, zz = 0, xz = 0, xy = 0, zy = 0;
        var aligned = captured[(alignmentFrames * EndpointSet.BytesPerFrame)..];
        for (var offset = 0; offset + 1 < bytes; offset += 2)
        {
            var x = BinaryPrimitives.ReadInt16LittleEndian(own[offset..]);
            var z = BinaryPrimitives.ReadInt16LittleEndian(opposite[offset..]);
            var y = BinaryPrimitives.ReadInt16LittleEndian(aligned[offset..]);
            xx += (double)x * x;
            zz += (double)z * z;
            xz += (double)x * z;
            xy += (double)x * y;
            zy += (double)z * y;
        }

        var determinant = xx * zz - xz * xz;
        if (Math.Abs(determinant) < 1)
        {
            return new MixCoefficients(double.NaN, double.NaN);
        }
        return new MixCoefficients(
            (xy * zz - zy * xz) / determinant,
            (zy * xx - xy * xz) / determinant);
    }

    private static int FindAlignment(ReadOnlySpan<byte> captured, ReadOnlySpan<byte> expected,
        int maximumLagFrames)
    {
        var capturedFrames = captured.Length / EndpointSet.BytesPerFrame;
        var expectedFrames = expected.Length / EndpointSet.BytesPerFrame;
        var maximum = Math.Min(maximumLagFrames, capturedFrames - expectedFrames);
        if (maximum < 0)
        {
            return -1;
        }

        var marker = Math.Min(MarkerFrames, expectedFrames);
        var bestCorrelation = double.NegativeInfinity;
        var bestLag = -1;
        for (var lag = 0; lag <= maximum; lag++)
        {
            var candidate = captured.Slice(lag * EndpointSet.BytesPerFrame,
                marker * EndpointSet.BytesPerFrame);
            var reference = expected[..(marker * EndpointSet.BytesPerFrame)];
            var correlation = Correlate(candidate, reference).Correlation;
            if (correlation > bestCorrelation)
            {
                bestCorrelation = correlation;
                bestLag = lag;
            }
        }
        return bestCorrelation >= 0.90 ? bestLag : -1;
    }

    private static (double Correlation, double SnrDb, int LagDelta) FindLocalWindow(ReadOnlySpan<byte> captured,
        ReadOnlySpan<byte> expected, int alignment, int startFrame, int frameCount)
    {
        var bestCorrelation = double.NegativeInfinity;
        var bestSnr = double.NegativeInfinity;
        var bestDelta = 0;
        for (var delta = -4; delta <= 4; delta++)
        {
            var capturedStart = alignment + startFrame + delta;
            if (capturedStart < 0 || capturedStart + frameCount >
                captured.Length / EndpointSet.BytesPerFrame)
            {
                continue;
            }
            var capturedWindow = captured.Slice(capturedStart * EndpointSet.BytesPerFrame,
                frameCount * EndpointSet.BytesPerFrame);
            var expectedWindow = expected.Slice(startFrame * EndpointSet.BytesPerFrame,
                frameCount * EndpointSet.BytesPerFrame);
            var measurement = Correlate(capturedWindow, expectedWindow);
            if (measurement.Correlation > bestCorrelation)
            {
                bestCorrelation = measurement.Correlation;
                bestSnr = measurement.SnrDb;
                bestDelta = delta;
            }
        }
        return (bestCorrelation, bestSnr, bestDelta);
    }

    private static (double Correlation, double Gain, double Rmse, double SnrDb) Correlate(
        ReadOnlySpan<byte> captured, ReadOnlySpan<byte> expected)
    {
        var bytes = Math.Min(captured.Length, expected.Length);
        double dot = 0, capturedEnergy = 0, expectedEnergy = 0, errorEnergy = 0;
        var sampleCount = bytes / 2;
        for (var offset = 0; offset + 1 < bytes; offset += 2)
        {
            var actual = BinaryPrimitives.ReadInt16LittleEndian(captured[offset..]);
            var wanted = BinaryPrimitives.ReadInt16LittleEndian(expected[offset..]);
            dot += (double)actual * wanted;
            capturedEnergy += (double)actual * actual;
            expectedEnergy += (double)wanted * wanted;
            var error = actual - wanted;
            errorEnergy += (double)error * error;
        }

        var correlation = dot / Math.Sqrt(Math.Max(1, capturedEnergy * expectedEnergy));
        var gain = dot / Math.Max(1, expectedEnergy);
        var rmse = Math.Sqrt(errorEnergy / Math.Max(1, sampleCount)) / short.MaxValue;
        var snr = 10 * Math.Log10(Math.Max(1, expectedEnergy) / Math.Max(1, errorEnergy));
        return (correlation, gain, rmse, snr);
    }

    private static ChannelTailTrend AnalyzeChannelTail(ReadOnlySpan<byte> tail,
        int windowCount, int channel)
    {
        Span<double> levels = stackalloc double[MaximumTailWindows];
        Span<bool> active = stackalloc bool[MaximumTailWindows];
        var maximumRmsDbfs = double.NegativeInfinity;
        var loudestWindow = -1;
        for (var window = 0; window < windowCount; window++)
        {
            var offset = window * TailWindowFrames * EndpointSet.BytesPerFrame;
            var measurement = MeasureChannelWindow(
                tail.Slice(offset, TailWindowFrames * EndpointSet.BytesPerFrame),
                channel);
            levels[window] = measurement.RmsDbfs;
            active[window] = measurement.Peak > 1 || measurement.RmsDbfs > -100;
            if (loudestWindow < 0 || measurement.RmsDbfs > maximumRmsDbfs)
            {
                maximumRmsDbfs = measurement.RmsDbfs;
                loudestWindow = window;
            }
        }

        var longestStart = -1;
        var longestLength = 0;
        var runStart = -1;
        for (var window = 0; window <= windowCount; window++)
        {
            if (window < windowCount && active[window])
            {
                runStart = runStart < 0 ? window : runStart;
                continue;
            }
            if (runStart >= 0 && window - runStart > longestLength)
            {
                longestStart = runStart;
                longestLength = window - runStart;
            }
            runStart = -1;
        }

        var trendStart = longestStart + 1;
        var trendLength = longestLength - 1;
        if (longestStart < 0 || trendLength < 4)
        {
            return new ChannelTailTrend(
                loudestWindow,
                maximumRmsDbfs,
                longestStart,
                double.NegativeInfinity,
                double.NegativeInfinity,
                0,
                0,
                0,
                false);
        }

        var earlyRmsDbfs = (levels[trendStart] + levels[trendStart + 1]) / 2;
        var lateStart = trendStart + trendLength - 2;
        var lateRmsDbfs = (levels[lateStart] + levels[lateStart + 1]) / 2;
        var growthDb = lateRmsDbfs - earlyRmsDbfs;
        var meanX = (trendLength - 1) * 0.05;
        var meanY = 0d;
        for (var index = 0; index < trendLength; index++)
        {
            meanY += levels[trendStart + index];
        }
        meanY /= trendLength;

        var numerator = 0d;
        var denominator = 0d;
        var nondecreasing = 0;
        for (var index = 0; index < trendLength; index++)
        {
            var x = index * 0.1;
            numerator += (x - meanX) * (levels[trendStart + index] - meanY);
            denominator += (x - meanX) * (x - meanX);
            if (index > 0 && levels[trendStart + index] - levels[trendStart + index - 1] >= -0.5)
            {
                nondecreasing++;
            }
        }
        var slopeDbPerSecond = numerator / Math.Max(double.Epsilon, denominator);
        var nondecreasingFraction = (double)nondecreasing / (trendLength - 1);
        var amplificationDetected = growthDb >= TailGrowthThresholdDb &&
            slopeDbPerSecond >= TailSlopeThresholdDbPerSecond &&
            nondecreasingFraction >= TailNondecreasingThreshold &&
            lateRmsDbfs > -100;
        return new ChannelTailTrend(
            loudestWindow,
            maximumRmsDbfs,
            longestStart,
            earlyRmsDbfs,
            lateRmsDbfs,
            growthDb,
            slopeDbPerSecond,
            nondecreasingFraction,
            amplificationDetected);
    }

    private static IsolationMetrics MeasureChannelWindow(ReadOnlySpan<byte> window, int channel)
    {
        var peak = 0;
        double energy = 0;
        for (var frame = 0; frame < TailWindowFrames; frame++)
        {
            var offset = frame * EndpointSet.BytesPerFrame + channel * 2;
            var value = BinaryPrimitives.ReadInt16LittleEndian(window[offset..]);
            peak = Math.Max(peak, Math.Abs((int)value));
            energy += (double)value * value;
        }
        var rms = Math.Sqrt(energy / TailWindowFrames);
        var rmsDbfs = rms == 0 ? double.NegativeInfinity :
            20 * Math.Log10(rms / short.MaxValue);
        return new IsolationMetrics(peak, rmsDbfs);
    }

    private static double FindMaximumRecentSelfCorrelation(ReadOnlySpan<byte> tailWindow,
        ReadOnlySpan<byte> expected, int channel)
    {
        var markerFrames = Math.Min(MarkerFrames,
            tailWindow.Length / EndpointSet.BytesPerFrame);
        var expectedFrames = expected.Length / EndpointSet.BytesPerFrame;
        if (markerFrames == 0 || expectedFrames < markerFrames ||
            GetChannelPeak(tailWindow, channel) <= 1)
        {
            return 0;
        }

        var marker = tailWindow[..(markerFrames * EndpointSet.BytesPerFrame)];
        var firstReferenceFrame = Math.Max(0,
            expectedFrames - MaximumFeedbackDelayFrames - markerFrames);
        var lastReferenceFrame = expectedFrames - markerFrames;
        var maximumCorrelation = 0d;
        for (var frame = firstReferenceFrame; frame <= lastReferenceFrame; frame++)
        {
            var reference = expected.Slice(
                frame * EndpointSet.BytesPerFrame,
                marker.Length);
            maximumCorrelation = Math.Max(maximumCorrelation,
                Math.Abs(CorrelateChannel(marker, reference, channel)));
        }
        return maximumCorrelation;
    }

    private static int GetChannelPeak(ReadOnlySpan<byte> samples, int channel)
    {
        var peak = 0;
        for (var offset = channel * 2; offset + 1 < samples.Length;
             offset += EndpointSet.BytesPerFrame)
        {
            var value = BinaryPrimitives.ReadInt16LittleEndian(samples[offset..]);
            peak = Math.Max(peak, Math.Abs((int)value));
        }
        return peak;
    }

    private static double CorrelateChannel(ReadOnlySpan<byte> actual,
        ReadOnlySpan<byte> expected, int channel)
    {
        double dot = 0, actualEnergy = 0, expectedEnergy = 0;
        var bytes = Math.Min(actual.Length, expected.Length);
        for (var offset = channel * 2; offset + 1 < bytes;
             offset += EndpointSet.BytesPerFrame)
        {
            var actualSample = BinaryPrimitives.ReadInt16LittleEndian(actual[offset..]);
            var expectedSample = BinaryPrimitives.ReadInt16LittleEndian(expected[offset..]);
            dot += (double)actualSample * expectedSample;
            actualEnergy += (double)actualSample * actualSample;
            expectedEnergy += (double)expectedSample * expectedSample;
        }
        return dot / Math.Sqrt(Math.Max(1, actualEnergy * expectedEnergy));
    }
}

internal sealed record SelfTestResult(bool Passed, object PublicDetails);

internal static class SelfTests
{
    private const string ExpectedThreeSecondCableAHash =
        "34B3A62B282FAD4933E1C22466F8905E2DE2EF2BC990A34534B5065E60553762";
    public static SelfTestResult Run()
    {
        var a = DeterministicSignal.Create(1, EndpointSet.SampleRate * 3);
        var b = DeterministicSignal.Create(2, EndpointSet.SampleRate * 3);
        var same = DeterministicSignal.Create(1, EndpointSet.SampleRate * 3);
        var tone = DeterministicSignal.Create(1, EndpointSet.SampleRate * 3,
            SignalProfile.QuadratureTone);
        var toneRandomAccess = new byte[257 * EndpointSet.BytesPerFrame];
        DeterministicSignal.Fill(1, 1_234, toneRandomAccess,
            SignalProfile.QuadratureTone);
        var toneHash = Convert.ToHexString(SHA256.HashData(tone));
        var toneRandomAccessParity = toneRandomAccess.AsSpan().SequenceEqual(
            tone.AsSpan(1_234 * EndpointSet.BytesPerFrame, toneRandomAccess.Length));
        var toneHeadroom = QuadratureToneSignal.GainHeadroomValid;
        var toneLookupHashPinned = QuadratureToneSignal.LookupHashValid;
        var leading = new byte[EndpointSet.BytesPerSecond];
        var capture = new byte[leading.Length + a.Length + EndpointSet.BytesPerSecond];
        a.CopyTo(capture.AsSpan(leading.Length));
        var metrics = SignalAnalyzer.Analyze(capture, a);
        var guards = SignalAnalyzer.MeasureGuardSilence(capture, metrics.AlignmentFrames, a.Length);
        var coefficients = SignalAnalyzer.EstimateMix(capture, a, b, metrics.AlignmentFrames);
        var cross = SignalAnalyzer.EstimateMix(capture, b, a, metrics.AlignmentFrames);
        var mixed = DeterministicSignal.MixHalf(a, b);
        var mixedCapture = new byte[leading.Length + mixed.Length];
        mixed.CopyTo(mixedCapture.AsSpan(leading.Length));
        var mixedMetrics = SignalAnalyzer.Analyze(mixedCapture, mixed);
        var mixedCoefficients = SignalAnalyzer.EstimateMix(mixedCapture, a, b,
            mixedMetrics.AlignmentFrames);

        var tailStart = leading.Length + a.Length;
        var selfResidualCapture = (byte[])capture.Clone();
        var oneLsbTailCapture = (byte[])capture.Clone();
        var growingTailCapture = (byte[])capture.Clone();
        var decayingTailCapture = (byte[])capture.Clone();
        var unrelatedTailCapture = (byte[])capture.Clone();
        var jitterTailCapture = (byte[])capture.Clone();
        var leftOnlyTailCapture = (byte[])capture.Clone();
        var rightOnlyTailCapture = (byte[])capture.Clone();
        var tailWindowBytes = EndpointSet.BytesPerSecond / 10;
        var recentA = a.AsSpan(a.Length - tailWindowBytes, tailWindowBytes);
        var recentB = b.AsSpan(b.Length - tailWindowBytes, tailWindowBytes);
        oneLsbTailCapture[tailStart] = 1;
        for (var window = 0; window < 10; window++)
        {
            var growingGain = 0.005 * Math.Pow(4, window / 9d);
            var decayingGain = 0.005 * Math.Pow(4, (9 - window) / 9d);
            var jitterDb = window % 2 == 0 ? 0.2 : -0.2;
            var jitterGain = 0.02 * Math.Pow(10, jitterDb / 20);
            var destinationOffset = tailStart + window * tailWindowBytes;
            CopyScaled(recentA, growingTailCapture.AsSpan(destinationOffset, tailWindowBytes),
                growingGain);
            CopyScaled(recentA, decayingTailCapture.AsSpan(destinationOffset, tailWindowBytes),
                decayingGain);
            CopyScaled(recentB, unrelatedTailCapture.AsSpan(destinationOffset, tailWindowBytes),
                0.02);
            CopyScaled(recentA, jitterTailCapture.AsSpan(destinationOffset, tailWindowBytes),
                jitterGain);
            if (window is >= 2 and <= 7)
            {
                CopyScaled(recentA,
                    selfResidualCapture.AsSpan(destinationOffset, tailWindowBytes),
                    0.02);
                CopyScaledChannel(recentA,
                    leftOnlyTailCapture.AsSpan(destinationOffset, tailWindowBytes),
                    0.02,
                    0);
                CopyScaledChannel(recentA,
                    rightOnlyTailCapture.AsSpan(destinationOffset, tailWindowBytes),
                    0.02,
                    1);
            }
        }
        var insufficientTailCapture = new byte[
            leading.Length + a.Length + 5 * tailWindowBytes];
        a.CopyTo(insufficientTailCapture.AsSpan(leading.Length));
        var selfResidualGuards = SignalAnalyzer.MeasureGuardSilence(selfResidualCapture,
            metrics.AlignmentFrames, a.Length);
        var cleanTailDynamics = SignalAnalyzer.MeasureTailDynamics(capture, a,
            metrics.AlignmentFrames);
        var oneLsbTailDynamics = SignalAnalyzer.MeasureTailDynamics(oneLsbTailCapture, a,
            metrics.AlignmentFrames);
        var selfResidualTailDynamics = SignalAnalyzer.MeasureTailDynamics(selfResidualCapture, a,
            metrics.AlignmentFrames);
        var growingTailDynamics = SignalAnalyzer.MeasureTailDynamics(growingTailCapture, a,
            metrics.AlignmentFrames);
        var decayingTailDynamics = SignalAnalyzer.MeasureTailDynamics(decayingTailCapture, a,
            metrics.AlignmentFrames);
        var unrelatedTailDynamics = SignalAnalyzer.MeasureTailDynamics(unrelatedTailCapture, a,
            metrics.AlignmentFrames);
        var jitterTailDynamics = SignalAnalyzer.MeasureTailDynamics(jitterTailCapture, a,
            metrics.AlignmentFrames);
        var leftOnlyTailDynamics = SignalAnalyzer.MeasureTailDynamics(leftOnlyTailCapture, a,
            metrics.AlignmentFrames);
        var rightOnlyTailDynamics = SignalAnalyzer.MeasureTailDynamics(rightOnlyTailCapture, a,
            metrics.AlignmentFrames);
        var insufficientTailDynamics = SignalAnalyzer.MeasureTailDynamics(insufficientTailCapture, a,
            metrics.AlignmentFrames);
        var tailCleanPass = LiveAudioRunner.PassesTailDynamics(cleanTailDynamics);
        var tailOneLsbPass = LiveAudioRunner.PassesTailDynamics(oneLsbTailDynamics);
        var tailSelfResidualDetected = !LiveAudioRunner.PassesTailDynamics(selfResidualTailDynamics) &&
            !selfResidualTailDynamics.AmplificationDetected &&
            selfResidualTailDynamics.MaximumSelfCorrelation >= 0.90;
        var tailSelfAmplificationDetected =
            !LiveAudioRunner.PassesTailDynamics(growingTailDynamics) &&
            growingTailDynamics.AmplificationDetected &&
            growingTailDynamics.MaximumSelfCorrelation >= 0.90;
        var tailDecayNotMisclassified =
            !LiveAudioRunner.PassesTailDynamics(decayingTailDynamics) &&
            !decayingTailDynamics.AmplificationDetected &&
            decayingTailDynamics.MaximumSelfCorrelation >= 0.90;
        var tailUnrelatedNoiseNotMisclassified =
            !LiveAudioRunner.PassesTailDynamics(unrelatedTailDynamics) &&
            !unrelatedTailDynamics.AmplificationDetected &&
            unrelatedTailDynamics.MaximumSelfCorrelation < 0.90;
        var tailJitterNotMisclassified =
            !LiveAudioRunner.PassesTailDynamics(jitterTailDynamics) &&
            !jitterTailDynamics.AmplificationDetected;
        var tailSingleChannelSelfCorrelationDetected =
            !LiveAudioRunner.PassesTailDynamics(leftOnlyTailDynamics) &&
            !LiveAudioRunner.PassesTailDynamics(rightOnlyTailDynamics) &&
            leftOnlyTailDynamics.MaximumSelfCorrelation >= 0.90 &&
            rightOnlyTailDynamics.MaximumSelfCorrelation >= 0.90;
        var tailInsufficientFailsClosed = !insufficientTailDynamics.SufficientDuration &&
            !LiveAudioRunner.PassesTailDynamics(insufficientTailDynamics);

        var amplifiedExpected = new byte[a.Length];
        var amplifiedCapture = new byte[a.Length];
        for (var offset = 0; offset < a.Length; offset += 2)
        {
            var source = BinaryPrimitives.ReadInt16LittleEndian(a.AsSpan(offset));
            var expectedSample = (short)(source / 2);
            var amplifiedSample = (short)Math.Clamp(
                (int)Math.Round(expectedSample * 1.01, MidpointRounding.AwayFromZero),
                short.MinValue,
                short.MaxValue);
            BinaryPrimitives.WriteInt16LittleEndian(amplifiedExpected.AsSpan(offset), expectedSample);
            BinaryPrimitives.WriteInt16LittleEndian(amplifiedCapture.AsSpan(offset), amplifiedSample);
        }
        var amplifiedMetric = SignalAnalyzer.Analyze(amplifiedCapture, amplifiedExpected);
        var payloadAmplificationDetected = amplifiedMetric.MarkerFound && amplifiedMetric.Gain > 1.005;

        var dropped = a[..^EndpointSet.BytesPerFrame];
        var inserted = new byte[a.Length + EndpointSet.BytesPerFrame];
        a.AsSpan(0, a.Length / 2).CopyTo(inserted);
        a.AsSpan(a.Length / 2).CopyTo(inserted.AsSpan(a.Length / 2 + EndpointSet.BytesPerFrame));
        var dropDetected = !SignalAnalyzer.Analyze(dropped, a).MarkerFound;
        var insertMetric = SignalAnalyzer.Analyze(inserted, a);
        var insertDetected = !insertMetric.MarkerFound || insertMetric.Correlation < 0.999;
        var tailDiscontinuous = (byte[])capture.Clone();
        var tailDropOffset = leading.Length + a.Length - 100 * EndpointSet.BytesPerFrame;
        Buffer.BlockCopy(tailDiscontinuous, tailDropOffset + EndpointSet.BytesPerFrame,
            tailDiscontinuous, tailDropOffset, 99 * EndpointSet.BytesPerFrame);
        Array.Clear(tailDiscontinuous, leading.Length + a.Length - EndpointSet.BytesPerFrame,
            EndpointSet.BytesPerFrame);
        var tailMetric = SignalAnalyzer.Analyze(tailDiscontinuous, a);
        var tailDiscontinuityDetected = tailMetric.MinimumWindowSnrDb < 60;
        var deterministic = a.AsSpan().SequenceEqual(same);
        var hash = Convert.ToHexString(SHA256.HashData(a));
        var endpointFlowVisibility = new EndpointFlowVisibility();
        endpointFlowVisibility.Observe(DeviceState.Active);
        endpointFlowVisibility.Observe(DeviceState.Disabled);
        endpointFlowVisibility.Observe(DeviceState.Disabled);
        endpointFlowVisibility.Observe(DeviceState.NotPresent);
        endpointFlowVisibility.Observe(DeviceState.Unplugged);
        var endpointFlowVisibilityPass = endpointFlowVisibility.TotalCount == 5 &&
            endpointFlowVisibility.ActiveCount == 1 &&
            endpointFlowVisibility.DisabledCount == 2 &&
            endpointFlowVisibility.NotPresentCount == 1 &&
            endpointFlowVisibility.UnpluggedCount == 1;
        var streaming = StreamingSelfTests.Run();

        var passed = deterministic && hash == ExpectedThreeSecondCableAHash &&
                     toneLookupHashPinned && toneRandomAccessParity && toneHeadroom &&
                     metrics.MarkerFound && metrics.ExactBytes &&
                     metrics.Correlation == 1 && metrics.Gain == 1 && metrics.Rmse == 0 &&
                     Math.Abs(coefficients.Own - 1) < 0.000001 &&
                     Math.Abs(coefficients.Opposite) < 0.01 &&
                     Math.Abs(cross.Opposite - 1) < 0.000001 &&
                     guards.SufficientDuration && guards.LeadingPeak == 0 && guards.TrailingPeak == 0 &&
                     selfResidualGuards.LeadingPeak == 0 && selfResidualGuards.TrailingPeak > 1 &&
                     tailCleanPass && tailOneLsbPass && tailSelfResidualDetected &&
                     tailSelfAmplificationDetected && tailDecayNotMisclassified &&
                     tailUnrelatedNoiseNotMisclassified && tailJitterNotMisclassified &&
                     tailSingleChannelSelfCorrelationDetected && tailInsufficientFailsClosed &&
                     payloadAmplificationDetected &&
                     mixedMetrics.MarkerFound && mixedMetrics.ExactBytes &&
                     Math.Abs(mixedCoefficients.Own - 0.5) < 0.0001 &&
                     Math.Abs(mixedCoefficients.Opposite - 0.5) < 0.0001 &&
                     dropDetected && insertDetected && tailDiscontinuityDetected &&
                     endpointFlowVisibilityPass && streaming.Passed;

        Array.Clear(a);
        Array.Clear(b);
        Array.Clear(same);
        Array.Clear(tone);
        Array.Clear(toneRandomAccess);
        Array.Clear(capture);
        Array.Clear(selfResidualCapture);
        Array.Clear(oneLsbTailCapture);
        Array.Clear(growingTailCapture);
        Array.Clear(decayingTailCapture);
        Array.Clear(unrelatedTailCapture);
        Array.Clear(jitterTailCapture);
        Array.Clear(leftOnlyTailCapture);
        Array.Clear(rightOnlyTailCapture);
        Array.Clear(insufficientTailCapture);
        Array.Clear(amplifiedExpected);
        Array.Clear(amplifiedCapture);
        Array.Clear(mixed);
        Array.Clear(mixedCapture);
        Array.Clear(dropped);
        Array.Clear(inserted);
        Array.Clear(tailDiscontinuous);

        return new SelfTestResult(passed, new
        {
            deterministic,
            hash,
            tone_payload_hash = toneHash,
            tone_lookup_hash = QuadratureToneSignal.LookupHash,
            tone_lookup_hash_pinned = toneLookupHashPinned,
            tone_random_access_parity = toneRandomAccessParity,
            tone_gain_headroom = toneHeadroom,
            marker_found = metrics.MarkerFound,
            exact_bytes = metrics.ExactBytes,
            correlation = metrics.Correlation,
            gain = metrics.Gain,
            rmse = metrics.Rmse,
            snr_db = metrics.SnrDb,
            opposite_coefficient = coefficients.Opposite,
            guard_silence = guards.SufficientDuration &&
                guards.LeadingPeak == 0 && guards.TrailingPeak == 0,
            tail_clean_pass = tailCleanPass,
            tail_one_lsb_pass = tailOneLsbPass,
            tail_self_residual_detected = tailSelfResidualDetected,
            tail_self_amplification_detected = tailSelfAmplificationDetected,
            tail_decay_not_misclassified = tailDecayNotMisclassified,
            tail_unrelated_noise_not_misclassified = tailUnrelatedNoiseNotMisclassified,
            tail_jitter_not_misclassified = tailJitterNotMisclassified,
            tail_single_channel_self_correlation_detected =
                tailSingleChannelSelfCorrelationDetected,
            tail_insufficient_fails_closed = tailInsufficientFailsClosed,
            tail_growth_db = growingTailDynamics.GrowthDb,
            tail_slope_db_per_second = growingTailDynamics.SlopeDbPerSecond,
            tail_nondecreasing_fraction = growingTailDynamics.NondecreasingFraction,
            tail_maximum_self_correlation = growingTailDynamics.MaximumSelfCorrelation,
            payload_amplification_detected = payloadAmplificationDetected,
            mixed_own_coefficient = mixedCoefficients.Own,
            mixed_opposite_coefficient = mixedCoefficients.Opposite,
            drop_detected = dropDetected,
            insert_detected = insertDetected,
            tail_discontinuity_detected = tailDiscontinuityDetected,
            endpoint_flow_visibility = endpointFlowVisibilityPass,
            streaming = streaming.PublicDetails
        });
    }

    private static void CopyScaled(ReadOnlySpan<byte> source, Span<byte> destination, double gain)
    {
        if (source.Length != destination.Length || source.Length % 2 != 0)
        {
            throw new ArgumentException("PCM buffers must have equal, whole-sample lengths.");
        }
        for (var offset = 0; offset < source.Length; offset += 2)
        {
            var sample = BinaryPrimitives.ReadInt16LittleEndian(source[offset..]);
            var scaled = (short)Math.Clamp(
                (int)Math.Round(sample * gain, MidpointRounding.AwayFromZero),
                short.MinValue,
                short.MaxValue);
            BinaryPrimitives.WriteInt16LittleEndian(destination[offset..], scaled);
        }
    }

    private static void CopyScaledChannel(ReadOnlySpan<byte> source, Span<byte> destination,
        double gain, int channel)
    {
        if (source.Length != destination.Length || source.Length % EndpointSet.BytesPerFrame != 0 ||
            channel is < 0 or >= EndpointSet.Channels)
        {
            throw new ArgumentException("PCM buffers and channel must match the canonical format.");
        }
        for (var offset = channel * 2; offset < source.Length; offset += EndpointSet.BytesPerFrame)
        {
            var sample = BinaryPrimitives.ReadInt16LittleEndian(source[offset..]);
            var scaled = (short)Math.Clamp(
                (int)Math.Round(sample * gain, MidpointRounding.AwayFromZero),
                short.MinValue,
                short.MaxValue);
            BinaryPrimitives.WriteInt16LittleEndian(destination[offset..], scaled);
        }
    }
}
