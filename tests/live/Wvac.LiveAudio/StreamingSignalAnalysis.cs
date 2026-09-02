using System.Buffers.Binary;
using System.Diagnostics;
using System.Security.Cryptography;

namespace Wvac.LiveAudio;

internal sealed record StreamingSignalResult(
    bool Completed,
    bool IntegrityPass,
    bool IsolationPass,
    SignalMetrics? Signal,
    GuardSilenceMetrics? Guard,
    TailDynamicsMetrics? Tail,
    IsolationMetrics? Silence,
    MixCoefficients? Mix,
    double? MaximumWindowOppositeCoefficient,
    int? MinimumWindowLagFrames,
    int? MaximumWindowLagFrames,
    long ExpectedFrames,
    long ProcessedFrames,
    int WindowCount,
    int ExpectedWindowCount,
    int OppositeBlockCount,
    QuadratureToneEvidence? ToneEvidence,
    long PeakRetainedPcmBytes);

internal readonly record struct DurationEvidence(
    double SystemMonotonicElapsedSeconds,
    double UnbiasedElapsedSeconds,
    bool SleepGapDetected,
    bool DurationRequirementMet)
{
    private const double MaximumClockDeltaSeconds = 1;

    public static DurationEvidence Assess(int requestedSeconds, long expectedFrames,
        long processedFrames, int expectedWindowCount, int windowCount,
        bool playbackCompleted, double systemMonotonicElapsedSeconds,
        double unbiasedElapsedSeconds)
    {
        var finite = double.IsFinite(systemMonotonicElapsedSeconds) &&
            double.IsFinite(unbiasedElapsedSeconds) &&
            systemMonotonicElapsedSeconds >= 0 && unbiasedElapsedSeconds >= 0;
        var sleepGap = !finite || Math.Abs(systemMonotonicElapsedSeconds - unbiasedElapsedSeconds) >
            MaximumClockDeltaSeconds;
        var met = finite && !sleepGap && playbackCompleted &&
            systemMonotonicElapsedSeconds >= requestedSeconds &&
            unbiasedElapsedSeconds >= requestedSeconds &&
            processedFrames == expectedFrames && windowCount == expectedWindowCount;
        return new DurationEvidence(systemMonotonicElapsedSeconds, unbiasedElapsedSeconds,
            sleepGap, met);
    }
}

internal sealed class CaptureSequenceGuard
{
    private long _next;
    private int _failed;

    public bool Failed => Volatile.Read(ref _failed) != 0;

    public bool Accept(long sequence)
    {
        if (Failed || sequence != _next)
        {
            Interlocked.Exchange(ref _failed, 1);
            return false;
        }
        _next++;
        return true;
    }
}

internal sealed class BoundedPcmQueueGuard
{
    private readonly int _maximumItems;
    private readonly long _maximumBytes;
    private readonly object _sync = new();
    private int _items;
    private long _bytes;
    private long _peakBytes;
    private bool _failed;

    public BoundedPcmQueueGuard(int maximumItems, long maximumBytes)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maximumItems);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maximumBytes);
        _maximumItems = maximumItems;
        _maximumBytes = maximumBytes;
    }

    public bool Failed
    {
        get { lock (_sync) { return _failed; } }
    }

    public long PeakBytes
    {
        get { lock (_sync) { return _peakBytes; } }
    }

    public long OutstandingBytes
    {
        get { lock (_sync) { return _bytes; } }
    }

    public int OutstandingItems
    {
        get { lock (_sync) { return _items; } }
    }

    public bool TryReserve(int bytes)
    {
        if (bytes <= 0)
        {
            lock (_sync) { _failed = true; }
            return false;
        }
        lock (_sync)
        {
            if (_failed || _items >= _maximumItems || _bytes + bytes > _maximumBytes)
            {
                _failed = true;
                return false;
            }
            _items++;
            _bytes += bytes;
            _peakBytes = Math.Max(_peakBytes, _bytes);
            return true;
        }
    }

    public void Release(int bytes)
    {
        lock (_sync)
        {
            if (bytes <= 0 || _items <= 0 || _bytes < bytes)
            {
                _failed = true;
                return;
            }
            _items--;
            _bytes -= bytes;
        }
    }
}

internal readonly record struct QuadratureToneBlockFit(
    bool Valid,
    bool ModelValid,
    bool BlockLengthValid,
    bool ClippingDetected,
    bool NonFinite,
    double GramConditionNumber,
    double MaximumDesignCoherence,
    double ConversionVectorUpperBound,
    double SourceCoefficientRelativeBias,
    double ObservedOppositeFrobeniusNorm,
    double UpperOppositeFrobeniusNorm,
    double AssumedMaximumResidual,
    double AssumedResidualRms,
    double ObservedMaximumResidual,
    double ObservedResidualRms,
    double E11,
    double E12,
    double E21,
    double E22);

internal sealed record QuadratureToneEvidence(
    int ValidBlockCount,
    bool ModelValid,
    double GramConditionNumber,
    double MaximumDesignCoherence,
    double ConversionVectorUpperBound,
    double SourceCoefficientRelativeBias,
    double MaximumObservedOppositeFrobeniusNorm,
    double MaximumUpperOppositeFrobeniusNorm,
    double AssumedConversionErrorPerSample,
    double AssumedMaximumResidual,
    double AssumedResidualRms,
    double ResidualProjectionMaximumAmplification,
    double MaximumObservedResidual,
    double MaximumResidualRms,
    bool ClippingDetected,
    bool BlockLengthMismatch,
    bool NonFiniteDetected);

internal readonly record struct QuadraturePhaseBiasCertificate(
    bool Valid,
    int PhasesScannedPerCable,
    double MinimumSingularValueCableA,
    double MinimumSingularValueCableB,
    double MaximumSingularValueLossCableA,
    double MaximumSingularValueLossCableB,
    double AnalyticUpperBound);

internal static class QuadratureToneLeastSquares
{
    public const double MaximumConditionNumber = 1.01;
    public const double MaximumDesignCoherence = 0.000001;
    public const double MaximumOppositeFrobeniusNorm = 0.0001;
    // A quantized, circularly shifted quadrature pair differs from an ideal phase
    // rotation by at most two lookup-rounding error matrices. Weyl's inequality
    // then gives this conservative relative singular-value loss.
    public const double MaximumSourceCoefficientRelativeBias =
        2d / (QuadratureToneSignal.Amplitude - 1.4142135623730951d);
    public const double MaximumSourceQuantizationResidualPerUnitFrobenius =
        1.7071067811865475d;
    public const double AssumedInputErrorAtIsolationThreshold =
        QuadratureToneSignal.ConversionErrorPerSample +
        MaximumSourceQuantizationResidualPerUnitFrobenius *
        MaximumOppositeFrobeniusNorm;

    private sealed record Certificate(double[] InverseGram,
        double[] CoefficientConversionBounds, double ConditionNumber,
        double Coherence, double ResidualProjectionMaximumAmplification, bool Valid);

    private static readonly Certificate Design = CreateCertificate();

    public static double GramConditionNumber => Design.ConditionNumber;
    public static double DesignCoherence => Design.Coherence;
    public static bool DesignValid => Design.Valid;
    public static double ResidualProjectionMaximumAmplification =>
        Design.ResidualProjectionMaximumAmplification;
    public static double AssumedMaximumResidual =>
        AssumedInputErrorAtIsolationThreshold * ResidualProjectionMaximumAmplification;
    public static double AssumedResidualRms => AssumedInputErrorAtIsolationThreshold;

    public static double ConversionVectorUpperBound(int oppositeCable)
    {
        if (oppositeCable is not (1 or 2))
            throw new ArgumentOutOfRangeException(nameof(oppositeCable));
        var first = oppositeCable == 1 ? 0 : 2;
        var a = Design.CoefficientConversionBounds[first];
        var b = Design.CoefficientConversionBounds[first + 1];
        return Math.Sqrt(2 * (a * a + b * b));
    }

    public static QuadraturePhaseBiasCertificate CertifyAllCircularPhases()
    {
        var frames = QuadratureToneSignal.BlockFrames;
        var lookup = new short[checked(frames * 4)];
        try
        {
            for (var frame = 0; frame < frames; frame++)
                for (var column = 0; column < 4; column++)
                    lookup[frame * 4 + column] =
                        QuadratureToneSignal.GetDesignSample(column, frame);

            Span<long> cross = stackalloc long[8];
            Span<double> transform = stackalloc double[4];
            Span<double> minimumSingular = stackalloc double[2] { 1, 1 };
            Span<double> maximumLoss = stackalloc double[2];
            for (var cableIndex = 0; cableIndex < 2; cableIndex++)
            {
                var first = cableIndex * 2;
                for (var phase = 0; phase < frames; phase++)
                {
                    cross.Clear();
                    var shiftedFrame = phase;
                    for (var frame = 0; frame < frames; frame++)
                    {
                        var designOffset = frame * 4;
                        var shiftedOffset = shiftedFrame * 4 + first;
                        var y0 = lookup[shiftedOffset];
                        var y1 = lookup[shiftedOffset + 1];
                        var x0 = lookup[designOffset];
                        var x1 = lookup[designOffset + 1];
                        var x2 = lookup[designOffset + 2];
                        var x3 = lookup[designOffset + 3];
                        cross[0] += (long)x0 * y0;
                        cross[1] += (long)x0 * y1;
                        cross[2] += (long)x1 * y0;
                        cross[3] += (long)x1 * y1;
                        cross[4] += (long)x2 * y0;
                        cross[5] += (long)x2 * y1;
                        cross[6] += (long)x3 * y0;
                        cross[7] += (long)x3 * y1;
                        shiftedFrame++;
                        if (shiftedFrame == frames) shiftedFrame = 0;
                    }

                    for (var rowOffset = 0; rowOffset < 2; rowOffset++)
                    {
                        var row = first + rowOffset;
                        for (var output = 0; output < 2; output++)
                        {
                            double value = 0;
                            for (var column = 0; column < 4; column++)
                                value += Design.InverseGram[row * 4 + column] *
                                    cross[column * 2 + output];
                            transform[rowOffset * 2 + output] = value;
                        }
                    }
                    var singular = MinimumSingularValue2x2(transform);
                    minimumSingular[cableIndex] = Math.Min(
                        minimumSingular[cableIndex], singular);
                    maximumLoss[cableIndex] = Math.Max(maximumLoss[cableIndex],
                        Math.Max(0, 1 - singular));
                }
            }

            var finite = double.IsFinite(minimumSingular[0]) &&
                double.IsFinite(minimumSingular[1]) &&
                double.IsFinite(maximumLoss[0]) && double.IsFinite(maximumLoss[1]);
            var valid = finite && maximumLoss[0] <= MaximumSourceCoefficientRelativeBias &&
                maximumLoss[1] <= MaximumSourceCoefficientRelativeBias;
            return new QuadraturePhaseBiasCertificate(valid, frames,
                minimumSingular[0], minimumSingular[1], maximumLoss[0], maximumLoss[1],
                MaximumSourceCoefficientRelativeBias);
        }
        finally
        {
            Array.Clear(lookup);
        }
    }

    private static double MinimumSingularValue2x2(ReadOnlySpan<double> matrix)
    {
        var a = matrix[0];
        var b = matrix[1];
        var c = matrix[2];
        var d = matrix[3];
        var squaredFrobenius = a * a + b * b + c * c + d * d;
        var determinant = a * d - b * c;
        var discriminant = Math.Max(0,
            squaredFrobenius * squaredFrobenius - 4 * determinant * determinant);
        var maximum = Math.Sqrt(Math.Max(0,
            (squaredFrobenius + Math.Sqrt(discriminant)) / 2));
        return maximum == 0 ? 0 : Math.Abs(determinant) / maximum;
    }

    public static QuadratureToneBlockFit Fit(ReadOnlySpan<byte> captured,
        int oppositeCable, long expectedStartFrame)
    {
        if (oppositeCable is not (1 or 2))
            throw new ArgumentOutOfRangeException(nameof(oppositeCable));
        var expectedBytes = QuadratureToneSignal.BlockFrames * EndpointSet.BytesPerFrame;
        if (captured.Length != expectedBytes)
        {
            return Invalid(blockLengthValid: false, clippingDetected: false,
                nonFinite: false, oppositeCable);
        }

        Span<double> cross = stackalloc double[8];
        var clipping = false;
        var phase = checked((int)(expectedStartFrame % QuadratureToneSignal.BlockFrames));
        for (var frame = 0; frame < QuadratureToneSignal.BlockFrames; frame++)
        {
            var designFrame = (phase + frame) % QuadratureToneSignal.BlockFrames;
            var x0 = (double)QuadratureToneSignal.GetDesignSample(0, designFrame);
            var x1 = (double)QuadratureToneSignal.GetDesignSample(1, designFrame);
            var x2 = (double)QuadratureToneSignal.GetDesignSample(2, designFrame);
            var x3 = (double)QuadratureToneSignal.GetDesignSample(3, designFrame);
            var offset = frame * EndpointSet.BytesPerFrame;
            var left = BinaryPrimitives.ReadInt16LittleEndian(captured[offset..]);
            var right = BinaryPrimitives.ReadInt16LittleEndian(captured[(offset + 2)..]);
            clipping |= left is short.MinValue or short.MaxValue ||
                right is short.MinValue or short.MaxValue;
            cross[0] += x0 * left;
            cross[1] += x0 * right;
            cross[2] += x1 * left;
            cross[3] += x1 * right;
            cross[4] += x2 * left;
            cross[5] += x2 * right;
            cross[6] += x3 * left;
            cross[7] += x3 * right;
        }

        Span<double> coefficients = stackalloc double[8];
        for (var row = 0; row < 4; row++)
        {
            for (var output = 0; output < 2; output++)
            {
                double value = 0;
                for (var column = 0; column < 4; column++)
                    value += Design.InverseGram[row * 4 + column] *
                        cross[column * 2 + output];
                coefficients[row * 2 + output] = value;
            }
        }

        var oppositeStart = oppositeCable == 1 ? 0 : 2;
        var e11 = coefficients[oppositeStart * 2];
        var e12 = coefficients[(oppositeStart + 1) * 2];
        var e21 = coefficients[oppositeStart * 2 + 1];
        var e22 = coefficients[(oppositeStart + 1) * 2 + 1];
        var observed = Math.Sqrt(e11 * e11 + e12 * e12 + e21 * e21 + e22 * e22);
        var conversion = ConversionVectorUpperBound(oppositeCable);
        var upper = (observed + conversion) /
            (1 - MaximumSourceCoefficientRelativeBias);
        double residualMaximum = 0;
        double residualEnergy = 0;
        for (var frame = 0; frame < QuadratureToneSignal.BlockFrames; frame++)
        {
            var designFrame = (phase + frame) % QuadratureToneSignal.BlockFrames;
            var x0 = (double)QuadratureToneSignal.GetDesignSample(0, designFrame);
            var x1 = (double)QuadratureToneSignal.GetDesignSample(1, designFrame);
            var x2 = (double)QuadratureToneSignal.GetDesignSample(2, designFrame);
            var x3 = (double)QuadratureToneSignal.GetDesignSample(3, designFrame);
            var offset = frame * EndpointSet.BytesPerFrame;
            var left = BinaryPrimitives.ReadInt16LittleEndian(captured[offset..]);
            var right = BinaryPrimitives.ReadInt16LittleEndian(captured[(offset + 2)..]);
            var reconstructedLeft = x0 * coefficients[0] + x1 * coefficients[2] +
                x2 * coefficients[4] + x3 * coefficients[6];
            var reconstructedRight = x0 * coefficients[1] + x1 * coefficients[3] +
                x2 * coefficients[5] + x3 * coefficients[7];
            var leftResidual = left - reconstructedLeft;
            var rightResidual = right - reconstructedRight;
            residualMaximum = Math.Max(residualMaximum, Math.Max(Math.Abs(leftResidual),
                Math.Abs(rightResidual)));
            residualEnergy += leftResidual * leftResidual + rightResidual * rightResidual;
        }
        var residualRms = Math.Sqrt(residualEnergy /
            (2 * QuadratureToneSignal.BlockFrames));
        var nonFinite = !double.IsFinite(observed) || !double.IsFinite(conversion) ||
            !double.IsFinite(upper) || !double.IsFinite(residualMaximum) ||
            !double.IsFinite(residualRms);
        var modelValid = Design.Valid && !clipping && !nonFinite &&
            residualMaximum <= AssumedMaximumResidual &&
            residualRms <= AssumedResidualRms;
        var valid = modelValid &&
            upper <= MaximumOppositeFrobeniusNorm;
        return new QuadratureToneBlockFit(valid, modelValid, true, clipping, nonFinite,
            Design.ConditionNumber, Design.Coherence, conversion,
            MaximumSourceCoefficientRelativeBias, observed, upper,
            AssumedMaximumResidual, AssumedResidualRms, residualMaximum, residualRms,
            e11, e12, e21, e22);
    }

    private static QuadratureToneBlockFit Invalid(bool blockLengthValid,
        bool clippingDetected, bool nonFinite, int oppositeCable)
    {
        var conversion = ConversionVectorUpperBound(oppositeCable);
        return new QuadratureToneBlockFit(false, false, blockLengthValid, clippingDetected,
            nonFinite, Design.ConditionNumber, Design.Coherence, conversion,
            MaximumSourceCoefficientRelativeBias, double.NaN, double.NaN,
            AssumedMaximumResidual, AssumedResidualRms, double.NaN, double.NaN,
            double.NaN, double.NaN, double.NaN, double.NaN);
    }

    private static Certificate CreateCertificate()
    {
        var gram = new double[16];
        Span<double> x = stackalloc double[4];
        for (var frame = 0; frame < QuadratureToneSignal.BlockFrames; frame++)
        {
            for (var column = 0; column < 4; column++)
                x[column] = QuadratureToneSignal.GetDesignSample(column, frame);
            for (var row = 0; row < 4; row++)
                for (var column = 0; column < 4; column++)
                    gram[row * 4 + column] += x[row] * x[column];
        }

        var inverse = Invert4x4(gram, out var invertible);
        var gramNorm = MaximumRowSum(gram);
        var inverseNorm = MaximumRowSum(inverse);
        var condition = gramNorm * inverseNorm;
        var coherence = 0d;
        for (var row = 0; row < 4; row++)
        {
            for (var column = row + 1; column < 4; column++)
            {
                var denominator = Math.Sqrt(gram[row * 4 + row] *
                    gram[column * 4 + column]);
                coherence = Math.Max(coherence,
                    Math.Abs(gram[row * 4 + column]) / Math.Max(1, denominator));
            }
        }

        var conversionBounds = new double[4];
        if (invertible)
        {
            for (var coefficient = 0; coefficient < 4; coefficient++)
            {
                double l1 = 0;
                for (var frame = 0; frame < QuadratureToneSignal.BlockFrames; frame++)
                {
                    double pseudoinverse = 0;
                    for (var designColumn = 0; designColumn < 4; designColumn++)
                        pseudoinverse += inverse[coefficient * 4 + designColumn] *
                            QuadratureToneSignal.GetDesignSample(designColumn, frame);
                    l1 += Math.Abs(pseudoinverse);
                }
                conversionBounds[coefficient] =
                    QuadratureToneSignal.ConversionErrorPerSample * l1;
            }
        }
        var finite = gram.All(double.IsFinite) && inverse.All(double.IsFinite) &&
            conversionBounds.All(double.IsFinite) && double.IsFinite(condition) &&
            double.IsFinite(coherence);
        var residualProjectionMaximumAmplification = 1d;
        if (invertible)
        {
            for (var frame = 0; frame < QuadratureToneSignal.BlockFrames; frame++)
            {
                var rowBound = 1d;
                for (var column = 0; column < 4; column++)
                    rowBound += Math.Abs(QuadratureToneSignal.GetDesignSample(column, frame)) *
                        conversionBounds[column] /
                        QuadratureToneSignal.ConversionErrorPerSample;
                residualProjectionMaximumAmplification = Math.Max(
                    residualProjectionMaximumAmplification, rowBound);
            }
        }
        var projectionFinite = double.IsFinite(residualProjectionMaximumAmplification);
        var valid = invertible && finite && condition <= MaximumConditionNumber &&
            projectionFinite && coherence <= MaximumDesignCoherence &&
            QuadratureToneSignal.LookupHashValid && QuadratureToneSignal.GainHeadroomValid;
        return new Certificate(inverse, conversionBounds, condition, coherence,
            residualProjectionMaximumAmplification, valid);
    }

    private static double[] Invert4x4(double[] matrix, out bool invertible)
    {
        var augmented = new double[32];
        for (var row = 0; row < 4; row++)
        {
            for (var column = 0; column < 4; column++)
                augmented[row * 8 + column] = matrix[row * 4 + column];
            augmented[row * 8 + 4 + row] = 1;
        }

        invertible = true;
        for (var pivotColumn = 0; pivotColumn < 4; pivotColumn++)
        {
            var pivotRow = pivotColumn;
            var pivotMagnitude = Math.Abs(augmented[pivotRow * 8 + pivotColumn]);
            for (var row = pivotColumn + 1; row < 4; row++)
            {
                var candidate = Math.Abs(augmented[row * 8 + pivotColumn]);
                if (candidate <= pivotMagnitude) continue;
                pivotMagnitude = candidate;
                pivotRow = row;
            }
            if (!double.IsFinite(pivotMagnitude) || pivotMagnitude < 1)
            {
                invertible = false;
                return new double[16];
            }
            if (pivotRow != pivotColumn)
            {
                for (var column = 0; column < 8; column++)
                    (augmented[pivotColumn * 8 + column], augmented[pivotRow * 8 + column]) =
                        (augmented[pivotRow * 8 + column], augmented[pivotColumn * 8 + column]);
            }
            var pivot = augmented[pivotColumn * 8 + pivotColumn];
            for (var column = 0; column < 8; column++)
                augmented[pivotColumn * 8 + column] /= pivot;
            for (var row = 0; row < 4; row++)
            {
                if (row == pivotColumn) continue;
                var factor = augmented[row * 8 + pivotColumn];
                for (var column = 0; column < 8; column++)
                    augmented[row * 8 + column] -= factor *
                        augmented[pivotColumn * 8 + column];
            }
        }

        var inverse = new double[16];
        for (var row = 0; row < 4; row++)
            for (var column = 0; column < 4; column++)
                inverse[row * 4 + column] = augmented[row * 8 + 4 + column];
        return inverse;
    }

    private static double MaximumRowSum(double[] matrix)
    {
        var maximum = 0d;
        for (var row = 0; row < 4; row++)
        {
            double sum = 0;
            for (var column = 0; column < 4; column++)
                sum += Math.Abs(matrix[row * 4 + column]);
            maximum = Math.Max(maximum, sum);
        }
        return maximum;
    }
}

internal sealed class StreamingSignalAnalysis : IDisposable
{
    public const int DefaultWindowFrames = EndpointSet.SampleRate * 10;
    public const int MaximumAlignmentFrames = EndpointSet.SampleRate * 3;
    public const int SearchRadiusFrames = 4;
    public const long RetainedPcmLimitBytes = 32L * 1024 * 1024;
    public const long MaximumActiveRetainedPcmBytes =
        ((long)MaximumAlignmentFrames +
         DefaultWindowFrames + 2 * SearchRadiusFrames +
         DefaultWindowFrames +
         EndpointSet.SampleRate + 2 * SearchRadiusFrames) * EndpointSet.BytesPerFrame;

    private const int MarkerFrames = 256;
    private const int TailWindowFrames = EndpointSet.SampleRate / 10;
    private const int MinimumTailWindows = 6;
    private const int MaximumTailWindows = 10;
    private const int MaximumFeedbackDelayFrames = EndpointSet.SampleRate / 4;
    internal const int OppositeLeakBlockFrames = EndpointSet.SampleRate / 10;
    private const double TailGrowthThresholdDb = 6;
    private const double TailSlopeThresholdDbPerSecond = 6;
    private const double TailNondecreasingThreshold = 0.75;

    private readonly int? _expectedCable;
    private readonly int? _oppositeCable;
    private readonly long _expectedFrames;
    private readonly bool _exclusive;
    private readonly SignalProfile _signalProfile;
    private readonly int _windowFrames;
    private readonly int _maximumAlignmentFrames;
    private byte[]? _alignmentBuffer;
    private readonly byte[]? _windowCapture;
    private readonly byte[]? _ownScratch;
    private readonly byte[]? _tailCapture;
    private int _alignmentBytes;
    private bool _alignmentEstablished;
    private int _alignmentFrames;
    private long _totalCaptureFrames;
    private long _lastAlignedInputEnd = -1;
    private long _windowCaptureStart;
    private int _windowCaptureBytes;
    private int _nextWindow;
    private long _processedFrames;
    private int _minimumLag;
    private int _maximumLag;
    private int _lastLag;
    private bool _allExact = true;
    private bool _windowsIntegrityPass = true;
    private bool _windowsIsolationPass = true;
    private double _minimumWindowCorrelation = 1;
    private double _minimumWindowSnrDb = double.PositiveInfinity;
    private readonly MetricAccumulator _global = new();
    private double _maximumWindowOppositeCoefficient;
    private bool _hasWindowOppositeCoefficient;
    private int _oppositeBlockCount;
    private int _toneValidBlockCount;
    private bool _toneModelValid = true;
    private double _toneMaximumObservedNorm;
    private double _toneMaximumUpperNorm;
    private double _toneConversionVectorUpperBound;
    private double _toneMaximumObservedResidual;
    private double _toneMaximumResidualRms;
    private bool _toneClippingDetected;
    private bool _toneBlockLengthMismatch;
    private bool _toneNonFiniteDetected;
    private int _tailBytes;
    private int _silencePeak;
    private double _silenceEnergy;
    private long _silenceSamples;
    private long _currentRetainedBytes;
    private long _peakRetainedBytes;
    private bool _failed;
    private bool _disposed;
    private IsolationMetrics? _leadingSilence;
    private int _leadingFrames;

    public StreamingSignalAnalysis(int? expectedCable, int? oppositeCable, long expectedFrames,
        bool exclusive, int analysisWindowFrames = DefaultWindowFrames,
        int maximumAlignmentFrames = MaximumAlignmentFrames,
        SignalProfile signalProfile = SignalProfile.IndependentStereo)
    {
        if (expectedCable is not null and not (1 or 2) ||
            oppositeCable is not null and not (1 or 2) ||
            expectedCable is not null && expectedCable == oppositeCable)
        {
            throw new ArgumentOutOfRangeException(nameof(expectedCable));
        }
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(expectedFrames);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(analysisWindowFrames);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maximumAlignmentFrames);
        if (oppositeCable is not null && signalProfile != SignalProfile.QuadratureTone)
            throw new ArgumentException("Opposite isolation requires the quadrature-tone profile.",
                nameof(signalProfile));

        _expectedCable = expectedCable;
        _oppositeCable = oppositeCable;
        _expectedFrames = expectedFrames;
        _exclusive = exclusive;
        _signalProfile = signalProfile;
        _windowFrames = analysisWindowFrames;
        _maximumAlignmentFrames = maximumAlignmentFrames;

        if (expectedCable is not null)
        {
            _alignmentBuffer = AllocatePcm(checked(maximumAlignmentFrames *
                EndpointSet.BytesPerFrame));
            _windowCapture = AllocatePcm(checked((analysisWindowFrames + 2 * SearchRadiusFrames) *
                EndpointSet.BytesPerFrame));
            _ownScratch = AllocatePcm(checked(analysisWindowFrames * EndpointSet.BytesPerFrame));
            _tailCapture = AllocatePcm(checked((EndpointSet.SampleRate + 2 * SearchRadiusFrames) *
                EndpointSet.BytesPerFrame));
        }
    }

    public long PeakRetainedPcmBytes => _peakRetainedBytes;

    public void Process(ReadOnlySpan<byte> pcm) => Process(pcm, CancellationToken.None);

    public void Process(ReadOnlySpan<byte> pcm, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_failed || pcm.Length == 0)
        {
            return;
        }
        if (pcm.Length % EndpointSet.BytesPerFrame != 0)
        {
            _failed = true;
            return;
        }

        var chunkStartFrame = _totalCaptureFrames;
        _totalCaptureFrames = checked(_totalCaptureFrames +
            pcm.Length / EndpointSet.BytesPerFrame);
        if (_expectedCable is null)
        {
            AccumulateSilence(pcm, cancellationToken);
            return;
        }

        var consumedBytes = 0;
        if (!_alignmentEstablished)
        {
            var alignment = _alignmentBuffer!;
            var copy = Math.Min(pcm.Length, alignment.Length - _alignmentBytes);
            pcm[..copy].CopyTo(alignment.AsSpan(_alignmentBytes));
            _alignmentBytes += copy;
            consumedBytes = copy;
            if (_alignmentBytes == alignment.Length)
            {
                EstablishAlignment(cancellationToken);
            }
        }

        if (_alignmentEstablished && consumedBytes < pcm.Length)
        {
            ProcessAligned(pcm[consumedBytes..],
                chunkStartFrame + consumedBytes / EndpointSet.BytesPerFrame,
                cancellationToken);
        }
    }

    public StreamingSignalResult Complete()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_expectedCable is null)
        {
            var silence = CreateSilenceMetrics(_silencePeak, _silenceEnergy, _silenceSamples);
            return new StreamingSignalResult(!_failed && _totalCaptureFrames >= _expectedFrames,
                true, true,
                null, null, null, silence, null, null, null, null, _expectedFrames,
                Math.Min(_expectedFrames, _totalCaptureFrames), 0, 0, 0,
                null, _peakRetainedBytes);
        }

        if (!_alignmentEstablished)
        {
            EstablishAlignment();
        }
        EvaluateAvailableWindows();

        var expectedWindowCount = checked((int)((_expectedFrames + _windowFrames - 1) /
            _windowFrames));
        var complete = !_failed && _alignmentEstablished &&
            _processedFrames == _expectedFrames && _nextWindow == expectedWindowCount;
        var signal = CreateSignalMetrics();
        var guard = CreateGuardMetrics();
        var tail = CreateTailMetrics();
        var integrity = complete && signal is { } measured &&
            _windowsIntegrityPass && PassesIntegrity(measured, _exclusive);
        MixCoefficients? mix = _oppositeCable is null ? null :
            new MixCoefficients(_global.Gain, _toneMaximumUpperNorm);
        QuadratureToneEvidence? toneEvidence = _oppositeCable is null ? null : new(
            _toneValidBlockCount,
            _toneModelValid,
            QuadratureToneLeastSquares.GramConditionNumber,
            QuadratureToneLeastSquares.DesignCoherence,
            _toneConversionVectorUpperBound,
            QuadratureToneLeastSquares.MaximumSourceCoefficientRelativeBias,
            _toneMaximumObservedNorm,
            _toneMaximumUpperNorm,
            QuadratureToneSignal.ConversionErrorPerSample,
            QuadratureToneLeastSquares.AssumedMaximumResidual,
            QuadratureToneLeastSquares.AssumedResidualRms,
            QuadratureToneLeastSquares.ResidualProjectionMaximumAmplification,
            _toneMaximumObservedResidual,
            _toneMaximumResidualRms,
            _toneClippingDetected,
            _toneBlockLengthMismatch,
            _toneNonFiniteDetected);

        var expectedOppositeBlocks = _oppositeCable is null ? 0 : checked((int)(
            (_expectedFrames + OppositeLeakBlockFrames - 1) / OppositeLeakBlockFrames));
        var isolationComplete = _oppositeCable is null ||
            _oppositeBlockCount == expectedOppositeBlocks &&
            _toneValidBlockCount == expectedOppositeBlocks &&
            _toneModelValid &&
            QuadratureToneLeastSquares.DesignValid;
        return new StreamingSignalResult(complete, integrity,
            _windowsIsolationPass && isolationComplete,
            signal, guard, tail, null, mix,
            _hasWindowOppositeCoefficient ? _maximumWindowOppositeCoefficient : null,
            _nextWindow > 0 ? _minimumLag : null,
            _nextWindow > 0 ? _maximumLag : null,
            _expectedFrames, _processedFrames, _nextWindow, expectedWindowCount,
            _oppositeBlockCount,
            toneEvidence,
            _peakRetainedBytes);
    }

    private byte[] AllocatePcm(int bytes)
    {
        var buffer = GC.AllocateUninitializedArray<byte>(bytes);
        Array.Clear(buffer);
        _currentRetainedBytes = checked(_currentRetainedBytes + buffer.Length);
        _peakRetainedBytes = Math.Max(_peakRetainedBytes, _currentRetainedBytes);
        if (_peakRetainedBytes > RetainedPcmLimitBytes)
        {
            throw new InvalidOperationException("PCM retention limit exceeded.");
        }
        return buffer;
    }

    private void EstablishAlignment(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (_alignmentEstablished || _expectedCable is null || _alignmentBuffer is null)
        {
            return;
        }
        var available = _alignmentBuffer.AsSpan(0, _alignmentBytes);
        var alignment = FindAlignment(available, _expectedCable.Value,
            _maximumAlignmentFrames, _signalProfile, cancellationToken);
        if (alignment < SearchRadiusFrames)
        {
            _failed = true;
            return;
        }

        _alignmentFrames = alignment;
        _alignmentEstablished = true;
        _leadingFrames = alignment;
        _leadingSilence = SignalAnalyzer.MeasureSilence(
            available[..(alignment * EndpointSet.BytesPerFrame)]);
        cancellationToken.ThrowIfCancellationRequested();
        _windowCaptureStart = alignment - SearchRadiusFrames;
        ProcessAligned(available, 0, cancellationToken);
        CryptographicOperations.ZeroMemory(_alignmentBuffer);
        _currentRetainedBytes -= _alignmentBuffer.Length;
        _alignmentBuffer = null;
    }

    private void ProcessAligned(ReadOnlySpan<byte> pcm, long absoluteStartFrame,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (_failed || pcm.IsEmpty)
        {
            return;
        }
        var frames = pcm.Length / EndpointSet.BytesPerFrame;
        if (_lastAlignedInputEnd >= 0 && absoluteStartFrame != _lastAlignedInputEnd)
        {
            _failed = true;
            return;
        }
        _lastAlignedInputEnd = checked(absoluteStartFrame + frames);

        CaptureTail(pcm, absoluteStartFrame);
        var sourceFrame = absoluteStartFrame;
        var remaining = pcm;
        while (!remaining.IsEmpty && _nextWindow < ExpectedWindowCount)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var bufferedFrames = _windowCaptureBytes / EndpointSet.BytesPerFrame;
            var bufferEnd = _windowCaptureStart + bufferedFrames;
            if (sourceFrame < _windowCaptureStart)
            {
                var skipFrames = (int)Math.Min(remaining.Length / EndpointSet.BytesPerFrame,
                    _windowCaptureStart - sourceFrame);
                sourceFrame += skipFrames;
                remaining = remaining[(skipFrames * EndpointSet.BytesPerFrame)..];
                continue;
            }
            if (sourceFrame < bufferEnd)
            {
                _failed = true;
                return;
            }
            if (sourceFrame > bufferEnd)
            {
                _failed = true;
                return;
            }

            var requiredEnd = RequiredWindowEnd(_nextWindow);
            var takeFrames = (int)Math.Min(remaining.Length / EndpointSet.BytesPerFrame,
                requiredEnd - sourceFrame);
            if (takeFrames > 0)
            {
                var takeBytes = checked(takeFrames * EndpointSet.BytesPerFrame);
                remaining[..takeBytes].CopyTo(_windowCapture!.AsSpan(_windowCaptureBytes));
                _windowCaptureBytes += takeBytes;
                sourceFrame += takeFrames;
                remaining = remaining[takeBytes..];
            }
            if (sourceFrame == requiredEnd)
            {
                EvaluateCurrentWindow(cancellationToken);
                PrepareNextWindow();
            }
        }
    }

    private int ExpectedWindowCount => checked((int)((_expectedFrames + _windowFrames - 1) /
        _windowFrames));

    private long RequiredWindowEnd(int window)
    {
        var expectedStart = (long)window * _windowFrames;
        var count = Math.Min((long)_windowFrames, _expectedFrames - expectedStart);
        return checked(_alignmentFrames + expectedStart + count + SearchRadiusFrames);
    }

    private void EvaluateAvailableWindows(CancellationToken cancellationToken = default)
    {
        while (!_failed && _nextWindow < ExpectedWindowCount &&
               _windowCaptureStart + _windowCaptureBytes / EndpointSet.BytesPerFrame >=
               RequiredWindowEnd(_nextWindow))
        {
            cancellationToken.ThrowIfCancellationRequested();
            EvaluateCurrentWindow(cancellationToken);
            PrepareNextWindow();
        }
    }

    private void EvaluateCurrentWindow(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var expectedStart = (long)_nextWindow * _windowFrames;
        var frames = checked((int)Math.Min((long)_windowFrames,
            _expectedFrames - expectedStart));
        var ownBytes = checked(frames * EndpointSet.BytesPerFrame);
        var own = _ownScratch!.AsSpan(0, ownBytes);
        try
        {
            DeterministicSignal.Fill(_expectedCable!.Value, expectedStart, own, _signalProfile);
            cancellationToken.ThrowIfCancellationRequested();

            var lag = FindWindowLag(_windowCapture!, own, frames, cancellationToken);
            var capturedOffset = checked((SearchRadiusFrames + lag) * EndpointSet.BytesPerFrame);
            var captured = _windowCapture.AsSpan(capturedOffset, ownBytes);
            var statistics = MetricAccumulator.Measure(captured, own, cancellationToken);
            var exact = captured.SequenceEqual(own);
            _global.Add(statistics);
            _minimumWindowCorrelation = Math.Min(_minimumWindowCorrelation,
                statistics.Correlation);
            _minimumWindowSnrDb = Math.Min(_minimumWindowSnrDb, statistics.SnrDb);
            if (_nextWindow == 0)
            {
                _minimumLag = lag;
                _maximumLag = lag;
            }
            else
            {
                _minimumLag = Math.Min(_minimumLag, lag);
                _maximumLag = Math.Max(_maximumLag, lag);
            }
            _lastLag = lag;
            _allExact &= exact;
            _windowsIntegrityPass &= PassesWindow(statistics, exact, lag, _exclusive);

            if (_oppositeCable is not null)
            {
                var leak = AnalyzeOppositeLeak(captured, frames, expectedStart,
                    cancellationToken);
                _windowsIsolationPass &= leak.Passed;
                _windowsIntegrityPass &= leak.GenericIntegrityPass;
                if (double.IsFinite(leak.MaximumAbsoluteOppositeCoefficient))
                {
                    _hasWindowOppositeCoefficient = true;
                    _maximumWindowOppositeCoefficient = Math.Max(
                        _maximumWindowOppositeCoefficient,
                        leak.MaximumAbsoluteOppositeCoefficient);
                }
            }

            _processedFrames += frames;
            _nextWindow++;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(own);
        }
    }

    private static int FindWindowLag(byte[] capturedWindow, ReadOnlySpan<byte> expected,
        int frames, CancellationToken cancellationToken = default)
    {
        var markerFrames = Math.Min(MarkerFrames, frames);
        var markerBytes = markerFrames * EndpointSet.BytesPerFrame;
        var bestCorrelation = double.NegativeInfinity;
        var bestLag = 0;
        for (var lag = -SearchRadiusFrames; lag <= SearchRadiusFrames; lag++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var offset = (SearchRadiusFrames + lag) * EndpointSet.BytesPerFrame;
            var candidate = capturedWindow.AsSpan(offset, markerBytes);
            var correlation = MetricAccumulator.Measure(candidate, expected[..markerBytes],
                cancellationToken).Correlation;
            if (correlation > bestCorrelation)
            {
                bestCorrelation = correlation;
                bestLag = lag;
            }
        }
        return bestLag;
    }

    private sealed record OppositeLeakAnalysis(
        double MaximumAbsoluteOppositeCoefficient, bool Passed, bool GenericIntegrityPass);

    private OppositeLeakAnalysis AnalyzeOppositeLeak(ReadOnlySpan<byte> captured, int frames,
        long expectedStart, CancellationToken cancellationToken = default)
    {
        var maximum = 0d;
        var isolationPass = true;
        var genericIntegrityPass = true;
        var blockCount = (frames + OppositeLeakBlockFrames - 1) / OppositeLeakBlockFrames;
        for (var block = 0; block < blockCount; block++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var blockStart = block * OppositeLeakBlockFrames;
            var blockFrames = Math.Min(OppositeLeakBlockFrames, frames - blockStart);
            var offset = blockStart * EndpointSet.BytesPerFrame;
            var bytes = blockFrames * EndpointSet.BytesPerFrame;
            var blockLeak = QuadratureToneLeastSquares.Fit(captured.Slice(offset, bytes),
                _oppositeCable!.Value, expectedStart + blockStart);
            _oppositeBlockCount++;
            if (blockLeak.Valid) _toneValidBlockCount++;
            _toneModelValid &= blockLeak.ModelValid;
            _toneClippingDetected |= blockLeak.ClippingDetected;
            _toneBlockLengthMismatch |= !blockLeak.BlockLengthValid;
            _toneNonFiniteDetected |= blockLeak.NonFinite;
            _toneConversionVectorUpperBound = Math.Max(_toneConversionVectorUpperBound,
                blockLeak.ConversionVectorUpperBound);
            if (double.IsFinite(blockLeak.ObservedMaximumResidual))
                _toneMaximumObservedResidual = Math.Max(_toneMaximumObservedResidual,
                    blockLeak.ObservedMaximumResidual);
            if (double.IsFinite(blockLeak.ObservedResidualRms))
                _toneMaximumResidualRms = Math.Max(_toneMaximumResidualRms,
                    blockLeak.ObservedResidualRms);
            if (double.IsFinite(blockLeak.ObservedOppositeFrobeniusNorm))
                _toneMaximumObservedNorm = Math.Max(_toneMaximumObservedNorm,
                    blockLeak.ObservedOppositeFrobeniusNorm);
            if (double.IsFinite(blockLeak.UpperOppositeFrobeniusNorm))
            {
                _toneMaximumUpperNorm = Math.Max(_toneMaximumUpperNorm,
                    blockLeak.UpperOppositeFrobeniusNorm);
                maximum = Math.Max(maximum, blockLeak.UpperOppositeFrobeniusNorm);
            }
            isolationPass &= blockLeak.Valid;

            var own = _ownScratch!.AsSpan(offset, bytes);
            var blockIntegrity = MetricAccumulator.Measure(captured.Slice(offset, bytes), own,
                cancellationToken);
            genericIntegrityPass &= PassesWindow(blockIntegrity,
                captured.Slice(offset, bytes).SequenceEqual(own), lag: 0,
                exclusive: _exclusive);
        }
        return new OppositeLeakAnalysis(maximum, isolationPass,
            genericIntegrityPass);
    }

    private void PrepareNextWindow()
    {
        if (_nextWindow >= ExpectedWindowCount)
        {
            CryptographicOperations.ZeroMemory(_windowCapture!);
            _windowCaptureBytes = 0;
            return;
        }

        var nextStart = checked(_alignmentFrames + (long)_nextWindow * _windowFrames -
            SearchRadiusFrames);
        var preserveFrames = checked((int)(
            _windowCaptureStart + _windowCaptureBytes / EndpointSet.BytesPerFrame - nextStart));
        if (preserveFrames is < 0 or > 2 * SearchRadiusFrames)
        {
            _failed = true;
            return;
        }
        var preserveBytes = preserveFrames * EndpointSet.BytesPerFrame;
        var sourceOffset = _windowCaptureBytes - preserveBytes;
        Buffer.BlockCopy(_windowCapture!, sourceOffset, _windowCapture!, 0, preserveBytes);
        CryptographicOperations.ZeroMemory(
            _windowCapture.AsSpan(preserveBytes, _windowCaptureBytes - preserveBytes));
        _windowCaptureStart = nextStart;
        _windowCaptureBytes = preserveBytes;
    }

    private void CaptureTail(ReadOnlySpan<byte> pcm, long absoluteStartFrame)
    {
        if (_tailCapture is null || _tailBytes >= _tailCapture.Length)
        {
            return;
        }
        var targetStart = checked(_alignmentFrames + _expectedFrames - SearchRadiusFrames);
        var absoluteEnd = absoluteStartFrame + pcm.Length / EndpointSet.BytesPerFrame;
        if (absoluteEnd <= targetStart)
        {
            return;
        }
        var sourceStart = Math.Max(absoluteStartFrame, targetStart);
        var skipFrames = checked((int)(sourceStart - absoluteStartFrame));
        var availableBytes = pcm.Length - skipFrames * EndpointSet.BytesPerFrame;
        var copyBytes = Math.Min(availableBytes, _tailCapture.Length - _tailBytes);
        pcm.Slice(skipFrames * EndpointSet.BytesPerFrame, copyBytes)
            .CopyTo(_tailCapture.AsSpan(_tailBytes));
        _tailBytes += copyBytes;
    }

    private SignalMetrics? CreateSignalMetrics()
    {
        if (!_alignmentEstablished || _global.SampleCount == 0)
        {
            return null;
        }
        return new SignalMetrics(true, _alignmentFrames, _global.Correlation,
            _minimumWindowCorrelation, _minimumWindowSnrDb, _global.Gain,
            _global.Rmse, _global.SnrDb, _maximumLag - _minimumLag, _allExact);
    }

    private GuardSilenceMetrics? CreateGuardMetrics()
    {
        if (!_alignmentEstablished || _alignmentBuffer is not null ||
            _leadingSilence is not { } leading || _tailCapture is null)
        {
            return null;
        }
        var offsetFrames = SearchRadiusFrames + _lastLag;
        if (offsetFrames < 0 || offsetFrames * EndpointSet.BytesPerFrame > _tailBytes)
        {
            return null;
        }
        var trailingBytes = _tailBytes - offsetFrames * EndpointSet.BytesPerFrame;
        var trailing = SignalAnalyzer.MeasureSilence(_tailCapture.AsSpan(
            offsetFrames * EndpointSet.BytesPerFrame, trailingBytes));
        var minimumGuardFrames = EndpointSet.SampleRate / 10;
        return new GuardSilenceMetrics(
            _leadingFrames >= minimumGuardFrames &&
                trailingBytes >= minimumGuardFrames * EndpointSet.BytesPerFrame,
            leading.Peak,
            trailing.Peak,
            leading.RmsDbfs,
            trailing.RmsDbfs);
    }

    private TailDynamicsMetrics? CreateTailMetrics()
    {
        if (!_alignmentEstablished || _tailCapture is null)
        {
            return null;
        }
        var offsetFrames = SearchRadiusFrames + _lastLag;
        if (offsetFrames < 0 || offsetFrames * EndpointSet.BytesPerFrame > _tailBytes)
        {
            return null;
        }
        var tail = _tailCapture.AsSpan(offsetFrames * EndpointSet.BytesPerFrame,
            _tailBytes - offsetFrames * EndpointSet.BytesPerFrame);
        return ProceduralTailAnalyzer.Analyze(tail, _expectedCable!.Value, _expectedFrames,
            _signalProfile);
    }

    private static int FindAlignment(ReadOnlySpan<byte> captured, int cable,
        int maximumAlignmentFrames, SignalProfile signalProfile,
        CancellationToken cancellationToken = default)
    {
        var capturedFrames = captured.Length / EndpointSet.BytesPerFrame;
        var maximum = Math.Min(maximumAlignmentFrames, capturedFrames - MarkerFrames);
        if (maximum < 0)
        {
            return -1;
        }

        var marker = new byte[MarkerFrames * EndpointSet.BytesPerFrame];
        try
        {
            DeterministicSignal.Fill(cable, 0, marker, signalProfile);
            var coarseBytes = 32 * EndpointSet.BytesPerFrame;
            var best = -1;
            var bestCorrelation = double.NegativeInfinity;
            for (var lag = 0; lag <= maximum; lag++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                var candidate = captured.Slice(lag * EndpointSet.BytesPerFrame, coarseBytes);
                var coarse = MetricAccumulator.Measure(candidate, marker.AsSpan(0, coarseBytes),
                    cancellationToken).Correlation;
                if (coarse < 0.70)
                {
                    continue;
                }
                var full = MetricAccumulator.Measure(
                    captured.Slice(lag * EndpointSet.BytesPerFrame, marker.Length), marker,
                    cancellationToken).Correlation;
                if (full > bestCorrelation)
                {
                    bestCorrelation = full;
                    best = lag;
                }
            }
            return bestCorrelation >= 0.90 ? best : -1;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(marker);
        }
    }

    private void AccumulateSilence(ReadOnlySpan<byte> pcm,
        CancellationToken cancellationToken = default)
    {
        for (var offset = 0; offset < pcm.Length; offset += 2)
        {
            if ((offset & 0x0fff) == 0)
                cancellationToken.ThrowIfCancellationRequested();
            var sample = BinaryPrimitives.ReadInt16LittleEndian(pcm[offset..]);
            _silencePeak = Math.Max(_silencePeak, Math.Abs((int)sample));
            _silenceEnergy += (double)sample * sample;
            _silenceSamples++;
        }
    }

    private static IsolationMetrics CreateSilenceMetrics(int peak, double energy, long samples)
    {
        var rms = Math.Sqrt(energy / Math.Max(1, samples));
        var dbfs = rms == 0 ? double.NegativeInfinity : 20 * Math.Log10(rms / short.MaxValue);
        return new IsolationMetrics(peak, dbfs);
    }

    private static bool PassesWindow(MetricAccumulator metrics, bool exact, int lag,
        bool exclusive)
    {
        if (!metrics.IsFinite || lag is < -SearchRadiusFrames or > SearchRadiusFrames)
        {
            return false;
        }
        if (exclusive)
        {
            return lag == 0 && exact && metrics.Correlation == 1 && metrics.Gain == 1 &&
                metrics.Rmse == 0;
        }
        return metrics.Correlation >= 0.999 && metrics.SnrDb >= 60 &&
            metrics.Gain is >= 0.995 and <= 1.005;
    }

    private static bool PassesIntegrity(SignalMetrics metrics, bool exclusive)
    {
        if (!metrics.MarkerFound || !double.IsFinite(metrics.Correlation) ||
            !double.IsFinite(metrics.MinimumWindowCorrelation) ||
            !double.IsFinite(metrics.MinimumWindowSnrDb) ||
            !double.IsFinite(metrics.Gain) || !double.IsFinite(metrics.Rmse) ||
            !double.IsFinite(metrics.SnrDb) ||
            metrics.MaximumWindowLagDriftFrames > (exclusive ? 1 : 2))
        {
            return false;
        }
        if (exclusive)
        {
            return metrics.ExactBytes && metrics.Correlation == 1 && metrics.Gain == 1 &&
                metrics.Rmse == 0;
        }
        return metrics.Correlation >= 0.999 && metrics.MinimumWindowCorrelation >= 0.999 &&
            metrics.MinimumWindowSnrDb >= 60 && metrics.Gain is >= 0.995 and <= 1.005 &&
            metrics.SnrDb >= 60;
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }
        _disposed = true;
        Clear(_alignmentBuffer);
        Clear(_windowCapture);
        Clear(_ownScratch);
        Clear(_tailCapture);
        _currentRetainedBytes = 0;
    }

    private static void Clear(byte[]? buffer)
    {
        if (buffer is not null)
        {
            CryptographicOperations.ZeroMemory(buffer);
        }
    }

    private sealed class MetricAccumulator
    {
        public double Dot { get; private set; }
        public double CapturedEnergy { get; private set; }
        public double ExpectedEnergy { get; private set; }
        public double ErrorEnergy { get; private set; }
        public long SampleCount { get; private set; }
        public double Correlation => Dot /
            Math.Sqrt(Math.Max(1, CapturedEnergy * ExpectedEnergy));
        public double Gain => Dot / Math.Max(1, ExpectedEnergy);
        public double Rmse => Math.Sqrt(ErrorEnergy / Math.Max(1, SampleCount)) / short.MaxValue;
        public double SnrDb => 10 * Math.Log10(Math.Max(1, ExpectedEnergy) /
            Math.Max(1, ErrorEnergy));
        public bool IsFinite => double.IsFinite(Correlation) && double.IsFinite(Gain) &&
            double.IsFinite(Rmse) && double.IsFinite(SnrDb);

        public static MetricAccumulator Measure(ReadOnlySpan<byte> captured,
            ReadOnlySpan<byte> expected, CancellationToken cancellationToken = default)
        {
            var result = new MetricAccumulator();
            var bytes = Math.Min(captured.Length, expected.Length);
            for (var offset = 0; offset + 1 < bytes; offset += 2)
            {
                if ((offset & 0x0fff) == 0)
                    cancellationToken.ThrowIfCancellationRequested();
                var actual = BinaryPrimitives.ReadInt16LittleEndian(captured[offset..]);
                var wanted = BinaryPrimitives.ReadInt16LittleEndian(expected[offset..]);
                result.Dot += (double)actual * wanted;
                result.CapturedEnergy += (double)actual * actual;
                result.ExpectedEnergy += (double)wanted * wanted;
                var error = actual - wanted;
                result.ErrorEnergy += (double)error * error;
                result.SampleCount++;
            }
            return result;
        }

        public void Add(MetricAccumulator other)
        {
            Dot += other.Dot;
            CapturedEnergy += other.CapturedEnergy;
            ExpectedEnergy += other.ExpectedEnergy;
            ErrorEnergy += other.ErrorEnergy;
            SampleCount += other.SampleCount;
        }
    }

    private static class ProceduralTailAnalyzer
    {
        private readonly record struct ChannelTrend(int LoudestWindow, double MaximumRmsDbfs,
            int FirstActiveWindow, double EarlyRmsDbfs, double LateRmsDbfs, double GrowthDb,
            double SlopeDbPerSecond, double NondecreasingFraction, bool AmplificationDetected);

        public static TailDynamicsMetrics Analyze(ReadOnlySpan<byte> tail, int cable,
            long expectedFrames, SignalProfile signalProfile)
        {
            var availableWindows = tail.Length /
                (TailWindowFrames * EndpointSet.BytesPerFrame);
            var windowCount = Math.Min(availableWindows, MaximumTailWindows);
            var overall = SignalAnalyzer.MeasureSilence(tail);
            var left = AnalyzeChannel(tail, windowCount, 0);
            var right = AnalyzeChannel(tail, windowCount, 1);
            var selected = left.AmplificationDetected ? left :
                right.AmplificationDetected ? right :
                left.GrowthDb >= right.GrowthDb ? left : right;
            var loudest = left.MaximumRmsDbfs >= right.MaximumRmsDbfs
                ? left.LoudestWindow : right.LoudestWindow;
            var selfCorrelation = loudest < 0 ? 0 : Math.Max(
                FindSelfCorrelation(tail.Slice(loudest * TailWindowFrames *
                    EndpointSet.BytesPerFrame, TailWindowFrames * EndpointSet.BytesPerFrame),
                    cable, expectedFrames, signalProfile, 0),
                FindSelfCorrelation(tail.Slice(loudest * TailWindowFrames *
                    EndpointSet.BytesPerFrame, TailWindowFrames * EndpointSet.BytesPerFrame),
                    cable, expectedFrames, signalProfile, 1));
            return new TailDynamicsMetrics(availableWindows >= MinimumTailWindows, windowCount,
                overall.Peak, Math.Max(left.MaximumRmsDbfs, right.MaximumRmsDbfs),
                selected.FirstActiveWindow, selected.EarlyRmsDbfs, selected.LateRmsDbfs,
                selected.GrowthDb, selected.SlopeDbPerSecond,
                selected.NondecreasingFraction, selfCorrelation,
                left.AmplificationDetected || right.AmplificationDetected);
        }

        private static ChannelTrend AnalyzeChannel(ReadOnlySpan<byte> tail, int windowCount,
            int channel)
        {
            Span<double> levels = stackalloc double[MaximumTailWindows];
            Span<bool> active = stackalloc bool[MaximumTailWindows];
            var maximum = double.NegativeInfinity;
            var loudest = -1;
            for (var window = 0; window < windowCount; window++)
            {
                var span = tail.Slice(window * TailWindowFrames * EndpointSet.BytesPerFrame,
                    TailWindowFrames * EndpointSet.BytesPerFrame);
                var measurement = MeasureChannel(span, channel);
                levels[window] = measurement.RmsDbfs;
                active[window] = measurement.Peak > 1 || measurement.RmsDbfs > -100;
                if (loudest < 0 || measurement.RmsDbfs > maximum)
                {
                    maximum = measurement.RmsDbfs;
                    loudest = window;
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
                return new ChannelTrend(loudest, maximum, longestStart,
                    double.NegativeInfinity, double.NegativeInfinity, 0, 0, 0, false);
            }
            var early = (levels[trendStart] + levels[trendStart + 1]) / 2;
            var lateStart = trendStart + trendLength - 2;
            var late = (levels[lateStart] + levels[lateStart + 1]) / 2;
            var growth = late - early;
            var meanX = (trendLength - 1) * 0.05;
            var meanY = 0d;
            for (var i = 0; i < trendLength; i++) meanY += levels[trendStart + i];
            meanY /= trendLength;
            var numerator = 0d;
            var denominator = 0d;
            var nondecreasing = 0;
            for (var i = 0; i < trendLength; i++)
            {
                var x = i * 0.1;
                numerator += (x - meanX) * (levels[trendStart + i] - meanY);
                denominator += (x - meanX) * (x - meanX);
                if (i > 0 && levels[trendStart + i] - levels[trendStart + i - 1] >= -0.5)
                    nondecreasing++;
            }
            var slope = numerator / Math.Max(double.Epsilon, denominator);
            var fraction = (double)nondecreasing / (trendLength - 1);
            var amplification = growth >= TailGrowthThresholdDb &&
                slope >= TailSlopeThresholdDbPerSecond &&
                fraction >= TailNondecreasingThreshold && late > -100;
            return new ChannelTrend(loudest, maximum, longestStart, early, late, growth,
                slope, fraction, amplification);
        }

        private static IsolationMetrics MeasureChannel(ReadOnlySpan<byte> window, int channel)
        {
            var peak = 0;
            double energy = 0;
            for (var frame = 0; frame < TailWindowFrames; frame++)
            {
                var sample = BinaryPrimitives.ReadInt16LittleEndian(
                    window[(frame * EndpointSet.BytesPerFrame + channel * 2)..]);
                peak = Math.Max(peak, Math.Abs((int)sample));
                energy += (double)sample * sample;
            }
            var rms = Math.Sqrt(energy / TailWindowFrames);
            return new IsolationMetrics(peak, rms == 0 ? double.NegativeInfinity :
                20 * Math.Log10(rms / short.MaxValue));
        }

        private static double FindSelfCorrelation(ReadOnlySpan<byte> tailWindow, int cable,
            long expectedFrames, SignalProfile signalProfile, int channel)
        {
            if (GetChannelPeak(tailWindow, channel) <= 1 || expectedFrames < MarkerFrames)
                return 0;
            var reference = new byte[MarkerFrames * EndpointSet.BytesPerFrame];
            try
            {
                var first = Math.Max(0, expectedFrames - MaximumFeedbackDelayFrames - MarkerFrames);
                var last = expectedFrames - MarkerFrames;
                var maximum = 0d;
                for (var frame = first; frame <= last; frame++)
                {
                    DeterministicSignal.Fill(cable, frame, reference, signalProfile);
                    maximum = Math.Max(maximum, Math.Abs(CorrelateChannel(tailWindow, reference,
                        channel)));
                }
                return maximum;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(reference);
            }
        }

        private static int GetChannelPeak(ReadOnlySpan<byte> pcm, int channel)
        {
            var peak = 0;
            for (var offset = channel * 2; offset + 1 < pcm.Length;
                 offset += EndpointSet.BytesPerFrame)
                peak = Math.Max(peak, Math.Abs((int)BinaryPrimitives.ReadInt16LittleEndian(
                    pcm[offset..])));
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
                var a = BinaryPrimitives.ReadInt16LittleEndian(actual[offset..]);
                var e = BinaryPrimitives.ReadInt16LittleEndian(expected[offset..]);
                dot += (double)a * e;
                actualEnergy += (double)a * a;
                expectedEnergy += (double)e * e;
            }
            return dot / Math.Sqrt(Math.Max(1, actualEnergy * expectedEnergy));
        }
    }
}

internal sealed record StreamingSelfTestResult(bool Passed, object PublicDetails);

internal static class StreamingSelfTests
{
    private const int TestWindowFrames = EndpointSet.SampleRate / 10;
    private const int TestAlignmentFrames = EndpointSet.SampleRate / 2;

    public static StreamingSelfTestResult Run()
    {
        var clean = RunActive(insertFrames: 0, dropFrames: 0, corruptLate: false);
        var shifted = RunActive(insertFrames: 2, dropFrames: 0, corruptLate: false);
        var lateCorruption = RunActive(insertFrames: 0, dropFrames: 0, corruptLate: true);
        var missing = RunActive(insertFrames: 0, dropFrames: 8, corruptLate: false);
        var phaseBiasCertificate = QuadratureToneLeastSquares.CertifyAllCircularPhases();
        var toneClean = RunQuadratureToneFixture(1);
        var toneBoundedConversionNoise = RunQuadratureToneFixture(1, e11: 0.00003);
        var toneE11 = RunQuadratureToneFixture(1, e11: 0.0005);
        var toneE12 = RunQuadratureToneFixture(1, e12: 0.0005, relativeLag: 37);
        var toneE21 = RunQuadratureToneFixture(2, e21: -0.0005, relativeLag: -37);
        var toneE22 = RunQuadratureToneFixture(2, e22: -0.0005,
            relativeLag: QuadratureToneSignal.BlockFrames - 1);
        var toneThresholdBelow = RunQuadratureToneFixture(1, e11: 0.00002);
        var toneThresholdAbove = RunQuadratureToneFixture(1, e11: 0.00008);
        var toneConversionBoundCrossing = RunQuadratureToneFixture(1, e11: 0.00005);
        var toneClip = RunQuadratureToneFixture(1, forceClip: true);
        var tonePartial = RunQuadratureToneFixture(1,
            expectedFrames: QuadratureToneSignal.BlockFrames - 1);
        var toneDropJitter = RunQuadratureToneFixture(1, corruptOneFrame: true);
        var toneResidualOnly = RunQuadratureToneFixture(1,
            residualOnlyPerturbation: true);
        var toneProductionCleanA = RunQuadratureToneFixture(1,
            expectedFrames: StreamingSignalAnalysis.DefaultWindowFrames);
        var toneProductionCleanB = RunQuadratureToneFixture(2,
            expectedFrames: StreamingSignalAnalysis.DefaultWindowFrames);
        var toneProductionA = RunQuadratureToneFixture(1, e11: 0.0005, e22: 0.0005,
            expectedFrames: StreamingSignalAnalysis.DefaultWindowFrames);
        var toneProductionB = RunQuadratureToneFixture(2, e11: -0.0005, e22: -0.0005,
            relativeLag: QuadratureToneSignal.BlockFrames - 1,
            expectedFrames: StreamingSignalAnalysis.DefaultWindowFrames);
        var tailAmplification = RunTailAmplification();

        using var silence = new StreamingSignalAnalysis(null, null, 3L * TestWindowFrames,
            exclusive: false, TestWindowFrames, TestAlignmentFrames);
        var silentChunk = new byte[EndpointSet.BytesPerFrame * 97];
        var remainingSilenceFrames = 3L * TestWindowFrames;
        var injectedTransient = false;
        while (remainingSilenceFrames > 0)
        {
            var frames = checked((int)Math.Min(97, remainingSilenceFrames));
            var span = silentChunk.AsSpan(0, frames * EndpointSet.BytesPerFrame);
            span.Clear();
            if (!injectedTransient)
            {
                BinaryPrimitives.WriteInt16LittleEndian(span, 2);
                injectedTransient = true;
            }
            silence.Process(span);
            remainingSilenceFrames -= frames;
        }
        var silenceResult = silence.Complete();
        var transientLeak = silenceResult.Completed &&
            silenceResult.ProcessedFrames == silenceResult.ExpectedFrames &&
            silenceResult.Silence is { Peak: > 1 };
        using var earlySilence = new StreamingSignalAnalysis(null, null,
            3L * TestWindowFrames, exclusive: false, TestWindowFrames, TestAlignmentFrames);
        earlySilence.Process(silentChunk);
        var inactiveEarlyCompletion = !earlySilence.Complete().Completed;
        CryptographicOperations.ZeroMemory(silentChunk);

        var sequence = new CaptureSequenceGuard();
        var missingSequence = sequence.Accept(0) && !sequence.Accept(2) && sequence.Failed;
        var queue = new BoundedPcmQueueGuard(2, 16);
        var overflow = queue.TryReserve(8) && queue.TryReserve(8) &&
            !queue.TryReserve(1) && queue.Failed;
        queue.Release(8);
        queue.Release(8);

        var early = DurationEvidence.Assess(10, 480_000, 480_000, 1, 1, true, 9.9, 9.9);
        var sleep = DurationEvidence.Assess(10, 480_000, 480_000, 1, 1, true, 11.5, 10.1);
        var nan = DurationEvidence.Assess(10, 480_000, 480_000, 1, 1, true,
            double.NaN, 10.1);
        var earlyElapsedDetected = !early.DurationRequirementMet &&
            !sleep.DurationRequirementMet && sleep.SleepGapDetected &&
            !nan.DurationRequirementMet;
        var retainedBound = 2 * (StreamingSignalAnalysis.MaximumActiveRetainedPcmBytes +
            CaptureSession.MaximumQueuedPcmBytes + CaptureSession.MaximumQueueMetadataBytes) <=
            StreamingSignalAnalysis.RetainedPcmLimitBytes;
        var pipeline = TestPooledCapturePipeline();
        var playbackDeadlineBounded = TestPlaybackDeadline();

        var legacy = DeterministicSignal.Create(1, EndpointSet.SampleRate * 3);
        var randomAccess = new byte[257 * EndpointSet.BytesPerFrame];
        DeterministicSignal.Fill(1, 1234, randomAccess);
        var legacyParity = randomAccess.AsSpan().SequenceEqual(legacy.AsSpan(
            1234 * EndpointSet.BytesPerFrame, randomAccess.Length));
        var providerChunkSplit = TestProceduralProvider();
        var legacyMetricParity = TestLegacyMetricParity(clean);
        CryptographicOperations.ZeroMemory(legacy);
        CryptographicOperations.ZeroMemory(randomAccess);

        var passed = clean.Completed && clean.IntegrityPass &&
            clean.WindowCount == 3 && clean.ProcessedFrames == clean.ExpectedFrames &&
            clean.Guard is { SufficientDuration: true, Peak: <= 1 } &&
            clean.Tail is { } cleanTail && LiveAudioRunner.PassesTailDynamics(cleanTail) &&
            shifted.Completed && shifted.IntegrityPass &&
            shifted.Signal is { MaximumWindowLagDriftFrames: <= 2 } &&
            !lateCorruption.IntegrityPass && !missing.IntegrityPass &&
            phaseBiasCertificate.Valid &&
            phaseBiasCertificate.PhasesScannedPerCable == QuadratureToneSignal.BlockFrames &&
            toneClean.IntegrityPass && toneClean.IsolationPass &&
            toneClean.ToneEvidence is { ModelValid: true } &&
            toneBoundedConversionNoise.IntegrityPass &&
            toneBoundedConversionNoise.IsolationPass &&
            toneE11.IntegrityPass && ToneCoefficientDetected(toneE11) &&
            toneE12.IntegrityPass && ToneCoefficientDetected(toneE12) &&
            toneE21.IntegrityPass && ToneCoefficientDetected(toneE21) &&
            toneE22.IntegrityPass && ToneCoefficientDetected(toneE22) &&
            toneThresholdBelow.IsolationPass && !toneThresholdAbove.IsolationPass &&
            toneConversionBoundCrossing.ToneEvidence is
                { MaximumObservedOppositeFrobeniusNorm: < 0.0001,
                  MaximumUpperOppositeFrobeniusNorm: > 0.0001 } &&
            !toneConversionBoundCrossing.IsolationPass &&
            !toneClip.IsolationPass && toneClip.ToneEvidence is { ClippingDetected: true } &&
            !tonePartial.IsolationPass && tonePartial.ToneEvidence is
                { BlockLengthMismatch: true } &&
            !toneDropJitter.IntegrityPass && !toneDropJitter.IsolationPass &&
            toneResidualOnly.Completed && toneResidualOnly.IntegrityPass &&
            !toneResidualOnly.IsolationPass && toneResidualOnly.ToneEvidence is
                { ModelValid: false } residualEvidence &&
            residualEvidence.MaximumUpperOppositeFrobeniusNorm <=
                QuadratureToneLeastSquares.MaximumOppositeFrobeniusNorm &&
            residualEvidence.MaximumResidualRms > residualEvidence.AssumedResidualRms &&
            CleanProductionTonePass(toneProductionCleanA) &&
            CleanProductionTonePass(toneProductionCleanB) &&
            toneProductionA.IntegrityPass && !toneProductionA.IsolationPass &&
            toneProductionB.IntegrityPass && !toneProductionB.IsolationPass &&
            toneProductionA.OppositeBlockCount == 100 &&
            toneProductionB.OppositeBlockCount == 100 &&
            tailAmplification.Tail is { AmplificationDetected: true,
                MaximumSelfCorrelation: >= 0.90 } &&
            transientLeak && inactiveEarlyCompletion && missingSequence && overflow &&
            earlyElapsedDetected && retainedBound && pipeline.Passed &&
            playbackDeadlineBounded &&
            legacyParity && legacyMetricParity && providerChunkSplit;
        return new StreamingSelfTestResult(passed, new
        {
            streaming_chunk_split = clean.Completed && clean.IntegrityPass,
            streaming_alignment_plus_two = shifted.Completed && shifted.IntegrityPass,
            streaming_late_window_corruption_detected = !lateCorruption.IntegrityPass,
            streaming_missing_window_detected = !missing.IntegrityPass,
            streaming_tone_all_4800_phase_bias_certificate = phaseBiasCertificate.Valid &&
                phaseBiasCertificate.PhasesScannedPerCable ==
                    QuadratureToneSignal.BlockFrames,
            tone_phase_bias_phases_scanned_per_cable =
                phaseBiasCertificate.PhasesScannedPerCable,
            tone_phase_bias_minimum_singular_value_cable_a =
                phaseBiasCertificate.MinimumSingularValueCableA,
            tone_phase_bias_minimum_singular_value_cable_b =
                phaseBiasCertificate.MinimumSingularValueCableB,
            tone_phase_bias_maximum_loss_cable_a =
                phaseBiasCertificate.MaximumSingularValueLossCableA,
            tone_phase_bias_maximum_loss_cable_b =
                phaseBiasCertificate.MaximumSingularValueLossCableB,
            tone_phase_bias_analytic_upper_bound = phaseBiasCertificate.AnalyticUpperBound,
            streaming_tone_clean = toneClean.IntegrityPass && toneClean.IsolationPass,
            streaming_tone_bounded_conversion_noise =
                toneBoundedConversionNoise.IntegrityPass &&
                toneBoundedConversionNoise.IsolationPass,
            streaming_tone_e11_e12_e21_e22_detected = ToneCoefficientDetected(toneE11) &&
                ToneCoefficientDetected(toneE12) && ToneCoefficientDetected(toneE21) &&
                ToneCoefficientDetected(toneE22),
            streaming_tone_common_lag_frobenius_invariant =
                ToneNormClose(toneE11, toneE12) && ToneNormClose(toneE21, toneE22),
            streaming_tone_threshold_below_pass = toneThresholdBelow.IsolationPass,
            streaming_tone_threshold_above_fail = !toneThresholdAbove.IsolationPass,
            streaming_tone_conversion_ucb_crossing_fail =
                !toneConversionBoundCrossing.IsolationPass &&
                toneConversionBoundCrossing.ToneEvidence is
                    { MaximumObservedOppositeFrobeniusNorm: < 0.0001,
                      MaximumUpperOppositeFrobeniusNorm: > 0.0001 },
            streaming_tone_clipping_fails = !toneClip.IsolationPass &&
                toneClip.ToneEvidence is { ClippingDetected: true },
            streaming_tone_partial_block_fails = !tonePartial.IsolationPass &&
                tonePartial.ToneEvidence is { BlockLengthMismatch: true },
            streaming_tone_drop_jitter_fails = !toneDropJitter.IntegrityPass &&
                !toneDropJitter.IsolationPass,
            streaming_tone_residual_only_model_invalid = toneResidualOnly.Completed &&
                toneResidualOnly.IntegrityPass && !toneResidualOnly.IsolationPass &&
                toneResidualOnly.ToneEvidence is { ModelValid: false } residual &&
                residual.MaximumUpperOppositeFrobeniusNorm <=
                    QuadratureToneLeastSquares.MaximumOppositeFrobeniusNorm &&
                residual.MaximumResidualRms > residual.AssumedResidualRms,
            streaming_tone_clean_production_100_blocks_both =
                CleanProductionTonePass(toneProductionCleanA) &&
                CleanProductionTonePass(toneProductionCleanB),
            tone_clean_production_a_evaluated_blocks =
                toneProductionCleanA.OppositeBlockCount,
            tone_clean_production_a_valid_blocks =
                toneProductionCleanA.ToneEvidence?.ValidBlockCount,
            tone_clean_production_b_evaluated_blocks =
                toneProductionCleanB.OppositeBlockCount,
            tone_clean_production_b_valid_blocks =
                toneProductionCleanB.ToneEvidence?.ValidBlockCount,
            streaming_tone_production_100_blocks_both =
                toneProductionA.OppositeBlockCount == 100 &&
                toneProductionB.OppositeBlockCount == 100,
            streaming_tone_matrix_0005_exploit_detected =
                !toneProductionA.IsolationPass && !toneProductionB.IsolationPass,
            streaming_tone_residual_bound_checked = toneClean.ToneEvidence is
                { ModelValid: true } cleanTone &&
                cleanTone.MaximumObservedResidual <= cleanTone.AssumedMaximumResidual &&
                cleanTone.MaximumResidualRms <= cleanTone.AssumedResidualRms,
            streaming_tone_nonlinear_frequency_conversion_out_of_scope = true,
            tone_lookup_sha256 = QuadratureToneSignal.LookupHash,
            tone_gram_condition_number = QuadratureToneLeastSquares.GramConditionNumber,
            tone_maximum_design_coherence = QuadratureToneLeastSquares.DesignCoherence,
            tone_conversion_vector_upper_bound =
                toneClean.ToneEvidence?.ConversionVectorUpperBound,
            tone_source_coefficient_relative_bias_upper_bound =
                QuadratureToneLeastSquares.MaximumSourceCoefficientRelativeBias,
            tone_assumed_maximum_residual = QuadratureToneLeastSquares.AssumedMaximumResidual,
            tone_assumed_residual_rms = QuadratureToneLeastSquares.AssumedResidualRms,
            tone_residual_projection_maximum_amplification =
                QuadratureToneLeastSquares.ResidualProjectionMaximumAmplification,
            tone_clean_maximum_observed_residual =
                toneClean.ToneEvidence?.MaximumObservedResidual,
            tone_threshold_below_observed =
                toneThresholdBelow.ToneEvidence?.MaximumObservedOppositeFrobeniusNorm,
            tone_threshold_below_upper =
                toneThresholdBelow.ToneEvidence?.MaximumUpperOppositeFrobeniusNorm,
            tone_threshold_above_observed =
                toneThresholdAbove.ToneEvidence?.MaximumObservedOppositeFrobeniusNorm,
            tone_threshold_above_upper =
                toneThresholdAbove.ToneEvidence?.MaximumUpperOppositeFrobeniusNorm,
            tone_conversion_crossing_observed =
                toneConversionBoundCrossing.ToneEvidence?.MaximumObservedOppositeFrobeniusNorm,
            tone_conversion_crossing_upper =
                toneConversionBoundCrossing.ToneEvidence?.MaximumUpperOppositeFrobeniusNorm,
            tone_e11 = ToneFixtureDetails(toneE11),
            tone_e12 = ToneFixtureDetails(toneE12),
            tone_e21 = ToneFixtureDetails(toneE21),
            tone_e22 = ToneFixtureDetails(toneE22),
            tone_residual_only = ToneFixtureDetails(toneResidualOnly),
            streaming_tail_amplification_detected = tailAmplification.Tail is
                { AmplificationDetected: true, MaximumSelfCorrelation: >= 0.90 },
            streaming_transient_leak_detected = transientLeak,
            streaming_inactive_early_completion_detected = inactiveEarlyCompletion,
            streaming_sequence_gap_detected = missingSequence,
            streaming_queue_overflow_detected = overflow,
            streaming_pipeline_item_overflow_drained = pipeline.ItemOverflowDrained,
            streaming_pipeline_byte_overflow_drained = pipeline.ByteOverflowDrained,
            streaming_pipeline_writer_completion_race_drained =
                pipeline.WriterCompletionRaceDrained,
            streaming_pipeline_analysis_throw_drained = pipeline.AnalysisThrowDrained,
            streaming_pipeline_completion_first_rejected_zeroized =
                pipeline.CompletionFirstRejected,
            streaming_pipeline_production_constants_drained =
                pipeline.ProductionConstantsDrained,
            streaming_pipeline_sequence_exact_once = pipeline.SequenceExactOnce,
            streaming_pipeline_buffers_zeroized = pipeline.BuffersZeroized,
            streaming_pipeline_analysis_cancellation_drained =
                pipeline.AnalysisCancellationDrained,
            streaming_pipeline_dispose_bounded = pipeline.DisposeBounded,
            streaming_playback_timeout_typed_and_bounded = playbackDeadlineBounded,
            streaming_retained_bound = retainedBound,
            streaming_early_elapsed_detected = earlyElapsedDetected,
            streaming_legacy_parity = legacyParity,
            streaming_legacy_batch_metric_parity = legacyMetricParity,
            streaming_procedural_provider_chunk_split = providerChunkSplit,
            streaming_virtual_evidence_not_real_proof = true
        });
    }

    private static bool ToneCoefficientDetected(StreamingSignalResult result) =>
        !result.IsolationPass && result.ToneEvidence is
        {
            ModelValid: true,
            MaximumObservedOppositeFrobeniusNorm: >
                QuadratureToneLeastSquares.MaximumOppositeFrobeniusNorm
        };

    private static bool CleanProductionTonePass(StreamingSignalResult result) =>
        result.Completed && result.IntegrityPass && result.IsolationPass &&
        result.OppositeBlockCount == 100 && result.ToneEvidence is
            { ValidBlockCount: 100, ModelValid: true };

    private static bool ToneNormClose(StreamingSignalResult first,
        StreamingSignalResult second) =>
        first.ToneEvidence is { } a && second.ToneEvidence is { } b &&
        Math.Abs(a.MaximumObservedOppositeFrobeniusNorm -
            b.MaximumObservedOppositeFrobeniusNorm) <= 0.000002;

    private static object? ToneFixtureDetails(StreamingSignalResult result) =>
        result.ToneEvidence is not { } evidence ? null : new
        {
            evidence.ModelValid,
            evidence.MaximumObservedOppositeFrobeniusNorm,
            evidence.MaximumUpperOppositeFrobeniusNorm,
            evidence.MaximumObservedResidual,
            evidence.AssumedMaximumResidual,
            evidence.MaximumResidualRms,
            evidence.AssumedResidualRms
        };

    private readonly record struct PipelineSelfTestResult(bool Passed,
        bool ItemOverflowDrained, bool ByteOverflowDrained,
        bool WriterCompletionRaceDrained, bool AnalysisThrowDrained,
        bool CompletionFirstRejected, bool ProductionConstantsDrained,
        bool SequenceExactOnce, bool BuffersZeroized,
        bool AnalysisCancellationDrained, bool DisposeBounded);

    private static bool TestPlaybackDeadline()
    {
        if (LiveAudioRunner.PlaybackDeadline(10) != TimeSpan.FromSeconds(25) ||
            LiveAudioRunner.PlaybackDeadline(1_800) != TimeSpan.FromSeconds(1_890))
        {
            return false;
        }

        var never = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously).Task;
        var started = Stopwatch.GetTimestamp();
        try
        {
            LiveAudioRunner.WaitForPlaybackCompletionAsync(
                [never], 10, CancellationToken.None,
                TimeSpan.FromMilliseconds(40)).GetAwaiter().GetResult();
            return false;
        }
        catch (TimeoutException)
        {
            return Stopwatch.GetElapsedTime(started) < TimeSpan.FromSeconds(1);
        }
    }

    private static PipelineSelfTestResult TestPooledCapturePipeline()
    {
        var item = RunPausedOverflow(maximumItems: 2, maximumBytes: 64,
            submissionsBeforeOverflow: 2);
        var bytes = RunPausedOverflow(maximumItems: 8, maximumBytes: 12,
            submissionsBeforeOverflow: 1);
        var writer = RunWriterCompletionRace();
        var throwing = RunAnalysisThrowDrain();
        var completionFirst = RunCompletionFirstRejection();
        var production = RunProductionConstantsPipeline();
        var analysisCancellation = RunAnalysisCancellation();
        var disposeBounded = RunBoundedDispose();
        var zeroized = item.BuffersZeroized && bytes.BuffersZeroized &&
            writer.BuffersZeroized && throwing.BuffersZeroized &&
            completionFirst.BuffersZeroized && production.BuffersZeroized;
        var passed = item.Passed && bytes.Passed && writer.Passed && throwing.Passed &&
            completionFirst.Passed && production.Passed && throwing.SequenceExactOnce &&
            production.SequenceExactOnce && zeroized && analysisCancellation &&
            disposeBounded;
        return new PipelineSelfTestResult(passed, item.Passed, bytes.Passed, writer.Passed,
            throwing.Passed, completionFirst.Passed, production.Passed,
            throwing.SequenceExactOnce && production.SequenceExactOnce, zeroized,
            analysisCancellation, disposeBounded);
    }

    private static bool RunAnalysisCancellation()
    {
        using var entered = new ManualResetEventSlim();
        using var analysis = new StreamingSignalAnalysis(
            expectedCable: null,
            oppositeCable: null,
            expectedFrames: 2,
            exclusive: false);
        var pool = new InspectablePcmBufferPool();
        var cancellationObserved = 0;
        var pipeline = new PooledCapturePipeline((pcm, cancellationToken) =>
        {
            entered.Set();
            cancellationToken.WaitHandle.WaitOne();
            try
            {
                analysis.Process(pcm, cancellationToken);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                Interlocked.Exchange(ref cancellationObserved, 1);
                throw;
            }
        }, maximumItems: 2, maximumQueuedBytes: 16, maximumBlockBytes: 8, pool,
            disposeTimeout: TimeSpan.FromSeconds(2));
        var source = new byte[8];
        source.AsSpan().Fill(0x7b);
        try
        {
            if (!pipeline.TrySubmit(source, source.Length) ||
                !entered.Wait(TimeSpan.FromSeconds(2)))
            {
                return false;
            }
            var started = Stopwatch.GetTimestamp();
            pipeline.Dispose();
            var elapsed = Stopwatch.GetElapsedTime(started);
            return elapsed < TimeSpan.FromSeconds(1) &&
                Volatile.Read(ref cancellationObserved) == 1 &&
                !pipeline.DisposeTimedOut && pipeline.Failed &&
                pipeline.OutstandingBytes == 0 && pipeline.OutstandingItems == 0 &&
                pool.AllReturnedZero && pool.RentedCount == pool.ReturnedCount;
        }
        finally
        {
            pipeline.Dispose();
            CryptographicOperations.ZeroMemory(source);
        }
    }

    private static bool RunBoundedDispose()
    {
        using var entered = new ManualResetEventSlim();
        using var release = new ManualResetEventSlim();
        var pool = new InspectablePcmBufferPool();
        var pipeline = new PooledCapturePipeline((_, _) =>
        {
            entered.Set();
            release.Wait();
        }, maximumItems: 2, maximumQueuedBytes: 16, maximumBlockBytes: 8, pool,
            disposeTimeout: TimeSpan.FromMilliseconds(50));
        var source = new byte[8];
        source.AsSpan().Fill(0x6a);
        try
        {
            if (!pipeline.TrySubmit(source, source.Length) ||
                !entered.Wait(TimeSpan.FromSeconds(2)))
            {
                return false;
            }
            var started = Stopwatch.GetTimestamp();
            pipeline.Dispose();
            var elapsed = Stopwatch.GetElapsedTime(started);
            var bounded = elapsed < TimeSpan.FromSeconds(1) &&
                pipeline.DisposeTimedOut && pipeline.Failed;
            release.Set();
            pipeline.CompleteAsync(CancellationToken.None).GetAwaiter().GetResult();
            return bounded && pipeline.OutstandingBytes == 0 &&
                pipeline.OutstandingItems == 0 && pool.AllReturnedZero &&
                pool.RentedCount == pool.ReturnedCount;
        }
        finally
        {
            release.Set();
            pipeline.Dispose();
            CryptographicOperations.ZeroMemory(source);
        }
    }

    private readonly record struct PipelineFixtureResult(bool Passed,
        bool BuffersZeroized, bool SequenceExactOnce = true);

    private static PipelineFixtureResult RunPausedOverflow(int maximumItems,
        int maximumBytes, int submissionsBeforeOverflow)
    {
        using var entered = new ManualResetEventSlim();
        using var release = new ManualResetEventSlim();
        var pool = new InspectablePcmBufferPool();
        using var pipeline = new PooledCapturePipeline((_, _) =>
        {
            entered.Set();
            if (!release.Wait(TimeSpan.FromSeconds(5)))
                throw new TimeoutException("pipeline selftest gate");
        }, maximumItems, maximumBytes, maximumBlockBytes: 8, pool);
        var source = new byte[8];
        source.AsSpan().Fill(0x5a);
        try
        {
            var accepted = pipeline.TrySubmit(source, source.Length) &&
                entered.Wait(TimeSpan.FromSeconds(5));
            for (var submission = 1; submission < submissionsBeforeOverflow; submission++)
                accepted &= pipeline.TrySubmit(source, source.Length);
            var overflowRejected = !pipeline.TrySubmit(source, source.Length);
            release.Set();
            pipeline.CompleteAsync(CancellationToken.None).GetAwaiter().GetResult();
            var drained = pipeline.OutstandingBytes == 0 && pipeline.OutstandingItems == 0;
            var passed = accepted && overflowRejected && pipeline.Failed && drained &&
                pool.AllReturnedZero && pool.RentedCount == pool.ReturnedCount;
            return new PipelineFixtureResult(passed, pool.AllReturnedZero);
        }
        finally
        {
            release.Set();
            CryptographicOperations.ZeroMemory(source);
        }
    }

    private static PipelineFixtureResult RunWriterCompletionRace()
    {
        var pool = new InspectablePcmBufferPool();
        var processed = 0;
        using var pipeline = new PooledCapturePipeline((_, _) =>
            Interlocked.Increment(ref processed),
            maximumItems: 2,
            maximumQueuedBytes: 16, maximumBlockBytes: 8, pool);
        using var start = new ManualResetEventSlim();
        var source = new byte[8];
        source.AsSpan().Fill(0x33);
        try
        {
            var submit = Task.Run(() =>
            {
                start.Wait();
                return pipeline.TrySubmit(source, source.Length);
            });
            var complete = Task.Run(async () =>
            {
                start.Wait();
                await pipeline.CompleteAsync(CancellationToken.None).ConfigureAwait(false);
            });
            start.Set();
            Task.WhenAll(submit, complete).GetAwaiter().GetResult();
            var accepted = submit.GetAwaiter().GetResult();
            var linearized = accepted ? processed == 1 : processed == 0 && pipeline.Failed;
            var drained = pipeline.OutstandingBytes == 0 && pipeline.OutstandingItems == 0;
            var passed = linearized && drained && pool.AllReturnedZero &&
                pool.RentedCount == pool.ReturnedCount;
            return new PipelineFixtureResult(passed, pool.AllReturnedZero);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(source);
        }
    }

    private static PipelineFixtureResult RunCompletionFirstRejection()
    {
        var pool = new InspectablePcmBufferPool();
        using var pipeline = new PooledCapturePipeline((_, _) =>
            throw new InvalidOperationException("completed writer must not dispatch"),
            maximumItems: 2, maximumQueuedBytes: 16, maximumBlockBytes: 8, pool);
        var source = new byte[8];
        source.AsSpan().Fill(0x44);
        try
        {
            pipeline.CompleteAsync(CancellationToken.None).GetAwaiter().GetResult();
            var rejected = !pipeline.TrySubmit(source, source.Length);
            var drained = pipeline.OutstandingBytes == 0 && pipeline.OutstandingItems == 0;
            var passed = rejected && pipeline.Failed && drained && pool.AllReturnedZero &&
                pool.RentedCount == pool.ReturnedCount && pool.RentedCount == 1;
            return new PipelineFixtureResult(passed, pool.AllReturnedZero);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(source);
        }
    }

    private static PipelineFixtureResult RunProductionConstantsPipeline()
    {
        var pool = new InspectablePcmBufferPool();
        var processedBytes = 0;
        var values = new List<short>();
        using var pipeline = new PooledCapturePipeline((pcm, _) =>
        {
            Interlocked.Add(ref processedBytes, pcm.Length);
            lock (values) values.Add(BinaryPrimitives.ReadInt16LittleEndian(pcm));
        }, CaptureSession.QueueItemCapacity, CaptureSession.MaximumQueuedPcmBytes,
            CaptureSession.MaximumBlockBytes, pool);
        var bytes = EndpointSet.BytesPerSecond / 50;
        var first = new byte[bytes];
        var second = new byte[bytes];
        try
        {
            WriteTestValue(first, 7);
            WriteTestValue(second, 8);
            var accepted = pipeline.TrySubmit(first, first.Length) &&
                pipeline.TrySubmit(second, second.Length);
            pipeline.CompleteAsync(CancellationToken.None).GetAwaiter().GetResult();
            bool exactOnce;
            lock (values) exactOnce = values.SequenceEqual(new short[] { 7, 8 });
            var drained = pipeline.OutstandingBytes == 0 && pipeline.OutstandingItems == 0;
            var passed = accepted && !pipeline.Failed && drained &&
                processedBytes == first.Length + second.Length && exactOnce &&
                pool.AllReturnedZero && pool.RentedCount == pool.ReturnedCount;
            return new PipelineFixtureResult(passed, pool.AllReturnedZero, exactOnce);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(first);
            CryptographicOperations.ZeroMemory(second);
        }
    }

    private static PipelineFixtureResult RunAnalysisThrowDrain()
    {
        using var entered = new ManualResetEventSlim();
        using var release = new ManualResetEventSlim();
        var pool = new InspectablePcmBufferPool();
        var values = new List<short>();
        var calls = 0;
        using var pipeline = new PooledCapturePipeline((pcm, _) =>
        {
            var value = BinaryPrimitives.ReadInt16LittleEndian(pcm);
            lock (values) values.Add(value);
            if (Interlocked.Increment(ref calls) != 1) return;
            entered.Set();
            if (!release.Wait(TimeSpan.FromSeconds(5)))
                throw new TimeoutException("pipeline selftest gate");
            throw new InvalidOperationException("expected selftest processor failure");
        }, maximumItems: 4, maximumQueuedBytes: 64, maximumBlockBytes: 8, pool);
        var source = new byte[8];
        try
        {
            WriteTestValue(source, 1);
            var accepted = pipeline.TrySubmit(source, source.Length) &&
                entered.Wait(TimeSpan.FromSeconds(5));
            WriteTestValue(source, 2);
            accepted &= pipeline.TrySubmit(source, source.Length);
            WriteTestValue(source, 3);
            accepted &= pipeline.TrySubmit(source, source.Length);
            release.Set();
            pipeline.CompleteAsync(CancellationToken.None).GetAwaiter().GetResult();
            bool exactOnce;
            lock (values) exactOnce = values.SequenceEqual(new short[] { 1, 2, 3 });
            var drained = pipeline.OutstandingBytes == 0 && pipeline.OutstandingItems == 0;
            var passed = accepted && pipeline.Failed && drained && calls == 3 && exactOnce &&
                pool.AllReturnedZero && pool.RentedCount == pool.ReturnedCount;
            return new PipelineFixtureResult(passed, pool.AllReturnedZero, exactOnce);
        }
        finally
        {
            release.Set();
            CryptographicOperations.ZeroMemory(source);
        }
    }

    private static void WriteTestValue(Span<byte> buffer, short value)
    {
        buffer.Clear();
        BinaryPrimitives.WriteInt16LittleEndian(buffer, value);
    }

    private sealed class InspectablePcmBufferPool : IPcmBufferPool
    {
        private readonly object _sync = new();
        private readonly Queue<byte[]> _returned = new();
        private bool _allReturnedZero = true;
        private int _rentedCount;
        private int _returnedCount;

        public bool AllReturnedZero { get { lock (_sync) return _allReturnedZero; } }
        public int RentedCount { get { lock (_sync) return _rentedCount; } }
        public int ReturnedCount { get { lock (_sync) return _returnedCount; } }

        public byte[] Rent(int minimumLength)
        {
            lock (_sync)
            {
                _rentedCount++;
                if (_returned.Count > 0)
                {
                    var candidate = _returned.Dequeue();
                    if (candidate.Length >= minimumLength) return candidate;
                }
                return new byte[minimumLength];
            }
        }

        public void Return(byte[] buffer)
        {
            lock (_sync)
            {
                _allReturnedZero &= buffer.AsSpan().IndexOfAnyExcept((byte)0) < 0;
                _returnedCount++;
                _returned.Enqueue(buffer);
            }
        }
    }

    private static StreamingSignalResult RunActive(int insertFrames, int dropFrames,
        bool corruptLate)
    {
        var expectedFrames = 3L * TestWindowFrames;
        using var analyzer = new StreamingSignalAnalysis(1, null, expectedFrames,
            exclusive: false, TestWindowFrames, TestAlignmentFrames);
        var chunk = new byte[997 * EndpointSet.BytesPerFrame];
        try
        {
            FeedZeros(analyzer, EndpointSet.SampleRate / 5, chunk);
            long frame = 0;
            while (frame < expectedFrames)
            {
                if (frame == TestWindowFrames && insertFrames > 0)
                    FeedZeros(analyzer, insertFrames, chunk);
                if (frame == TestWindowFrames && dropFrames > 0)
                    frame += dropFrames;
                var count = checked((int)Math.Min(chunk.Length / EndpointSet.BytesPerFrame,
                    expectedFrames - frame));
                if (frame < TestWindowFrames && frame + count > TestWindowFrames)
                    count = checked((int)(TestWindowFrames - frame));
                if (count <= 0) break;
                var span = chunk.AsSpan(0, count * EndpointSet.BytesPerFrame);
                DeterministicSignal.Fill(1, frame, span);
                if (corruptLate && frame + count > 2L * TestWindowFrames)
                {
                    var corruptStart = Math.Max(frame, 2L * TestWindowFrames);
                    var corruptEnd = Math.Min(frame + count, 2L * TestWindowFrames + 512);
                    if (corruptEnd > corruptStart)
                    {
                        span.Slice(checked((int)(corruptStart - frame)) * EndpointSet.BytesPerFrame,
                            checked((int)(corruptEnd - corruptStart)) * EndpointSet.BytesPerFrame)
                            .Clear();
                    }
                }
                analyzer.Process(span);
                frame += count;
            }
            FeedZeros(analyzer, EndpointSet.SampleRate * 3 / 4, chunk);
            return analyzer.Complete();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(chunk);
        }
    }

    private static StreamingSignalResult RunQuadratureToneFixture(int expectedCable,
        double e11 = 0, double e12 = 0, double e21 = 0, double e22 = 0,
        int relativeLag = 0, long expectedFrames = QuadratureToneSignal.BlockFrames,
        bool forceClip = false, bool corruptOneFrame = false,
        bool residualOnlyPerturbation = false)
    {
        var oppositeCable = expectedCable == 1 ? 2 : 1;
        var analysisWindowFrames = checked((int)Math.Min(expectedFrames,
            StreamingSignalAnalysis.DefaultWindowFrames));
        using var analyzer = new StreamingSignalAnalysis(expectedCable, oppositeCable,
            expectedFrames, exclusive: false,
            analysisWindowFrames: analysisWindowFrames,
            maximumAlignmentFrames: TestAlignmentFrames,
            signalProfile: SignalProfile.QuadratureTone);
        var chunk = new byte[997 * EndpointSet.BytesPerFrame];
        var opposite = new byte[chunk.Length];
        try
        {
            FeedZeros(analyzer, EndpointSet.SampleRate / 5, chunk);
            long frame = 0;
            while (frame < expectedFrames)
            {
                var count = checked((int)Math.Min(chunk.Length / EndpointSet.BytesPerFrame,
                    expectedFrames - frame));
                var span = chunk.AsSpan(0, count * EndpointSet.BytesPerFrame);
                DeterministicSignal.Fill(expectedCable, frame, span,
                    SignalProfile.QuadratureTone);
                var oppositeSpan = opposite.AsSpan(0, span.Length);
                var oppositeStart = (frame + relativeLag) % QuadratureToneSignal.BlockFrames;
                if (oppositeStart < 0) oppositeStart += QuadratureToneSignal.BlockFrames;
                DeterministicSignal.Fill(oppositeCable, oppositeStart, oppositeSpan,
                    SignalProfile.QuadratureTone);
                ApplyStaticCrossMatrix(span, oppositeSpan, e11, e12, e21, e22);
                if (residualOnlyPerturbation)
                    AddResidualOnlyPerturbation(span, frame);

                var mutationFrame = expectedFrames / 2;
                if (mutationFrame >= frame && mutationFrame < frame + count)
                {
                    var mutationOffset = checked((int)(mutationFrame - frame)) *
                        EndpointSet.BytesPerFrame;
                    if (forceClip)
                        BinaryPrimitives.WriteInt16LittleEndian(span[mutationOffset..],
                            short.MaxValue);
                    if (corruptOneFrame)
                        span.Slice(mutationOffset, EndpointSet.BytesPerFrame).Clear();
                }

                analyzer.Process(span);
                frame += count;
            }
            FeedZeros(analyzer, EndpointSet.SampleRate * 3 / 4, chunk);
            return analyzer.Complete();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(chunk);
            CryptographicOperations.ZeroMemory(opposite);
        }
    }

    private static void ApplyStaticCrossMatrix(Span<byte> destination,
        ReadOnlySpan<byte> opposite, double e11, double e12, double e21, double e22)
    {
        for (var offset = 0; offset < destination.Length; offset += EndpointSet.BytesPerFrame)
        {
            var ownLeft = BinaryPrimitives.ReadInt16LittleEndian(destination[offset..]);
            var ownRight = BinaryPrimitives.ReadInt16LittleEndian(destination[(offset + 2)..]);
            var oppositeLeft = BinaryPrimitives.ReadInt16LittleEndian(opposite[offset..]);
            var oppositeRight = BinaryPrimitives.ReadInt16LittleEndian(opposite[(offset + 2)..]);
            var mixedLeft = checked((int)Math.Round(ownLeft + e11 * oppositeLeft +
                e12 * oppositeRight, MidpointRounding.AwayFromZero));
            var mixedRight = checked((int)Math.Round(ownRight + e21 * oppositeLeft +
                e22 * oppositeRight, MidpointRounding.AwayFromZero));
            BinaryPrimitives.WriteInt16LittleEndian(destination[offset..],
                (short)Math.Clamp(mixedLeft, short.MinValue, short.MaxValue));
            BinaryPrimitives.WriteInt16LittleEndian(destination[(offset + 2)..],
                (short)Math.Clamp(mixedRight, short.MinValue, short.MaxValue));
        }
    }

    private static void AddResidualOnlyPerturbation(Span<byte> destination,
        long startFrame)
    {
        var frames = destination.Length / EndpointSet.BytesPerFrame;
        for (var frame = 0; frame < frames; frame++)
        {
            var perturbation = (startFrame + frame) % 2 == 0 ? 2 : -2;
            var offset = frame * EndpointSet.BytesPerFrame;
            var left = BinaryPrimitives.ReadInt16LittleEndian(destination[offset..]);
            var right = BinaryPrimitives.ReadInt16LittleEndian(destination[(offset + 2)..]);
            BinaryPrimitives.WriteInt16LittleEndian(destination[offset..],
                checked((short)(left + perturbation)));
            BinaryPrimitives.WriteInt16LittleEndian(destination[(offset + 2)..],
                checked((short)(right + perturbation)));
        }
    }

    private static StreamingSignalResult RunTailAmplification()
    {
        var expectedFrames = 3L * TestWindowFrames;
        using var analyzer = new StreamingSignalAnalysis(1, null, expectedFrames,
            exclusive: false, TestWindowFrames, TestAlignmentFrames);
        var chunk = new byte[997 * EndpointSet.BytesPerFrame];
        var reference = new byte[(EndpointSet.SampleRate / 10) * EndpointSet.BytesPerFrame];
        var tailWindow = new byte[reference.Length];
        try
        {
            FeedZeros(analyzer, EndpointSet.SampleRate / 5, chunk);
            long frame = 0;
            while (frame < expectedFrames)
            {
                var count = checked((int)Math.Min(chunk.Length / EndpointSet.BytesPerFrame,
                    expectedFrames - frame));
                var span = chunk.AsSpan(0, count * EndpointSet.BytesPerFrame);
                DeterministicSignal.Fill(1, frame, span);
                analyzer.Process(span);
                frame += count;
            }
            DeterministicSignal.Fill(1, expectedFrames - EndpointSet.SampleRate / 10,
                reference);
            for (var window = 0; window < 7; window++)
            {
                CopyScaled(reference, tailWindow, 0.005 * Math.Pow(4, window / 6d));
                analyzer.Process(tailWindow);
            }
            return analyzer.Complete();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(chunk);
            CryptographicOperations.ZeroMemory(reference);
            CryptographicOperations.ZeroMemory(tailWindow);
        }
    }

    private static void CopyScaled(ReadOnlySpan<byte> source, Span<byte> destination,
        double gain)
    {
        for (var offset = 0; offset < source.Length; offset += 2)
        {
            var sample = BinaryPrimitives.ReadInt16LittleEndian(source[offset..]);
            var scaled = (int)Math.Round(sample * gain, MidpointRounding.AwayFromZero);
            BinaryPrimitives.WriteInt16LittleEndian(destination[offset..],
                (short)Math.Clamp(scaled, short.MinValue, short.MaxValue));
        }
    }

    private static bool TestLegacyMetricParity(StreamingSignalResult streaming)
    {
        var expectedFrames = 3 * TestWindowFrames;
        var expected = new byte[expectedFrames * EndpointSet.BytesPerFrame];
        var leadingBytes = EndpointSet.SampleRate / 5 * EndpointSet.BytesPerFrame;
        var capture = new byte[leadingBytes + expected.Length +
            EndpointSet.SampleRate * 3 / 4 * EndpointSet.BytesPerFrame];
        try
        {
            DeterministicSignal.Fill(1, 0, expected);
            expected.CopyTo(capture.AsSpan(leadingBytes));
            var legacy = SignalAnalyzer.Analyze(capture, expected);
            return streaming.Signal is { } current && legacy.MarkerFound && current.MarkerFound &&
                legacy.AlignmentFrames == current.AlignmentFrames &&
                legacy.ExactBytes == current.ExactBytes &&
                legacy.Correlation == current.Correlation && legacy.Gain == current.Gain &&
                legacy.Rmse == current.Rmse;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(expected);
            CryptographicOperations.ZeroMemory(capture);
        }
    }

    private static void FeedZeros(StreamingSignalAnalysis analyzer, int frames, byte[] chunk)
    {
        var remaining = frames;
        while (remaining > 0)
        {
            var count = Math.Min(remaining, chunk.Length / EndpointSet.BytesPerFrame);
            var span = chunk.AsSpan(0, count * EndpointSet.BytesPerFrame);
            span.Clear();
            analyzer.Process(span);
            remaining -= count;
        }
    }

    private static bool TestProceduralProvider()
    {
        const int frames = 257;
        var provider = new DeterministicSignalProvider(2, frames);
        var readBuffer = new byte[113];
        var payload = new byte[frames * EndpointSet.BytesPerFrame];
        var expected = new byte[payload.Length];
        var leadingBytes = EndpointSet.BytesPerSecond / 2L;
        long position = 0;
        try
        {
            while (true)
            {
                var read = provider.Read(readBuffer, 0, readBuffer.Length);
                if (read == 0) break;
                var overlapStart = Math.Max(position, leadingBytes);
                var overlapEnd = Math.Min(position + read, leadingBytes + payload.Length);
                if (overlapEnd > overlapStart)
                {
                    readBuffer.AsSpan(checked((int)(overlapStart - position)),
                        checked((int)(overlapEnd - overlapStart))).CopyTo(
                        payload.AsSpan(checked((int)(overlapStart - leadingBytes))));
                }
                position += read;
            }
            DeterministicSignal.Fill(2, 0, expected);
            return provider.PayloadCompleted && provider.PayloadFramesSupplied == frames &&
                payload.AsSpan().SequenceEqual(expected);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(readBuffer);
            CryptographicOperations.ZeroMemory(payload);
            CryptographicOperations.ZeroMemory(expected);
        }
    }
}
