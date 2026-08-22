using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Microsoft.Win32.SafeHandles;

namespace Wvac.LiveAudio;

internal sealed record DigestKeyChannelStartup(
    string? PipeHandleText,
    bool LegacyEnvironmentPresent);

internal interface IDigestKeyChannelEnvironment
{
    string? Read(string name);
    bool IsPresent(string name);
    void Clear(string name);
}

internal interface IDigestKeyPipeSource
{
    Stream Open(nint inheritedHandle);
}

internal static class DigestKeyChannel
{
    internal const string PipeHandleEnvironmentVariable =
        "WVAC_DEFAULT_DIGEST_KEY_PIPE_HANDLE";
    internal const string LegacyKeyEnvironmentVariable = "WVAC_DEFAULT_DIGEST_KEY";
    private const int KeyLength = 32;
    private const int MaximumHandleDigits = 19;

    public static DigestKeyChannelStartup CaptureAndClearEnvironment() =>
        CaptureAndClearEnvironment(new ProcessDigestKeyChannelEnvironment());

    internal static DigestKeyChannelStartup CaptureAndClearEnvironment(
        IDigestKeyChannelEnvironment environment)
    {
        ArgumentNullException.ThrowIfNull(environment);
        string? handleText = null;
        var legacyPresent = false;
        try
        {
            handleText = environment.Read(PipeHandleEnvironmentVariable);
            legacyPresent = environment.IsPresent(LegacyKeyEnvironmentVariable);
        }
        finally
        {
            try
            {
                environment.Clear(PipeHandleEnvironmentVariable);
            }
            finally
            {
                environment.Clear(LegacyKeyEnvironmentVariable);
            }
        }

        return new DigestKeyChannelStartup(handleText, legacyPresent);
    }

    public static bool TryRead(DigestKeyChannelStartup startup, out byte[] key) =>
        TryRead(startup, new WindowsInheritedPipeSource(), out key);

    internal static bool TryRead(
        DigestKeyChannelStartup startup,
        IDigestKeyPipeSource source,
        out byte[] key)
    {
        ArgumentNullException.ThrowIfNull(startup);
        ArgumentNullException.ThrowIfNull(source);
        key = Array.Empty<byte>();
        if (startup.LegacyEnvironmentPresent ||
            !TryParseHandle(startup.PipeHandleText, out var inheritedHandle))
        {
            return false;
        }

        byte[]? candidate = new byte[KeyLength];
        var trailingByte = new byte[1];
        try
        {
            using var stream = source.Open(inheritedHandle);
            var offset = 0;
            while (offset < candidate.Length)
            {
                var read = stream.Read(candidate.AsSpan(offset));
                if (read <= 0)
                {
                    return false;
                }
                offset += read;
            }

            if (stream.Read(trailingByte.AsSpan()) != 0)
            {
                return false;
            }

            key = candidate;
            candidate = null;
            return true;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            return false;
        }
        finally
        {
            if (candidate is not null)
            {
                CryptographicOperations.ZeroMemory(candidate);
            }
            CryptographicOperations.ZeroMemory(trailingByte);
        }
    }

    internal static bool TryParseHandle(string? text, out nint inheritedHandle)
    {
        inheritedHandle = 0;
        if (string.IsNullOrEmpty(text) || text.Length > MaximumHandleDigits || text[0] == '0')
        {
            return false;
        }
        foreach (var character in text)
        {
            if (character is < '0' or > '9')
            {
                return false;
            }
        }
        if (!long.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture,
                out var parsed) || parsed <= 0)
        {
            return false;
        }

        inheritedHandle = (nint)parsed;
        return true;
    }
}

internal sealed class ProcessDigestKeyChannelEnvironment : IDigestKeyChannelEnvironment
{
    private const int ErrorEnvironmentVariableNotFound = 203;

    public string? Read(string name) =>
        Environment.GetEnvironmentVariable(name, EnvironmentVariableTarget.Process);

    public bool IsPresent(string name)
    {
        Marshal.SetLastPInvokeError(0);
        var requiredLength = GetEnvironmentVariableW(name, IntPtr.Zero, 0);
        return requiredLength != 0 ||
            Marshal.GetLastPInvokeError() != ErrorEnvironmentVariableNotFound;
    }

    public void Clear(string name) =>
        Environment.SetEnvironmentVariable(name, null, EnvironmentVariableTarget.Process);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true,
        ExactSpelling = true)]
    private static extern uint GetEnvironmentVariableW(
        string name, IntPtr buffer, uint size);
}

internal sealed class WindowsInheritedPipeSource : IDigestKeyPipeSource
{
    private const uint FileTypePipe = 0x00000003;

    public Stream Open(nint inheritedHandle)
    {
        var safeHandle = new SafeFileHandle(inheritedHandle, ownsHandle: true);
        try
        {
            if (safeHandle.IsInvalid ||
                GetFileType(safeHandle.DangerousGetHandle()) != FileTypePipe)
            {
                throw new IOException();
            }

            return new FileStream(safeHandle, FileAccess.Read, bufferSize: 1, isAsync: false);
        }
        catch
        {
            safeHandle.Dispose();
            throw;
        }
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint GetFileType(IntPtr handle);
}

internal sealed record DigestKeyChannelSelfTestResult(bool Passed, object PublicDetails);

internal static class DigestKeyChannelSelfTests
{
    public static DigestKeyChannelSelfTestResult Run()
    {
        var expected = Enumerable.Range(1, 32).Select(value => (byte)value).ToArray();
        var exactSource = new FakePipeSource(() => new MemoryStream(expected, writable: false));
        var exactRead = DigestKeyChannel.TryRead(
            new DigestKeyChannelStartup("42", false), exactSource, out var exactKey);
        var exact32 = exactRead && exactSource.OpenCount == 1 &&
            exactSource.HandleMatched && exactKey.AsSpan().SequenceEqual(expected);
        CryptographicOperations.ZeroMemory(exactKey);
        var returnedKeyZeroized = exactKey.All(value => value == 0);

        var shortSource = new FakePipeSource(
            () => new MemoryStream(expected[..31], writable: false));
        var shortRejected = !DigestKeyChannel.TryRead(
            new DigestKeyChannelStartup("42", false), shortSource, out var shortKey) &&
            shortKey.Length == 0;

        var longPayload = expected.Append((byte)0xff).ToArray();
        var longSource = new FakePipeSource(
            () => new MemoryStream(longPayload, writable: false));
        var longRejected = !DigestKeyChannel.TryRead(
            new DigestKeyChannelStartup("42", false), longSource, out var longKey) &&
            longKey.Length == 0;

        var failureSource = new FakePipeSource(() => new FailingReadStream());
        var readFailureRejected = !DigestKeyChannel.TryRead(
            new DigestKeyChannelStartup("42", false), failureSource, out var failureKey) &&
            failureKey.Length == 0;

        var invalidSource = new FakePipeSource(
            () => new MemoryStream(expected, writable: false));
        var invalidHandleRejected = !DigestKeyChannel.TryRead(
            new DigestKeyChannelStartup("+42", false), invalidSource, out var invalidKey) &&
            !DigestKeyChannel.TryRead(
                new DigestKeyChannelStartup(new string('9', 20), false), invalidSource,
                out var overlongHandleKey) &&
            invalidSource.OpenCount == 0 && invalidKey.Length == 0 &&
            overlongHandleKey.Length == 0;

        var legacySource = new FakePipeSource(
            () => new MemoryStream(expected, writable: false));
        var legacyRejected = !DigestKeyChannel.TryRead(
            new DigestKeyChannelStartup(null, true), legacySource, out var legacyKey) &&
            legacyKey.Length == 0;
        var bothRejected = !DigestKeyChannel.TryRead(
            new DigestKeyChannelStartup("42", true), legacySource, out var bothKey) &&
            legacySource.OpenCount == 0 && bothKey.Length == 0;

        var environment = new FakeEnvironment(new Dictionary<string, string?>
        {
            [DigestKeyChannel.PipeHandleEnvironmentVariable] = "42",
            [DigestKeyChannel.LegacyKeyEnvironmentVariable] = "legacy-present"
        });
        var captured = DigestKeyChannel.CaptureAndClearEnvironment(environment);
        var environmentCleared = captured.PipeHandleText == "42" &&
            captured.LegacyEnvironmentPresent &&
            !environment.IsPresent(DigestKeyChannel.PipeHandleEnvironmentVariable) &&
            !environment.IsPresent(DigestKeyChannel.LegacyKeyEnvironmentVariable) &&
            environment.ClearCount == 2;

        CryptographicOperations.ZeroMemory(expected);
        CryptographicOperations.ZeroMemory(longPayload);
        var passed = exact32 && returnedKeyZeroized && shortRejected && longRejected &&
            readFailureRejected && invalidHandleRejected && legacyRejected && bothRejected &&
            environmentCleared;
        return new DigestKeyChannelSelfTestResult(passed, new
        {
            exact_32_bytes_then_eof = exact32,
            returned_key_zeroized = returnedKeyZeroized,
            short_input_rejected = shortRejected,
            long_input_rejected = longRejected,
            read_failure_rejected = readFailureRejected,
            invalid_handle_rejected = invalidHandleRejected,
            legacy_environment_rejected = legacyRejected,
            both_environments_rejected = bothRejected,
            environments_cleared = environmentCleared,
            binary_bounded_no_text_decode = true,
            virtual_source_not_production_pipe = true
        });
    }

    private sealed class FakePipeSource(Func<Stream> streamFactory) : IDigestKeyPipeSource
    {
        public int OpenCount { get; private set; }
        public bool HandleMatched { get; private set; }

        public Stream Open(nint inheritedHandle)
        {
            OpenCount++;
            HandleMatched = inheritedHandle == 42;
            return streamFactory();
        }
    }

    private sealed class FakeEnvironment(
        Dictionary<string, string?> values) : IDigestKeyChannelEnvironment
    {
        public int ClearCount { get; private set; }

        public string? Read(string name) =>
            values.TryGetValue(name, out var value) ? value : null;

        public bool IsPresent(string name) => values.ContainsKey(name);

        public void Clear(string name)
        {
            ClearCount++;
            values.Remove(name);
        }
    }

    private sealed class FailingReadStream : Stream
    {
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override void Flush() => throw new NotSupportedException();
        public override int Read(byte[] buffer, int offset, int count) => throw new IOException();
        public override int Read(Span<byte> buffer) => throw new IOException();
        public override long Seek(long offset, SeekOrigin origin) =>
            throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) =>
            throw new NotSupportedException();
    }
}
