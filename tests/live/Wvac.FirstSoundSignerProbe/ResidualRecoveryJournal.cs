using System.Security.Cryptography;
using System.Text.Json;

namespace Wvac.FirstSoundSignerProbe;

// A fixed local incident record, not a trust root or approval mechanism. It deliberately lives
// outside worktrees, so ordinary source cleanup does not remove the no-retry evidence.
internal sealed class ResidualRecoveryJournal : IResidualRecoveryJournal, IDisposable
{
    private readonly string _root;
    private FileStream? _stream;
    private int _stage;

    private ResidualRecoveryJournal(string root) => _root = Path.GetFullPath(root);

    internal static string NativeRoot => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "WvacTest", "signer-residual-recovery-v1");

    internal static ResidualRecoveryJournal ForNative() => new(NativeRoot);

    internal static ResidualRecoveryJournal ForSyntheticRoot(string root)
    {
        string full = Path.GetFullPath(root);
        if (!full.StartsWith(Path.GetFullPath(Path.GetTempPath()), StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("synthetic root must be temporary");
        return new(full);
    }

    public void Prepared(string expectedDigest)
    {
        if (_stage != 0) throw new InvalidOperationException();
        _stage = 1; // Failure consumes this object; never repair or retry a partial record.
        ResidualRecovery.RequireDigest(expectedDigest);
        RequirePlainPath(_root);
        Directory.CreateDirectory(_root);
        RequirePlainPath(_root);
        _stream = new FileStream(Path.Combine(_root, "delete-once.jsonl"), new FileStreamOptions
        {
            Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.Read,
            Options = FileOptions.WriteThrough,
        });
        Append(new { schema = "WVAC_SIGNER_RESIDUAL_RECOVERY_RECORD_V1", stage = "prepared",
            targetPublicDigest = expectedDigest, provider = Probe.Provider, keyName = Probe.KeyName,
            currentUserOnly = true, maximumDeletes = 1, deleteFlags = 0, retryProhibited = true });
    }

    public void DeleteStarted()
    {
        if (_stage != 1) throw new InvalidOperationException();
        _stage = 2;
        Append(new { stage = "delete_started" });
    }

    public void DeleteReturned(uint status)
    {
        if (_stage != 2) throw new InvalidOperationException();
        _stage = 3;
        Append(new { stage = "delete_returned", nativeStatus = $"0x{status:X8}" });
    }

    public void Finished(ResidualRecoveryResult result)
    {
        if (_stream is null || _stage == 4) throw new InvalidOperationException();
        _stage = 4;
        Append(new { stage = "finished", result });
    }

    private void Append<T>(T value)
    {
        if (_stream is null) throw new InvalidOperationException();
        byte[] encoded = JsonSerializer.SerializeToUtf8Bytes(value);
        if (encoded.Length > 16384) throw new InvalidOperationException("record too large");
        _stream.Write(encoded);
        _stream.WriteByte((byte)'\n');
        _stream.Flush(flushToDisk: true);
    }

    internal static void ClaimAbsenceNative()
    {
        string root = NativeRoot;
        RequirePlainPath(root);
        if (!File.Exists(Path.Combine(root, "delete-once.jsonl")))
            throw new ProbeFailure("recovery_record_missing");
        using FileStream claim = new(Path.Combine(root, "absence-once.json"), new FileStreamOptions
        {
            Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.Read,
            Options = FileOptions.WriteThrough,
        });
        claim.Write("{\"schema\":\"WVAC_SIGNER_RECOVERY_ABSENCE_CLAIM_V1\",\"retryProhibited\":true}\n"u8);
        claim.Flush(flushToDisk: true);
    }

    internal static void RequirePlainPath(string path)
    {
        DirectoryInfo? directory = new(Path.GetFullPath(path));
        while (directory is not null)
        {
            if (directory.Exists && (directory.Attributes & FileAttributes.ReparsePoint) != 0)
                throw new ProbeFailure("recovery_reparse_path_rejected");
            directory = directory.Parent;
        }
    }

    public void Dispose() => _stream?.Dispose();
}
