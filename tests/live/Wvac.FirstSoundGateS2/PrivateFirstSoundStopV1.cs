using System.Security.Cryptography;
using Wvac.ProofOperator;

namespace Wvac.FirstSoundGateS2;

// Recovery evidence only. It neither establishes a First Sound verdict nor authorizes a stop.
// No PID, executable-name search or new process session can manufacture this observation.
internal sealed class PrivateFirstSoundStopV1
{
    public required string ProcessPinSetSha256 { get; set; }
    public required string DeviceInstanceId { get; set; }
    public required string PublishedInf { get; set; }
    public required string Status { get; set; }
    public required long StdoutBytes { get; set; }
    public required string StdoutSha256 { get; set; }
    public required long StderrBytes { get; set; }
    public required string StderrSha256 { get; set; }

    internal static PrivateFirstSoundStopV1 From(FirstSoundProcessStopEvidence observed,
        WitnessedFirstSoundBinding binding) => new()
    {
        ProcessPinSetSha256 = binding.ProcessPinSetSha256,
        DeviceInstanceId = binding.DeviceInstanceId, PublishedInf = binding.PublishedInf,
        Status = observed.Status, StdoutBytes = observed.StdoutBytes,
        StdoutSha256 = observed.StdoutSha256, StderrBytes = observed.StderrBytes,
        StderrSha256 = observed.StderrSha256,
    };

    internal string Digest()
    {
        byte[] bytes = PrivateRecoveryCodec.EncodeCanonical(this);
        try { return RecoveryCard.Sha256Hex(bytes); }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    internal void Validate(string digest)
    {
        RecoveryCard.RequireSha(ProcessPinSetSha256);
        RecoveryCard.RequireSha(StdoutSha256);
        RecoveryCard.RequireSha(StderrSha256);
        PrivateRecoveryCodec.RequirePrivateString(DeviceInstanceId, 512);
        PrivateRecoveryCodec.RequirePrivateString(PublishedInf, 128);
        if (Status is not ("Completed" or "TimedOut" or "Cancelled" or "OutputLimitExceeded" or
                "SecretChannelUnavailable") || StdoutBytes < 0 || StderrBytes < 0 || Digest() != digest)
            throw new GateS2Exception("first_sound_stop_evidence_invalid");
    }
}
