using System.Security.Cryptography;
using System.Text;
using Wvac.ProofOperator;

namespace Wvac.FirstSoundGateS2;

internal sealed class PrivateFirstSoundResultV1
{
    public int Version { get; set; } = 1;
    public required string Verdict { get; set; }
    public required string Reason { get; set; }
    public string? FailedStep { get; set; }
    public int ExitCode { get; set; }
    public required string PublicResultJson { get; set; }

    internal void Validate(string expectedDigest)
    {
        if (Version != 1 || PublicResultJson is null || PublicResultJson.Length is < 1 or > 64_000)
            throw new GateS2Exception("first_sound_evidence_invalid");
        byte[] bytes = Encoding.UTF8.GetBytes(PublicResultJson);
        try
        {
            if (RecoveryCard.Sha256Hex(bytes) != expectedDigest)
                throw new GateS2Exception("first_sound_evidence_invalid");
            using var document = StrictJson.Parse(bytes);
            FirstSoundProcessEvidence validated = FirstSoundProcessPort.Validate(document.RootElement, ExitCode);
            if (Verdict != (validated.Passed ? "PASS" : "FAIL") || Reason != validated.Reason ||
                FailedStep != validated.FailedStep)
                throw new GateS2Exception("first_sound_evidence_invalid");
        }
        catch (OperatorException)
        {
            throw new GateS2Exception("first_sound_evidence_invalid");
        }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }
}
