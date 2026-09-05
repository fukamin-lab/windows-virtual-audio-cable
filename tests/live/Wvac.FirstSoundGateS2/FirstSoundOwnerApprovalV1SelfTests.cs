using System.Globalization;
using System.Security.Cryptography;

namespace Wvac.FirstSoundGateS2;

internal static class FirstSoundOwnerApprovalV1SelfTests
{
    internal static bool Run(string syntheticRoot)
    {
        using ECDsa signer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using FirstSoundOwnerSyntheticTrustRootV1 trust =
            FirstSoundOwnerSyntheticTrustRootV1.FromSubjectPublicKeyInfo(
                signer.ExportSubjectPublicKeyInfo());
        FirstSoundApprovalPacketV1 packet = Packet(Guid.NewGuid().ToString("D"));
        DateTimeOffset now = DateTimeOffset.UtcNow;
        byte[] envelope = Sign(
            signer,
            trust,
            packet,
            Guid.NewGuid().ToString("D"),
            now.AddSeconds(-5),
            now.AddMinutes(5));
        try
        {
            SyntheticVerifiedFirstSoundOwnerGrantV1 verified =
                FirstSoundOwnerGrantSyntheticVerifierV1.Verify(envelope, packet, trust);
            string claimRoot = Path.Combine(syntheticRoot, "owner-approval-claims");
            FirstSoundOwnerApprovalSyntheticClaimStoreV1 store = new(claimRoot);
            SyntheticConsumedFirstSoundOwnerApprovalV1 consumed = store.Consume(verified);
            bool durableRunId = Guid.TryParseExact(consumed.SyntheticRunId, "D", out _) &&
                consumed.GrantId == verified.GrantId &&
                consumed.ApprovalRequestId == packet.ApprovalRequestId &&
                consumed.PacketSha256 == packet.Sha256() &&
                Directory.GetFiles(claimRoot, "*.claim.json").Length == 1;
            bool replayRejected = ExpectReason(
                () => new FirstSoundOwnerApprovalSyntheticClaimStoreV1(claimRoot)
                    .Consume(verified),
                "owner_approval_already_consumed_or_unknown");

            byte[] secondGrantEnvelope = Sign(
                signer,
                trust,
                packet,
                Guid.NewGuid().ToString("D"),
                now.AddSeconds(-5),
                now.AddMinutes(5));
            bool secondGrantForPacketRejected;
            try
            {
                SyntheticVerifiedFirstSoundOwnerGrantV1 secondGrant =
                    FirstSoundOwnerGrantSyntheticVerifierV1.Verify(
                        secondGrantEnvelope,
                        packet,
                        trust);
                secondGrantForPacketRejected = ExpectReason(
                    () => new FirstSoundOwnerApprovalSyntheticClaimStoreV1(claimRoot)
                        .Consume(secondGrant),
                    "owner_approval_already_consumed_or_unknown");
            }
            finally { CryptographicOperations.ZeroMemory(secondGrantEnvelope); }

            FirstSoundApprovalPacketV1 changedPacket = Packet(
                packet.ApprovalRequestId,
                preflightSha: new string('9', 64));
            bool packetTamperRejected = ExpectReason(
                () => FirstSoundOwnerGrantSyntheticVerifierV1.Verify(
                    envelope,
                    changedPacket,
                    trust),
                "owner_approval_binding_mismatch");

            byte[] signatureTamper = (byte[])envelope.Clone();
            signatureTamper[^3] = signatureTamper[^3] == (byte)'A' ? (byte)'B' : (byte)'A';
            bool signatureTamperRejected = ExpectOneOf(
                () => FirstSoundOwnerGrantSyntheticVerifierV1.Verify(
                    signatureTamper,
                    packet,
                    trust),
                "owner_approval_signature_invalid",
                "owner_approval_invalid");
            CryptographicOperations.ZeroMemory(signatureTamper);

            FirstSoundApprovalPacketV1 expiredPacket = Packet(Guid.NewGuid().ToString("D"));
            byte[] expiredEnvelope = Sign(
                signer,
                trust,
                expiredPacket,
                Guid.NewGuid().ToString("D"),
                now.AddMinutes(-10),
                now.AddMinutes(-5));
            bool expiredRejected;
            try
            {
                expiredRejected = ExpectReason(
                    () => FirstSoundOwnerGrantSyntheticVerifierV1.Verify(
                        expiredEnvelope,
                        expiredPacket,
                        trust),
                    "owner_approval_expired");
            }
            finally { CryptographicOperations.ZeroMemory(expiredEnvelope); }

            FirstSoundApprovalPacketV1 multiRunPacket = Packet(Guid.NewGuid().ToString("D"));
            byte[] multiRunEnvelope = Sign(
                signer,
                trust,
                multiRunPacket,
                Guid.NewGuid().ToString("D"),
                now.AddSeconds(-5),
                now.AddMinutes(5),
                maxRuns: 2);
            bool multiRunRejected;
            try
            {
                multiRunRejected = ExpectReason(
                    () => FirstSoundOwnerGrantSyntheticVerifierV1.Verify(
                        multiRunEnvelope,
                        multiRunPacket,
                        trust),
                    "owner_approval_binding_mismatch");
            }
            finally { CryptographicOperations.ZeroMemory(multiRunEnvelope); }

            FirstSoundApprovalPacketV1 tornPacket = Packet(Guid.NewGuid().ToString("D"));
            byte[] tornEnvelope = Sign(
                signer,
                trust,
                tornPacket,
                Guid.NewGuid().ToString("D"),
                now.AddSeconds(-5),
                now.AddMinutes(5));
            bool tornClaimBurnsGrant;
            try
            {
                SyntheticVerifiedFirstSoundOwnerGrantV1 tornVerified =
                    FirstSoundOwnerGrantSyntheticVerifierV1.Verify(
                        tornEnvelope,
                        tornPacket,
                        trust);
                string tornRoot = Path.Combine(syntheticRoot, "torn-claims");
                Directory.CreateDirectory(tornRoot);
                ProtectedAcl.ProtectDirectory(tornRoot);
                string tornPath = Path.Combine(
                    tornRoot,
                    tornVerified.ApprovalRequestId + ".claim.json");
                File.WriteAllBytes(tornPath, [0x7b]);
                ProtectedAcl.ProtectFile(tornPath);
                tornClaimBurnsGrant = ExpectReason(
                    () => new FirstSoundOwnerApprovalSyntheticClaimStoreV1(tornRoot)
                        .Consume(tornVerified),
                    "owner_approval_already_consumed_or_unknown");
            }
            finally { CryptographicOperations.ZeroMemory(tornEnvelope); }

            FirstSoundApprovalPacketV1 racePacket = Packet(Guid.NewGuid().ToString("D"));
            byte[] raceEnvelope = Sign(
                signer,
                trust,
                racePacket,
                Guid.NewGuid().ToString("D"),
                now.AddSeconds(-5),
                now.AddMinutes(5));
            bool oneRaceWinner;
            try
            {
                SyntheticVerifiedFirstSoundOwnerGrantV1 raceVerified =
                    FirstSoundOwnerGrantSyntheticVerifierV1.Verify(
                        raceEnvelope,
                        racePacket,
                        trust);
                string raceRoot = Path.Combine(syntheticRoot, "race-claims");
                Directory.CreateDirectory(raceRoot);
                ProtectedAcl.ProtectDirectory(raceRoot);
                int winners = 0;
                int rejected = 0;
                Parallel.For(0, 2, workerIndex =>
                {
                    try
                    {
                        _ = new FirstSoundOwnerApprovalSyntheticClaimStoreV1(raceRoot)
                            .Consume(raceVerified);
                        _ = workerIndex;
                        Interlocked.Increment(ref winners);
                    }
                    catch (GateS2Exception exception) when (
                        exception.Reason is "owner_approval_already_consumed_or_unknown" or
                            "owner_approval_claim_unknown")
                    {
                        Interlocked.Increment(ref rejected);
                    }
                });
                oneRaceWinner = winners == 1 && rejected == 1 &&
                    Directory.GetFiles(raceRoot, "*.claim.json").Length == 1;
            }
            finally { CryptographicOperations.ZeroMemory(raceEnvelope); }

            string nonSyntheticRoot = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "WvacTest",
                "first-sound-owner-approval");
            bool nonSyntheticRootRejected = ExpectReason(
                () => _ = new FirstSoundOwnerApprovalSyntheticClaimStoreV1(nonSyntheticRoot),
                "unsafe_synthetic_root");

            return durableRunId && replayRejected && secondGrantForPacketRejected &&
                   packetTamperRejected &&
                   signatureTamperRejected && expiredRejected && multiRunRejected &&
                   tornClaimBurnsGrant && oneRaceWinner && nonSyntheticRootRejected;
        }
        finally { CryptographicOperations.ZeroMemory(envelope); }
    }

    private static FirstSoundApprovalPacketV1 Packet(
        string approvalRequestId,
        string? preflightSha = null) => FirstSoundApprovalPacketV1.Create(
        approvalRequestId,
        new FirstSoundSourcePinsV1(
            new string('1', 40),
            new string('2', 40),
            new string('3', 40),
            new string('4', 40),
            new string('5', 40),
            new string('6', 40)),
        new FirstSoundArtifactPinsV1(
            new string('a', 64),
            new string('b', 64),
            new string('c', 64),
            new string('d', 64)),
        preflightSha ?? new string('e', 64));

    private static byte[] Sign(
        ECDsa signer,
        FirstSoundOwnerSyntheticTrustRootV1 trust,
        FirstSoundApprovalPacketV1 packet,
        string grantId,
        DateTimeOffset issued,
        DateTimeOffset expires,
        int maxRuns = 1)
    {
        FirstSoundOwnerGrantPayloadV1 grant = new()
        {
            GrantId = grantId,
            ApprovalRequestId = packet.ApprovalRequestId,
            PacketSha256 = packet.Sha256(),
            IssuedAtUtc = FormatUtc(issued),
            ExpiresAtUtc = FormatUtc(expires),
            MaxRuns = maxRuns,
        };
        byte[] payload = FirstSoundApprovalJsonV1.Serialize(grant);
        byte[] signature = signer.SignData(
            payload,
            HashAlgorithmName.SHA256,
            DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        try
        {
            return FirstSoundApprovalJsonV1.Serialize(new FirstSoundOwnerGrantEnvelopeV1
            {
                VerificationKeyIdSha256 = trust.VerificationKeyIdSha256,
                Grant = grant,
                SignatureBase64 = Convert.ToBase64String(signature),
            });
        }
        finally
        {
            CryptographicOperations.ZeroMemory(payload);
            CryptographicOperations.ZeroMemory(signature);
        }
    }

    private static bool ExpectReason(Action action, string reason)
    {
        try { action(); }
        catch (GateS2Exception exception) when (exception.Reason == reason) { return true; }
        return false;
    }

    private static bool ExpectOneOf(Action action, params string[] reasons)
    {
        try { action(); }
        catch (GateS2Exception exception) when (reasons.Contains(exception.Reason)) { return true; }
        return false;
    }

    private static string FormatUtc(DateTimeOffset value) =>
        value.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", CultureInfo.InvariantCulture);
}
