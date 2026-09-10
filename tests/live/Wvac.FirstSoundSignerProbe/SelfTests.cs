namespace Wvac.FirstSoundSignerProbe;

internal static class SelfTests
{
    internal static int Run()
    {
        int count = P256QueryTests.Run() + ResidualInspectionTests.Run() + ResidualRecoveryTests.Run();
        Check(new FakeBackend(), r => r.CapabilityVerdict == "PASS" && r.Cleanup == "absent");
        foreach (string point in new[] { "preflight", "create", "configure", "finalize", "readback",
                     "silent-before", "cancel", "approve", "silent-after" })
        {
            FakeBackend fake = new() { FailAt = point };
            Check(fake, r => r.CapabilityVerdict != "PASS" &&
                fake.Deletes == (point is "preflight" or "create" ? 0 : 1));
        }
        foreach (SignStage stage in Enum.GetValues<SignStage>())
        {
            FakeBackend fake = new() { WrongResultAt = stage };
            Check(fake, r => r.CapabilityVerdict == "FAIL" && fake.Deletes == 1 &&
                fake.Signed.Count == (int)stage + 1);
        }
        Check(new FakeBackend { FailAt = "delete" }, r => r.CapabilityVerdict != "PASS" &&
            r.Cleanup == "unknown" && r.RetryProhibited);
        Check(new FakeBackend { FailAt = "absence" }, r => r.CapabilityVerdict != "PASS" &&
            r.Cleanup == "unknown" && r.RetryProhibited);
        Check(new FakeBackend { Residue = true }, r => r.CapabilityVerdict != "PASS" &&
            r.Cleanup == "present" && r.RetryProhibited);
        FakeBackend childUnknown = new() { ChildUncertain = true };
        Check(childUnknown, r => r.CapabilityVerdict == "FAIL" && r.Reason == "child_exit_unknown" &&
            r.Cleanup == "unknown" && r.CleanupReason == "child_exit_unknown" && childUnknown.Deletes == 0);
        if (!NativeKey.IsExecutionContextAllowed(true, true, false) ||
            NativeKey.IsExecutionContextAllowed(true, true, true) ||
            NativeKey.IsExecutionContextAllowed(false, true, false) ||
            NativeKey.IsExecutionContextAllowed(true, false, false))
            throw new Exception("execution context guard failed");
        count++;
        FakeBackend once = new();
        Probe onceProbe = new(once);
        onceProbe.Run();
        try { onceProbe.Run(); throw new Exception("repeat accepted"); }
        catch (InvalidOperationException) { count++; }
        const string valid = "{\"Stage\":\"silent-before\",\"Status\":2148073506," +
            "\"SignatureLength\":0,\"Verified\":false,\"KeyMatched\":true,\"Api\":\"sign\"}";
        if (ChildProcess.Parse(valid).Status != Probe.SilentContext) throw new Exception("valid wire rejected");
        count++;
        foreach (string invalid in new[] { valid + valid, valid.Replace("{", "{\"Status\":0,"),
                     valid.Replace("{", "{\"Extra\":true,"), valid.Replace("\"Api\":\"sign\"", "\"Api\":[]"),
                     "[]", new string('x', 4097) })
        {
            bool rejected = false;
            try { ChildProcess.Parse(invalid); }
            catch (Exception error) when (error is ProbeFailure or System.Text.Json.JsonException)
            { rejected = true; }
            if (!rejected) throw new Exception("invalid child wire accepted");
            count++;
        }
        // Call the same pure policy checks that NativeKey.ReadBack uses.
        foreach ((string property, uint expected) in new (string, uint)[]
                 { ("Export Policy", 0), ("Key Usage", 2), ("Key Type", 0), ("Length", 256) })
        {
            NativeKey.RequireDword(property, expected, expected);
            count++;
            FakeBackend policy = new() { ReadBackCheck = () =>
                NativeKey.RequireDword(property, expected, expected + 1) };
            Check(policy, r => r.Reason == "key_policy_readback_mismatch" && r.NativeStatus is null &&
                r.PropertyFailure == new ProbePropertyFailure(property, expected, expected + 1) &&
                policy.Signed.Count == 0 && policy.Deletes == 1 && r.AbsenceObservation == "absent");
        }
        NativeKey.RequireUiPolicy([1, 0, 0, 0, 2, 0, 0, 0]);
        count++;
        foreach ((byte[] value, string property, uint expected, uint actual) in
                 new (byte[], string, uint, uint)[]
                 {
                     (new byte[7], "UI Policy.HeaderLength", 8, 7),
                     (new byte[] { 0, 0, 0, 0, 2, 0, 0, 0 }, "UI Policy.Version", 1, 0),
                     (new byte[] { 1, 0, 0, 0, 0, 0, 0, 0 }, "UI Policy.Flags", 2, 0),
                 })
        {
            FakeBackend policy = new() { ReadBackCheck = () => NativeKey.RequireUiPolicy(value) };
            Check(policy, r => r.Reason == "ui_policy_readback_mismatch" &&
                r.PropertyFailure == new ProbePropertyFailure(property, expected, actual) &&
                policy.Signed.Count == 0 && policy.Deletes == 1);
        }
        Check(new FakeBackend { FailAt = "delete" }, r => r.CapabilityVerdict == "FAIL" &&
            r.Cleanup == "unknown" && r.CleanupReason == "delete" &&
            r.CleanupStatus == "0x80090020" && r.AbsenceObservation == "absent");
        Check(new FakeBackend { FailAt = "delete", Residue = true }, r => r.CapabilityVerdict == "FAIL" &&
            r.Cleanup == "unknown" && r.AbsenceObservation == "present");
        Check(new FakeBackend { FailAt = "delete", AbsenceFails = true }, r =>
            r.CleanupStatus == "0x80090020" && r.AbsenceObservation == "unknown" &&
            r.AbsenceReason == "exact_key_absence_unknown" && r.AbsenceStatus == "0x80090009");
        Check(new FakeBackend
        {
            FailAt = "delete", AbsenceFails = true,
            ReadBackCheck = () => NativeKey.RequireDword("Key Usage", 2, 0),
        }, r => r.Reason == "key_policy_readback_mismatch" && r.NativeStatus is null &&
            r.PropertyFailure == new ProbePropertyFailure("Key Usage", 2, 0) &&
            r.CleanupStatus == "0x80090020" && r.AbsenceStatus == "0x80090009" &&
            r.SignAttempts.Count == 0);
        Check(new FakeBackend { FailAt = "preflight" }, r => r.AbsenceObservation == "not_checked");
        Check(new FakeBackend { ReadBackCheck = () => throw new ProbeFailure("property_read",
            0x80090029, new("Key Usage", null, null)) }, r => r.NativeStatus == "0x80090029" &&
            r.PropertyFailure == new ProbePropertyFailure("Key Usage", null, null) && r.SignAttempts.Count == 0);
        return count;

        void Check(FakeBackend fake, Func<ProbeResult, bool> predicate)
        {
            ProbeResult result = new Probe(fake).Run();
            if (!predicate(result) || fake.Deletes > 1 || result.ProductionAuthority != "NOT_PROVEN")
                throw new Exception("probe boundary test failed");
            count++;
        }
    }

    private sealed class FakeBackend : IProbeBackend
    {
        internal string? FailAt;
        internal SignStage? WrongResultAt;
        internal bool Residue;
        internal bool ChildUncertain;
        internal bool AbsenceFails;
        internal Action? ReadBackCheck;
        internal int Deletes;
        internal List<SignStage> Signed = [];
        public bool OwnsKey { get; private set; }
        public bool CreationAttempted { get; private set; }
        public void Preflight() => Step("preflight");
        public void Create()
        {
            CreationAttempted = true;
            Step("create");
            OwnsKey = true;
        }
        public void Configure() => Step("configure");
        public void FinalizeKey() => Step("finalize");
        public void ReadBack() { Step("readback"); ReadBackCheck?.Invoke(); }
        public SignResult SignInFreshProcess(SignStage stage)
        {
            Signed.Add(stage);
            if (ChildUncertain) throw new ProbeFailure("child_exit_unknown");
            Step(Probe.StageName(stage));
            uint status = stage switch
            {
                SignStage.Cancel => Probe.UserCancelled,
                SignStage.Approve => 0,
                _ => Probe.SilentContext,
            };
            if (WrongResultAt == stage) status = stage == SignStage.Approve ? Probe.SilentContext : 0;
            return new(Probe.StageName(stage), status, status == 0 ? 64 : 0,
                status == 0, true, "sign");
        }
        public void DeleteOwnedKey()
        {
            if (ChildUncertain) throw new ProbeFailure("child_exit_unknown");
            Deletes++; Step("delete"); OwnsKey = false;
        }
        public bool IsAbsent()
        {
            if (AbsenceFails) throw new ProbeFailure("exact_key_absence_unknown", 0x80090009);
            Step("absence");
            return !Residue && !ChildUncertain;
        }
        private void Step(string stage)
        {
            if (FailAt == stage) throw new ProbeFailure(stage, 0x80090020);
        }
    }
}
