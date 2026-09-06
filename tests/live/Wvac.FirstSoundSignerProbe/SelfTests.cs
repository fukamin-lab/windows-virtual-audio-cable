namespace Wvac.FirstSoundSignerProbe;

internal static class SelfTests
{
    internal static int Run()
    {
        int count = P256QueryTests.Run();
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
        public void ReadBack() => Step("readback");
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
        public bool IsAbsent() { Step("absence"); return !Residue && !ChildUncertain; }
        private void Step(string stage)
        {
            if (FailAt == stage) throw new ProbeFailure(stage, 0x80090020);
        }
    }
}
