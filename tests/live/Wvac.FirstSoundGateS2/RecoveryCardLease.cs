namespace Wvac.FirstSoundGateS2;

internal sealed class RecoveryCardLease : IDisposable
{
    private readonly Mutex _mutex;
    private bool _acquired;

    internal RecoveryCardLease(string runId)
    {
        string digest = RecoveryCard.Sha256Hex(System.Text.Encoding.UTF8.GetBytes(
            "WVAC_FIRST_SOUND_CARD_LOCK_V1\0" + RecoveryCard.RequireRunId(runId)));
        _mutex = new Mutex(false, "Local\\WVAC_FirstSound_GateS2_" + digest);
        try
        {
            _acquired = _mutex.WaitOne(0);
        }
        catch (AbandonedMutexException)
        {
            _acquired = true;
        }
        if (!_acquired)
        {
            _mutex.Dispose();
            throw new GateS2Exception("card_busy");
        }
    }

    public void Dispose()
    {
        if (_acquired)
        {
            _mutex.ReleaseMutex();
            _acquired = false;
        }
        _mutex.Dispose();
    }
}
