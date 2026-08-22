namespace Wvac.ProofOperator;

/// <summary>
/// Tracks only uncertainty owned by the current operator process. Durable
/// mutation and restoration state remains exclusively in the authenticated
/// protected-receipt journal.
/// </summary>
internal sealed class ProductionEphemeralProcessSafetyState : IEphemeralProcessSafetyReader
{
    private readonly object _gate = new();
    private int _activeProcessScopes;
    private int _unboundMutationScopes;
    private bool _processUncertain;
    private bool _mutationUncertain;

    public EphemeralProcessSafetyState Read()
    {
        lock (_gate)
        {
            return new EphemeralProcessSafetyState(
                ReadSucceeded: true,
                MutationMayHaveOccurred: _mutationUncertain || _unboundMutationScopes != 0,
                ProcessMayBeAlive: _processUncertain || _activeProcessScopes != 0);
        }
    }

    /// <summary>
    /// Must be acquired before child creation is attempted. The scope may be
    /// confirmed only after either no child was created or the assigned Job was
    /// proved to contain zero descendants and all process handles were closed.
    /// </summary>
    internal ProcessActivity BeginProcessActivity()
    {
        lock (_gate)
        {
            checked
            {
                _activeProcessScopes++;
            }
        }

        return new ProcessActivity(this);
    }

    /// <summary>
    /// Must be acquired immediately after the matching mutation-start record is
    /// durable and before the external action. The scope may be confirmed only
    /// after the action's exact selector/outcome is durable and a fresh replay
    /// authenticates that binding.
    /// </summary>
    internal MutationActivity BeginMutationActivity()
    {
        lock (_gate)
        {
            checked
            {
                _unboundMutationScopes++;
            }
        }

        return new MutationActivity(this);
    }

    internal void MarkProcessUncertain()
    {
        lock (_gate)
        {
            _processUncertain = true;
        }
    }

    internal void MarkMutationUncertain()
    {
        lock (_gate)
        {
            _mutationUncertain = true;
        }
    }

    private void EndProcessActivity(bool containmentProved)
    {
        lock (_gate)
        {
            if (_activeProcessScopes <= 0)
            {
                _processUncertain = true;
                return;
            }

            _activeProcessScopes--;
            if (!containmentProved)
            {
                _processUncertain = true;
            }
        }
    }

    private void EndMutationActivity(bool durableBindingProved)
    {
        lock (_gate)
        {
            if (_unboundMutationScopes <= 0)
            {
                _mutationUncertain = true;
                return;
            }

            _unboundMutationScopes--;
            if (!durableBindingProved)
            {
                _mutationUncertain = true;
            }
        }
    }

    internal sealed class ProcessActivity : IDisposable
    {
        private ProductionEphemeralProcessSafetyState? _owner;

        internal ProcessActivity(ProductionEphemeralProcessSafetyState owner)
        {
            _owner = owner;
        }

        internal void ConfirmNotCreatedOrDescendantsZero()
        {
            ProductionEphemeralProcessSafetyState owner = TakeOwner();
            owner.EndProcessActivity(containmentProved: true);
        }

        public void Dispose()
        {
            ProductionEphemeralProcessSafetyState? owner = Interlocked.Exchange(
                ref _owner,
                null);
            owner?.EndProcessActivity(containmentProved: false);
        }

        private ProductionEphemeralProcessSafetyState TakeOwner() =>
            Interlocked.Exchange(ref _owner, null) ??
            throw new InvalidOperationException("The process activity is already closed.");
    }

    internal sealed class MutationActivity : IDisposable
    {
        private ProductionEphemeralProcessSafetyState? _owner;

        internal MutationActivity(ProductionEphemeralProcessSafetyState owner)
        {
            _owner = owner;
        }

        internal void ConfirmDurablyBoundToJournal()
        {
            ProductionEphemeralProcessSafetyState owner = TakeOwner();
            owner.EndMutationActivity(durableBindingProved: true);
        }

        public void Dispose()
        {
            ProductionEphemeralProcessSafetyState? owner = Interlocked.Exchange(
                ref _owner,
                null);
            owner?.EndMutationActivity(durableBindingProved: false);
        }

        private ProductionEphemeralProcessSafetyState TakeOwner() =>
            Interlocked.Exchange(ref _owner, null) ??
            throw new InvalidOperationException("The mutation activity is already closed.");
    }
}

internal static class ProductionEphemeralProcessSafetyStateSelfTests
{
    internal static bool Run()
    {
        try
        {
            ProductionEphemeralProcessSafetyState clean = new();
            Require(clean.Read() == new EphemeralProcessSafetyState(
                ReadSucceeded: true,
                MutationMayHaveOccurred: false,
                ProcessMayBeAlive: false));

            using (ProductionEphemeralProcessSafetyState.ProcessActivity process =
                   clean.BeginProcessActivity())
            {
                Require(clean.Read().ProcessMayBeAlive);
                process.ConfirmNotCreatedOrDescendantsZero();
            }
            Require(!clean.Read().ProcessMayBeAlive);

            using (ProductionEphemeralProcessSafetyState.MutationActivity mutation =
                   clean.BeginMutationActivity())
            {
                Require(clean.Read().MutationMayHaveOccurred);
                mutation.ConfirmDurablyBoundToJournal();
            }
            Require(!clean.Read().MutationMayHaveOccurred);

            ProductionEphemeralProcessSafetyState uncertainProcess = new();
            uncertainProcess.BeginProcessActivity().Dispose();
            Require(uncertainProcess.Read().ProcessMayBeAlive);

            ProductionEphemeralProcessSafetyState uncertainMutation = new();
            uncertainMutation.BeginMutationActivity().Dispose();
            Require(uncertainMutation.Read().MutationMayHaveOccurred);

            ProductionEphemeralProcessSafetyState nested = new();
            using ProductionEphemeralProcessSafetyState.ProcessActivity first =
                nested.BeginProcessActivity();
            using ProductionEphemeralProcessSafetyState.ProcessActivity second =
                nested.BeginProcessActivity();
            first.ConfirmNotCreatedOrDescendantsZero();
            Require(nested.Read().ProcessMayBeAlive);
            second.ConfirmNotCreatedOrDescendantsZero();
            Require(!nested.Read().ProcessMayBeAlive);

            clean.MarkProcessUncertain();
            clean.MarkMutationUncertain();
            Require(clean.Read().ProcessMayBeAlive);
            Require(clean.Read().MutationMayHaveOccurred);
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static void Require(bool value)
    {
        if (!value)
        {
            throw new InvalidOperationException();
        }
    }
}
