using Wvac.ProofOperator;

namespace Wvac.FirstSoundGateS2;

// Keep one namespace lease throughout the candidate observation. Revalidation must not request
// another oplock on the same directory and introduce replacement namespace custody.
internal sealed class WitnessedCandidateIdentityReader : IFixedFileIdentityReader
{
    private readonly IFixedFileIdentityReader _files;
    private readonly IDirectoryNamespaceLeaseFactory _namespaces;

    internal WitnessedCandidateIdentityReader() : this(new WindowsFixedFileIdentityReader(),
        new WindowsDirectoryNamespaceLeaseFactory()) { }

    internal WitnessedCandidateIdentityReader(IFixedFileIdentityReader files, IDirectoryNamespaceLeaseFactory namespaces)
    {
        _files = files ?? throw new ArgumentNullException(nameof(files));
        _namespaces = namespaces ?? throw new ArgumentNullException(nameof(namespaces));
    }

    public IFixedFileIdentityLease OpenVerified(FixedBindingPath binding)
    {
        if (binding.Kind != FixedBindingPathKind.ExactDirectoryMembership)
            return _files.OpenVerified(binding);
        IFixedFileIdentityLease? directory = null;
        IDirectoryNamespaceLease? names = null;
        try
        {
            directory = _files.OpenVerified(new(binding.LogicalId, binding.Path, FixedBindingPathKind.Directory));
            FixedFileIdentity observed = directory.Identity;
            if (observed.LogicalId != binding.LogicalId || observed.Kind != FixedBindingPathKind.Directory ||
                (observed.Attributes & (uint)FileAttributes.ReparsePoint) != 0)
                throw new GateS2Exception("candidate_identity_invalid");
            names = _namespaces.Acquire(binding.Path);
            string membership = WindowsFixedFileIdentityReader.ReadExactDirectoryMembership(binding.Path).Sha256;
            if (membership != binding.ExpectedMembershipSha256 || names.IsBreakRequested || !directory.ConfirmCurrent())
                throw new GateS2Exception("candidate_namespace_invalid");
            FixedFileIdentity identity = new(observed.LogicalId, binding.Kind, observed.VolumeSerialNumber,
                observed.FileIndex, observed.Length, observed.LastWriteFileTime, observed.Attributes, membership);
            NamespaceIdentityLease result = new(directory, names, binding, identity);
            directory = null;
            names = null;
            if (!result.ConfirmCurrent())
            {
                result.Dispose();
                throw new GateS2Exception("candidate_namespace_invalid");
            }
            return result;
        }
        catch
        {
            names?.Dispose();
            directory?.Dispose();
            throw;
        }
    }

    private sealed class NamespaceIdentityLease(IFixedFileIdentityLease directory,
        IDirectoryNamespaceLease names, FixedBindingPath binding, FixedFileIdentity identity) : IFixedFileIdentityLease
    {
        private bool _invalid;
        private bool _disposed;
        public FixedFileIdentity Identity => identity;
        public Task BreakRequested => names.BreakRequested;
        public CancellationToken BreakCancellationToken => names.BreakCancellationToken;
        public bool IsBreakRequested => names.IsBreakRequested;
        public bool ConfirmCurrent()
        {
            if (_disposed || _invalid) return false;
            try
            {
                if (names.IsBreakRequested || !directory.ConfirmCurrent() ||
                    WindowsFixedFileIdentityReader.ReadExactDirectoryMembership(binding.Path).Sha256 != identity.Sha256 ||
                    names.IsBreakRequested)
                {
                    _invalid = true;
                    return false;
                }
                return true;
            }
            catch { _invalid = true; return false; }
        }
        public void Dispose()
        {
            if (_disposed) return;
            _disposed = true;
            names.Dispose();
            directory.Dispose();
        }
    }
}