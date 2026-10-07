using System.Reflection;
using Wvac.ProtectedReceipts;

namespace Wvac.ProofOperator;

// Fixed type reference; does not load a caller-selected assembly or widen receipt access.
internal static class WitnessedProductModuleSource
{
    internal static Assembly ProtectedReceipts => typeof(ReceiptOperatorFacade).Assembly;
}
