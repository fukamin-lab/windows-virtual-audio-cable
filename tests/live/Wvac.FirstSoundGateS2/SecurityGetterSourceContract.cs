using Wvac.ProofOperator;

namespace Wvac.FirstSoundGateS2;

// Declared producer inputs only; this is not a held dependency closure or an executable/native issuer.
internal static class SecurityGetterSourceContract
{
    internal const string Domain = "WVAC_SECURITY_GETTER_SOURCE_CONTRACT_V1";
    internal static FixedProcessRequest Request() => FixedProcessCatalog.Create(FixedProcessOperation.CollectWitnessedSecurityData);
    internal static IReadOnlyList<string> ProjectFiles => Array.AsReadOnly(new[] {
        "tools/Get-WvacSecurityReadbackData.ps1", "tools/security-readback/SecurityReadbackProjection.psm1",
        "out/security-readback-native/Release/Wvac.SecurityReadback.Native.dll" });
    internal static IReadOnlyList<string> WindowsFiles => Array.AsReadOnly(new[] {
        "System32/WindowsPowerShell/v1.0/powershell.exe", "System32/WindowsPowerShell/v1.0/powershell.exe.config",
        "System32/WindowsPowerShell/v1.0/Modules/Microsoft.PowerShell.Utility/Microsoft.PowerShell.Utility.psd1",
        "System32/WindowsPowerShell/v1.0/Modules/Microsoft.PowerShell.Utility/Microsoft.PowerShell.Utility.psm1",
        "System32/WindowsPowerShell/v1.0/Modules/CimCmdlets/CimCmdlets.psd1", "System32/bcdedit.exe",
        "System32/kernel32.dll", "System32/ntdll.dll", "System32/mscoree.dll",
        "Microsoft.NET/Framework64/v4.0.30319/clr.dll", "Microsoft.NET/Framework64/v4.0.30319/mscorlib.dll" });
    internal static IReadOnlyList<string> RemainingClosureObligations => Array.AsReadOnly(new[] {
        "powershell_clr4_loader_configuration_and_continuous_namespaces",
        "gac_bound_utility_automation_cimcmdlets_infrastructure_assemblies",
        "native_mi_bcdedit_loader_and_documented_windows_provider_boundary",
        "loaded_clr4_helper_association_and_fixed_producer_source_binding",
        "independent_security_catalog_session_job_before_after_stop_origin_issuer" });
    internal static bool NativeCollectorConnected => false;
    internal static bool DeclaredPathsAreHeldClosure => false;
}
