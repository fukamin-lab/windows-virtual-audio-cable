import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);
const projectRoot = fileURLToPath(new URL("../", import.meta.url));
const scriptPath = fileURLToPath(
  new URL("../tools/Get-WvacV1Readiness.ps1", import.meta.url),
);
const source = await readFile(scriptPath, "utf8");

test("readiness uses exact pinned tools and fixed target identity", () => {
  assert.match(source, /Microsoft\.Windows\.WDK\.x64\.10\.0\.26100\.6584/);
  assert.match(source, /Microsoft\.Windows\.SDK\.CPP\.10\.0\.26100\.6584/);
  assert.match(source, /c\\tools\\10\.0\.26100\.0\\x64\\devgen\.exe/);
  assert.match(source, /c\\bin\\10\.0\.26100\.0\\x86\\Inf2Cat\.exe/);
  assert.match(source, /c\\bin\\10\.0\.26100\.0\\x64\\signtool\.exe/);
  assert.match(source, /AD37B38853566B750BF4B6CB21EEFE771E567E6CDB9C7A79C716A0E64BD23170/);
  assert.match(source, /B594728D38B271979367ABC8060A971B8E42422738009BE126710B1F5DD0FCBC/);
  assert.match(source, /010B6A17FD7803E3FC74AF1F2E89BBD2BD225AAB5F3368F4ED7D7EA4A09EB287/);
  assert.match(source, /731F25E1E30EE649307CB47BB9D0F2051C2CB8A14A35F62BBDBDF377C65D954F/);
  assert.match(source, /EE8CEA668F2B76CE5417739C1EB664F6ECFA26A926AA161E946306BE71C22B2F/);
  assert.match(source, /EAF3CD955B8275F79967E05D7704A876877C7B50EDDA8849F4FC1B3D2825AA5C/);
  assert.match(source, /Root\\FukaminVirtualAudioCable/);
  assert.match(source, /VirtualAudioCable\.inf/);
  assert.match(source, /wvac\.sys/);
  assert.match(source, /wvac\.cat/);
});

test("readiness is read-only and does not expose opaque identities", () => {
  const forbidden = [
    /New-SelfSignedCertificate/i,
    /Import-Certificate/i,
    /Export-(?:Certificate|PfxCertificate)/i,
    /Remove-Item/i,
    /Copy-Item/i,
    /New-Item/i,
    /Set-Item/i,
    /Set-ItemProperty/i,
    /Set-Content/i,
    /Set-CimInstance|Invoke-CimMethod/i,
    /New-Service|Set-Service|Start-Service|Stop-Service|Restart-Service/i,
    /Set-SecureBootUEFI/i,
    /Enable-BitLocker|Disable-BitLocker|Suspend-BitLocker|Resume-BitLocker/i,
    /Add-BitLockerKeyProtector|Remove-BitLockerKeyProtector/i,
    /['"]\/(?:set|deletevalue|copy|create|delete|default|displayorder|timeout|bootsequence)['"]/i,
    /manage-bde(?:\.exe)?\s+-(?:protectors|off|on)/i,
    /pnputil(?:\.exe)?\s+\/(?:add|delete|remove)/i,
    /Enable-PnpDevice|Disable-PnpDevice/i,
    /devgen(?:\.exe)?\s+\/add/i,
    /signtool(?:\.exe)?['"]?\s+sign/i,
    /certutil(?:\.exe)?['"]?\s+-(?:addstore|delstore|importpfx)/i,
    /reg(?:\.exe)?['"]?\s+(?:add|delete)/i,
    /Restart-Computer|shutdown(?:\.exe)?/i,
    /PolicyConfig|Set-AudioDevice/i,
    /InstanceId|EndpointId|PublishedName|DriverVersion/i,
    /Get-WindowsDriver|Get-AuthenticodeSignature/i,
  ];
  for (const pattern of forbidden) {
    assert.doesNotMatch(source, pattern);
  }
  assert.match(source, /mutatesSystem\s*=\s*\$false/);
  assert.match(source, /ConvertTo-Json -Compress/);
  assert.match(source, /\$WarningPreference\s*=\s*'SilentlyContinue'/);
  assert.match(source, /\$InformationPreference\s*=\s*'SilentlyContinue'/);
  assert.match(source, /\$ProgressPreference\s*=\s*'SilentlyContinue'/);
});

test("readiness distinguishes unknown security state from false", () => {
  assert.match(source, /\$isWindowsHost\s*=\s*\$env:OS/);
  assert.doesNotMatch(source, /\$isWindows(?![A-Za-z0-9_])/i);
  assert.match(source, /root\\Microsoft\\Windows\\DeviceGuard/);
  assert.match(source, /return \$null/);
  assert.match(source, /ProductType/);
  assert.match(source, /processor\.Architecture\s+-eq\s+9/);
  assert.match(source, /processor\.AddressWidth\s+-eq\s+64/);
  assert.match(source, /Get-ItemProperty[\s\S]+?PSObject\.Properties\['PendingFileRenameOperations'\]/);
  assert.match(source, /IsNullOrWhiteSpace/);
  assert.match(source, /pendingFileRenameElements/);
  assert.match(source, /pendingFileRenameOperationCount/);
  assert.match(source, /pendingFileRenameElements\.Count % 2 -eq 0/);
  assert.match(source, /pendingFileRenameReadSucceeded\s*=\s*\$pendingFileRenamePairsValid/);
  assert.doesNotMatch(source, /pendingFileRenameCount/);
  assert.match(source, /pendingFileRenameReadSucceeded/);
  assert.match(source, /pendingRebootReadSucceeded/);
  assert.doesNotMatch(source, /Get-ItemPropertyValue|ErrorAction SilentlyContinue/);
  assert.doesNotMatch(source, /readyForInstall|testSigningBooted/);
  assert.match(source, /installReadinessStatus\s*=\s*'not_executed'/);
  assert.match(source, /manualSigningPrechecksStatus\s*=\s*if/);
});

test("readiness uses exact bounded security and residue readbacks", () => {
  assert.equal((source.match(/&\s*\$bcdedit/g) ?? []).length, 1);
  assert.match(source, /&\s*\$bcdedit\s+'\/enum'\s+'\{current\}'/);
  assert.match(
    source,
    /Get-BcdBooleanElement -Text \$bcdText -Name 'testsigning'/,
  );
  assert.match(
    source,
    /Get-BcdBooleanElement -Text \$bcdText -Name 'nointegritychecks'/,
  );
  assert.match(source, /ElementPresent = \$false[\s\S]+?Value = \$null/);
  assert.match(source, /ElementPresent = \$true[\s\S]+?Value = \$value/);
  assert.match(source, /'\^\(\?i:no\|off\|false\|0\)\$'/);
  assert.match(source, /NtQuerySystemInformation\(\s*103,/);
  assert.match(source, /\$codeIntegrityOptions -band 0x2/);
  assert.match(source, /\$codeIntegrityOptions -band 0x400/);
  assert.match(source, /\$codeIntegrityOptions -band 0x800/);
  assert.match(source, /\$codeIntegrityOptions -band 0x1000/);
  assert.match(source, /SecurityServicesConfigured/);
  assert.match(source, /SecurityServicesRunning/);
  assert.match(source, /CodeIntegrityPolicyEnforcementStatus/);
  assert.match(source, /PSObject\.Properties\['CodeIntegrityPolicyEnforcementStatus'\]/);
  assert.match(source, /PSObject\.Properties\['EncryptionPercentage'\]/);
  assert.match(source, /PSObject\.Properties\['KeyProtector'\]/);
  assert.match(source, /PSObject\.Properties\['KeyProtectorType'\]/);
  assert.match(source, /-ieq 'RecoveryPassword'/);
  assert.match(
    source,
    /bitLockerRecoveryPasswordProtectorReadSucceeded\s*=\s*\[bool\]\(\s*\$null -ne \$bitLockerRecoveryPasswordProtectorCount/,
  );
  assert.match(
    source,
    /bitLockerRecoveryPasswordProtectorCount\s*=\s*Get-NullableCheck/,
  );
  assert.doesNotMatch(source, /\[int\]\$deviceGuard\./);
  assert.doesNotMatch(source, /\[(?:int|string)\]\$bitLockerVolume\./);
  assert.match(source, /Win32_SystemDriver -Filter "Name='wvac'"/);
  assert.match(source, /CurrentControlSet\\Services\\wvac/);
  assert.match(source, /virtualaudiocable\.inf_\*/);
  assert.match(source, /System32\\drivers\\wvac\.sys/);
  assert.match(source, /targetCertificateSelectorKnown\s*=\s*\$false/);
  assert.match(source, /targetCertificateCount\s*=\s*\$null/);
  assert.match(source, /targetCertificatePrivateKeyCount\s*=\s*\$null/);
  assert.match(
    source,
    /\$storeNames\s*=\s*@\('My', 'Root', 'TrustedPublisher'\)/,
  );
  assert.equal(
    (source.match(/Cert:\\LocalMachine\\/g) ?? []).length,
    1,
  );
  assert.match(
    source,
    /\$subjectPattern\s*=\s*'\^CN=WVAC Test ' \+ \$runIdPattern \+ '\$'/,
  );
  assert.match(
    source,
    /\$friendlyNamePattern\s*=\s*'\^WVAC Test ' \+ \$runIdPattern \+ '\$'/,
  );
  assert.match(source, /PSObject\.Properties\['Subject'\]/);
  assert.match(source, /PSObject\.Properties\['FriendlyName'\]/);
  assert.match(source, /PSObject\.Properties\['RawData'\]/);
  assert.match(source, /PSObject\.Properties\['HasPrivateKey'\]/);
  assert.match(source, /\[Security\.Cryptography\.SHA256\]::Create\(\)/);
  assert.match(
    source,
    /ComputeHash\(\[byte\[\]\]\$rawDataProperty\.Value\)/,
  );
  const familySummarySource = source.slice(
    source.indexOf("function Get-LegacyTestCertificateFamilySummary"),
    source.indexOf("$isWindowsHost ="),
  );
  assert.doesNotMatch(familySummarySource, /SHA256\]::HashData|Get-FileHash/);
  assert.match(
    source,
    /legacyTestCertificateFamilySummary\s*=\s*Get-NullableCheck/,
  );
  assert.match(
    source,
    /legacyTestCertificateFamilyReadSucceeded\s*=\s*\[bool\]\(\s*\$null -ne \$legacyTestCertificateFamilySummary/,
  );
  const cleanTargetSource = source.slice(
    source.indexOf("$cleanTarget ="),
    source.indexOf("$manualSigningPrechecksStatus ="),
  );
  assert.doesNotMatch(cleanTargetSource, /legacyTestCertificate/);
  assert.match(source, /\$targetServiceCount -eq 0/);
  assert.match(source, /\$targetServiceKeyPresent -eq \$false/);
  assert.match(source, /\$targetDriverStoreFolderCount -eq 0/);
  assert.match(source, /\$targetLegacyDriverBinaryPresent -eq \$false/);
  assert.match(source, /\$pendingReboot -eq \$false/);
  assert.match(source, /root\\cimv2\\Security\\MicrosoftVolumeEncryption/);
  assert.match(source, /Win32_EncryptableVolume/);
  assert.match(source, /WVAC_BITLOCKER_VOLUME_IDENTITY_V1/);
  assert.match(source, /bitLockerVolumeIdentityReadSucceeded/);
  assert.match(source, /bitLockerVolumeIdentitySha256/);
  assert.doesNotMatch(source, /DeviceID\s*=\s*\$deviceId/);
  assert.match(source, /root\\CIMV2\\Security\\MicrosoftTpm/);
  assert.match(source, /Win32_Tpm/);
  assert.match(source, /SpecVersion/);
  assert.match(source, /Microsoft Platform Crypto Provider/);
  assert.match(source, /NCryptOpenStorageProvider/);
  assert.match(source, /NCryptIsAlgSupported/);
  assert.match(source, /ECDSA_P256/);
});

test(
  "readiness emits one fixed privacy-safe JSON object without requiring elevation",
  { skip: process.platform !== "win32" },
  async () => {
    const childEnv = { ...process.env };
    delete childEnv.PSModulePath;
    const powershell = join(
      process.env.SystemRoot,
      "System32",
      "WindowsPowerShell",
      "v1.0",
      "powershell.exe",
    );
    const { stdout, stderr } = await execFileAsync(
      powershell,
      [
        "-NoLogo",
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-File",
        scriptPath,
      ],
      {
        cwd: projectRoot,
        encoding: "utf8",
        maxBuffer: 256 * 1024,
        windowsHide: true,
        env: childEnv,
      },
    );

    assert.equal(stderr.trim(), "");
    const lines = stdout.trim().split(/\r?\n/u);
    assert.equal(lines.length, 1);
    const report = JSON.parse(lines[0]);
    assert.deepEqual(Object.keys(report), [
      "code",
      "platformReady",
      "administrator",
      "devgenReady",
      "inf2catReady",
      "signtoolReady",
      "pnputilPresent",
      "toolsReady",
      "packagePresent",
      "packageMatchesX64Build",
      "targetDeviceCount",
      "targetDriverPackageCount",
      "targetServiceCount",
      "targetServiceKeyPresent",
      "targetDriverStoreFolderCount",
      "targetLegacyDriverBinaryPresent",
      "targetCertificateSelectorKnown",
      "targetCertificateCount",
      "targetCertificatePrivateKeyCount",
      "legacyTestCertificateFamilyReadSucceeded",
      "legacyTestCertificateStoreEntryCount",
      "legacyTestCertificateUniquePublicCount",
      "legacyTestCertificatePrivateKeyCount",
      "tpm20ReadSucceeded",
      "tpm20Present",
      "platformCryptoProviderReadSucceeded",
      "platformCryptoProviderPresent",
      "platformCryptoProviderP256Supported",
      "secureBootReadSucceeded",
      "secureBoot",
      "hvciReadSucceeded",
      "hvciConfigured",
      "hvciRunning",
      "virtualizationBasedSecurityStatus",
      "kernelCodeIntegrityPolicyStatus",
      "userModeCodeIntegrityPolicyStatus",
      "codeIntegrityRuntimeReadSucceeded",
      "codeIntegrityRuntimeEnabled",
      "testSigningRuntimeEnabled",
      "hvciKmciRuntimeEnabled",
      "hvciKmciAuditModeEnabled",
      "hvciKmciStrictModeEnabled",
      "bitLockerReadSucceeded",
      "bitLockerProtection",
      "bitLockerVolumeStatus",
      "bitLockerLockStatus",
      "bitLockerEncryptionPercentage",
      "bitLockerRecoveryPasswordProtectorReadSucceeded",
      "bitLockerRecoveryPasswordProtectorCount",
      "bcdReadSucceeded",
      "bcdTestSigningElementPresent",
      "bcdTestSigningValue",
      "bcdNoIntegrityChecksElementPresent",
      "bcdNoIntegrityChecksValue",
      "cbsPendingRebootReadSucceeded",
      "cbsPendingReboot",
      "windowsUpdatePendingRebootReadSucceeded",
      "windowsUpdatePendingReboot",
      "pendingFileRenameReadSucceeded",
      "pendingFileRenameOperationCount",
      "pendingFileRenameMentionsTarget",
      "pendingRebootReadSucceeded",
      "pendingReboot",
      "manualSigningPrechecksStatus",
      "installReadinessStatus",
      "mutatesSystem",
    ]);
    for (const value of Object.values(report)) {
      assert.equal(
        value === null || ["boolean", "number", "string"].includes(typeof value),
        true,
      );
    }
    assert.equal(report.targetCertificateSelectorKnown, false);
    assert.equal(report.targetCertificateCount, null);
    assert.equal(report.targetCertificatePrivateKeyCount, null);
    if (report.legacyTestCertificateFamilyReadSucceeded) {
      for (const field of [
        "legacyTestCertificateStoreEntryCount",
        "legacyTestCertificateUniquePublicCount",
        "legacyTestCertificatePrivateKeyCount",
      ]) {
        assert.equal(Number.isInteger(report[field]) && report[field] >= 0, true);
      }
      assert.equal(
        report.legacyTestCertificateUniquePublicCount <=
          report.legacyTestCertificateStoreEntryCount,
        true,
      );
      assert.equal(
        report.legacyTestCertificatePrivateKeyCount <=
          report.legacyTestCertificateStoreEntryCount,
        true,
      );
    } else {
      assert.equal(report.legacyTestCertificateStoreEntryCount, null);
      assert.equal(report.legacyTestCertificateUniquePublicCount, null);
      assert.equal(report.legacyTestCertificatePrivateKeyCount, null);
    }
    if (!report.bitLockerRecoveryPasswordProtectorReadSucceeded) {
      assert.equal(report.bitLockerRecoveryPasswordProtectorCount, null);
    }
    if (!report.tpm20ReadSucceeded) {
      assert.equal(report.tpm20Present, null);
    }
    if (!report.platformCryptoProviderReadSucceeded) {
      assert.equal(report.platformCryptoProviderPresent, null);
      assert.equal(report.platformCryptoProviderP256Supported, null);
    }
    if (report.bcdReadSucceeded) {
      for (const prefix of ["bcdTestSigning", "bcdNoIntegrityChecks"]) {
        const present = report[`${prefix}ElementPresent`];
        const value = report[`${prefix}Value`];
        assert.equal(typeof present, "boolean");
        if (!present) {
          assert.equal(value, null);
        } else {
          assert.equal(value === null || typeof value === "boolean", true);
        }
      }
    } else {
      assert.equal(report.bcdTestSigningElementPresent, null);
      assert.equal(report.bcdTestSigningValue, null);
      assert.equal(report.bcdNoIntegrityChecksElementPresent, null);
      assert.equal(report.bcdNoIntegrityChecksValue, null);
    }
    if (report.pendingFileRenameReadSucceeded) {
      assert.equal(
        Number.isInteger(report.pendingFileRenameOperationCount) &&
          report.pendingFileRenameOperationCount >= 0,
        true,
      );
      assert.equal(typeof report.pendingFileRenameMentionsTarget, "boolean");
    } else {
      assert.equal(report.pendingFileRenameOperationCount, null);
      assert.equal(report.pendingFileRenameMentionsTarget, null);
    }
    assert.equal(report.installReadinessStatus, "not_executed");
    assert.equal(
      ["pass", "fail", "unknown", "not_executed_missing_certificate_selector"]
        .includes(report.manualSigningPrechecksStatus),
      true,
    );
    assert.equal(report.mutatesSystem, false);
    assert.doesNotMatch(
      JSON.stringify(report),
      /(?:[A-Za-z]:\\|Root\\|SWD\\|<PnpUtil|PnpUtil>|InstanceId|EndpointId|Subject|Issuer|Thumbprint)/i,
    );
  },
);
