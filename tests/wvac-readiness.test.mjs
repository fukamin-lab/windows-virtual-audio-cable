import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";

const source = await readFile(
  new URL("../tools/Get-WvacV1Readiness.ps1", import.meta.url),
  "utf8",
);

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
    /Remove-Item/i,
    /Copy-Item/i,
    /New-Item/i,
    /Set-Item/i,
    /Set-Content/i,
    /bcdedit(?:\.exe)?\s+\/set/i,
    /manage-bde(?:\.exe)?\s+-(?:protectors|off|on)/i,
    /pnputil(?:\.exe)?\s+\/(?:add|delete|remove)/i,
    /devgen(?:\.exe)?\s+\/add/i,
    /Restart-Computer|shutdown(?:\.exe)?/i,
    /InstanceId|EndpointId|PublishedName|DriverVersion/i,
    /Get-WindowsDriver|Get-AuthenticodeSignature/i,
  ];
  for (const pattern of forbidden) {
    assert.doesNotMatch(source, pattern);
  }
  assert.match(source, /mutatesSystem\s*=\s*\$false/);
  assert.match(source, /ConvertTo-Json -Compress/);
});

test("readiness distinguishes unknown security state from false", () => {
  assert.match(source, /\$isWindowsHost\s*=\s*\$env:OS/);
  assert.doesNotMatch(source, /\$isWindows(?![A-Za-z0-9_])/i);
  assert.match(source, /root\\Microsoft\\Windows\\DeviceGuard/);
  assert.match(source, /return \$null/);
  assert.match(source, /ProductType/);
  assert.match(source, /processor\.Architecture\s+-eq\s+9/);
  assert.match(source, /processor\.AddressWidth\s+-eq\s+64/);
  assert.match(source, /Get-ItemPropertyValue[\s\S]+?-Name PendingFileRenameOperations/);
  assert.match(source, /IsNullOrWhiteSpace/);
  assert.match(source, /pendingFileRenameRequired/);
  assert.doesNotMatch(source, /\$null\s+-ne\s+\(Get-ItemProperty[^\n]+PendingFileRenameOperations/);
  assert.doesNotMatch(source, /bcdedit/);
  assert.doesNotMatch(source, /readyForInstall|testSigningBooted/);
  assert.match(source, /installReadinessAsserted\s*=\s*\$false/);
});
