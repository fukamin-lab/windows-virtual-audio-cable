import assert from "node:assert/strict";
import { readFile, readdir } from "node:fs/promises";
import test from "node:test";

test("kernel transport owns two distinct CableRing members", async () => {
  const header = await readFile(
    new URL("../driver/transport/VirtualCableTransport.h", import.meta.url),
    "utf8",
  );
  assert.match(header, /CableRing m_cableA;/);
  assert.match(header, /CableRing m_cableB;/);
  assert.doesNotMatch(header, /static\s+CableRing/);
  assert.match(header, /kCapacityBytes/);
  assert.match(header, /KSPIN_LOCK m_lock/);
  assert.match(header, /SetBlockReason/);
  assert.match(header, /NoRenderStream/);
  assert.match(header, /ContentProtection/);
  assert.match(header, /LoopbackProtection/);
  assert.match(header, /AdapterUnavailable/);
  assert.match(header, /CableRing\* Get/);
  assert.match(header, /shared\/CableRingCore\.h/);
  assert.match(header, /core::CableRingCore m_core/);
});

test("production preflight is wired only to strict V4 owner authority", async () => {
  const program = await readFile(
    new URL("./live/Wvac.ProofOperator/Program.cs", import.meta.url),
    "utf8",
  );
  assert.match(program, /CreateProductionApprovalAuthority\(\)/u);
  assert.match(
    program,
    /OwnerApprovalSecurityProfilesV2\.RequireProductionUnavailable\(\)/u,
  );
  assert.match(
    program,
    /ProductionOwnerApprovalAuthorityV4\.CreateProduction\(\s*UnavailableOwnerTrustAdmissionSourceV1\.Instance\s*\)/u,
  );

  const contracts = await readFile(
    new URL("./live/Wvac.ProofOperator/Contracts.cs", import.meta.url),
    "utf8",
  );
  assert.match(contracts, /WVAC_PROOF_OPERATOR_PREFLIGHT_REQUEST_V4/u);
  assert.match(contracts, /WVAC_OWNER_APPROVAL_SIGNING_REQUEST_V4/u);
  assert.match(contracts, /ownerGrantEnvelope/u);

  const coordinator = await readFile(
    new URL("./live/Wvac.ProofOperator/StateCoordinator.cs", import.meta.url),
    "utf8",
  );
  const preflightStart = coordinator.indexOf(
    "public async ValueTask<OperatorPublicResult> PreflightAsync(",
  );
  const preflightEnd = coordinator.indexOf(
    "public async ValueTask<OperatorPublicResult> AdvanceAsync(",
    preflightStart,
  );
  assert.ok(preflightStart >= 0 && preflightEnd > preflightStart);
  const preflight = coordinator.slice(preflightStart, preflightEnd);
  assert.match(preflight, /InitializeOrRecover/u);
  assert.doesNotMatch(preflight, /ApprovalGrantV2|InitializeV2|RecoverInitializationV2/u);

  const ownerApproval = await readFile(
    new URL("./live/Wvac.ProofOperator/OwnerApprovalV4.cs", import.meta.url),
    "utf8",
  );
  assert.match(ownerApproval, /class ProductionOwnerApprovalAuthorityV4/u);
  assert.match(ownerApproval, /IOwnerTrustAdmissionSourceV1/u);
  assert.match(ownerApproval, /AcquireSharedAdmissionLeaseAndRead/u);
  assert.match(ownerApproval, /OwnerTrustAdmissionV1\.RequireAdmitted/u);
  assert.match(ownerApproval, /PrepareForAuthorizedRecovery\(verified\)/u);
  assert.match(ownerApproval, /consumptionStore\.Resume\(verified, consumed\)/u);
  assert.match(ownerApproval, /recoveryLease\.Redeem\(recovery\)/u);
  assert.doesNotMatch(
    ownerApproval,
    /manifest\.PreflightEvidenceSha256,\s*expected\.PreapprovalEvidenceSha256/u,
  );
  assert.doesNotMatch(
    ownerApproval,
    /ApprovalGrantV2|InitializeV2|RecoverInitializationV2|fileOnlyFallback|admissionAllowed/u,
  );
});

async function listFiles(directoryUrl) {
  const entries = await readdir(directoryUrl, { withFileTypes: true });
  const files = [];
  for (const entry of entries) {
    const child = new URL(`${entry.name}${entry.isDirectory() ? "/" : ""}`, directoryUrl);
    if (entry.isDirectory()) {
      files.push(...(await listFiles(child)));
    } else {
      files.push(child);
    }
  }
  return files;
}

test("product SysVAD fork removes sample audio generation and capture sinks", async () => {
  const files = await listFiles(new URL("../driver/sysvad/", import.meta.url));
  assert.ok(files.length >= 30);
  const forbidden =
    /savedata|tonegenerator|donotcreatedatafiles|disabletonegenerator|hostcapturetone|loopbackcapturetone/i;
  for (const file of files) {
    const source = await readFile(file, "utf8");
    assert.doesNotMatch(source, forbidden, file.pathname);
    assert.doesNotMatch(source, /ChappyJoin|Meeting\s*Copilot|Zoom|ChatGPT/i, file.pathname);
  }
});

test("DriverEntry has no dependency on removed registry settings", async () => {
  const adapter = await readFile(
    new URL("../driver/sysvad/adapter.cpp", import.meta.url),
    "utf8",
  );
  assert.doesNotMatch(
    adapter,
    /IoOpenDriverRegistryKey|DriverRegKeyParameters|GetRegistrySettings|g_RegistryPath/,
  );
  assert.match(adapter, /WdfDriverCreate\([\s\S]*PcInitializeAdapterDriver\(/);
});

test("four endpoint pairs bind explicitly to two independent cables", async () => {
  const miniPairs = await readFile(
    new URL("../driver/sysvad/minipairs.h", import.meta.url),
    "utf8",
  );
  const expected = [
    ["CableAPlayback", "eCableAPlaybackDevice", "CableId::A", "CableEndpointPlayback"],
    ["CableARecording", "eCableARecordingDevice", "CableId::A", "CableEndpointRecording"],
    ["CableBPlayback", "eCableBPlaybackDevice", "CableId::B", "CableEndpointPlayback"],
    ["CableBRecording", "eCableBRecordingDevice", "CableId::B", "CableEndpointRecording"],
  ];
  for (const [prefix, deviceType, cableId, role] of expected) {
    assert.match(miniPairs, new RegExp(`\\b${prefix}\\b`));
    assert.match(miniPairs, new RegExp(`\\b${deviceType}\\b`));
    assert.match(miniPairs, new RegExp(cableId));
    assert.match(miniPairs, new RegExp(`\\b${role}\\b`));
    assert.match(miniPairs, new RegExp(`L"Topology${prefix}"`));
    assert.match(miniPairs, new RegExp(`L"Wave${prefix}"`));
  }
  assert.match(miniPairs, /g_RenderEndpoints[\s\S]*CableAPlaybackMiniports[\s\S]*CableBPlaybackMiniports/);
  assert.match(miniPairs, /g_CaptureEndpoints[\s\S]*CableARecordingMiniports[\s\S]*CableBRecordingMiniports/);
  assert.match(miniPairs, /FILE_LONG_ALIGNMENT/);
  assert.match(miniPairs, /g_MaxMiniports\s+\(\(g_cRenderEndpoints \+ g_cCaptureEndpoints\) \* 2\)/);
});

test("endpoint tables expose only 48 kHz 16-bit stereo WaveRT pins", async () => {
  const waveTable = await readFile(
    new URL("../driver/sysvad/cablewavetable.h", import.meta.url),
    "utf8",
  );
  assert.match(waveTable, /WVAC_CHANNELS\s+2/);
  assert.match(waveTable, /WVAC_BITS_PER_SAMPLE\s+16/);
  assert.match(waveTable, /WVAC_SAMPLE_RATE\s+48000/);
  assert.match(waveTable, /WVAC_BLOCK_ALIGN\s+4/);
  assert.match(waveTable, /WVAC_AVERAGE_BYTES\s+192000/);
  assert.match(waveTable, /STATIC_AUDIO_SIGNALPROCESSINGMODE_DEFAULT/);
  assert.match(waveTable, /STATIC_AUDIO_SIGNALPROCESSINGMODE_RAW/);
  assert.match(waveTable, /STATIC_AUDIO_SIGNALPROCESSINGMODE_COMMUNICATIONS/);
  assert.doesNotMatch(waveTable, /OffloadRenderPin|RenderLoopbackPin|KeywordCapturePin/);
});

test("driver project is x64-only and builds the closed product source set", async () => {
  const project = await readFile(
    new URL("../driver/VirtualAudioCable.vcxproj", import.meta.url),
    "utf8",
  );
  const solution = await readFile(
    new URL("../driver/VirtualAudioCable.sln", import.meta.url),
    "utf8",
  );
  const packageProject = await readFile(
    new URL("../driver/Package/Package.vcxproj", import.meta.url),
    "utf8",
  );
  const expectedSources = [
    "sysvad\\adapter.cpp",
    "sysvad\\basetopo.cpp",
    "sysvad\\common.cpp",
    "sysvad\\hw.cpp",
    "sysvad\\kshelper.cpp",
    "sysvad\\EndpointsCommon\\AudioModuleHelper.cpp",
    "sysvad\\EndpointsCommon\\MiniportAudioEngineNode.cpp",
    "sysvad\\EndpointsCommon\\MiniportStreamAudioEngineNode.cpp",
    "sysvad\\EndpointsCommon\\mintopo.cpp",
    "sysvad\\EndpointsCommon\\minwavert.cpp",
    "sysvad\\EndpointsCommon\\minwavertstream.cpp",
    "sysvad\\EndpointsCommon\\NewDelete.cpp",
    "transport\\VirtualCableTransport.cpp",
  ];
  const compiled = [...project.matchAll(/<ClCompile Include="([^"]+\.cpp)"/g)].map(
    (match) => match[1],
  );
  assert.deepEqual(compiled, expectedSources);
  assert.match(project, /<LanguageStandard>stdcpp17<\/LanguageStandard>/);
  assert.match(project, /portcls\.lib/);
  assert.match(project, /stdunk\.lib/);
  assert.match(project, /libcntpr\.lib/);
  assert.match(project, /<SignMode>Off<\/SignMode>/);
  assert.match(project, /\/Brepro \/PDBALTPATH:%_PDB%/);
  assert.match(packageProject, /<SignMode>Off<\/SignMode>/);
  assert.doesNotMatch(
    project,
    /ARM64|<Platform>Win32<\/Platform>|third_party|savedata|tonegenerator/i,
  );
  assert.equal(
    (solution.match(/Project\("\{8BC9CEB8-8B4A-11D0-8D11-00A0C91BC942\}"\)/g) ?? [])
      .length,
    2,
  );
  assert.doesNotMatch(solution, /BC8A1FFA-BEE3-4634-8014-F334798102B3/i);
});

test("WDK NuGet inputs are exact and generated tool state stays untracked", async () => {
  const packages = await readFile(new URL("../packages.config", import.meta.url), "utf8");
  const directoryProps = await readFile(
    new URL("../Directory.Build.props", import.meta.url),
    "utf8",
  );
  const gitignore = await readFile(new URL("../.gitignore", import.meta.url), "utf8");
  const expectedPackages = [
    "Microsoft.Windows.SDK.CPP",
    "Microsoft.Windows.SDK.CPP.x64",
    "Microsoft.Windows.WDK.x64",
  ];
  const actualPackages = [...packages.matchAll(/<package id="([^"]+)" version="([^"]+)"/g)]
    .map((match) => ({ id: match[1], version: match[2] }));
  assert.deepEqual(
    actualPackages,
    expectedPackages.map((id) => ({ id, version: "10.0.26100.6584" })),
  );
  assert.match(directoryProps, /<PinnedWdkVersion>10\.0\.26100\.6584<\/PinnedWdkVersion>/);
  const requiredProps = ["PinnedWdkProps", "PinnedSdkX64Props", "PinnedSdkProps"];
  for (const property of requiredProps) {
    assert.match(directoryProps, new RegExp(`<${property}>[^<]+<\\/${property}>`));
    assert.match(directoryProps, new RegExp(`<Error Condition="!Exists\\('\\$\\(${property}\\)'\\)"`));
    assert.match(directoryProps, new RegExp(`Project="\\$\\(${property}\\)"`));
  }
  assert.match(
    directoryProps,
    /<Target Name="RequirePinnedWdkNuGetPackages" BeforeTargets="PrepareForBuild" Condition="'\$\(Platform\)' == 'x64'">/,
  );
  for (const id of expectedPackages) {
    assert.match(directoryProps, new RegExp(`packages\\\\${id.replaceAll(".", "\\.")}\\.\\$\\(PinnedWdkVersion\\)`));
  }
  assert.match(gitignore, /^packages\/$/m);
  assert.match(gitignore, /^\.tools\/$/m);
});

test("INF publishes four endpoints and prevents them becoming defaults", async () => {
  const inf = await readFile(
    new URL("../driver/Package/VirtualAudioCable.inx", import.meta.url),
    "utf8",
  );
  const topology = await readFile(
    new URL("../driver/sysvad/cabletoptable.h", import.meta.url),
    "utf8",
  );
  const endpoints = [
    ["CableAPlayback", "Virtual Cable A Playback", "9A24C625-D5C9-4D10-83F4-E2DE3D551A92"],
    ["CableARecording", "Virtual Cable A Recording", "1C29D82B-B067-43FF-ABFB-21F5F3C82EBC"],
    ["CableBPlayback", "Virtual Cable B Playback", "7624F483-F403-4CD4-AE56-BEFA5A93DB62"],
    ["CableBRecording", "Virtual Cable B Recording", "9086BBBA-6548-4F17-8330-C823FFF00A16"],
  ];
  for (const [prefix, name, guid] of endpoints) {
    assert.match(inf, new RegExp(name));
    assert.match(inf, new RegExp(`KSNAME_Wave${prefix}`));
    assert.match(inf, new RegExp(`KSNAME_Topology${prefix}`));
    assert.match(inf, new RegExp(guid, "i"));
    assert.match(topology, new RegExp(guid, "i"));
  }
  const playbackTopology = topology.match(
    /#define DECLARE_CABLE_PLAYBACK_TOPOLOGY[\s\S]+?(?=#define DECLARE_CABLE_RECORDING_TOPOLOGY)/,
  )?.[0];
  const recordingTopology = topology.match(
    /#define DECLARE_CABLE_RECORDING_TOPOLOGY[\s\S]+$/,
  )?.[0];
  assert.ok(playbackTopology);
  assert.ok(recordingTopology);
  assert.match(
    playbackTopology,
    /KSPIN_DATAFLOW_OUT,[\s\\]+KSPIN_COMMUNICATION_NONE,[\s\\]+&KSNODETYPE_LINE_CONNECTOR,[\s\\]+&EndpointName,/,
  );
  assert.doesNotMatch(playbackTopology, /KSNODETYPE_SPEAKER/);
  assert.match(
    recordingTopology,
    /KSPIN_DATAFLOW_IN,[\s\\]+KSPIN_COMMUNICATION_NONE,[\s\\]+&KSNODETYPE_MICROPHONE,[\s\\]+&EndpointName,/,
  );
  assert.equal((inf.match(/^AddInterface\s*=/gmu) ?? []).length, 20);
  assert.equal((inf.match(/%KSCATEGORY_RENDER%/g) ?? []).length, 2);
  assert.equal((inf.match(/%KSCATEGORY_CAPTURE%/g) ?? []).length, 2);
  assert.equal(
    (
      inf.match(
        /PKEY_AudioDevice_NeverSetAsDefaultEndpoint%,0x00010001,0x00000307/g,
      ) ?? []
    ).length,
    4,
  );
  assert.equal(
    (inf.match(/PKEY_AudioEndpoint_Association%,,%KSNODETYPE_ANY%/g) ?? []).length,
    4,
  );
  assert.match(
    inf,
    /PKEY_AudioDevice_NeverSetAsDefaultEndpoint\s*=\s*"\{F3E80BEF-1723-4FF2-BCC4-7F83DC5E46D4\},3"/i,
  );
  assert.match(inf, /HKR,,AssociatedFilters,,"wdmaud,swmidi,redbook"/);
  assert.match(inf, /HKR,Drivers,SubClasses,,"wave,midi,mixer"/);
  assert.doesNotMatch(inf, /(?:AssociatedFilters|SubClasses),0x00010000/i);
  assert.match(inf, /NT\$ARCH\$\.10\.0\.\.\.22000/);
  assert.doesNotMatch(
    inf,
    /PKEY_AudioDevice_Default|PKEY_AudioEndpoint_Default|FX\\|APO|Security\s*,|ChappyJoin|Meeting\s*Copilot|Zoom|ChatGPT/i,
  );
});

test("both WaveRT allocation paths fail closed when DMA mapping fails", async () => {
  const stream = await readFile(
    new URL(
      "../driver/sysvad/EndpointsCommon/minwavertstream.cpp",
      import.meta.url,
    ),
    "utf8",
  );
  assert.equal((stream.match(/MapAllocatedPages\(pBufferMdl, MmCached\)/g) ?? []).length, 2);
  assert.equal((stream.match(/FreePagesFromMdl\(pBufferMdl\)/g) ?? []).length, 2);
  assert.equal((stream.match(/return STATUS_INSUFFICIENT_RESOURCES;/g) ?? []).length >= 2, true);
});

test("kernel transport is generic and contains no product coupling", async () => {
  const files = [
    new URL("../driver/transport/VirtualCableTransport.h", import.meta.url),
    new URL("../driver/transport/VirtualCableTransport.cpp", import.meta.url),
  ];
  for (const file of files) {
    const source = await readFile(file, "utf8");
    assert.doesNotMatch(source, /ChappyJoin|Meeting\s*Copilot/i);
    assert.doesNotMatch(source, /Zoom|ChatGPT/i);
    assert.doesNotMatch(source, /ExAllocatePoolWithTag\s*\(/);
  }
});

test("operating rules preserve autonomous read-only work and the owner boundary", async () => {
  const [projectRules, projectSeed] = await Promise.all([
    readFile(new URL("../AGENTS.md", import.meta.url), "utf8"),
    readFile(new URL("../PROJECT_SEED.md", import.meta.url), "utf8"),
  ]);

  assert.match(projectRules, /管理者権限が必要でもOwner承認不要/u);
  assert.match(projectRules, /read-back、build\/test\/review成功、commit、push、進捗報告は停止条件ではない/u);
  assert.match(projectRules, /exact private canonical repository `fukamin-lab\/windows-virtual-audio-cable`/u);
  assert.match(projectRules, /force push、history rewrite、repository\/branch削除、Public化/u);
  assert.match(projectRules, /driver install\/uninstall、device作成\/削除/u);
  assert.match(projectRules, /exact scope承認後はroutine stepごとに再確認せず/u);

  assert.match(projectSeed, /Secure Boot、BitLocker、BCD\/TESTSIGNING、HVCI\/KMCI、WVAC残存物、既定audio baseline/u);
  assert.match(projectSeed, /監査済みprivate canonical push、CI確認、次blocker解析/u);
  assert.match(projectSeed, /remote HEADとCIをread-back/u);
  assert.match(projectSeed, /新規external remote、secret登録、証明書取得、課金GitHub設定は含めない/u);
  assert.match(projectSeed, /ChappyJoinとは別Project・別repository・別license/u);
  assert.doesNotMatch(projectSeed, /Meeting\s*Copilot/iu);
});

test("meaningful clean checkpoints rotate the sole parent task recursively", async () => {
  const [projectRules, projectSeed] = await Promise.all([
    readFile(new URL("../AGENTS.md", import.meta.url), "utf8"),
    readFile(new URL("../PROJECT_SEED.md", import.meta.url), "utf8"),
  ]);

  assert.match(projectRules, /# 節目task rotation/u);
  assert.match(projectRules, /次の親taskへのrotationを必須とする/u);
  assert.match(projectRules, /実装、targeted test、必要なfull suite、独立review、blocking finding解消/u);
  assert.match(projectRules, /local／remote HEAD一致、worktree clean/u);
  assert.match(projectRules, /前回handoff以降に自動context compressionが2回以上発生した場合、次のclean checkpointで必ずrotationする/u);
  assert.match(projectRules, /`BitLocker -> Secure Boot -> TESTSIGNING -> reboot -> certificate -> driver install -> test -> rollback -> security restoration`/u);
  assert.match(projectRules, /outgoing親はexisting handoff skillを使い/u);
  assert.match(projectRules, /canonical repository／visibility、branch、local HEAD、remote HEAD、handoff commit SHA、clean／dirty/u);
  assert.match(projectRules, /relevant secondary repository SHA、nested repository／submodule/u);
  assert.match(projectRules, /current phase／slice／blocker、次のacceptance gate、完成条件、未証明事項/u);
  assert.match(projectRules, /pending reboot／cleanup、target device／endpoint／package／service residue/u);
  assert.match(projectRules, /test、対象SHA、環境、build／review／live結果、evidence有効範囲と再実行条件/u);
  assert.match(projectRules, /次に読むfile、read-only確認、edit範囲、test、Owner承認境界、停止条件/u);
  assert.match(projectRules, /outgoing親は新task作成後にwriterを放棄し、以後edit／commit／push／system変更を行わない/u);
  assert.match(projectRules, /`git fetch`または同等のlive remote read-back/u);
  assert.match(projectRules, /同じGoalと同じ親modelを継続/u);
  assert.match(projectRules, /task変更だけを理由にmodel品質を下げず/u);
  assert.match(projectRules, /clean checkpointへ到達できず、安全な代替継続もない場合だけ`EMERGENCY_HANDOFF`を許す/u);
  assert.match(projectRules, /staged／unstaged／untracked path/u);
  assert.match(projectRules, /active system状態とrollback必要性、unpushed commit、local-only assetと安全な参照方法/u);
  assert.match(projectRules, /このtaskを引き継いだ親エージェントも、次の定義済み節目へ到達したら、同じhandoff skillを使用して新しいtaskを作成し、Goalを継続すること。/u);

  assert.match(projectSeed, /意味のある受入単位完了、material blocker／phase変更/u);
  assert.match(projectSeed, /前回handoff後の自動context compressionが2回以上なら次のclean checkpointで必ず交代/u);
  assert.match(projectSeed, /dirty／unreviewed／unpushed状態またはactiveなsystem mutation／rollback/u);
  assert.match(projectSeed, /incomingはlive remoteとprivacy-safe実機baselineをread-only照合後だけ唯一のwriter/u);
  assert.match(projectSeed, /同じGoalと同じ親modelを継続/u);
  assert.match(projectSeed, /task変更だけを理由にmodel品質を下げない/u);
  assert.match(projectSeed, /rotationはstanding-authorized/u);
});

test("kernel wrapper and native test share the portable C++ core", async () => {
  const core = await readFile(
    new URL("../shared/CableRingCore.h", import.meta.url),
    "utf8",
  );
  const nativeTest = await readFile(
    new URL("./native/cable_ring_core_test.cpp", import.meta.url),
    "utf8",
  );
  const wrapperTest = await readFile(
    new URL("./native/virtual_cable_transport_test.cpp", import.meta.url),
    "utf8",
  );
  const nativeRunner = await readFile(
    new URL("./run-native-test.ps1", import.meta.url),
    "utf8",
  );
  assert.match(core, /class CableRingCore final/);
  assert.match(core, /ProtectedDropBytes/);
  assert.doesNotMatch(core, /ntddk|windows\.h|std::vector|std::mutex/i);
  assert.match(nativeTest, /shared\/CableRingCore\.h/);
  assert.match(nativeTest, /CableRingCore cableA/);
  assert.match(nativeTest, /CableRingCore cableB/);
  assert.match(wrapperTest, /driver\/transport\/VirtualCableTransport\.h/);
  assert.match(wrapperTest, /VirtualCableTransport transport/);
  assert.match(nativeRunner, /driver\\transport\\VirtualCableTransport\.cpp/);
  assert.match(nativeRunner, /tests\\native\\kernel_shim/);
});

test("WaveRT portable helpers remain wired into the production stream", async () => {
  const stream = await readFile(
    new URL("../driver/sysvad/EndpointsCommon/minwavertstream.cpp", import.meta.url),
    "utf8",
  );
  const nativeTest = await readFile(
    new URL("./native/wavert_transport_core_test.cpp", import.meta.url),
    "utf8",
  );
  assert.match(stream, /shared\/WaveRtTransportCore\.h/);
  assert.match(stream, /wvac::wavert::ComputeFrameAdvance\(/);
  assert.match(stream, /wvac::wavert::ComputeDmaSegments\(/);
  assert.match(stream, /wvac::wavert::ShouldResetCableOnRun\(/);
  assert.match(stream, /wvac::wavert::ShouldResetCableOnStop\(/);
  assert.match(nativeTest, /shared\/WaveRtTransportCore\.h/);
  assert.match(nativeTest, /ComputeFrameAdvance\(/);
  assert.match(nativeTest, /ComputeDmaSegments\(/);
  assert.match(nativeTest, /IsValidWritePosition\(/);
});

test("WaveRT rejects non-frame-aligned write and EOS positions", async () => {
  const streamNode = await readFile(
    new URL(
      "../driver/sysvad/EndpointsCommon/MiniportStreamAudioEngineNode.cpp",
      import.meta.url,
    ),
    "utf8",
  );
  assert.match(
    streamNode,
    /wvac::wavert::IsValidWritePosition\([\s\S]*?_ulCurrentWritePosition,[\s\S]*?m_ulDmaBufferSize,[\s\S]*?wvac::kFrameBytes/u,
  );
});
