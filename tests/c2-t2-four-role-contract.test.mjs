import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';

const read = async relative => (await readFile(
  new URL(relative, import.meta.url), 'utf8')).replaceAll('\r\n', '\n');

const sources = {
  miniPairs: await read('../driver/sysvad/minipairs.h'),
  topology: await read('../driver/sysvad/cabletoptable.h'),
  waveTable: await read('../driver/sysvad/cablewavetable.h'),
  inf: await read('../driver/Package/VirtualAudioCable.inx'),
  endpoints: await read('./live/Wvac.LiveAudio/EndpointSet.cs'),
  attestation: await read('./live/Wvac.LiveAudio/EndpointAttestation.cs'),
};

const roles = [
  {
    prefix: 'CableAPlayback', kind: 'PLAYBACK', cable: 'A',
    deviceType: 'eCableAPlaybackDevice', flow: 'RENDER', dataFlow: 'Render',
    topologySymbol: 'NAME_WVAC_CABLE_A_PLAYBACK',
    guid: '9A24C625-D5C9-4D10-83F4-E2DE3D551A92',
    name: 'Virtual Cable A Playback',
    waveFriendlyName: 'WVAC Wave Cable A Playback',
    interfaceFriendlyName: 'WVAC Topology Cable A Playback',
  },
  {
    prefix: 'CableARecording', kind: 'RECORDING', cable: 'A',
    deviceType: 'eCableARecordingDevice', flow: 'CAPTURE', dataFlow: 'Capture',
    topologySymbol: 'NAME_WVAC_CABLE_A_RECORDING',
    guid: '1C29D82B-B067-43FF-ABFB-21F5F3C82EBC',
    name: 'Virtual Cable A Recording',
    waveFriendlyName: 'WVAC Wave Cable A Recording',
    interfaceFriendlyName: 'WVAC Topology Cable A Recording',
  },
  {
    prefix: 'CableBPlayback', kind: 'PLAYBACK', cable: 'B',
    deviceType: 'eCableBPlaybackDevice', flow: 'RENDER', dataFlow: 'Render',
    topologySymbol: 'NAME_WVAC_CABLE_B_PLAYBACK',
    guid: '7624F483-F403-4CD4-AE56-BEFA5A93DB62',
    name: 'Virtual Cable B Playback',
    waveFriendlyName: 'WVAC Wave Cable B Playback',
    interfaceFriendlyName: 'WVAC Topology Cable B Playback',
  },
  {
    prefix: 'CableBRecording', kind: 'RECORDING', cable: 'B',
    deviceType: 'eCableBRecordingDevice', flow: 'CAPTURE', dataFlow: 'Capture',
    topologySymbol: 'NAME_WVAC_CABLE_B_RECORDING',
    guid: '9086BBBA-6548-4F17-8330-C823FFF00A16',
    name: 'Virtual Cable B Recording',
    waveFriendlyName: 'WVAC Wave Cable B Recording',
    interfaceFriendlyName: 'WVAC Topology Cable B Recording',
  },
];

function infSection(source, name) {
  const marker = `[${name}]\n`;
  const start = source.indexOf(marker);
  assert.ok(start >= 0, `missing INF section ${name}`);
  const contentStart = start + marker.length;
  const next = source.indexOf('\n[', contentStart);
  return source.slice(contentStart, next < 0 ? source.length : next + 1);
}

function replaceExactlyOnce(source, before, after) {
  assert.equal(source.split(before).length, 2, `mutation source is not unique: ${before}`);
  return source.replace(before, after);
}

function replaceFirstOfTwo(source, before, after) {
  assert.equal(source.split(before).length, 3, `mutation source does not occur twice: ${before}`);
  return source.replace(before, after);
}

function validateFourRoleContract(candidate) {
  const playbackPairMacro = candidate.miniPairs.match(
    /#define DECLARE_CABLE_PLAYBACK_PAIR[\s\S]*?(?=#define DECLARE_CABLE_RECORDING_PAIR)/u,
  )?.[0];
  const recordingPairMacro = candidate.miniPairs.match(
    /#define DECLARE_CABLE_RECORDING_PAIR[\s\S]*?(?=DECLARE_CABLE_PLAYBACK_PAIR\()/u,
  )?.[0];
  assert.ok(playbackPairMacro && recordingPairMacro);
  const pairSemantics = macro => {
    const logical = macro.replace(/\\\s*\n/gu, ' ');
    const initializer = logical.match(
      /static ENDPOINT_MINIPAIR Prefix##Miniports\s*=\s*\{([\s\S]*?)\}\s*$/u,
    )?.[1];
    assert.ok(initializer);
    return ({
    connections: [...logical.matchAll(
      /\{\s*(KSPIN_[A-Z0-9_]+),\s*(KSPIN_[A-Z0-9_]+),\s*(CONNECTIONTYPE_[A-Z0-9_]+)\s*\}/gu,
    )].map(match => match.slice(1)),
    waveDescriptors: [...logical.matchAll(
      /&(Cable(?:Render|Capture)WaveFilterDescriptor)/gu,
    )].map(match => match[1]),
    endpointRoles: [...logical.matchAll(/\b(CableEndpoint(?:Playback|Recording))\b/gu)]
      .map(match => match[1]),
    initializerHookup: [...initializer.matchAll(
      /DeviceTypeValue|TopologyNameValue|WaveNameValue|CableValue|CableEndpoint(?:Playback|Recording)|Prefix##TopoFilterDescriptor|Prefix##FormatsAndModes|Prefix##PhysicalConnections|Cable(?:Render|Capture)WaveFilterDescriptor/gu,
    )].map(match => match[0]),
    });
  };
  assert.deepEqual(pairSemantics(playbackPairMacro), {
    connections: [[
      'KSPIN_TOPO_WAVEOUT_SOURCE', 'KSPIN_WAVE_RENDER3_SOURCE',
      'CONNECTIONTYPE_WAVE_OUTPUT',
    ]],
    waveDescriptors: ['CableRenderWaveFilterDescriptor'],
    endpointRoles: ['CableEndpointPlayback'],
    initializerHookup: [
      'DeviceTypeValue', 'TopologyNameValue', 'Prefix##TopoFilterDescriptor',
      'WaveNameValue', 'CableRenderWaveFilterDescriptor',
      'Prefix##FormatsAndModes', 'Prefix##FormatsAndModes',
      'Prefix##PhysicalConnections', 'Prefix##PhysicalConnections',
      'CableValue', 'CableEndpointPlayback',
    ],
  });
  assert.deepEqual(pairSemantics(recordingPairMacro), {
    connections: [[
      'KSPIN_TOPO_BRIDGE', 'KSPIN_WAVE_BRIDGE',
      'CONNECTIONTYPE_TOPOLOGY_OUTPUT',
    ]],
    waveDescriptors: ['CableCaptureWaveFilterDescriptor'],
    endpointRoles: ['CableEndpointRecording'],
    initializerHookup: [
      'DeviceTypeValue', 'TopologyNameValue', 'Prefix##TopoFilterDescriptor',
      'WaveNameValue', 'CableCaptureWaveFilterDescriptor',
      'Prefix##FormatsAndModes', 'Prefix##FormatsAndModes',
      'Prefix##PhysicalConnections', 'Prefix##PhysicalConnections',
      'CableValue', 'CableEndpointRecording',
    ],
  });

  const pairs = [...candidate.miniPairs.matchAll(
    /DECLARE_CABLE_(PLAYBACK|RECORDING)_PAIR\(\s*(Cable[AB](?:Playback|Recording)),\s*(eCable[AB](?:Playback|Recording)Device),\s*wvac::CableId::([AB]),\s*L"(TopologyCable[AB](?:Playback|Recording))",\s*L"(WaveCable[AB](?:Playback|Recording))"\);/gu,
  )].map(match => ({
    kind: match[1], prefix: match[2], deviceType: match[3], cable: match[4],
    topologyReference: match[5], waveReference: match[6],
  }));
  assert.deepEqual(pairs, roles.map(role => ({
    kind: role.kind, prefix: role.prefix, deviceType: role.deviceType,
    cable: role.cable, topologyReference: `Topology${role.prefix}`,
    waveReference: `Wave${role.prefix}`,
  })));

  const renderArray = candidate.miniPairs.match(
    /g_RenderEndpoints\[\][\s\S]*?\{([\s\S]*?)\};/u)?.[1];
  const captureArray = candidate.miniPairs.match(
    /g_CaptureEndpoints\[\][\s\S]*?\{([\s\S]*?)\};/u)?.[1];
  assert.ok(renderArray && captureArray);
  assert.deepEqual([...renderArray.matchAll(/&([A-Za-z]+)Miniports/gu)].map(x => x[1]),
    ['CableAPlayback', 'CableBPlayback']);
  assert.deepEqual([...captureArray.matchAll(/&([A-Za-z]+)Miniports/gu)].map(x => x[1]),
    ['CableARecording', 'CableBRecording']);

  const topologyGuids = new Map([...candidate.topology.matchAll(
    /DEFINE_GUIDSTRUCT\("([0-9A-F-]{36})", (NAME_WVAC_CABLE_[AB]_(?:PLAYBACK|RECORDING))\);/gu,
  )].map(match => [match[2], match[1]]));
  const topologyRows = [...candidate.topology.matchAll(
    /DECLARE_CABLE_(PLAYBACK|RECORDING)_TOPOLOGY\((Cable[AB](?:Playback|Recording)), (NAME_WVAC_CABLE_[AB]_(?:PLAYBACK|RECORDING))\);/gu,
  )].map(match => ({ kind: match[1], prefix: match[2], symbol: match[3] }));
  assert.deepEqual(topologyRows, roles.map(role => ({
    kind: role.kind, prefix: role.prefix, symbol: role.topologySymbol,
  })));
  assert.deepEqual([...topologyGuids], roles.map(role =>
    [role.topologySymbol, role.guid]));
  const playbackTopology = candidate.topology.match(
    /#define DECLARE_CABLE_PLAYBACK_TOPOLOGY[\s\S]*?(?=#define DECLARE_CABLE_RECORDING_TOPOLOGY)/u)?.[0];
  const recordingTopology = candidate.topology.match(
    /#define DECLARE_CABLE_RECORDING_TOPOLOGY[\s\S]*?(?=DECLARE_CABLE_PLAYBACK_TOPOLOGY\(CableAPlayback)/u)?.[0];
  assert.match(playbackTopology, /&KSNODETYPE_LINE_CONNECTOR/u);
  assert.doesNotMatch(playbackTopology, /&KSNODETYPE_MICROPHONE/u);
  assert.match(recordingTopology, /&KSNODETYPE_MICROPHONE/u);
  assert.doesNotMatch(recordingTopology, /&KSNODETYPE_LINE_CONNECTOR/u);
  const topologySemantics = physicalMacro => {
    const macro = physicalMacro.replace(/\\\s*\n/gu, ' ');
    const connectionBlock = macro.match(
      /static PCCONNECTION_DESCRIPTOR Prefix##TopoConnections\[\]\s*=\s*\{([\s\S]*?)\};/u,
    )?.[1];
    assert.ok(connectionBlock);
    return {
      pins: [...macro.matchAll(
        /(CableTopoBridgeDataRangePointers),\s*(KSPIN_DATAFLOW_(?:IN|OUT)),\s*(KSPIN_COMMUNICATION_NONE),\s*&(KSCATEGORY_AUDIO|KSNODETYPE_(?:LINE_CONNECTOR|MICROPHONE)),\s*(&EndpointName|NULL)/gu,
      )].map(match => match.slice(1)),
      flowCount: (macro.match(/\bKSPIN_DATAFLOW_(?:IN|OUT)\b/gu) ?? []).length,
      communicationCount:
        (macro.match(/\bKSPIN_COMMUNICATION_[A-Z0-9_]+\b/gu) ?? []).length,
      connections: [...connectionBlock.matchAll(
        /\{\s*([A-Z][A-Z0-9_]*),\s*([A-Z][A-Z0-9_]*|\d+),\s*([A-Z][A-Z0-9_]*),\s*([A-Z][A-Z0-9_]*|\d+)\s*\}/gu,
      )].map(match => match.slice(1)),
      descriptorHookup: [...macro.matchAll(
        /Prefix##TopoPins|Prefix##TopoConnections/gu,
      )].map(match => match[0]),
    };
  };
  assert.deepEqual(topologySemantics(playbackTopology), {
    pins: [
      ['CableTopoBridgeDataRangePointers', 'KSPIN_DATAFLOW_IN',
        'KSPIN_COMMUNICATION_NONE', 'KSCATEGORY_AUDIO', 'NULL'],
      ['CableTopoBridgeDataRangePointers', 'KSPIN_DATAFLOW_OUT',
        'KSPIN_COMMUNICATION_NONE', 'KSNODETYPE_LINE_CONNECTOR', '&EndpointName'],
    ],
    flowCount: 2,
    communicationCount: 2,
    connections: [[
      'PCFILTER_NODE', 'KSPIN_TOPO_WAVEOUT_SOURCE',
      'PCFILTER_NODE', 'KSPIN_TOPO_LINEOUT_DEST',
    ]],
    descriptorHookup: [
      'Prefix##TopoPins', 'Prefix##TopoConnections',
      'Prefix##TopoPins', 'Prefix##TopoPins',
      'Prefix##TopoConnections', 'Prefix##TopoConnections',
    ],
  });
  assert.deepEqual(topologySemantics(recordingTopology), {
    pins: [
      ['CableTopoBridgeDataRangePointers', 'KSPIN_DATAFLOW_IN',
        'KSPIN_COMMUNICATION_NONE', 'KSNODETYPE_MICROPHONE', '&EndpointName'],
      ['CableTopoBridgeDataRangePointers', 'KSPIN_DATAFLOW_OUT',
        'KSPIN_COMMUNICATION_NONE', 'KSCATEGORY_AUDIO', 'NULL'],
    ],
    flowCount: 2,
    communicationCount: 2,
    connections: [[
      'PCFILTER_NODE', 'KSPIN_TOPO_MIC_ELEMENTS',
      'PCFILTER_NODE', 'KSPIN_TOPO_BRIDGE',
    ]],
    descriptorHookup: [
      'Prefix##TopoPins', 'Prefix##TopoConnections',
      'Prefix##TopoPins', 'Prefix##TopoPins',
      'Prefix##TopoConnections', 'Prefix##TopoConnections',
    ],
  });

  const formatRows = [...candidate.waveTable.matchAll(
    /DECLARE_CABLE_(RENDER|CAPTURE)_FORMATS\((Cable[AB](?:Playback|Recording))\);/gu,
  )].map(match => ({ format: match[1], prefix: match[2] }));
  assert.deepEqual(formatRows, roles.map(role => ({
    format: role.kind === 'PLAYBACK' ? 'RENDER' : 'CAPTURE', prefix: role.prefix,
  })));
  const renderFormatMacro = candidate.waveTable.match(
    /#define DECLARE_CABLE_RENDER_FORMATS[\s\S]*?(?=#define DECLARE_CABLE_CAPTURE_FORMATS)/u,
  )?.[0];
  const captureFormatMacro = candidate.waveTable.match(
    /#define DECLARE_CABLE_CAPTURE_FORMATS[\s\S]*?(?=DECLARE_CABLE_RENDER_FORMATS\()/u,
  )?.[0];
  assert.ok(renderFormatMacro && captureFormatMacro);
  for (const physicalMacro of [renderFormatMacro, captureFormatMacro]) {
    const macro = physicalMacro.replace(/\\\s*\n/gu, ' ');
    assert.equal((macro.match(/WAVE_FORMAT_EXTENSIBLE/gu) ?? []).length, 1);
    assert.equal((macro.match(/KSAUDIO_SPEAKER_STEREO/gu) ?? []).length, 1);
    assert.equal((macro.match(/STATICGUIDOF\(KSDATAFORMAT_SUBTYPE_PCM\)/gu) ?? []).length, 2);
    assert.equal((macro.match(/STATICGUIDOF\(KSDATAFORMAT_SPECIFIER_WAVEFORMATEX\)/gu) ?? []).length, 1);
    assert.match(macro,
      /WAVE_FORMAT_EXTENSIBLE,\s*WVAC_CHANNELS,\s*WVAC_SAMPLE_RATE,\s*WVAC_AVERAGE_BYTES,\s*WVAC_BLOCK_ALIGN,\s*WVAC_BITS_PER_SAMPLE/gu);
    assert.match(macro,
      /WVAC_BITS_PER_SAMPLE,\s*KSAUDIO_SPEAKER_STEREO,\s*STATICGUIDOF\(KSDATAFORMAT_SUBTYPE_PCM\)/gu);
  }
  assert.match(renderFormatMacro.replace(/\\\s*\n/gu, ' '),
    /\{\s*SystemRenderPin,\s*Prefix##SupportedFormats,[\s\S]*?\{\s*BridgePin,\s*NULL,\s*0,\s*NULL,\s*0\s*\}/u);
  assert.match(captureFormatMacro.replace(/\\\s*\n/gu, ' '),
    /\{\s*BridgePin,\s*NULL,\s*0,\s*NULL,\s*0\s*\},[\s\S]*?\{\s*SystemCapturePin,\s*Prefix##SupportedFormats/u);
  const defines = Object.fromEntries([...candidate.waveTable.matchAll(
    /^#define (WVAC_(?:CHANNELS|BITS_PER_SAMPLE|SAMPLE_RATE|BLOCK_ALIGN|AVERAGE_BYTES))\s+(\d+)$/gmu,
  )].map(match => [match[1], Number(match[2])]));
  assert.deepEqual(defines, {
    WVAC_CHANNELS: 2,
    WVAC_BITS_PER_SAMPLE: 16,
    WVAC_SAMPLE_RATE: 48_000,
    WVAC_BLOCK_ALIGN: 4,
    WVAC_AVERAGE_BYTES: 192_000,
  });
  assert.equal((candidate.waveTable.match(/WAVE_FORMAT_EXTENSIBLE/gu) ?? []).length, 2);
  assert.equal((candidate.waveTable.match(/KSAUDIO_SPEAKER_STEREO/gu) ?? []).length, 2);
  assert.equal((candidate.waveTable.match(/static KSDATARANGE_AUDIO CableWaveStreamingDataRange\[\]/gu) ?? []).length, 1);
  const streamingRange = candidate.waveTable.match(
    /static KSDATARANGE_AUDIO CableWaveStreamingDataRange\[\][\s\S]*?(?=static PKSDATARANGE CableWaveStreamingDataRangePointers)/u,
  )?.[0];
  assert.ok(streamingRange);
  assert.equal((streamingRange.match(/sizeof\(KSDATARANGE_AUDIO\)/gu) ?? []).length, 1);
  assert.equal((streamingRange.match(/STATICGUIDOF\(KSDATAFORMAT_SUBTYPE_PCM\)/gu) ?? []).length, 1);
  assert.equal((streamingRange.match(/STATICGUIDOF\(KSDATAFORMAT_SPECIFIER_WAVEFORMATEX\)/gu) ?? []).length, 1);
  assert.match(candidate.waveTable,
    /WVAC_CHANNELS,\s*WVAC_BITS_PER_SAMPLE,\s*WVAC_BITS_PER_SAMPLE,\s*WVAC_SAMPLE_RATE,\s*WVAC_SAMPLE_RATE\s*\}/u);
  const renderWave = candidate.waveTable.match(
    /static PCPIN_DESCRIPTOR CableRenderWavePins\[\][\s\S]*?(?=static PCPIN_DESCRIPTOR CableCaptureWavePins\[\])/u,
  )?.[0];
  const captureWave = candidate.waveTable.match(
    /static PCPIN_DESCRIPTOR CableCaptureWavePins\[\][\s\S]*?(?=#undef WVAC_CHANNELS)/u,
  )?.[0];
  assert.ok(renderWave && captureWave);
  const wavePinSemantics = block => [...block.matchAll(
    /(CableWave(?:Streaming|Bridge)DataRangePointers),\s*(KSPIN_DATAFLOW_(?:IN|OUT)),\s*(KSPIN_COMMUNICATION_(?:SINK|NONE)),\s*&(KSCATEGORY_AUDIO)/gu,
  )].map(match => match.slice(1));
  assert.deepEqual(wavePinSemantics(renderWave), [
    ['CableWaveStreamingDataRangePointers', 'KSPIN_DATAFLOW_IN',
      'KSPIN_COMMUNICATION_SINK', 'KSCATEGORY_AUDIO'],
    ['CableWaveBridgeDataRangePointers', 'KSPIN_DATAFLOW_OUT',
      'KSPIN_COMMUNICATION_NONE', 'KSCATEGORY_AUDIO'],
  ]);
  assert.deepEqual(wavePinSemantics(captureWave), [
    ['CableWaveBridgeDataRangePointers', 'KSPIN_DATAFLOW_IN',
      'KSPIN_COMMUNICATION_NONE', 'KSCATEGORY_AUDIO'],
    ['CableWaveStreamingDataRangePointers', 'KSPIN_DATAFLOW_OUT',
      'KSPIN_COMMUNICATION_SINK', 'KSCATEGORY_AUDIO'],
  ]);
  assert.equal((renderWave.match(/\bKSPIN_DATAFLOW_(?:IN|OUT)\b/gu) ?? []).length, 2);
  assert.equal((captureWave.match(/\bKSPIN_DATAFLOW_(?:IN|OUT)\b/gu) ?? []).length, 2);
  assert.equal((renderWave.match(/\bKSPIN_COMMUNICATION_[A-Z0-9_]+\b/gu) ?? []).length, 2);
  assert.equal((captureWave.match(/\bKSPIN_COMMUNICATION_[A-Z0-9_]+\b/gu) ?? []).length, 2);
  assert.deepEqual([...renderWave.matchAll(/&(KSNODETYPE_[A-Z0-9_]+)/gu)]
    .map(match => match[1]), ['KSNODETYPE_DAC']);
  assert.deepEqual([...captureWave.matchAll(/&(KSNODETYPE_[A-Z0-9_]+)/gu)]
    .map(match => match[1]), ['KSNODETYPE_ADC']);
  const waveConnections = (block, name) => {
    const connectionBlock = block.match(new RegExp(
      `static PCCONNECTION_DESCRIPTOR ${name}\\[\\]\\s*=\\s*\\{([\\s\\S]*?)\\};`,
      'u',
    ))?.[1];
    assert.ok(connectionBlock);
    return [...connectionBlock.matchAll(
      /\{\s*([A-Z][A-Z0-9_]*),\s*([A-Z][A-Z0-9_]*|\d+),\s*([A-Z][A-Z0-9_]*),\s*([A-Z][A-Z0-9_]*|\d+)\s*\}/gu,
    )].map(match => match.slice(1));
  };
  assert.deepEqual(waveConnections(renderWave, 'CableRenderWaveConnections'), [
    ['PCFILTER_NODE', 'KSPIN_WAVE_RENDER3_SINK_SYSTEM', 'KSNODE_WAVE_DAC', '1'],
    ['KSNODE_WAVE_DAC', '0', 'PCFILTER_NODE', 'KSPIN_WAVE_RENDER3_SOURCE'],
  ]);
  assert.deepEqual(waveConnections(captureWave, 'CableCaptureWaveConnections'), [
    ['PCFILTER_NODE', 'KSPIN_WAVE_BRIDGE', 'KSNODE_WAVE_ADC', '1'],
    ['KSNODE_WAVE_ADC', '0', 'PCFILTER_NODE', 'KSPIN_WAVEIN_HOST'],
  ]);
  assert.match(renderWave,
    /SIZEOF_ARRAY\(CableRenderWavePins\),\s*CableRenderWavePins,[\s\S]*?SIZEOF_ARRAY\(CableRenderWaveNodes\),\s*CableRenderWaveNodes,[\s\S]*?SIZEOF_ARRAY\(CableRenderWaveConnections\),\s*CableRenderWaveConnections/u);
  assert.match(captureWave,
    /SIZEOF_ARRAY\(CableCaptureWavePins\),\s*CableCaptureWavePins,[\s\S]*?SIZEOF_ARRAY\(CableCaptureWaveNodes\),\s*CableCaptureWaveNodes,[\s\S]*?SIZEOF_ARRAY\(CableCaptureWaveConnections\),\s*CableCaptureWaveConnections/u);

  const interfaces = infSection(candidate.inf, 'WVAC.NT.Interfaces')
    .split('\n').map(line => line.trim()).filter(Boolean);
  const expectedInterfaces = roles.flatMap(role => [
    `AddInterface = %KSCATEGORY_AUDIO%,%KSNAME_Wave${role.prefix}%,WVAC.I.Wave${role.prefix}`,
    `AddInterface = %KSCATEGORY_${role.flow}%,%KSNAME_Wave${role.prefix}%,WVAC.I.Wave${role.prefix}`,
    `AddInterface = %KSCATEGORY_REALTIME%,%KSNAME_Wave${role.prefix}%,WVAC.I.Wave${role.prefix}`,
    `AddInterface = %KSCATEGORY_AUDIO%,%KSNAME_Topology${role.prefix}%,WVAC.I.Topology${role.prefix}`,
    `AddInterface = %KSCATEGORY_TOPOLOGY%,%KSNAME_Topology${role.prefix}%,WVAC.I.Topology${role.prefix}`,
  ]);
  assert.deepEqual(interfaces, expectedInterfaces);

  const mediaRows = infSection(candidate.inf, 'WVAC.AddReg').split('\n')
    .filter(line => line.includes('%MediaCategories%'));
  assert.deepEqual(mediaRows, roles.map(role =>
    `HKR,%MediaCategories%\\%${role.prefix}NameGuid%,Name,,%${role.prefix}Name%`));
  const strings = new Map([...infSection(candidate.inf, 'Strings').matchAll(
    /^(\w+)\s*=\s*(?:"([^"]*)"|\{([0-9A-F-]{36})\})$/gmu,
  )].map(match => [match[1], match[2] ?? match[3]]));
  for (const role of roles) {
    assert.equal(strings.get(`${role.prefix}NameGuid`), role.guid);
    assert.equal(strings.get(`${role.prefix}Name`), role.name);
    assert.equal(strings.get(`KSNAME_Wave${role.prefix}`), `Wave${role.prefix}`);
    assert.equal(strings.get(`KSNAME_Topology${role.prefix}`), `Topology${role.prefix}`);
    assert.equal(strings.get(`Wave${role.prefix}FriendlyName`), role.waveFriendlyName);
    assert.equal(strings.get(`Topology${role.prefix}FriendlyName`),
      role.interfaceFriendlyName);
    assert.deepEqual(
      infSection(candidate.inf, `WVAC.I.Wave${role.prefix}`)
        .split('\n').map(line => line.trim()).filter(Boolean),
      [`AddReg = WVAC.I.Wave${role.prefix}.AddReg`],
    );
    assert.deepEqual(
      infSection(candidate.inf, `WVAC.I.Topology${role.prefix}`)
        .split('\n').map(line => line.trim()).filter(Boolean),
      [`AddReg = WVAC.I.Topology${role.prefix}.AddReg`],
    );
    assert.deepEqual(
      infSection(candidate.inf, `WVAC.I.Wave${role.prefix}.AddReg`)
        .split('\n').map(line => line.trim()).filter(Boolean),
      [
        'HKR,,CLSID,,%ProxyClsid%',
        `HKR,,FriendlyName,,%Wave${role.prefix}FriendlyName%`,
      ],
    );
    const topologyAddReg = infSection(candidate.inf,
      `WVAC.I.Topology${role.prefix}.AddReg`);
    assert.deepEqual(topologyAddReg.split('\n').map(line => line.trim()).filter(Boolean), [
      'HKR,,CLSID,,%ProxyClsid%',
      `HKR,,FriendlyName,,%Topology${role.prefix}FriendlyName%`,
      'HKR,EP\\0,%PKEY_AudioEndpoint_Association%,,%KSNODETYPE_ANY%',
      'HKR,EP\\0,%PKEY_AudioDevice_NeverSetAsDefaultEndpoint%,0x00010001,0x00000307',
      'HKR,EP\\0,%PKEY_AudioEndpoint_Supports_EventDriven_Mode%,0x00010001,0x1',
    ]);
  }
  assert.equal((candidate.inf.match(
    /PKEY_AudioDevice_NeverSetAsDefaultEndpoint%,0x00010001,0x00000307/gu) ?? []).length, 4);

  const enumRoles = candidate.endpoints.match(
    /internal enum EndpointRole\s*\{([\s\S]*?)\}/u,
  )?.[1].split(',').map(value => value.trim()).filter(Boolean);
  assert.deepEqual(enumRoles, roles.map(role => role.prefix));
  const endpointRows = [...candidate.endpoints.matchAll(
    /\[EndpointRole\.(\w+)\] = \("([^"]+)", DataFlow\.(Render|Capture)\)/gu,
  )].map(match => ({ prefix: match[1], name: match[2], dataFlow: match[3] }));
  assert.deepEqual(endpointRows, roles.map(role => ({
    prefix: role.prefix, name: role.name, dataFlow: role.dataFlow,
  })));
  const interfaceRows = [...candidate.endpoints.matchAll(
    /\[EndpointRole\.(\w+)\] = "(WVAC Topology [^"]+)"/gu,
  )].map(match => ({ prefix: match[1], name: match[2] }));
  assert.deepEqual(interfaceRows, roles.map(role => ({
    prefix: role.prefix, name: role.interfaceFriendlyName,
  })));
  const attestationRows = [...candidate.attestation.matchAll(
    /new\(EndpointRole\.(\w+), "(Topology\w+)", DataFlow\.(Render|Capture),\s*(?:KsNodeTypeLineConnector|KsNodeTypeMicrophone),\s*EndpointSet\.DeviceDescriptionFor\(EndpointRole\.(\w+)\),\s*EndpointSet\.InterfaceFriendlyNameFor\(EndpointRole\.(\w+)\)\)/gu,
  )].map(match => ({
    prefix: match[1], reference: match[2], dataFlow: match[3],
    deviceDescriptionRole: match[4], interfaceFriendlyNameRole: match[5],
  }));
  assert.deepEqual(attestationRows, roles.map(role => ({
    prefix: role.prefix,
    reference: `Topology${role.prefix}`,
    dataFlow: role.dataFlow,
    deviceDescriptionRole: role.prefix,
    interfaceFriendlyNameRole: role.prefix,
  })));
  assert.match(candidate.endpoints, /SampleRate = 48_000/gu);
  assert.match(candidate.endpoints, /Channels = 2/gu);
  assert.match(candidate.endpoints, /BitsPerSample = 16/gu);
  assert.match(candidate.endpoints, /public const int BytesPerFrame = 4;/gu);
  assert.match(candidate.endpoints,
    /public const int BytesPerSecond = SampleRate \* BytesPerFrame;/gu);
  assert.match(candidate.endpoints,
    /new WaveFormatExtensible\(SampleRate, BitsPerSample, Channels\)/gu);
}

test('four-role topology is one exact relational source contract', () => {
  validateFourRoleContract(sources);
});

test('four-role contract rejects swaps, one-sided format drift, and default-policy moves', () => {
  const mutations = [
    {
      key: 'miniPairs',
      value: replaceExactlyOnce(sources.miniPairs,
        '    wvac::CableId::A,\n    L"TopologyCableAPlayback"',
        '    wvac::CableId::B,\n    L"TopologyCableAPlayback"'),
    },
    {
      key: 'topology',
      value: replaceExactlyOnce(sources.topology,
        'DECLARE_CABLE_PLAYBACK_TOPOLOGY(CableAPlayback, NAME_WVAC_CABLE_A_PLAYBACK);',
        'DECLARE_CABLE_PLAYBACK_TOPOLOGY(CableAPlayback, NAME_WVAC_CABLE_B_PLAYBACK);'),
    },
    {
      key: 'topology',
      value: replaceFirstOfTwo(sources.topology,
        '            KSPIN_DATAFLOW_IN,',
        '            KSPIN_DATAFLOW_OUT,'),
    },
    {
      key: 'miniPairs',
      value: replaceExactlyOnce(sources.miniPairs,
        '&CableRenderWaveFilterDescriptor,',
        '&CableCaptureWaveFilterDescriptor,'),
    },
    {
      key: 'miniPairs',
      value: replaceExactlyOnce(sources.miniPairs,
        '    CableEndpointPlayback,',
        '    CableEndpointRecording,'),
    },
    {
      key: 'miniPairs',
      value: replaceFirstOfTwo(sources.miniPairs,
        '    CableValue,',
        '    wvac::CableId::A,'),
    },
    {
      key: 'inf',
      value: replaceExactlyOnce(sources.inf,
        '%KSCATEGORY_RENDER%,%KSNAME_WaveCableAPlayback%',
        '%KSCATEGORY_CAPTURE%,%KSNAME_WaveCableAPlayback%'),
    },
    {
      key: 'waveTable',
      value: replaceExactlyOnce(sources.waveTable,
        '        WVAC_SAMPLE_RATE,\n        WVAC_SAMPLE_RATE\n',
        '        WVAC_SAMPLE_RATE,\n        44100\n'),
    },
    {
      key: 'waveTable',
      value: replaceFirstOfTwo(sources.waveTable,
        'WAVE_FORMAT_EXTENSIBLE, WVAC_CHANNELS, WVAC_SAMPLE_RATE,',
        'WAVE_FORMAT_EXTENSIBLE, WVAC_CHANNELS, 44100,'),
    },
    {
      key: 'waveTable',
      value: replaceExactlyOnce(sources.waveTable,
        'static KSDATARANGE_AUDIO CableWaveStreamingDataRange[] =\n{\n    {\n        {',
        'static KSDATARANGE_AUDIO CableWaveStreamingDataRange[] =\n{\n    { { sizeof(KSDATARANGE_AUDIO) } },\n    {\n        {'),
    },
    {
      key: 'waveTable',
      value: replaceExactlyOnce(sources.waveTable,
        'CableWaveStreamingDataRangePointers,\n            KSPIN_DATAFLOW_IN,',
        'CableWaveStreamingDataRangePointers,\n            KSPIN_DATAFLOW_OUT,'),
    },
    {
      key: 'waveTable',
      value: replaceExactlyOnce(sources.waveTable,
        '    },\n};\n\nstatic PCNODE_DESCRIPTOR CableRenderWaveNodes[]',
        '    },\n    { 0, 0, 0, NULL, { 0, NULL, 0, NULL, 0, NULL, KSPIN_DATAFLOW_OUT, KSPIN_COMMUNICATION_SOURCE, &KSCATEGORY_AUDIO, NULL, 0 } },\n};\n\nstatic PCNODE_DESCRIPTOR CableRenderWaveNodes[]'),
    },
    {
      key: 'waveTable',
      value: replaceExactlyOnce(sources.waveTable,
        '    { 0, NULL, &KSNODETYPE_DAC, NULL },',
        '    { 0, NULL, &KSNODETYPE_DAC, NULL },\n    { 0, NULL, &KSNODETYPE_VOLUME, NULL },'),
    },
    {
      key: 'waveTable',
      value: replaceExactlyOnce(sources.waveTable,
        '    { KSNODE_WAVE_DAC, 0, PCFILTER_NODE, KSPIN_WAVE_RENDER3_SOURCE },',
        '    { KSNODE_WAVE_DAC, 0, PCFILTER_NODE, KSPIN_WAVE_RENDER3_SOURCE },\n    { PCFILTER_NODE, 0, PCFILTER_NODE, 0 },'),
    },
    {
      key: 'endpoints',
      value: replaceExactlyOnce(sources.endpoints,
        '("Virtual Cable A Playback", DataFlow.Render)',
        '("Virtual Cable A Playback", DataFlow.Capture)'),
    },
    {
      key: 'inf',
      value: replaceExactlyOnce(sources.inf,
        'HKR,,FriendlyName,,%TopologyCableAPlaybackFriendlyName%',
        'HKR,,FriendlyName,,%TopologyCableBPlaybackFriendlyName%'),
    },
    {
      key: 'inf',
      value: replaceExactlyOnce(sources.inf,
        'AddReg = WVAC.I.TopologyCableAPlayback.AddReg',
        'AddReg = WVAC.I.TopologyCableBPlayback.AddReg'),
    },
    {
      key: 'endpoints',
      value: replaceExactlyOnce(sources.endpoints,
        '    CableBRecording\n}',
        '    CableBRecording,\n    CableCPlayback\n}'),
    },
    {
      key: 'endpoints',
      value: replaceExactlyOnce(sources.endpoints,
        '[EndpointRole.CableBRecording] = ("Virtual Cable B Recording", DataFlow.Capture)\n        };',
        '[EndpointRole.CableBRecording] = ("Virtual Cable B Recording", DataFlow.Capture),\n            [EndpointRole.CableCPlayback] = ("Virtual Cable C Playback", DataFlow.Render)\n        };'),
    },
    {
      key: 'endpoints',
      value: replaceExactlyOnce(sources.endpoints,
        '[EndpointRole.CableBRecording] = "WVAC Topology Cable B Recording"\n        };',
        '[EndpointRole.CableBRecording] = "WVAC Topology Cable B Recording",\n            [EndpointRole.CableCPlayback] = "WVAC Topology Cable C Playback"\n        };'),
    },
    {
      key: 'endpoints',
      value: replaceExactlyOnce(sources.endpoints,
        'public const int BytesPerFrame = 4;',
        'public const int BytesPerFrame = 8;'),
    },
    {
      key: 'attestation',
      value: replaceExactlyOnce(sources.attestation,
        'EndpointSet.DeviceDescriptionFor(EndpointRole.CableAPlayback)',
        'EndpointSet.DeviceDescriptionFor(EndpointRole.CableBPlayback)'),
    },
    {
      key: 'attestation',
      value: replaceExactlyOnce(sources.attestation,
        'EndpointSet.InterfaceFriendlyNameFor(EndpointRole.CableAPlayback)',
        'EndpointSet.InterfaceFriendlyNameFor(EndpointRole.CableBPlayback)'),
    },
  ];

  const policyLine =
    'HKR,EP\\0,%PKEY_AudioDevice_NeverSetAsDefaultEndpoint%,0x00010001,0x00000307';
  const aHeader = '[WVAC.I.TopologyCableAPlayback.AddReg]\n';
  const aSection = infSection(sources.inf, 'WVAC.I.TopologyCableAPlayback.AddReg');
  const withoutA = replaceExactlyOnce(sources.inf, `${aHeader}${aSection}`,
    `${aHeader}${replaceExactlyOnce(aSection, `${policyLine}\n`, '')}`);
  mutations.push({
    key: 'inf',
    value: replaceExactlyOnce(withoutA,
      '[WVAC.I.TopologyCableBPlayback.AddReg]\n',
      `[WVAC.I.TopologyCableBPlayback.AddReg]\n${policyLine}\n`),
  });

  for (const mutation of mutations) {
    assert.throws(() => validateFourRoleContract({
      ...sources,
      [mutation.key]: mutation.value,
    }));
  }
});
