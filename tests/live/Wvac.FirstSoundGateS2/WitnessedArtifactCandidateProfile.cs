namespace Wvac.FirstSoundGateS2;

// Explicit unsigned candidate profile, independent of historical S0/ProofOperator authority.
// These relative input hashes describe the retained build manifest, not a new tooling build.
internal sealed record WitnessedCandidateFile(string Path, string Sha256, long? Bytes);
internal static class WitnessedArtifactCandidateProfile
{
    internal const string Code = "WVAC_WITNESSED_UNSIGNED_CANDIDATE_V1";
    internal const string DigestDomain = "WVAC_WITNESSED_UNSIGNED_CANDIDATE_BINDING_V1";
    internal const string DriverSourceCommit = "150734e89384b91e71d74264d9d079a4fc4e5cd7";
    internal const string DriverSourceTree = "2e0f6aed567a31df6d93f8513f1a906e29e21325";
    internal const string ManifestPath = "out/product-hardening-20261004/source-artifact-manifest.json";
    internal const string ManifestSha256 = "59cc2eeb6b8fe495b5530496e5189c4ecf2db876c8be1f4d5a4a2c2ee1ef78c5";
    internal static readonly IReadOnlyList<WitnessedCandidateFile> Files = Array.AsReadOnly<WitnessedCandidateFile>(
    [
        new(ManifestPath, ManifestSha256, null),
        new("Directory.Build.props", "4d2b4f5be45f7ad834698e596d94c64c364c7ad1c8c81f9b3b85820cbdbe92ea", null),
        new("driver/Package/Package.vcxproj", "4857b03dcf1f342baf02e1f28b6534d7715dc406053a3b81245a40ecc7e9f248", null),
        new("driver/Package/VirtualAudioCable.inx", "312f1409006feb237d467ad86870e354ddd36a7214fdf0a85d44982e3e4b443f", null),
        new("driver/VirtualAudioCable.sln", "e8c6069d4ccaa414bcb971d6784b61624668fae578beb25813c1e0c6e42fc951", null),
        new("driver/VirtualAudioCable.vcxproj", "4e624391685bfcf0c9cd6cb20979971dc1ab5a1b58ddd7e3158a117ec57d7b75", null),
        new("driver/sysvad/ContosoKeywordDetector.h", "4958db43d08bc35518017dd30df09619f7c6868ee2bdcc883715afac0b7aa410", null),
        new("driver/sysvad/EndpointsCommon/AudioModuleHelper.cpp", "d066a0f99f1936fc75e48ad765f53017ce507a05f5535595365190cb23dcecdf", null),
        new("driver/sysvad/EndpointsCommon/AudioModuleHelper.h", "e4f22be32c54eb6a7cdd7ce9b3930cdcaef9ea89b269482d98a6f1c687bf2951", null),
        new("driver/sysvad/EndpointsCommon/MiniportAudioEngineNode.cpp", "6ade9f3d7f27122c2e30c321fa6219fce629b9925377beadeb6a82a3624e2ab1", null),
        new("driver/sysvad/EndpointsCommon/MiniportStreamAudioEngineNode.cpp", "2b9d75d7ec4aa4e6a57dd89a19d91670e0640eee47bc585f9f713da340ddc527", null),
        new("driver/sysvad/EndpointsCommon/NewDelete.cpp", "d5838170c9151d293a7ebe87bf41edb5c5a4747e61bfcc7327f0526bfc2aa86e", null),
        new("driver/sysvad/EndpointsCommon/NewDelete.h", "f42b295c5a3499eaed8c910e1331f68c91adcfd60c95736c42ae1c1f62b034bc", null),
        new("driver/sysvad/EndpointsCommon/mintopo.cpp", "d3dda21d307759c04a79f48abf2abcb17ad61d0cde611c3a9cc3a42d3e1dbd1f", null),
        new("driver/sysvad/EndpointsCommon/mintopo.h", "88201fcf31f78e19dcea36d8d0d7831672cff74c8973d55c1531921b29dc5656", null),
        new("driver/sysvad/EndpointsCommon/minwavert.cpp", "2d6e947c1091fe6e6db7359fd7585ddf6ec5b01c3fca53b832d9d8c25f5c0052", null),
        new("driver/sysvad/EndpointsCommon/minwavert.h", "4cc629e8e56a80ad4340973af6fd3ae8c591e1656e9c95ad9d94d8a20fde3a59", null),
        new("driver/sysvad/EndpointsCommon/minwavertstream.cpp", "eab64feb5336239c8de3044a47414aedb123f30e5822f72578f50948191d63bc", null),
        new("driver/sysvad/EndpointsCommon/minwavertstream.h", "c2570fbb0d94516bf7a369d441db9f1f99b7ee7a9fb69496d800d2efe412b489", null),
        new("driver/sysvad/EndpointsCommon/simple.h", "edb0aafc13640c218ca06a28be2c56fa2c16cd15ff7e94d1acf36bf71a566603", null),
        new("driver/sysvad/SysVadShared.h", "9d2eaad56cb5d98a6f0635ea5f5b0b2ae0ddf25e84a16569fa1359704aa26b89", null),
        new("driver/sysvad/UnittestData.h", "515b31207e922ffe59754f5e7cf9e18b307d5e1ef06c6c6c6ce98ec2f64af98d", null),
        new("driver/sysvad/adapter.cpp", "4f6835886fc915aeb067ee28ae427ef8e2fbcfa63792b06895db41f01c8b4068", null),
        new("driver/sysvad/basetopo.cpp", "ad4f8d106f78317613301d958af79fcd223eb9ae65b9e3ada3f4c6e8707377dc", null),
        new("driver/sysvad/basetopo.h", "7810a9187528033cb5798e605e19105e2b0a3eaf2b624f432b1849ca6d5a3e72", null),
        new("driver/sysvad/cabletoptable.h", "c69a8c5ade5099faaad54b9849dbcbea862496e2e589d1a1851a45510816863d", null),
        new("driver/sysvad/cablewavetable.h", "d9f9b49a4c5b129f3749c493eb89e1aa8bcfb7bfd2cc6407ed3cbcabbec7d600", null),
        new("driver/sysvad/common.cpp", "e7491bd69139e7d9230324b0a59dab153830455c747ff1f503fcdb3a2a685963", null),
        new("driver/sysvad/common.h", "4468acb77c753a095548f8bf77bdba1769f05e6c246c950b6e70b224f1a59c14", null),
        new("driver/sysvad/hw.cpp", "c3582eb9102f7554e2e12e70319cb7c4f00ac19710ddeeb58f8194b6993dcbd5", null),
        new("driver/sysvad/hw.h", "b204e36448b364c713da3151dce34c62b7328eb50f1f9494e2564a569d71617b", null),
        new("driver/sysvad/ihvprivatepropertyset.h", "e967bb20affc6e43efe7ed84d87935fa9577c53d7514b00b7f48bdb925f55f62", null),
        new("driver/sysvad/kshelper.cpp", "a6b2a95af22fd411bbe7b5988c5087a503c684dbc4e8faa32542d747c2c85cda", null),
        new("driver/sysvad/kshelper.h", "13472f133f00fb8acf5069dcb70c240218b0046d94df961c25570bd50f85373f", null),
        new("driver/sysvad/minipairs.h", "e3171cc1a36f78a7cd9d66d7fe1a614d0b37d7c827f6c82a10fece73a664e4f6", null),
        new("driver/sysvad/sysvad.h", "7cdacb7b8ace6ef982cfb8452911556d355641d801814670c103d993bbb05271", null),
        new("driver/transport/VirtualCableTransport.cpp", "13ca78b3a9b45aad0eef5e852f2e97ae5c0c32a668ef66f10e4045f4e4f7ba34", null),
        new("driver/transport/VirtualCableTransport.h", "e686e096a4184f66255b8cfff1da699c90a5dd79043c6cabaae0a673376c3821", null),
        new("packages.config", "1fa15a0e72160397dae722aec987ee92ad176a155ff5874f9bd509dcfbf9422f", null),
        new("shared/CableRingCore.h", "6cfca6188f9399c6e7abc8a9f60c307a63cc77ca92b7c331414e58f48278f0a7", null),
        new("shared/WaveRtTransportCore.h", "baeb86b9cb40e564da403e7902de4eccc6a4e99d70ea83deb4a736aa4670523a", null),
        new("driver/out/package/Release/Package/VirtualAudioCable.inf", "e5b5d5974a845c7bfb6dde036d2d48b79656e54d14b3e3cad26a909d80ef0b75", 8661),
        new("driver/out/package/Release/Package/wvac.cat", "05332a8c90f0d58b38c6a85cf359c75c80fe9271dbf4d3bc94cb647a033a8b4f", 1323),
        new("driver/out/package/Release/Package/wvac.sys", "623f6136df1d80fc39c2078b33a25c8024d966f8e9869c4687e435117b0dab8f", 60416),
        new("driver/out/package/Debug/Package/VirtualAudioCable.inf", "e5b5d5974a845c7bfb6dde036d2d48b79656e54d14b3e3cad26a909d80ef0b75", 8661),
        new("driver/out/package/Debug/Package/wvac.cat", "70064c5b0ddaeaa17b524006de614101b629f54e5b35784b1b647739f78ec761", 1323),
        new("driver/out/package/Debug/Package/wvac.sys", "7ad78874c665d214b3adc12b505547dc615bef3d53bf250d9e8ceab4b5fec8d3", 129536),
    ]);
}