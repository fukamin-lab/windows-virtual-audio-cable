/*++

Copyright (c) 2026 Fukamin Lab

Module Name:

    cabletoptable.h

Abstract:

    Minimal topology tables for two independent virtual audio cables.

--*/

#ifndef _WVAC_CABLE_TOPO_TABLE_H_
#define _WVAC_CABLE_TOPO_TABLE_H_

DEFINE_GUIDSTRUCT("9A24C625-D5C9-4D10-83F4-E2DE3D551A92", NAME_WVAC_CABLE_A_PLAYBACK);
#define NAME_WVAC_CABLE_A_PLAYBACK DEFINE_GUIDNAMED(NAME_WVAC_CABLE_A_PLAYBACK)

DEFINE_GUIDSTRUCT("1C29D82B-B067-43FF-ABFB-21F5F3C82EBC", NAME_WVAC_CABLE_A_RECORDING);
#define NAME_WVAC_CABLE_A_RECORDING DEFINE_GUIDNAMED(NAME_WVAC_CABLE_A_RECORDING)

DEFINE_GUIDSTRUCT("7624F483-F403-4CD4-AE56-BEFA5A93DB62", NAME_WVAC_CABLE_B_PLAYBACK);
#define NAME_WVAC_CABLE_B_PLAYBACK DEFINE_GUIDNAMED(NAME_WVAC_CABLE_B_PLAYBACK)

DEFINE_GUIDSTRUCT("9086BBBA-6548-4F17-8330-C823FFF00A16", NAME_WVAC_CABLE_B_RECORDING);
#define NAME_WVAC_CABLE_B_RECORDING DEFINE_GUIDNAMED(NAME_WVAC_CABLE_B_RECORDING)

static KSDATARANGE CableTopoBridgeDataRange[] =
{
    {
        sizeof(KSDATARANGE),
        0,
        0,
        0,
        STATICGUIDOF(KSDATAFORMAT_TYPE_AUDIO),
        STATICGUIDOF(KSDATAFORMAT_SUBTYPE_ANALOG),
        STATICGUIDOF(KSDATAFORMAT_SPECIFIER_NONE)
    }
};

static PKSDATARANGE CableTopoBridgeDataRangePointers[] =
{
    &CableTopoBridgeDataRange[0],
};

#define DECLARE_CABLE_PLAYBACK_TOPOLOGY(Prefix, EndpointName)                     \
static PCPIN_DESCRIPTOR Prefix##TopoPins[] =                                      \
{                                                                                 \
    {                                                                             \
        0, 0, 0, NULL,                                                            \
        {                                                                         \
            0, NULL, 0, NULL,                                                     \
            SIZEOF_ARRAY(CableTopoBridgeDataRangePointers),                       \
            CableTopoBridgeDataRangePointers,                                     \
            KSPIN_DATAFLOW_IN,                                                     \
            KSPIN_COMMUNICATION_NONE,                                              \
            &KSCATEGORY_AUDIO,                                                     \
            NULL,                                                                 \
            0                                                                     \
        }                                                                         \
    },                                                                            \
    {                                                                             \
        0, 0, 0, NULL,                                                            \
        {                                                                         \
            0, NULL, 0, NULL,                                                     \
            SIZEOF_ARRAY(CableTopoBridgeDataRangePointers),                       \
            CableTopoBridgeDataRangePointers,                                     \
            KSPIN_DATAFLOW_OUT,                                                    \
            KSPIN_COMMUNICATION_NONE,                                              \
            &KSNODETYPE_LINE_CONNECTOR,                                            \
            &EndpointName,                                                        \
            0                                                                     \
        }                                                                         \
    },                                                                            \
};                                                                                \
static PCCONNECTION_DESCRIPTOR Prefix##TopoConnections[] =                        \
{                                                                                 \
    { PCFILTER_NODE, KSPIN_TOPO_WAVEOUT_SOURCE,                                   \
      PCFILTER_NODE, KSPIN_TOPO_LINEOUT_DEST },                                   \
};                                                                                \
static PCFILTER_DESCRIPTOR Prefix##TopoFilterDescriptor =                         \
{                                                                                 \
    0, NULL,                                                                      \
    sizeof(PCPIN_DESCRIPTOR),                                                      \
    SIZEOF_ARRAY(Prefix##TopoPins),                                                \
    Prefix##TopoPins,                                                             \
    sizeof(PCNODE_DESCRIPTOR),                                                     \
    0, NULL,                                                                      \
    SIZEOF_ARRAY(Prefix##TopoConnections),                                         \
    Prefix##TopoConnections,                                                      \
    0, NULL                                                                       \
}

#define DECLARE_CABLE_RECORDING_TOPOLOGY(Prefix, EndpointName)                    \
static PCPIN_DESCRIPTOR Prefix##TopoPins[] =                                      \
{                                                                                 \
    {                                                                             \
        0, 0, 0, NULL,                                                            \
        {                                                                         \
            0, NULL, 0, NULL,                                                     \
            SIZEOF_ARRAY(CableTopoBridgeDataRangePointers),                       \
            CableTopoBridgeDataRangePointers,                                     \
            KSPIN_DATAFLOW_IN,                                                     \
            KSPIN_COMMUNICATION_NONE,                                              \
            &KSNODETYPE_MICROPHONE,                                                \
            &EndpointName,                                                        \
            0                                                                     \
        }                                                                         \
    },                                                                            \
    {                                                                             \
        0, 0, 0, NULL,                                                            \
        {                                                                         \
            0, NULL, 0, NULL,                                                     \
            SIZEOF_ARRAY(CableTopoBridgeDataRangePointers),                       \
            CableTopoBridgeDataRangePointers,                                     \
            KSPIN_DATAFLOW_OUT,                                                    \
            KSPIN_COMMUNICATION_NONE,                                              \
            &KSCATEGORY_AUDIO,                                                     \
            NULL,                                                                 \
            0                                                                     \
        }                                                                         \
    },                                                                            \
};                                                                                \
static PCCONNECTION_DESCRIPTOR Prefix##TopoConnections[] =                        \
{                                                                                 \
    { PCFILTER_NODE, KSPIN_TOPO_MIC_ELEMENTS,                                     \
      PCFILTER_NODE, KSPIN_TOPO_BRIDGE },                                         \
};                                                                                \
static PCFILTER_DESCRIPTOR Prefix##TopoFilterDescriptor =                         \
{                                                                                 \
    0, NULL,                                                                      \
    sizeof(PCPIN_DESCRIPTOR),                                                      \
    SIZEOF_ARRAY(Prefix##TopoPins),                                                \
    Prefix##TopoPins,                                                             \
    sizeof(PCNODE_DESCRIPTOR),                                                     \
    0, NULL,                                                                      \
    SIZEOF_ARRAY(Prefix##TopoConnections),                                         \
    Prefix##TopoConnections,                                                      \
    0, NULL                                                                       \
}

DECLARE_CABLE_PLAYBACK_TOPOLOGY(CableAPlayback, NAME_WVAC_CABLE_A_PLAYBACK);
DECLARE_CABLE_RECORDING_TOPOLOGY(CableARecording, NAME_WVAC_CABLE_A_RECORDING);
DECLARE_CABLE_PLAYBACK_TOPOLOGY(CableBPlayback, NAME_WVAC_CABLE_B_PLAYBACK);
DECLARE_CABLE_RECORDING_TOPOLOGY(CableBRecording, NAME_WVAC_CABLE_B_RECORDING);

#undef DECLARE_CABLE_PLAYBACK_TOPOLOGY
#undef DECLARE_CABLE_RECORDING_TOPOLOGY

#endif // _WVAC_CABLE_TOPO_TABLE_H_
