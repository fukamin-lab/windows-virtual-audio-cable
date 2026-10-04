// Execute source-extracted production WaveRT methods. OS timing, events and the
// cable are modeled here; this does not prove Windows/PortCls/IRQL behavior.
#include "kernel_shim/ntddk.h"
#include "../../shared/WaveRtTransportCore.h"
#include <algorithm>
#include <cstdio>
#include <cstring>

using BYTE = unsigned char;
using BOOL = int;
using VOID = void;
using LONGLONG = long long;
using ULONGLONG = unsigned long long;
using ULONG64 = unsigned long long;
using DWORD = unsigned long;
using PVOID = void*;
struct LARGE_INTEGER { LONGLONG QuadPart; };
struct TestTimer { bool Cancelled = false; };
using PEX_TIMER = TestTimer*;
struct TestEvent { unsigned Signals = 0; };
struct LIST_ENTRY { LIST_ENTRY* Flink; };
using PLIST_ENTRY = LIST_ENTRY*;
struct NotificationListEntry { LIST_ENTRY ListEntry; TestEvent* NotificationEvent; };

#ifndef _In_opt_
#define _In_opt_
#endif
#define _IRQL_limited_to_(level)
#define UNREFERENCED_PARAMETER(value) (void)(value)
#define MAXULONGLONG ULLONG_MAX
#define LODWORD(value) static_cast<ULONG>(value)
#define STATUS_NOT_SUPPORTED static_cast<NTSTATUS>(0xC00000BBL)
#define STATUS_DEVICE_NOT_READY static_cast<NTSTATUS>(0xC00000A3L)
#define CONTAINING_RECORD(address, type, field) \
    reinterpret_cast<type*>(reinterpret_cast<char*>(address) - offsetof(type, field))

static LONGLONG testQpc = 10000000;
static LARGE_INTEGER KeQueryPerformanceCounter(LARGE_INTEGER* frequency)
{
    if (frequency) frequency->QuadPart = 10000000;
    return {testQpc};
}
static LONGLONG KSCONVERT_PERFORMANCE_TIME(LONGLONG frequency, LARGE_INTEGER value)
{
    // Match the WDK macro's overflow-safe conversion, using quotient/remainder
    // here because this host shim exposes QuadPart only.
    return (value.QuadPart / frequency) * 10000000 +
        (value.QuadPart % frequency) * 10000000 / frequency;
}
static bool IsListEmpty(const LIST_ENTRY* list) { return list->Flink == list; }
static void KeSetEvent(TestEvent* event, int, int) { ++event->Signals; }
static void ExCancelTimer(PEX_TIMER timer, void*) { timer->Cancelled = true; }
static void RtlZeroMemory(void* target, size_t bytes) { std::memset(target, 0, bytes); }
using std::min;
constexpr int KSSTATE_PAUSE = 2;
constexpr int KSSTATE_RUN = 3;
constexpr int eMINIPORT_LAST_BUFFER_RENDERED = 1;
constexpr int eMINIPORT_GLITCH_REPORT = 2;
constexpr int eMINIPORT_BUFFER_COMPLETE = 3;
namespace wvac { constexpr ULONG kFrameBytes = 4; }

struct TestCable
{
    ULONGLONG Written = 0;
    ULONGLONG ReadBytes = 0;
    NTSTATUS Write(const BYTE*, ULONG bytes) { Written += bytes; return STATUS_SUCCESS; }
    NTSTATUS Read(BYTE* buffer, ULONG bytes)
    {
        ReadBytes += bytes;
        std::memset(buffer, 0x5a, bytes);
        return STATUS_SUCCESS;
    }
};
struct TestAdapter { void WriteEtwEvent(int, ULONGLONG, ULONGLONG, ULONGLONG, int) {} };
using PADAPTERCOMMON = TestAdapter*;
struct TestMiniport
{
    struct KeywordDetector
    {
        NTSTATUS GetReadPacket(ULONG, ULONG, BYTE*, ULONG*, ULONG64*, BOOL*)
        { return STATUS_NOT_SUPPORTED; }
    } m_KeywordDetector;
    TestAdapter Adapter;
    bool IsKeywordDetectorPin(ULONG) { return false; }
    PADAPTERCOMMON GetAdapterCommObj() { return &Adapter; }
    void DpcRoutine(LONGLONG, LONGLONG) {}
};
struct CMiniportWaveRTStream
{
    TestCable Cable;
    TestMiniport Miniport;
    TestTimer Timer;
    TestEvent Event;
    NotificationListEntry Entry{};
    BYTE Dma[48000]{};
    KSPIN_LOCK m_PositionSpinLock;
    TestCable* m_pCable = &Cable;
    TestMiniport* m_pMiniport = &Miniport;
    PEX_TIMER m_pNotificationTimer = &Timer;
    BYTE* m_pDmaBuffer = Dma;
    LIST_ENTRY m_NotificationList{};
    ULONG m_ulDmaBufferSize;
    ULONG m_ulNotificationsPerBuffer;
    ULONG m_ulDmaMovementRate = 192000;
    ULONG m_ulCurrentWritePosition = 0;
    ULONG m_ulPin = 0;
    ULONG m_ulLastOsReadPacket = ULONG_MAX;
    int m_KsState = KSSTATE_RUN;
    BOOL m_bCapture;
    BOOL m_bEoSReceived = false;
    BOOL m_bLastBufferRendered = false;
    LONGLONG m_llPacketCounter = 0;
    LONGLONG m_llLastNotifiedPacketCounter = 0;
    ULONGLONG m_ullCurrentPacketStartHns = 0;
    ULONGLONG m_ullLastCompletedPacketStartHns = 0;
    ULONGLONG m_ullDmaTimeStamp = 10000000;
    ULONGLONG m_ullLinearPosition = 0;
    ULONGLONG m_ullPresentationPosition = 0;
    ULONGLONG m_ullPlayPosition = 0;
    ULONGLONG m_ullWritePosition = 0;
    ULONGLONG m_byteDisplacementCarryForward = 0;
    ULONGLONG m_hnsElapsedTimeCarryForward = 0;
    ULONGLONG m_ullTransferGlitches = 0;
    LARGE_INTEGER m_ullPerformanceCounterFrequency{10000000};
    // Legacy fields remain in the shim so the same test reproduces the old bug.
    ULONG m_ulNotificationIntervalMs;
    ULONGLONG m_ullLastDPCTimeStamp = 10000000;
    ULONGLONG m_hnsDPCTimeCarryForward = 0;

    CMiniportWaveRTStream(ULONG size, ULONG notifications, BOOL capture) :
        m_ulDmaBufferSize(size), m_ulNotificationsPerBuffer(notifications),
        m_bCapture(capture), m_ulNotificationIntervalMs(size * 1000 / 192000 / notifications)
    {
        Entry.NotificationEvent = &Event;
        Entry.ListEntry.Flink = &m_NotificationList;
        m_NotificationList.Flink = &Entry.ListEntry;
    }
    BOOL IsCurrentWaveRTWritePositionUpdated() { return true; }
    ULONG GetCurrentWaveRTWritePosition() { return m_ulCurrentWritePosition; }
    VOID UpdatePosition(LARGE_INTEGER qpc);
    VOID TransferCableBytes(ULONG bytes);
    NTSTATUS GetReadPacket(ULONG*, DWORD*, ULONG64*, BOOL*);
};

#include "wavert_stream_methods.inc"

static bool PacketBoundaries(ULONG size, ULONG notifications, bool positionReadFirst)
{
    CMiniportWaveRTStream stream(size, notifications, true);
    const ULONG packetBytes = size / notifications;
    unsigned expectedSignals = 0;
    ULONGLONG previousPacketCount = 0;
    for (unsigned milliseconds = 1; milliseconds <= 1000; ++milliseconds)
    {
        testQpc = 10000000 + milliseconds * 10000LL;
        if (positionReadFirst) stream.UpdatePosition({testQpc});
        TimerNotifyRT(&stream.Timer, &stream);
        const auto expectedBytes = static_cast<ULONGLONG>(milliseconds) * 192;
        if (expectedBytes / packetBytes > previousPacketCount) ++expectedSignals;
        previousPacketCount = expectedBytes / packetBytes;
        if (stream.Event.Signals != expectedSignals) return false;
        if (stream.m_llPacketCounter != static_cast<LONGLONG>(expectedBytes / packetBytes) ||
            static_cast<ULONGLONG>(stream.m_llPacketCounter) * packetBytes >
                stream.m_ullLinearPosition)
        {
            std::printf("FAIL packet boundary: buffer=%lu notifications=%lu ms=%u bytes=%llu packets=%lld\n",
                size, notifications, milliseconds, stream.m_ullLinearPosition,
                stream.m_llPacketCounter);
            return false;
        }
        const auto signals = stream.Event.Signals;
        TimerNotifyRT(&stream.Timer, &stream);
        if (stream.Event.Signals != signals) return false;
    }
    // A delayed callback can complete both packets; it must count both at once.
    testQpc += 500000;
    TimerNotifyRT(&stream.Timer, &stream);
    return stream.m_llPacketCounter == static_cast<LONGLONG>(stream.m_ullLinearPosition / packetBytes);
}

static bool CaptureTimestamp()
{
    CMiniportWaveRTStream stream(3840, 2, true);
    // More than 51 hours of QPC uptime exposes overflowing hns*frequency math.
    const LONGLONG start = 2000000000000LL;
    stream.m_ullDmaTimeStamp = start;
    stream.m_ullLastDPCTimeStamp = start;
    testQpc = start + 100000;
    TimerNotifyRT(&stream.Timer, &stream);
    ULONG packet = ULONG_MAX;
    DWORD flags = 1;
    ULONG64 timestamp = 0;
    BOOL more = true;
    const auto status = stream.GetReadPacket(&packet, &flags, &timestamp, &more);
    if (status != STATUS_SUCCESS || packet != 0 || timestamp != static_cast<ULONG64>(start) ||
        flags != 0 || more)
    {
        std::printf("FAIL capture timestamp: packet=%lu expected=%lld actual=%llu\n",
            packet, start, timestamp);
        return false;
    }
    return stream.GetReadPacket(&packet, &flags, &timestamp, &more) == STATUS_DEVICE_NOT_READY;
}

static bool PausedCallbackAndResume()
{
    CMiniportWaveRTStream stream(1024, 2, true);
    testQpc = 10020000;
    TimerNotifyRT(&stream.Timer, &stream); // 384B, still no complete packet.
    stream.m_KsState = KSSTATE_PAUSE;
    testQpc += 10000000;
    TimerNotifyRT(&stream.Timer, &stream);
    if (stream.Cable.ReadBytes != 384 || stream.Event.Signals != 0) return false;
    // RUN resets the DMA timestamp, preserving the partial packet position.
    stream.m_ullDmaTimeStamp = testQpc;
    stream.m_KsState = KSSTATE_RUN;
    testQpc += 10000;
    TimerNotifyRT(&stream.Timer, &stream);
    if (stream.Cable.ReadBytes != 576 || stream.m_llPacketCounter != 1 ||
        stream.Event.Signals != 1) return false;
    ULONG packet = ULONG_MAX;
    DWORD flags = 0;
    ULONG64 timestamp = 0;
    BOOL more = false;
    if (stream.GetReadPacket(&packet, &flags, &timestamp, &more) != STATUS_SUCCESS ||
        packet != 0 || timestamp != 10000000)
    {
        std::printf("FAIL capture timestamp across pause: expected=10000000 actual=%llu\n", timestamp);
        return false;
    }
    // The next packet begins AFTER the pause; do not subtract the pause from it.
    testQpc += 30000;
    TimerNotifyRT(&stream.Timer, &stream);
    return stream.GetReadPacket(&packet, &flags, &timestamp, &more) == STATUS_SUCCESS &&
        packet == 1 && timestamp >= 20026665 && timestamp <= 20026667;
}

static bool Eos(ULONG start, ULONG target, ULONGLONG expectedBytes)
{
    CMiniportWaveRTStream stream(3840, 2, false);
    stream.m_bEoSReceived = true;
    stream.m_ulCurrentWritePosition = target;
    stream.m_ullWritePosition = start;
    for (int tick = 1; tick <= 4; ++tick)
    {
        testQpc = 10000000 + tick * 100000LL;
        // Direct position queries can still arrive after the timer is cancelled.
        stream.UpdatePosition({testQpc});
        TimerNotifyRT(&stream.Timer, &stream);
    }
    if (stream.Cable.Written != expectedBytes || !stream.m_bLastBufferRendered ||
        !stream.Timer.Cancelled)
    {
        std::printf("FAIL EOS: start=%lu target=%lu expected=%llu written=%llu done=%d\n",
            start, target, expectedBytes, stream.Cable.Written, stream.m_bLastBufferRendered);
        return false;
    }
    return true;
}

int main()
{
    bool passed = true;
    for (const ULONG size : {1024UL, 2048UL, 3840UL})
        for (const ULONG notifications : {1UL, 2UL})
            for (const bool positionReadFirst : {false, true})
                passed = PacketBoundaries(size, notifications, positionReadFirst) && passed;
    passed = Eos(0, 3840, 3840) && passed;       // full last slot
    passed = Eos(0, 1920, 1920) && passed;       // exact packet
    passed = Eos(0, 100, 100) && passed;         // partial packet
    passed = Eos(0, 0, 0) && passed;             // empty first packet
    passed = Eos(3000, 400, 1240) && passed;     // wrap before partial EOS
    passed = Eos(3000, 3840, 840) && passed;     // physical end of DMA buffer
    passed = Eos(1920, 1920, 0) && passed;       // empty last packet
    passed = CaptureTimestamp() && passed;
    passed = PausedCallbackAndResume() && passed;
    if (passed) std::puts("WaveRT production-method regression tests passed");
    return passed ? 0 : 1;
}
