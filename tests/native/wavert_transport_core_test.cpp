#include "../../shared/CableRingCore.h"
#include "../../shared/WaveRtTransportCore.h"

int main()
{
    using namespace wvac;

    const wavert::FrameAdvance exact = wavert::ComputeFrameAdvance(
        1000000ULL,
        48000ULL,
        0,
        48000,
        4);
    if (exact.ByteDisplacement != 19200 || exact.Carry != 0 || exact.Clamped)
    {
        return 1;
    }

    const wavert::FrameAdvance fractionalA = wavert::ComputeFrameAdvance(
        5000000ULL,
        3ULL,
        0,
        64,
        4);
    const wavert::FrameAdvance fractionalB = wavert::ComputeFrameAdvance(
        5000000ULL,
        3ULL,
        fractionalA.Carry,
        64,
        4);
    if (fractionalA.ByteDisplacement != 4 ||
        fractionalB.ByteDisplacement != 8 ||
        fractionalB.Carry != 0)
    {
        return 2;
    }

    const wavert::FrameAdvance clamped = wavert::ComputeFrameAdvance(
        200000000ULL,
        48000ULL,
        0,
        32,
        4);
    if (clamped.ByteDisplacement != 32 || clamped.Carry != 0 || !clamped.Clamped)
    {
        return 3;
    }

    const wavert::DmaSegments wrapped = wavert::ComputeDmaSegments(12, 8, 16);
    if (wrapped.FirstOffset != 12 || wrapped.FirstBytes != 4 ||
        wrapped.SecondOffset != 0 || wrapped.SecondBytes != 4)
    {
        return 4;
    }
    const wavert::DmaSegments invalid = wavert::ComputeDmaSegments(0, 17, 16);
    if (invalid.FirstBytes != 0 || invalid.SecondBytes != 0)
    {
        return 5;
    }

    if (!wavert::IsValidWritePosition(0, 16, 4) ||
        !wavert::IsValidWritePosition(4, 16, 4) ||
        !wavert::IsValidWritePosition(16, 16, 4) ||
        wavert::IsValidWritePosition(2, 16, 4) ||
        wavert::IsValidWritePosition(17, 16, 4) ||
        wavert::IsValidWritePosition(0, 16, 0))
    {
        return 6;
    }

    core::Byte storage[16]{};
    core::CableRingCore sharedCable;
    if (sharedCable.Initialize(storage, 4, sizeof(storage)) != core::Status::Ok)
    {
        return 7;
    }
    const core::Byte frame[] = {1, 2, 3, 4};
    if (!wavert::ShouldResetCableOnRun(false))
    {
        return 8;
    }
    sharedCable.Reset();
    const auto renderGeneration = sharedCable.GetStatistics().Generation;
    (void)sharedCable.Write(frame, sizeof(frame));

    if (!wavert::ShouldResetCableOnRun(false))
    {
        return 9;
    }
    sharedCable.Reset();
    core::Byte output[4] = {9, 9, 9, 9};
    (void)sharedCable.Read(output, sizeof(output));
    if (sharedCable.GetStatistics().Generation != renderGeneration + 1 ||
        output[0] != 0 || output[1] != 0 || output[2] != 0 || output[3] != 0)
    {
        return 10;
    }

    const auto pairedGeneration = sharedCable.GetStatistics().Generation;
    if (wavert::ShouldResetCableOnRun(true) || !wavert::ShouldResetCableOnStop())
    {
        return 11;
    }
    sharedCable.Reset();
    if (sharedCable.GetStatistics().Generation != pairedGeneration + 1)
    {
        return 12;
    }
    return 0;
}
