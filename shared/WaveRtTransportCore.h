#pragma once

#include <limits.h>
#include <stddef.h>

namespace wvac::wavert
{
    struct FrameAdvance final
    {
        size_t ByteDisplacement;
        unsigned long long Carry;
        bool Clamped;
    };

    struct DmaSegments final
    {
        size_t FirstOffset;
        size_t FirstBytes;
        size_t SecondOffset;
        size_t SecondBytes;
    };

    inline FrameAdvance ComputeFrameAdvance(
        unsigned long long elapsedHns,
        unsigned long long frameRate,
        unsigned long long carry,
        size_t dmaBufferBytes,
        size_t frameBytes) noexcept
    {
        constexpr unsigned long long hnsPerSecond = 10000000ULL;
        if (frameRate == 0 || frameBytes == 0 || dmaBufferBytes == 0 ||
            dmaBufferBytes % frameBytes != 0)
        {
            return {0, 0, false};
        }

        unsigned long long frames = 0;
        if (elapsedHns > (ULLONG_MAX - carry) / frameRate)
        {
            frames = static_cast<unsigned long long>(dmaBufferBytes / frameBytes) + 1ULL;
            carry = 0;
        }
        else
        {
            const unsigned long long numerator = elapsedHns * frameRate + carry;
            frames = numerator / hnsPerSecond;
            carry = numerator % hnsPerSecond;
        }

        const unsigned long long maximumFrames = dmaBufferBytes / frameBytes;
        const bool clamped = frames > maximumFrames;
        if (clamped)
        {
            frames = maximumFrames;
            carry = 0;
        }

        return {
            static_cast<size_t>(frames * frameBytes),
            carry,
            clamped,
        };
    }

    inline DmaSegments ComputeDmaSegments(
        size_t currentPosition,
        size_t byteDisplacement,
        size_t dmaBufferBytes) noexcept
    {
        if (dmaBufferBytes == 0 || byteDisplacement > dmaBufferBytes)
        {
            return {0, 0, 0, 0};
        }

        const size_t firstOffset = currentPosition % dmaBufferBytes;
        const size_t firstBytes = byteDisplacement < dmaBufferBytes - firstOffset
            ? byteDisplacement
            : dmaBufferBytes - firstOffset;
        return {
            firstOffset,
            firstBytes,
            0,
            byteDisplacement - firstBytes,
        };
    }

    inline bool ShouldResetCableOnRun(bool alreadyRunning) noexcept
    {
        return !alreadyRunning;
    }

    inline bool ShouldResetCableOnStop() noexcept
    {
        return true;
    }

    inline bool IsValidWritePosition(
        size_t currentPosition,
        size_t dmaBufferBytes,
        size_t frameBytes) noexcept
    {
        return frameBytes != 0 &&
            currentPosition <= dmaBufferBytes &&
            currentPosition % frameBytes == 0;
    }
}
