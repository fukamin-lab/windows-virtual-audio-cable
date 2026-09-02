#include <thread>
#include <vector>

#include "../../driver/transport/VirtualCableTransport.h"

namespace
{
    bool Equal(const UCHAR* left, const UCHAR* right, size_t count)
    {
        for (size_t index = 0; index < count; ++index)
        {
            if (left[index] != right[index])
            {
                return false;
            }
        }
        return true;
    }
}

int main()
{
    using namespace wvac;

    VirtualCableTransport transport;
    if (transport.Get(CableId::A) != nullptr ||
        transport.Initialize() != STATUS_SUCCESS)
    {
        return 1;
    }

    CableRing* const cableA = transport.Get(CableId::A);
    CableRing* const cableB = transport.Get(CableId::B);
    if (cableA == nullptr || cableB == nullptr || cableA == cableB ||
        transport.Get(static_cast<CableId>(2)) != nullptr)
    {
        return 2;
    }

    const UCHAR frameA[] = {1, 2, 3, 4};
    const UCHAR frameB[] = {5, 6, 7, 8};
    if (cableA->Write(frameA, sizeof(frameA)) != STATUS_ACCESS_DENIED ||
        cableB->Write(frameB, sizeof(frameB)) != STATUS_ACCESS_DENIED)
    {
        return 3;
    }

    cableA->SetBlockReason(CableBlockReason::NoRenderStream, FALSE);
    cableB->SetBlockReason(CableBlockReason::NoRenderStream, FALSE);
    if (cableA->Write(frameA, 2) != STATUS_INVALID_PARAMETER ||
        cableA->Write(frameA, sizeof(frameA)) != STATUS_SUCCESS ||
        cableB->Write(frameB, sizeof(frameB)) != STATUS_SUCCESS)
    {
        return 4;
    }

    UCHAR outputA[4]{};
    UCHAR outputB[4]{};
    if (cableA->Read(outputA, sizeof(outputA)) != STATUS_SUCCESS ||
        cableB->Read(outputB, sizeof(outputB)) != STATUS_SUCCESS ||
        !Equal(outputA, frameA, sizeof(frameA)) ||
        !Equal(outputB, frameB, sizeof(frameB)))
    {
        return 5;
    }

    cableA->SetBlockReason(CableBlockReason::ContentProtection, TRUE);
    cableA->SetBlockReason(CableBlockReason::AdapterUnavailable, TRUE);
    cableA->SetBlockReason(CableBlockReason::ContentProtection, FALSE);
    if (cableA->Write(frameA, sizeof(frameA)) != STATUS_ACCESS_DENIED)
    {
        return 6;
    }
    cableA->SetBlockReason(CableBlockReason::AdapterUnavailable, FALSE);

    constexpr size_t threadCount = 4;
    constexpr size_t writesPerThread = 1000;
    const auto beforeA = cableA->GetStatistics();
    const auto beforeB = cableB->GetStatistics();
    std::vector<std::thread> workers;
    for (size_t index = 0; index < threadCount; ++index)
    {
        workers.emplace_back([=]() {
            for (size_t write = 0; write < writesPerThread; ++write)
            {
                (void)cableA->Write(frameA, sizeof(frameA));
                (void)cableB->Write(frameB, sizeof(frameB));
            }
        });
    }
    for (auto& worker : workers)
    {
        worker.join();
    }

    const auto afterA = cableA->GetStatistics();
    const auto afterB = cableB->GetStatistics();
    const auto expectedBytes = threadCount * writesPerThread * sizeof(frameA);
    if (afterA.BytesAccepted - beforeA.BytesAccepted != expectedBytes ||
        afterB.BytesAccepted - beforeB.BytesAccepted != expectedBytes ||
        afterA.CapacityBytes != kCapacityBytes ||
        afterB.CapacityBytes != kCapacityBytes)
    {
        return 7;
    }

    transport.SetAdapterAvailable(FALSE);
    if (cableA->Write(frameA, sizeof(frameA)) != STATUS_ACCESS_DENIED ||
        cableB->Write(frameB, sizeof(frameB)) != STATUS_ACCESS_DENIED)
    {
        return 8;
    }
    transport.SetAdapterAvailable(TRUE);

    transport.Destroy();
    if (transport.Get(CableId::A) != nullptr ||
        transport.Get(CableId::B) != nullptr)
    {
        return 9;
    }
    return 0;
}
