#pragma once

#include <stddef.h>
#include <stdlib.h>
#include <mutex>

using UCHAR = unsigned char;
using BOOLEAN = unsigned char;
using ULONG = unsigned long;
using NTSTATUS = long;
using KIRQL = int;

struct KSPIN_LOCK final
{
    std::mutex Mutex;
};

#define TRUE static_cast<BOOLEAN>(1)
#define FALSE static_cast<BOOLEAN>(0)
#define PASSIVE_LEVEL 0
#define DISPATCH_LEVEL 2
#define POOL_FLAG_NON_PAGED 0

#define STATUS_SUCCESS static_cast<NTSTATUS>(0x00000000L)
#define STATUS_ACCESS_DENIED static_cast<NTSTATUS>(0xC0000022L)
#define STATUS_INVALID_PARAMETER static_cast<NTSTATUS>(0xC000000DL)
#define STATUS_INVALID_DEVICE_STATE static_cast<NTSTATUS>(0xC0000184L)
#define STATUS_INSUFFICIENT_RESOURCES static_cast<NTSTATUS>(0xC000009AL)
#define NT_SUCCESS(status) (static_cast<NTSTATUS>(status) >= 0)

#ifndef _IRQL_requires_max_
#define _IRQL_requires_max_(level)
#endif
#ifndef _In_
#define _In_
#endif
#ifndef _In_reads_bytes_
#define _In_reads_bytes_(count)
#endif
#ifndef _Out_writes_bytes_
#define _Out_writes_bytes_(count)
#endif

inline void KeInitializeSpinLock(KSPIN_LOCK*) noexcept
{
}

inline void KeAcquireSpinLock(KSPIN_LOCK* lock, KIRQL* oldIrql) noexcept
{
    *oldIrql = PASSIVE_LEVEL;
    lock->Mutex.lock();
}

inline void KeReleaseSpinLock(KSPIN_LOCK* lock, KIRQL) noexcept
{
    lock->Mutex.unlock();
}

inline void* ExAllocatePool2(unsigned long long, size_t byteCount, ULONG) noexcept
{
    return malloc(byteCount);
}

inline void ExFreePoolWithTag(void* storage, ULONG) noexcept
{
    free(storage);
}
