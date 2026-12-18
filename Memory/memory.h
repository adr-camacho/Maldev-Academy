#pragma once
#include <Windows.h>

typedef BOOL(WINAPI* PFN_GETMEMORYREGIONINFO)(
    _In_opt_ LPCVOID lpcAddress,
    _Out_ PMEMORY_BASIC_INFORMATION lpMbi
    );
typedef BOOL (WINAPI PFN_GETMEMORYINFOTARGETPROCESS)(
    _In_ DWORD dwProcessId,
    _In_ DWORD dwDesiredAccess,
    _In_opt_ LPCVOID lpcRemoteAddress,
    _Out_ PMEMORY_BASIC_INFORMATION lpMbi
    );