#pragma once
#include <Windows.h>

typedef BOOL(WINAPI* PFN_GETMEMORYREGIONINFO)(
    _In_opt_ LPCVOID lpcAddress,
    _Out_ PMEMORY_BASIC_INFORMATION lpMbi
    );
