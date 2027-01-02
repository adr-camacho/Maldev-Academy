#pragma once
#include <Windows.h>

BOOL LoadResourceData(
    _In_opt_ HMODULE hModule,
    _In_ DWORD dwRscId,
    _Outptr_ PVOID* ppBufferData,
    _Out_ PSIZE_T pcbBuffer
);
typedef BOOL(WINAPI* PFN_LOADRESOURCEDATA)(
    _In_opt_ HMODULE hModule,
    _In_ DWORD dwRscId,
    _Outptr_ PVOID* ppBufferData,
    _Out_ PSIZE_T pcbBuffer
    );

BOOL CopyResourceData(
    _In_opt_ HMODULE hModule,
    _In_ DWORD dwRscId,
    _Outptr_ PVOID* ppBufferCopy,
    _Out_ PSIZE_T pcbBuffer
);
typedef BOOL(WINAPI* PFN_COPYRESOURCEDATA)(
    _In_opt_ HMODULE hModule,
    _In_ DWORD dwRscId,
    _Outptr_ PVOID* ppBufferCopy,
    _Out_ PSIZE_T pcbBuffer
    );
