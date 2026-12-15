#pragma once
#include <Windows.h>

typedef BOOL(WINAPI* PFN_GETPAYLOADFROMRESOURCE)(
    _In_opt_ HMODULE hModule,
    _In_ DWORD dwRscId,
    _Outptr_ PVOID* ppPayloadData,
    _Out_ PDWORD pdwPayloadSize
    );

typedef BOOL(WINAPI* PFN_EXTRACTPAYLOADCOPYFROMRESOURCE)(
    _In_opt_ HMODULE hModule,
    _In_ DWORD dwRscId,
    _Outptr_ PVOID* ppBufferCopy,
    _Out_ PDWORD pdwPayloadSize
    );