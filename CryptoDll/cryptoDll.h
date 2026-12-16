#pragma once
#include <Windows.h>

//__________________________________________________________________________________________________________________________________
//----------------------------------------------------------------------------------------------------------------------------------
// [+] Cifrado de Payload - XOR: Variantes clasicas de XOR
//----------------------------------------------------------------------------------------------------------------------------------
//----------------------------------------------------------------------------------------------------------------------------------

BOOL XorByOneKey(
    _Inout_ PBYTE pShellcode,
    _In_ SIZE_T szShellcode,
    _In_ const BYTE bKey
);
typedef BOOL(*PFN_XORBYONEKEY)(
    _Inout_ PBYTE pShellcode,
    _In_ SIZE_T szShellcode,
    _In_ const BYTE bKey
    );

BOOL XorByIndexKey(
    _Inout_ PBYTE pShellcode,
    _In_ SIZE_T szShellcode,
    _In_ const BYTE bKey
);
typedef BOOL(*PFN_XORBYINDEXKEY)(
    _Inout_ PBYTE pShellcode,
    _In_ SIZE_T szShellcode,
    _In_ const BYTE bKey
    );

BOOL XorByInputKey(
    _Inout_ PBYTE pShellcode,
    _In_ SIZE_T szShellcode,
    _In_ const BYTE* pbKey,
    _In_ SIZE_T szKeySize
);
typedef BOOL(*PFN_XORBYINPUTKEY)(
    _Inout_ PBYTE pShellcode,
    _In_ SIZE_T szShellcode,
    _In_ const BYTE* pbKey,
    _In_ SIZE_T szKeySize
    );

BOOL XorRollingByInputKey(
    _Inout_ PBYTE pShellcode,
    _In_ SIZE_T szShellcode,
    _In_ const BYTE* pbKey,
    _In_ SIZE_T szKeySize
);
typedef BOOL(*PFN_XORROLLINGBYINPUTKEY)(
    _Inout_ PBYTE pShellcode,
    _In_ SIZE_T szShellcode,
    _In_ const BYTE* pbKey,
    _In_ SIZE_T szKeySize
    );

//__________________________________________________________________________________________________________________________________
//----------------------------------------------------------------------------------------------------------------------------------
// [+] Cifrado de Payload - RC4
//----------------------------------------------------------------------------------------------------------------------------------
//----------------------------------------------------------------------------------------------------------------------------------