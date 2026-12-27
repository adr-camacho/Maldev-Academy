#pragma once
#include <Windows.h>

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

typedef struct _Rc4Context
{
    unsigned int i;
    unsigned int j;
    unsigned char permutations[256];
} Rc4Context, * PRc4Context;

BOOL Rc4Init(
    _In_ PRc4Context pRc4Context,
    _In_ const unsigned char* pKey,
    _In_ size_t szLength
);
typedef BOOL(*PFN_RC4INIT)(
    _In_ PRc4Context pRc4Context,
    _In_ const unsigned char* pKey,
    _In_ size_t szLength
);

BOOL Rc4Cipher(
    _In_ PRc4Context pRc4Context,
    _In_ const unsigned char* pInput,
    _Out_ unsigned char* pOutput,
    _In_ size_t szLength
);
typedef BOOL(*PFN_RC4CIPHER)(
    _In_ PRc4Context pRc4Context,
    _In_ const unsigned char* pInput,
    _Out_ unsigned char* pOutput,
    _In_ size_t szLength
);

typedef struct _USTRING
{
    DWORD dwLength;
    DWORD dwMaximumLength;
    PVOID pBuffer;
} USTRING, * PUSTRING;

typedef NTSTATUS(NTAPI* fnSystemFunction032)(
    PUSTRING data,
    PUSTRING key
);

BOOL Rc4ViaSystemFunction032(
    _In_ PBYTE pRc4Key,
    _In_ PBYTE pPayloadData,
    _In_ DWORD dwRc4KeySize,
    _In_ DWORD dwPayloadSize
);
typedef BOOL(*PFN_RC4VIASYSTEMFUNCTION032)(
    _In_ PBYTE pRc4Key,
    _In_ PBYTE pPayloadData,
    _In_ DWORD dwRc4KeySize,
    _In_ DWORD dwPayloadSize
);

#define AES_KEY_SIZE 32
#define AES_IV_SIZE 16
#define AES_BLOCK_SIZE 16

BOOL AesBCryptEncrypt(
    _In_ PBYTE pPlainText,
    _In_ DWORD dwPlainSize,
    _In_ PBYTE pKey,
    _In_ PBYTE pIv,
    _Out_ PBYTE* ppCypherText,
    _Out_ PDWORD pdwCypherSize
);
typedef BOOL(*PFN_AESBCRYPTENCRYPT)(
    _In_ PBYTE pPlainText,
    _In_ DWORD dwPlainSize,
    _In_ PBYTE pKey,
    _In_ PBYTE pIv,
    _Out_ PBYTE* ppCypherText,
    _Out_ PDWORD pdwCypherSize
);

BOOL AesBCryptDecrypt(
    _In_ PBYTE pCipherText,
    _In_ DWORD dwCipherSize,
    _In_ PBYTE pKey,
    _In_ PBYTE pIv,
    _Out_ PBYTE* ppPlainText,
    _Out_ PDWORD pdwPlainSize
);
typedef BOOL (*PFN_AESBCRYPTDECRYPT)(
    _In_ PBYTE pCipherText,
    _In_ DWORD dwCipherSize,
    _In_ PBYTE pKey,
    _In_ PBYTE pIv,
    _Out_ PBYTE* ppPlainText,
    _Out_ PDWORD pdwPlainSize
);

BOOL AesTinyEncrypt(
    _In_ PBYTE pPlainText,
    _In_ DWORD dwPlainSize,
    _In_ PBYTE pKey,
    _In_ PBYTE pIv,
    _Out_ PBYTE* ppCipherText,
    _Out_ PDWORD pdwCipherSize
);
typedef BOOL(*PFN_AESTINYENCRYPT)(
    _In_ PBYTE pPlainText,
    _In_ DWORD dwPlainSize,
    _In_ PBYTE pKey,
    _In_ PBYTE pIv,
    _Out_ PBYTE* ppCipherText,
    _Out_ PDWORD pdwCipherSize
);

BOOL AesTinyDecrypt(
    _In_ PBYTE pCipherText,
    _In_ DWORD dwCipherSize,
    _In_ PBYTE pKey,
    _In_ PBYTE pIv,
    _Out_ PBYTE* ppPlainText,
    _Out_ PDWORD pdwPlainSize
);
typedef BOOL(*PFN_AESTINYDECRYPT)(
    _In_ PBYTE pCipherText,
    _In_ DWORD dwCipherSize,
    _In_ PBYTE pKey,
    _In_ PBYTE pIv,
    _Out_ PBYTE* ppPlainText,
    _Out_ PDWORD pdwPlainSize
);