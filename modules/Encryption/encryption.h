#pragma once
#include <Windows.h>

BOOL XorByOneKey(
    _Inout_ PBYTE pBuffer,
    _In_ SIZE_T cbBuffer,
    _In_ const BYTE bKey
    );
typedef BOOL(WINAPI* PFN_XORBYONEKEY)(
    _Inout_ PBYTE pBuffer,
    _In_ SIZE_T cbBuffer,
    _In_ const BYTE bKey
    );

BOOL XorByIndexKey(
    _Inout_ PBYTE pBuffer,
    _In_ SIZE_T cbBuffer,
    _In_ const BYTE bKey
    );
typedef BOOL(WINAPI* PFN_XORBYINDEXKEY)(
    _Inout_ PBYTE pBuffer,
    _In_ SIZE_T cbBuffer,
    _In_ const BYTE bKey
    );

BOOL XorByInputKey(
    _Inout_ PBYTE pBuffer,
    _In_ SIZE_T cbBuffer,
    _In_ const BYTE* pbKey,
    _In_ SIZE_T cbKey
    );
typedef BOOL(WINAPI* PFN_XORBYINPUTKEY)(
    _Inout_ PBYTE pBuffer,
    _In_ SIZE_T cbBuffer,
    _In_ const BYTE* pbKey,
    _In_ SIZE_T cbKey
    );

BOOL XorRollingByInputKey(
    _Inout_ PBYTE pBuffer,
    _In_ SIZE_T cbBuffer,
    _In_ const BYTE* pbKey,
    _In_ SIZE_T cbKey
    );
typedef BOOL(WINAPI* PFN_XORROLLINGBYINPUTKEY)(
    _Inout_ PBYTE pBuffer,
    _In_ SIZE_T cbBuffer,
    _In_ const BYTE* pbKey,
    _In_ SIZE_T cbKey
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
    _In_ SIZE_T cbKey
    );
typedef BOOL(WINAPI* PFN_RC4INIT)(
    _In_ PRc4Context pRc4Context,
    _In_ const unsigned char* pKey,
    _In_ SIZE_T cbKey
    );

BOOL Rc4Cipher(
    _In_ PRc4Context pRc4Context,
    _In_ const unsigned char* pInput,
    _Out_ unsigned char* pOutput,
    _In_ SIZE_T cbLength
    );
typedef BOOL(WINAPI* PFN_RC4CIPHER)(
    _In_ PRc4Context pRc4Context,
    _In_ const unsigned char* pInput,
    _Out_ unsigned char* pOutput,
    _In_ SIZE_T cbLength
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

typedef BOOL(WINAPI* PFN_RC4VIASYSTEMFUNCTION032)(
    _In_ PBYTE pRc4Key,
    _In_ PBYTE pBufferData,
    _In_ DWORD dwRc4KeySize,
    _In_ DWORD cbBuffer
    );
BOOL Rc4ViaSystemFunction032(
    _In_ PBYTE pRc4Key,
    _In_ PBYTE pBufferData,
    _In_ DWORD dwRc4KeySize,
    _In_ DWORD cbBuffer
    );

#define AES_KEY_SIZE 32
#define AES_IV_SIZE 16
#define AES_BLOCK_SIZE 16

BOOL AesBCryptEncrypt(
    _In_ PBYTE pPlainText,
    _In_ SIZE_T cbPlain,
    _In_ PBYTE pKey,
    _In_ PBYTE pIv,
    _Out_ PBYTE* ppCypherText,
    _Out_ PSIZE_T pcbCypher
    );
typedef BOOL(WINAPI* PFN_AESBCRYPTENCRYPT)(
    _In_ PBYTE pPlainText,
    _In_ SIZE_T cbPlain,
    _In_ PBYTE pKey,
    _In_ PBYTE pIv,
    _Out_ PBYTE* ppCypherText,
    _Out_ PSIZE_T pcbCypher
    );

BOOL AesBCryptDecrypt(
    _In_ PBYTE pCipherText,
    _In_ SIZE_T cbCipher,
    _In_ PBYTE pKey,
    _In_ PBYTE pIv,
    _Out_ PBYTE* ppPlainText,
    _Out_ PSIZE_T pcbPlain
    );
typedef BOOL(WINAPI* PFN_AESBCRYPTDECRYPT)(
    _In_ PBYTE pCipherText,
    _In_ SIZE_T cbCipher,
    _In_ PBYTE pKey,
    _In_ PBYTE pIv,
    _Out_ PBYTE* ppPlainText,
    _Out_ PSIZE_T pcbPlain
    );

BOOL AesTinyEncrypt(
    _In_ PBYTE pPlainText,
    _In_ SIZE_T cbPlain,
    _In_ PBYTE pKey,
    _In_ PBYTE pIv,
    _Out_ PBYTE* ppCipherText,
    _Out_ PSIZE_T pcbCipher
);
typedef BOOL(WINAPI* PFN_AESTINYENCRYPT)(
    _In_ PBYTE pPlainText,
    _In_ SIZE_T cbPlain,
    _In_ PBYTE pKey,
    _In_ PBYTE pIv,
    _Out_ PBYTE* ppCipherText,
    _Out_ PSIZE_T pcbCipher
    );

BOOL AesTinyDecrypt(
    _In_ PBYTE pCipherText,
    _In_ SIZE_T cbCipher,
    _In_ PBYTE pKey,
    _In_ PBYTE pIv,
    _Out_ PBYTE* ppPlainText,
    _Out_ PSIZE_T pcbPlain
    );
typedef BOOL(WINAPI* PFN_AESTINYDECRYPT)(
    _In_ PBYTE pCipherText,
    _In_ SIZE_T cbCipher,
    _In_ PBYTE pKey,
    _In_ PBYTE pIv,
    _Out_ PBYTE* ppPlainText,
    _Out_ PSIZE_T pcbPlain
    );

BOOL ChaCha20CryptInPlace(
    _Inout_updates_bytes_(cbBuffer) PBYTE pBuffer,
    _In_ SIZE_T cbBuffer,
    _In_reads_bytes_(32) const BYTE* pKey32,
    _In_reads_bytes_(12) const BYTE* pNonce12,
    _In_ DWORD dwCounter
);
typedef BOOL(WINAPI* PFN_CHACHA20CRYPTINPLACE)(
    _Inout_updates_bytes_(cbBuffer) PBYTE pBuffer,
    _In_ SIZE_T cbBuffer,
    _In_reads_bytes_(32) const BYTE* pKey32,
    _In_reads_bytes_(12) const BYTE* pNonce12,
    _In_ DWORD dwCounter
    );

BOOL DeriveSessionKey32(
    _In_reads_bytes_(cbSeed) const BYTE* pSeed,
    _In_ SIZE_T cbSeed,
    _In_reads_bytes_(cbContext) const BYTE* pContext,
    _In_ SIZE_T cbContext,
    _In_ DWORD dwRounds,
    _Out_writes_bytes_(32) PBYTE pOutKey32
);
typedef BOOL(WINAPI* PFN_DERIVESESSIONKEY32)(
    _In_reads_bytes_(cbSeed) const BYTE* pSeed,
    _In_ SIZE_T cbSeed,
    _In_reads_bytes_(cbContext) const BYTE* pContext,
    _In_ SIZE_T cbContext,
    _In_ DWORD dwRounds,
    _Out_writes_bytes_(32) PBYTE pOutKey32
    );

BOOL LayeredTransformInPlace(
    _In_ BOOL bEncrypt,
    _Inout_updates_bytes_(cbBuffer) PBYTE pBuffer,
    _In_ SIZE_T cbBuffer,
    _In_reads_bytes_(32) const BYTE* pKey32,
    _In_reads_bytes_(12) const BYTE* pNonce12,
    _In_reads_bytes_(cbXorKey) const BYTE* pXorKey,
    _In_ SIZE_T cbXorKey
);
typedef BOOL(WINAPI* PFN_LAYEREDTRANSFORMINPLACE)(
    _In_ BOOL bEncrypt,
    _Inout_updates_bytes_(cbBuffer) PBYTE pBuffer,
    _In_ SIZE_T cbBuffer,
    _In_reads_bytes_(32) const BYTE* pKey32,
    _In_reads_bytes_(12) const BYTE* pNonce12,
    _In_reads_bytes_(cbXorKey) const BYTE* pXorKey,
    _In_ SIZE_T cbXorKey
    );