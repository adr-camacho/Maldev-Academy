#pragma once
#include <Windows.h>

VOID PrintErrorWin32(
	_In_ DWORD dwError
	);
typedef VOID(WINAPI* PFN_PRINTERRORWIN32)(
	_In_ DWORD dwError
	);

BOOL DumpHexData(
	_In_ PBYTE pBuffer,
	_In_ SIZE_T cbBuffer
	);
typedef BOOL(WINAPI* PFN_DUMPHEXDATA)(
	_In_ PBYTE pBuffer,
	_In_ SIZE_T cbBuffer
	);

BOOL PadBufferPkcs7(
	_In_ PBYTE pBuffer,
	_In_ SIZE_T cbBuffer,
	_In_ DWORD dwBlockSize,
	_Out_ PBYTE* ppPaddedBuffer,
	_Out_ PSIZE_T pcbPadded
	);
typedef BOOL(WINAPI* PFN_PADBUFFERPKCS7)(
	_In_ PBYTE pBuffer,
	_In_ SIZE_T cbBuffer,
	_In_ DWORD dwBlockSize,
	_Out_ PBYTE* ppPaddedBuffer,
	_Out_ PSIZE_T pcbPadded
	);

BOOL GenerateIpFormat(
	_In_ PBYTE pBytes,
	_In_ DWORD dwIpFormat,
	_Out_ PCHAR* pszIp
	);
typedef BOOL(WINAPI* PFN_GENERATEIPFORMAT)(
	_In_ PBYTE pBytes,
	_In_ DWORD dwIpFormat,
	_Out_ PCHAR* pszIp
	);