#pragma once
#include <Windows.h>

VOID PrintErrorWin32(
	_In_ DWORD dwErrorCode
);
typedef VOID(WINAPI* PFN_PRINTERRORWIN32)(
	_In_ DWORD dwErrorCode
);

BOOL DumpHexData(
	_In_ PBYTE pBuffer,
	_In_ DWORD dwBufferSize
);
typedef BOOL(WINAPI* PFN_DUMPHEXDATA)(
	_In_ PBYTE pBuffer,
	_In_ DWORD dwBufferSize
);

BOOL PadBufferPkcs7(
	_In_ PBYTE pInputBuffer,
	_In_ DWORD dwInputSize,
	_In_ DWORD dwBlockSize,
	_Out_ PBYTE* ppPaddedBuffer,
	_Out_ PDWORD pdwPaddedSize
);
typedef BOOL(WINAPI* PFN_PADBUFFERPKCS7)(
	_In_ PBYTE pInputBuffer,
	_In_ DWORD dwInputSize,
	_In_ DWORD dwBlockSize,
	_Out_ PBYTE* ppPaddedBuffer,
	_Out_ PDWORD pdwPaddedSize
	);

BOOL GenerateIpFormat(
	_In_ PBYTE pBytes,
	_In_ DWORD dwIpFormat,
	_Out_ CHAR** pszIp
);
typedef BOOL(WINAPI* PFN_GENERATEIPFORMAT)(
	_In_ PBYTE pBytes,
	_In_ DWORD dwIpFormat,
	_Out_ PCHAR* pszIp
);