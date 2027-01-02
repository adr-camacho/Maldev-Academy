#pragma once
#include <Windows.h>

#define IPV4_STRING_SIZE		16
#define IPV4_BYTES_COUNT		4

#define IPV6_STRING_SIZE		40
#define IPV6_HEX_BYTES_COUNT	16

BOOL GenerateIp(
	_In_ PBYTE pBuffer,
	_In_ SIZE_T cbBuffer,
	_In_ DWORD dwBytesPerIp
	);
typedef BOOL(WINAPI* PFN_GENERATEIP)(
	_In_ PBYTE pBuffer,
	_In_ SIZE_T cbBuffer,
	_In_ DWORD dwBytesPerIp
	);
