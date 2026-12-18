#pragma once
#include <Windows.h>

VOID PrintErrorWin32(
	_In_ DWORD dwErrorCode);
typedef VOID(WINAPI* PFN_PRINTERRORWIN32)(
	_In_ DWORD dwErrorCode);