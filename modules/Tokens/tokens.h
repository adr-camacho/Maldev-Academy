#pragma once
#include <Windows.h>

BOOL EnableProcessPrivilege(
	_In_ HANDLE hProcess,
	_In_ LPCWSTR lpcwNamePrivilege
);
typedef BOOL(WINAPI* PFN_ENABLEPROCESSPRIVILEGE)(
	_In_ HANDLE hProcess, 
	_In_ LPCWSTR lpcwNamePrivilege
);
