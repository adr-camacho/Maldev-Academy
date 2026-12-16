#pragma once
#include <Windows.h>

typedef VOID(WINAPI* PFN_ENABLEPROCESSPRIVILEGE)(
	_In_ HANDLE hProcess, 
	_In_ LPCWSTR lpcwNamePrivilege
	);
