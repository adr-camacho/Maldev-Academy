#pragma once
#include <stdio.h>
#include <Windows.h>

BOOL EjecutarTest(LPCSTR szDll);
typedef VOID(*PFN_RUNTESTS)();