#include <stdio.h>
#include <Windows.h>
#include "helpers.h"
#include "tokens.h"

//__________________________________________________________________________________________________________________________________
//----------------------------------------------------------------------------------------------------------------------------------
// [+] TestTokens: Proyecto DLL para testear las funciones exportadas del modulo Tokens de forma aislada.
//----------------------------------------------------------------------------------------------------------------------------------
//----------------------------------------------------------------------------------------------------------------------------------

VOID RunTests()
{
	HMODULE hHelpers = NULL;
	HMODULE hTokens = NULL;
	PFN_PRINTERRORWIN32 printErrorWin32 = NULL;
	PFN_ENABLEPROCESSPRIVILEGE enableProcessPrivilege = NULL;
	DWORD dwLastError = ERROR_SUCCESS;

	hHelpers = LoadLibraryA("Helpers.dll");
	if (!hHelpers)
	{
		dwLastError = GetLastError();
		printf("[-] Error al cargar la libreria Helpers: %lu\n", dwLastError);
		goto _CLEANUP;
	}

	printErrorWin32 = GetProcAddress(hHelpers, "PrintErrorWin32");
	if (!printErrorWin32) 
	{
		dwLastError = GetLastError();
		printf("[-] Error al obtener la direccion de la funcion PrintErrorWin32: %lu\n", dwLastError);
		goto _CLEANUP;
	}

	hTokens = LoadLibraryA("Tokens.dll");
	if (!hTokens)
	{
		dwLastError = GetLastError();
		printErrorWin32(dwLastError);
		goto _CLEANUP;
	}

//----------------------------------------------------------------------------------------------------------------------------------
// [i] EnableProcessPrivilege: Testeo de la funcion EnableProcessPrivilege.
//----------------------------------------------------------------------------------------------------------------------------------
	enableProcessPrivilege = GetProcAddress(hTokens, "EnableProcessPrivilege");
	if (!enableProcessPrivilege)
	{
		dwLastError = GetLastError();
		printErrorWin32(dwLastError);
		return 1;
	}



_CLEANUP:
	if (hTokens)   FreeLibrary(hTokens);
	if (hHelpers)      FreeLibrary(hHelpers);
	return;

}