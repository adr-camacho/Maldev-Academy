#include <stdio.h>
#include <Windows.h>
#include "helpers.h"

//__________________________________________________________________________________________________________________________________
//----------------------------------------------------------------------------------------------------------------------------------
// [+] TestHelpers: Proyecto DLL para testear las funciones exportadas del modulo Helpers de forma aislada.
//----------------------------------------------------------------------------------------------------------------------------------
//----------------------------------------------------------------------------------------------------------------------------------

VOID RunTests()
{
	HMODULE hHelpers = NULL;
	PFN_PRINTERRORWIN32 printErrorWin32 = NULL;
	PFN_DUMPHEXDATA dumpHexData = NULL;
	DWORD dwLastError = ERROR_SUCCESS;

	hHelpers = LoadLibraryA("Helpers.dll");
	if (!hHelpers)
	{
		dwLastError = GetLastError();
		printf("[-] Error al cargar la libreria Helpers: %lu\n", dwLastError);
		goto _CLEANUP;
	}

	printf("\n********************************\n**** TestHelpers - Suite ****\n********************************\n");
//----------------------------------------------------------------------------------------------------------------------------------
// [i] PrintErrorWin32: Testeo de la funcion PrintErrorWin32.
//----------------------------------------------------------------------------------------------------------------------------------
	printErrorWin32 = (PFN_PRINTERRORWIN32)GetProcAddress(hHelpers, "PrintErrorWin32");
	if (!printErrorWin32)
	{
		dwLastError = GetLastError();
		printf("[-] Error al obtener la direccion de la funcion PrintErrorWin32: %lu\n", dwLastError);
		goto _CLEANUP;
	}

//----------------------------------------------------------------------------------------------------------------------------------
// [i] DumpHexData: Testeo de la funcion DumpHexData.
//----------------------------------------------------------------------------------------------------------------------------------
	dumpHexData = (PFN_DUMPHEXDATA)GetProcAddress(hHelpers, "DumpHexData");
	if (!dumpHexData)
	{
		dwLastError = GetLastError();
		printErrorWin32(dwLastError);
		goto _CLEANUP;
	}


_CLEANUP:
	if (hHelpers)
	{
		FreeLibrary(hHelpers);
	}

	return;
}