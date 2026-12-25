#include <stdio.h>
#include "helpers.h"

//__________________________________________________________________________________________________________________________________
//----------------------------------------------------------------------------------------------------------------------------------
// [+] TestHelpers: Proyecto de consola para testear las funciones exportadas del modulo Helpers de forma aislada.
//----------------------------------------------------------------------------------------------------------------------------------
//----------------------------------------------------------------------------------------------------------------------------------



int main()
{
	HMODULE hHelpers = NULL;
	DWORD dwLastError;

	hHelpers = LoadLibraryA("Helpers.Dll");
	if (!hHelpers)
	{
		dwLastError = GetLastError();
		printf("[-] Error al cargar la libreria Helpers: %lu\n", dwLastError);
		return 1;
	}
//----------------------------------------------------------------------------------------------------------------------------------
// [i] PrintErrorWin32: Testeo de la funcion PrintErrorWin32.
//----------------------------------------------------------------------------------------------------------------------------------
	PFN_PRINTERRORWIN32 printErrorWin32 = GetProcAddress(hHelpers, "PrintErrorWin32");
	if (!printErrorWin32)
	{
		dwLastError = GetLastError();
		printf("[-] Error al obtener la direccion de la funcion PrintErrorWin32: %lu\n", dwLastError);
		return 1;
	}

//----------------------------------------------------------------------------------------------------------------------------------
// [i] DumpHexData: Testeo de la funcion DumpHexData.
//----------------------------------------------------------------------------------------------------------------------------------
	PFN_DUMPHEXDATA dumpHexData = GetProcAddress(hHelpers, "DumpHexData");
	if (!dumpHexData)
	{
		dwLastError = GetLastError();
		printErrorWin32(dwLastError);
		return 1;
	}


_CLEANUP:
	if (hHelpers)      FreeLibrary(hHelpers);
	return 0;
}