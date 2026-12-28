#include <stdio.h>
#include "payloads.h"
#include "helpers.h"

//__________________________________________________________________________________________________________________________________
//----------------------------------------------------------------------------------------------------------------------------------
// [+] TestPayloads: Proyecto DLL para testear las funciones exportadas del modulo Payloads de forma aislada.
//----------------------------------------------------------------------------------------------------------------------------------
//----------------------------------------------------------------------------------------------------------------------------------

VOID RunTests()
{
	HMODULE hPayloads = NULL;
	HMODULE hHelpers = NULL;
	DWORD dwLastError = ERROR_SUCCESS;

	hHelpers = LoadLibraryA("Helpers.dll");
	if (!hHelpers)
	{
		dwLastError = GetLastError();
		printf("[-] Error al cargar la libreria Helpers: %lu\n", dwLastError);
		goto _CLEANUP;
	}

	PFN_PRINTERRORWIN32 printErrorWin32 = GetProcAddress(hHelpers, "PrintErrorWin32");
	if (!printErrorWin32) {
		dwLastError = GetLastError();
		printf("[-] Error al obtener la direccion de la funcion PrintErrorWin32: %lu\n", dwLastError);
		goto _CLEANUP;
	}

	hPayloads = LoadLibraryA("Payloads.dll");
	if (!hPayloads) {
		dwLastError = GetLastError();
		printErrorWin32(dwLastError);
		goto _CLEANUP;
	}
//----------------------------------------------------------------------------------------------------------------------------------
// [i] GetPayloadFromResource: Testeo de la funcion GetPayloadFromResource.
//----------------------------------------------------------------------------------------------------------------------------------
	PFN_GETPAYLOADFROMRESOURCE getPayloadFromResource = GetProcAddress(hPayloads, "GetPayloadFromResource");
	if (!getPayloadFromResource)
	{
		dwLastError = GetLastError();
		printErrorWin32(dwLastError);
		goto _CLEANUP;
	}



//----------------------------------------------------------------------------------------------------------------------------------
// [i] ExtractPayloadCopyFromResource: Testeo de la funcion ExtractPayloadCopyFromResource.
//----------------------------------------------------------------------------------------------------------------------------------
	PFN_EXTRACTPAYLOADCOPYFROMRESOURCE extractPayloadCopyFromResource = GetProcAddress(hPayloads, "ExtractPayloadCopyFromResource");
	if (!extractPayloadCopyFromResource) {
		dwLastError = GetLastError();
		printErrorWin32(dwLastError);
		goto _CLEANUP;
	}


_CLEANUP:
	if (hHelpers)      FreeLibrary(hHelpers);
	if (hPayloads)	   FreeLibrary(hPayloads);
	return;
}