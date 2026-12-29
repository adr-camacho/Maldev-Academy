#include <stdio.h>
#include "payloads.h"
#include "helpers.h"
#include "resource.h"

//__________________________________________________________________________________________________________________________________
//----------------------------------------------------------------------------------------------------------------------------------
// [+] TestPayloads: Proyecto DLL para testear las funciones exportadas del modulo Payloads de forma aislada.
//----------------------------------------------------------------------------------------------------------------------------------
//----------------------------------------------------------------------------------------------------------------------------------

VOID RunTests()
{
	HMODULE hPayloads = NULL;
	HMODULE hHelpers = NULL;
	HMODULE hSelf = NULL;
	DWORD dwLastError = ERROR_SUCCESS;
	PFN_PRINTERRORWIN32 printErrorWin32 = NULL;
	PFN_GETPAYLOADFROMRESOURCE getPayloadFromResource = NULL;
	PFN_EXTRACTPAYLOADCOPYFROMRESOURCE extractPayloadCopy = NULL;
	PVOID pResource = NULL;
	DWORD dwResourceSize = 0;
	PVOID pCopy = NULL;
	DWORD dwCopySize = 0;

	hHelpers = LoadLibraryA("Helpers.dll");
	if (!hHelpers)
	{
		dwLastError = GetLastError();
		printf("[-] Error al cargar la libreria Helpers: %lu\n", dwLastError);
		goto _CLEANUP;
	}

	printErrorWin32 = (PFN_PRINTERRORWIN32)GetProcAddress(hHelpers, "PrintErrorWin32");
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

	hSelf = GetModuleHandleA("TestPayloads.dll");
	if (!hSelf) {
		dwLastError = GetLastError();
		printErrorWin32(dwLastError);
		goto _CLEANUP;
	}

	printf("\n********************************\n**** TestPayloads - Suite ****\n********************************\n");
	//----------------------------------------------------------------------------------------------------------------------------------
	// [i] GetPayloadFromResource: Testeo de la funcion GetPayloadFromResource.
	//----------------------------------------------------------------------------------------------------------------------------------
	getPayloadFromResource = (PFN_GETPAYLOADFROMRESOURCE)GetProcAddress(hPayloads, "GetPayloadFromResource");
	if (!getPayloadFromResource)
	{
		dwLastError = GetLastError();
		printErrorWin32(dwLastError);
		goto _CLEANUP;
	}

	if (getPayloadFromResource(hSelf, IDR_TEST_PAYLOAD, &pResource, &dwResourceSize))
	{
		printf("[+] Recurso localizado: %lu bytes\n", dwResourceSize);
		printf("[+] Contenido: %.*s\n", dwResourceSize, (char*)pResource);
	}
	else
	{
		dwLastError = GetLastError();
		printf("[-] GetPayloadFromResource fallo\n");
		printErrorWin32(dwLastError);
	}



	//----------------------------------------------------------------------------------------------------------------------------------
	// [i] ExtractPayloadCopyFromResource: Testeo de la funcion ExtractPayloadCopyFromResource.
	//----------------------------------------------------------------------------------------------------------------------------------
	extractPayloadCopy = (PFN_EXTRACTPAYLOADCOPYFROMRESOURCE)GetProcAddress(hPayloads, "ExtractPayloadCopyFromResource");
	if (!extractPayloadCopy) {
		dwLastError = GetLastError();
		printErrorWin32(dwLastError);
		goto _CLEANUP;
	}
	printf("[*] Testeando ExtractPayloadCopyFromResource...\n");
	if (extractPayloadCopy(hSelf, IDR_TEST_PAYLOAD, &pCopy, &dwCopySize))
	{
		printf("[+] Copia en heap: %lu bytes\n", dwCopySize);
		printf("[+] Contenido: %.*s\n", dwCopySize, (PBYTE)pCopy);

		if (dwCopySize == dwResourceSize && memcmp(pResource, pCopy, dwCopySize) == 0)
			printf("[+] Verificacion: copia identica al recurso original\n");
		else
			printf("[-] Verificacion: la copia NO coincide con el recurso\n");

		SecureZeroMemory(pCopy, dwCopySize);
		HeapFree(GetProcessHeap(), 0, pCopy);
		pCopy = NULL;
	}
	else
	{
		dwLastError = GetLastError();
		printf("[-] ExtractPayloadCopyFromResource fallo\n");
		printErrorWin32(dwLastError);
	}

_CLEANUP:
	if (hHelpers)      FreeLibrary(hHelpers);
	if (hPayloads)     FreeLibrary(hPayloads);
	return;
}