#include <stdio.h>
#include <Windows.h>
#include "helpers.h"

#define TEST_AES_BLOCK_SIZE			16
#define TEST_IPV4_BLOCK_SIZE		4
#define TEST_IPV6_BLOCK_SIZE		16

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
	PFN_PADBUFFERPKCS7 padBufferPkcs7 = NULL;
	PFN_GENERATEIPFORMAT generateIpFormat = NULL;
	DWORD dwLastError = ERROR_SUCCESS;
	BYTE bTestBuffer[] = {
	0x4D, 0x41, 0x4C, 0x44, 0x45, 0x56,  // "MALDEV"
	0x00, 0xFF, 0x0A, 0x0D, 0x41, 0x42,
	0xDE, 0xAD, 0xBE, 0xEF
	};
	PBYTE pPaddedBuffer = NULL;
	DWORD dwPaddedSize = 0;
	CHAR* pszIp = NULL;
	BYTE bIpBytes[] = { 192, 168, 1, 10 };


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

	printErrorWin32(dwLastError);
	printf("[+] PrintErrorWin32: OK\n");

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

	dumpHexData(bTestBuffer, sizeof(bTestBuffer));
	printf("[+] DumpHexData: OK\n");

//----------------------------------------------------------------------------------------------------------------------------------
// [i] PadBufferPkcs7: Testeo de la funcion PadBufferPkcs7.
//----------------------------------------------------------------------------------------------------------------------------------
	padBufferPkcs7 = (PFN_PADBUFFERPKCS7)GetProcAddress(hHelpers, "PadBufferPkcs7");
	if (!padBufferPkcs7)
	{
		dwLastError = GetLastError();
		printErrorWin32(dwLastError);
		goto _CLEANUP;
	}

	if (padBufferPkcs7(bTestBuffer, sizeof(bTestBuffer), TEST_AES_BLOCK_SIZE, &pPaddedBuffer, &dwPaddedSize))
	{
		printf("[+] PadBufferPkcs7: OK - Input: %lu bytes, Padded: %lu bytes\n", (DWORD)sizeof(bTestBuffer), dwPaddedSize);
		dumpHexData(pPaddedBuffer, dwPaddedSize);
	}
	else
	{
		printf("[-] PadBufferPkcs7: FAIL\n");
	}

	// liberar el buffer pPaddedBuffer para evitar Memory leak"
	if (pPaddedBuffer)
	{
		SecureZeroMemory(pPaddedBuffer, dwPaddedSize);
		HeapFree(GetProcessHeap(), 0, pPaddedBuffer);
		pPaddedBuffer = NULL;
		dwPaddedSize = 0;
	}

	if (padBufferPkcs7(bTestBuffer, sizeof(bTestBuffer), TEST_IPV4_BLOCK_SIZE, &pPaddedBuffer, &dwPaddedSize))
	{
		printf("[+] PadBufferPkcs7: OK - Input: %lu bytes, Padded: %lu bytes\n", (DWORD)sizeof(bTestBuffer), dwPaddedSize);
		dumpHexData(pPaddedBuffer, dwPaddedSize);
	}
	else
	{
		printf("[-] PadBufferPkcs7: FAIL\n");
	}

//----------------------------------------------------------------------------------------------------------------------------------
// [i] GenerateIpFormat: Testeo de la funcion GenerateIpFormat.
//----------------------------------------------------------------------------------------------------------------------------------
	generateIpFormat = (PFN_GENERATEIPFORMAT)GetProcAddress(hHelpers, "GenerateIpFormat");
	if (!generateIpFormat)
	{
		dwLastError = GetLastError();
		printErrorWin32(dwLastError);
		goto _CLEANUP;
	}

	if (generateIpFormat(bIpBytes, TEST_IPV4_BLOCK_SIZE, &pszIp))
	{
		printf("[+] GenerateIpFormat - IPV4: OK - IP: %s\n", pszIp);
	}
	else
	{
		printf("[-] GenerateIpFormat: FAIL\n");
	}

	// liberar el buffer pszIp para evitar Memory leak"
	if (pszIp)
	{
		HeapFree(GetProcessHeap(), 0, pszIp);
		pszIp = NULL;
	}

	if (generateIpFormat(bIpBytes, TEST_IPV6_BLOCK_SIZE, &pszIp))
	{
		printf("[+] GenerateIpFormat - IPV6: OK - IP: %s\n", pszIp);
	}
	else
	{
		printf("[-] GenerateIpFormat: FAIL\n");
	}

_CLEANUP:
	if (hHelpers)
	{
		FreeLibrary(hHelpers);
	}
	if (pPaddedBuffer)
	{
		SecureZeroMemory(pPaddedBuffer, dwPaddedSize);
		HeapFree(GetProcessHeap(), 0, pPaddedBuffer);
	}
	if (pszIp)
	{
		HeapFree(GetProcessHeap(), 0, pszIp);
	}

	return;
}