#include <stdio.h>
#include <Windows.h>
#include "encryption.h"
#include "helpers.h"

//__________________________________________________________________________________________________________________________________
//----------------------------------------------------------------------------------------------------------------------------------
// [+] TestEncryption - Proyecto DLL para testear las funciones exportadas del modulo Encryption de forma aislada.
//----------------------------------------------------------------------------------------------------------------------------------
//__________________________________________________________________________________________________________________________________

BYTE pSecretText[] = "Texto de prueba para operaciones de cifrado y descifrado.";
DWORD dwSecretSize = sizeof(pSecretText);

BYTE pKey[AES_KEY_SIZE] = {
		0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
		0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
		0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
		0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F
};

BYTE pIv[AES_IV_SIZE] = {
		0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7,
		0xA8, 0xA9, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF
};

PBYTE pCipherText = NULL;
DWORD dwCipherSize = 0x00;
PBYTE pRecovered = NULL;
DWORD dwRecoveredSize = 0x00;



VOID RunTests()
{
	HMODULE hHelpers = NULL;
	HMODULE hEncryption = NULL;
	PFN_PRINTERRORWIN32 printErrorWin32 = NULL;
	PFN_DUMPHEXDATA dumpHexData = NULL;
	DWORD dwLastError;

	hHelpers = LoadLibraryA("Helpers.dll");
	if (!hHelpers) {
		dwLastError = GetLastError();
		printf("[-] Error al cargar la libreria Helpers: %lu\n", dwLastError);
		goto _CLEANUP;
	}

	printErrorWin32 = GetProcAddress(hHelpers, "PrintErrorWin32");
	if (!printErrorWin32) {
		dwLastError = GetLastError();
		printf("[-] Error al obtener la direccion de la funcion PrintErrorWin32: %lu\n", dwLastError);
		goto _CLEANUP;
	}

	dumpHexData = GetProcAddress(hHelpers, "DumpHexData");
	if (!dumpHexData) {
		dwLastError = GetLastError();
		printf("[-] Error al obtener la direccion de la funcion DumpHexData: %lu\n", dwLastError);
		printErrorWin32(dwLastError);
		goto _CLEANUP;
	}

	hEncryption = LoadLibraryA("Encryption.dll");
	if (!hEncryption) {
		dwLastError = GetLastError();
		printErrorWin32(dwLastError);
		goto _CLEANUP;
	}

//__________________________________________________________________________________________________________________________________
//----------------------------------------------------------------------------------------------------------------------------------
// [+] Cifrado - XOR: Testeo de las diferentes funciones exportadas, variantes progresivas de XOR, 
//					  para cifrado en memoria.
//----------------------------------------------------------------------------------------------------------------------------------
//----------------------------------------------------------------------------------------------------------------------------------
	PFN_XORBYONEKEY xorByOneKey = NULL;
	PFN_XORBYINDEXKEY xorByIndexKey = NULL;
	PFN_XORBYINPUTKEY xorByInputKey = NULL;
	PFN_XORROLLINGBYINPUTKEY xorRollingByInputKey = NULL;
//----------------------------------------------------------------------------------------------------------------------------------
// [i] XorByOneKey: Testeo de la funcion XorByOneKey.
//----------------------------------------------------------------------------------------------------------------------------------
	xorByOneKey = GetProcAddress(hEncryption, "XorByOneKey");
	if (!xorByOneKey) {
		dwLastError = GetLastError();
		printErrorWin32(dwLastError);
		goto _CLEANUP;
	}

	



//----------------------------------------------------------------------------------------------------------------------------------
// [i] XorByIndexKey: Testeo de la funcion XorByIndexKey.
//----------------------------------------------------------------------------------------------------------------------------------
	xorByIndexKey = GetProcAddress(hEncryption, "XorByIndexKey");
	if (!xorByIndexKey) {
		dwLastError = GetLastError();
		printErrorWin32(dwLastError);
		goto _CLEANUP;
	}


//----------------------------------------------------------------------------------------------------------------------------------
// [i] XorByInputKey: Testeo de la funcion XorByInputKey.
//----------------------------------------------------------------------------------------------------------------------------------
	xorByInputKey = GetProcAddress(hEncryption, "XorByInputKey");
	if (!xorByInputKey) {
		dwLastError = GetLastError();
		printErrorWin32(dwLastError);
		goto _CLEANUP;
	}


//----------------------------------------------------------------------------------------------------------------------------------
// [i] XorRollingByInputKey: Testeo de la funcion XorRollingByInputKey.
//----------------------------------------------------------------------------------------------------------------------------------
	xorRollingByInputKey = GetProcAddress(hEncryption, "XorRollingByInputKey");
	if (!xorRollingByInputKey) {
		dwLastError = GetLastError();
		printErrorWin32(dwLastError);
		goto _CLEANUP;
	}

//__________________________________________________________________________________________________________________________________
//----------------------------------------------------------------------------------------------------------------------------------
// [+] Cifrado RC4: Testeo de las implementaciones de cifrado RC4 (manual y via SystemFunction032)
//----------------------------------------------------------------------------------------------------------------------------------
//----------------------------------------------------------------------------------------------------------------------------------
	PFN_RC4INIT rc4Init = NULL;
	PFN_RC4CIPHER rc4Cipher = NULL;
	PFN_RC4VIASYSTEMFUNCTION032 rc4ViaSystemFunction032 = NULL;
//----------------------------------------------------------------------------------------------------------------------------------
// [i] Rc4Init: Testeo de la funcion Rc4Init.
//----------------------------------------------------------------------------------------------------------------------------------
	rc4Init = GetProcAddress(hEncryption, "Rc4Init");
	if (!rc4Init) {
		dwLastError = GetLastError();
		printErrorWin32(dwLastError);
		goto _CLEANUP;
	}

//----------------------------------------------------------------------------------------------------------------------------------
// [i] Rc4Cipher: Testeo de la funcion Rc4Cipher.
//----------------------------------------------------------------------------------------------------------------------------------
	rc4Cipher = GetProcAddress(hEncryption, "Rc4Cipher");
	if (!rc4Cipher) {
		dwLastError = GetLastError();
		printErrorWin32(dwLastError);
		goto _CLEANUP;
	}
//----------------------------------------------------------------------------------------------------------------------------------
// [i] Rc4ViaSystemFunction032: Testeo de la funcion Rc4ViaSystemFunction032.
//----------------------------------------------------------------------------------------------------------------------------------
	rc4ViaSystemFunction032 = GetProcAddress(hEncryption, "Rc4ViaSystemFunction032");
	if (!rc4ViaSystemFunction032) {
		dwLastError = GetLastError();
		printErrorWin32(dwLastError);
		goto _CLEANUP;
	}
//__________________________________________________________________________________________________________________________________
//----------------------------------------------------------------------------------------------------------------------------------
// [+] Cifrado - AES: Testeo de las funciones exportadas para encriptacion/desencriptacion AES-256-CBC 
//					  mediante la API de criptografia de Windows (BCrypt) y la biblioteca Tiny-AES-C.
//----------------------------------------------------------------------------------------------------------------------------------
//----------------------------------------------------------------------------------------------------------------------------------
	PFN_AESBCRYPTENCRYPT aesBcryptEncrypt = NULL;
	PFN_AESBCRYPTDECRYPT aesBcryptDecrypt = NULL;
	PFN_AESTINYENCRYPT aesTinyEncrypt = NULL;
	PFN_AESTINYDECRYPT aesTinyDecrypt = NULL;
//----------------------------------------------------------------------------------------------------------------------------------
// [i] AesBCryptEncrypt - AesBCryptDecrypt: Testeo de las funciones AesBCryptEncrypt/AesBCryptDecrypt.
//----------------------------------------------------------------------------------------------------------------------------------
	aesBcryptEncrypt = (PFN_AESBCRYPTENCRYPT)GetProcAddress(hEncryption, "AesBCryptEncrypt");
	if (!aesBcryptEncrypt) {
		dwLastError = GetLastError();
		printErrorWin32(dwLastError);
		goto _CLEANUP;
	}

	aesBcryptDecrypt = (PFN_AESBCRYPTDECRYPT)GetProcAddress(hEncryption, "AesBCryptDecrypt");
	if (!aesBcryptDecrypt) {
		dwLastError = GetLastError();
		printErrorWin32(dwLastError);
		goto _CLEANUP;
	}

	//--- AesBCryptEncrypt / AesBCryptDecrypt ---
	printf("\n==== AesBCryptEncrypt / AesBCryptDecrypt ====\n\n");
	printf("[i] pKey:        0x%p [%d bytes]\n", pKey, AES_KEY_SIZE);
	printf("[i] pIv:         0x%p [%d bytes]\n", pIv, AES_IV_SIZE);
	printf("[i] pSecretText: 0x%p [%d bytes]\n\n", pSecretText, dwSecretSize);

	printf("[+] Texto plano original:\n");
	dumpHexData(pSecretText, dwSecretSize);

	if (!aesBcryptEncrypt(pSecretText, dwSecretSize, pKey, pIv, &pCipherText, &dwCipherSize))
	{
		printf("[-] AesBCryptEncrypt fallo\n");
		goto _CLEANUP;
	}
	printf("[+] Texto cifrado [%d bytes]:\n", dwCipherSize);
	dumpHexData(pCipherText, dwCipherSize);

	if (!aesBcryptDecrypt(pCipherText, dwCipherSize, pKey, pIv, &pRecovered, &dwRecoveredSize))
	{
		printf("[-] AesBCryptDecrypt fallo\n");
		goto _CLEANUP;
	}
	printf("[+] Texto recuperado [%d bytes]:\n", dwRecoveredSize);
	dumpHexData(pRecovered, dwRecoveredSize);

	if (pCipherText) 
	{ 
		HeapFree(GetProcessHeap(), 0, pCipherText); pCipherText = NULL; 
	}
	if (pRecovered) 
	{ 
		HeapFree(GetProcessHeap(), 0, pRecovered); pRecovered = NULL; 
	}
	dwCipherSize = 0;
	dwRecoveredSize = 0;

//----------------------------------------------------------------------------------------------------------------------------------
// [i] AesTinyEncrypt - AesTinyDecrypt: Testeo de las funciones AesTinyEncrypt/AesTinyDecrypt.
//----------------------------------------------------------------------------------------------------------------------------------
	aesTinyEncrypt = (PFN_AESTINYENCRYPT)GetProcAddress(hEncryption, "AesTinyEncrypt");
	if (!aesTinyEncrypt) {
		dwLastError = GetLastError();
		printErrorWin32(dwLastError);
		goto _CLEANUP;
	}

	aesTinyDecrypt = (PFN_AESTINYDECRYPT)GetProcAddress(hEncryption, "AesTinyDecrypt");
	if (!aesTinyDecrypt) {
		dwLastError = GetLastError();
		printErrorWin32(dwLastError);
		goto _CLEANUP;
	}

	//--- AesTinyEncrypt / AesTinyDecrypt ---
	printf("\n==== AesTinyEncrypt / AesTinyDecrypt ====\n\n");
	printf("[i] pKey:        0x%p [%d bytes]\n", pKey, AES_KEY_SIZE);
	printf("[i] pIv:         0x%p [%d bytes]\n", pIv, AES_IV_SIZE);
	printf("[i] pSecretText: 0x%p [%d bytes]\n\n", pSecretText, dwSecretSize);

	printf("[+] Texto plano original:\n");
	dumpHexData(pSecretText, dwSecretSize);

	if (!aesTinyEncrypt(pSecretText, dwSecretSize, pKey, pIv, &pCipherText, &dwCipherSize))
	{
		printf("[-] AesTinyEncrypt fallo\n");
		goto _CLEANUP;
	}
	printf("[+] Texto cifrado [%d bytes]:\n", dwCipherSize);
	dumpHexData(pCipherText, dwCipherSize);

	if (!aesTinyDecrypt(pCipherText, dwCipherSize, pKey, pIv, &pRecovered, &dwRecoveredSize))
	{
		printf("[-] AesTinyDecrypt fallo\n");
		goto _CLEANUP;
	}
	printf("[+] Texto recuperado [%d bytes]:\n", dwRecoveredSize);
	dumpHexData(pRecovered, dwRecoveredSize);

_CLEANUP:
	if (pCipherText)  HeapFree(GetProcessHeap(), 0, pCipherText);
	if (pRecovered)   HeapFree(GetProcessHeap(), 0, pRecovered);
	if (hEncryption)   FreeLibrary(hEncryption);
	if (hHelpers)      FreeLibrary(hHelpers);
	return;

}