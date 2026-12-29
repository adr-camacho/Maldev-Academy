#include <stdio.h>
#include <Windows.h>
#include "encryption.h"
#include "helpers.h"

//__________________________________________________________________________________________________________________________________
//----------------------------------------------------------------------------------------------------------------------------------
// [+] TestEncryption - Proyecto DLL para testear las funciones exportadas del modulo Encryption de forma aislada.
//----------------------------------------------------------------------------------------------------------------------------------
//__________________________________________________________________________________________________________________________________
VOID RunTests()
{
	HMODULE hHelpers = NULL;
	HMODULE hEncryption = NULL;
	PFN_PRINTERRORWIN32 printErrorWin32 = NULL;
	PFN_DUMPHEXDATA dumpHexData = NULL;
	DWORD dwLastError = ERROR_SUCCESS;
	PBYTE pCipherText = NULL;
	DWORD dwCipherSize = 0x00;
	PBYTE pRecovered = NULL;
	DWORD dwRecoveredSize = 0x00;

	hHelpers = LoadLibraryA("Helpers.dll");
	if (!hHelpers) {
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

	dumpHexData = (PFN_DUMPHEXDATA)GetProcAddress(hHelpers, "DumpHexData");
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
	BYTE pSecretTextXor[] = "Texto de prueba para operaciones de cifrado y descifrado XOR.";
	DWORD dwSecretSize = sizeof(pSecretTextXor);

	PFN_XORBYONEKEY xorByOneKey = NULL;
	PFN_XORBYINDEXKEY xorByIndexKey = NULL;
	PFN_XORBYINPUTKEY xorByInputKey = NULL;
	PFN_XORROLLINGBYINPUTKEY xorRollingByInputKey = NULL;

	BYTE bXorKey = 0xAA;
	BYTE bXorInputKey[] = { 0xAA, 0xBB, 0xCC, 0xDD };
	BYTE xorBuffer[sizeof(pSecretTextXor)];

	printf("\n********************************\n**** TestEncryption - Suite ****\n********************************\n");
//----------------------------------------------------------------------------------------------------------------------------------
// [i] XorByOneKey: Testeo de la funcion XorByOneKey.
//----------------------------------------------------------------------------------------------------------------------------------
	xorByOneKey = (PFN_XORBYONEKEY)GetProcAddress(hEncryption, "XorByOneKey");
	if (!xorByOneKey) {
		dwLastError = GetLastError();
		printErrorWin32(dwLastError);
		goto _CLEANUP;
	}

	//--- XorByOneKey ---
	printf("\n==== XorByOneKey ====\n\n");
	memcpy(xorBuffer, pSecretTextXor, sizeof(pSecretTextXor));

	printf("[+] Texto plano original:\n");
	dumpHexData(xorBuffer, sizeof(xorBuffer));

	xorByOneKey(xorBuffer, sizeof(xorBuffer), bXorKey);
	printf("[+] Texto cifrado:\n");
	dumpHexData(xorBuffer, sizeof(xorBuffer));

	xorByOneKey(xorBuffer, sizeof(xorBuffer), bXorKey);
	printf("[+] Texto recuperado:\n");
	dumpHexData(xorBuffer, sizeof(xorBuffer));
	
//----------------------------------------------------------------------------------------------------------------------------------
// [i] XorByIndexKey: Testeo de la funcion XorByIndexKey.
//----------------------------------------------------------------------------------------------------------------------------------
	xorByIndexKey = (PFN_XORBYINDEXKEY)GetProcAddress(hEncryption, "XorByIndexKey");
	if (!xorByIndexKey) {
		dwLastError = GetLastError();
		printErrorWin32(dwLastError);
		goto _CLEANUP;
	}

	//--- XorByIndexKey ---
	printf("\n==== XorByIndexKey ====\n\n");
	memcpy(xorBuffer, pSecretTextXor, sizeof(pSecretTextXor));

	printf("[+] Texto plano original:\n");
	dumpHexData(xorBuffer, sizeof(xorBuffer));

	xorByIndexKey(xorBuffer, sizeof(xorBuffer), bXorKey);
	printf("[+] Texto cifrado:\n");
	dumpHexData(xorBuffer, sizeof(xorBuffer));

	xorByIndexKey(xorBuffer, sizeof(xorBuffer), bXorKey);
	printf("[+] Texto recuperado:\n");
	dumpHexData(xorBuffer, sizeof(xorBuffer));

//----------------------------------------------------------------------------------------------------------------------------------
// [i] XorByInputKey: Testeo de la funcion XorByInputKey.
//----------------------------------------------------------------------------------------------------------------------------------
	xorByInputKey = (PFN_XORBYINPUTKEY)GetProcAddress(hEncryption, "XorByInputKey");
	if (!xorByInputKey) {
		dwLastError = GetLastError();
		printErrorWin32(dwLastError);
		goto _CLEANUP;
	}

	//--- XorByInputKey ---
	printf("\n==== XorByInputKey ====\n\n");
	memcpy(xorBuffer, pSecretTextXor, sizeof(pSecretTextXor));

	printf("[+] Texto plano original:\n");
	dumpHexData(xorBuffer, sizeof(xorBuffer));

	xorByInputKey(xorBuffer, sizeof(xorBuffer), bXorInputKey, sizeof(bXorInputKey));
	printf("[+] Texto cifrado:\n");
	dumpHexData(xorBuffer, sizeof(xorBuffer));

	xorByInputKey(xorBuffer, sizeof(xorBuffer), bXorInputKey, sizeof(bXorInputKey));
	printf("[+] Texto recuperado:\n");
	dumpHexData(xorBuffer, sizeof(xorBuffer));

//----------------------------------------------------------------------------------------------------------------------------------
// [i] XorRollingByInputKey: Testeo de la funcion XorRollingByInputKey.
//----------------------------------------------------------------------------------------------------------------------------------
	xorRollingByInputKey = (PFN_XORROLLINGBYINPUTKEY)GetProcAddress(hEncryption, "XorRollingByInputKey");
	if (!xorRollingByInputKey) {
		dwLastError = GetLastError();
		printErrorWin32(dwLastError);
		goto _CLEANUP;
	}

	//--- XorRollingByInputKey ---
	printf("\n==== XorRollingByInputKey ====\n\n");
	memcpy(xorBuffer, pSecretTextXor, sizeof(pSecretTextXor));

	printf("[+] Texto plano original:\n");
	dumpHexData(xorBuffer, sizeof(xorBuffer));

	xorRollingByInputKey(xorBuffer, sizeof(xorBuffer), bXorInputKey, sizeof(bXorInputKey));
	printf("[+] Texto cifrado:\n");
	dumpHexData(xorBuffer, sizeof(xorBuffer));

	xorRollingByInputKey(xorBuffer, sizeof(xorBuffer), bXorInputKey, sizeof(bXorInputKey));
	printf("[+] Texto recuperado:\n");
	dumpHexData(xorBuffer, sizeof(xorBuffer));

//__________________________________________________________________________________________________________________________________
//----------------------------------------------------------------------------------------------------------------------------------
// [+] Cifrado RC4: Testeo de las implementaciones de cifrado RC4 (manual y via SystemFunction032)
//----------------------------------------------------------------------------------------------------------------------------------
//----------------------------------------------------------------------------------------------------------------------------------
	BYTE pSecretTextRc4[] = "Texto de prueba para operaciones de cifrado y descifrado RC4.";
	dwSecretSize = sizeof(pSecretTextRc4);

	PFN_RC4INIT rc4Init = NULL;
	PFN_RC4CIPHER rc4Cipher = NULL;
	PFN_RC4VIASYSTEMFUNCTION032 rc4ViaSystemFunction032 = NULL;

//----------------------------------------------------------------------------------------------------------------------------------
// [i] Rc4Init - Rc4Cipher: Testeo de las funciones Rc4Init/Rc4Cipher.
//----------------------------------------------------------------------------------------------------------------------------------
	rc4Init = (PFN_RC4INIT)GetProcAddress(hEncryption, "Rc4Init");
	if (!rc4Init) {
		dwLastError = GetLastError();
		printErrorWin32(dwLastError);
		goto _CLEANUP;
	}

	rc4Cipher = (PFN_RC4CIPHER)GetProcAddress(hEncryption, "Rc4Cipher");
	if (!rc4Cipher) {
		dwLastError = GetLastError();
		printErrorWin32(dwLastError);
		goto _CLEANUP;
	}

	//--- Rc4Init / Rc4Cipher ---
	printf("\n==== Rc4Init / Rc4Cipher ====\n\n");

	BYTE rc4Key[] = { 0xDE, 0xAD, 0xBE, 0xEF };
	Rc4Context rc4Ctx = { 0 };
	BYTE rc4Output[sizeof(pSecretTextRc4)];
	BYTE rc4Recovered[sizeof(pSecretTextRc4)];

	printf("[+] Texto plano original:\n");
	dumpHexData(pSecretTextRc4, dwSecretSize);

	if (!rc4Init(&rc4Ctx, rc4Key, sizeof(rc4Key)))
	{
		printf("[-] Rc4Init (cifrado) fallo\n");
		goto _CLEANUP;
	}
	if (!rc4Cipher(&rc4Ctx, pSecretTextRc4, rc4Output, dwSecretSize))
	{
		printf("[-] Rc4Cipher (cifrado) fallo\n");
		goto _CLEANUP;
	}
	printf("[+] Texto cifrado:\n");
	dumpHexData(rc4Output, sizeof(rc4Output));

	if (!rc4Init(&rc4Ctx, rc4Key, sizeof(rc4Key)))
	{
		printf("[-] Rc4Init (descifrado) fallo\n");
		goto _CLEANUP;
	}
	if (!rc4Cipher(&rc4Ctx, rc4Output, rc4Recovered, dwSecretSize))
	{
		printf("[-] Rc4Cipher (descifrado) fallo\n");
		goto _CLEANUP;
	}
	printf("[+] Texto recuperado:\n");
	dumpHexData(rc4Recovered, sizeof(rc4Recovered));

//----------------------------------------------------------------------------------------------------------------------------------
// [i] Rc4ViaSystemFunction032: Testeo de la funcion Rc4ViaSystemFunction032.
//----------------------------------------------------------------------------------------------------------------------------------
	rc4ViaSystemFunction032 = (PFN_RC4VIASYSTEMFUNCTION032)GetProcAddress(hEncryption, "Rc4ViaSystemFunction032");
	if (!rc4ViaSystemFunction032) {
		dwLastError = GetLastError();
		printErrorWin32(dwLastError);
		goto _CLEANUP;
	}

	//--- Rc4ViaSystemFunction032 ---
	printf("\n==== Rc4ViaSystemFunction032 ====\n\n");

	BYTE sf032Key[] = { 0xCA, 0xFE, 0xBA, 0xBE };
	BYTE sf032Buffer[sizeof(pSecretTextRc4)];
	memcpy(sf032Buffer, pSecretTextRc4, sizeof(pSecretTextRc4));

	printf("[+] Texto plano original:\n");
	dumpHexData(sf032Buffer, sizeof(sf032Buffer));

	if (!rc4ViaSystemFunction032(sf032Key, sf032Buffer, sizeof(sf032Key), sizeof(sf032Buffer)))
	{
		printf("[-] Rc4ViaSystemFunction032 (cifrado) fallo\n");
		goto _CLEANUP;
	}
	printf("[+] Texto cifrado:\n");
	dumpHexData(sf032Buffer, sizeof(sf032Buffer));

	if (!rc4ViaSystemFunction032(sf032Key, sf032Buffer, sizeof(sf032Key), sizeof(sf032Buffer)))
	{
		printf("[-] Rc4ViaSystemFunction032 (descifrado) fallo\n");
		goto _CLEANUP;
	}
	printf("[+] Texto recuperado:\n");
	dumpHexData(sf032Buffer, sizeof(sf032Buffer));

//__________________________________________________________________________________________________________________________________
//----------------------------------------------------------------------------------------------------------------------------------
// [+] Cifrado - AES: Testeo de las funciones exportadas para encriptacion/desencriptacion AES-256-CBC 
//					  mediante la API de criptografia de Windows (BCrypt) y la biblioteca Tiny-AES-C.
//----------------------------------------------------------------------------------------------------------------------------------
//----------------------------------------------------------------------------------------------------------------------------------
	BYTE pSecretTextAes[] = "Texto de prueba para operaciones de cifrado y descifrado AES.";
	dwSecretSize = sizeof(pSecretTextAes);

	PFN_AESBCRYPTENCRYPT aesBcryptEncrypt = NULL;
	PFN_AESBCRYPTDECRYPT aesBcryptDecrypt = NULL;
	PFN_AESTINYENCRYPT aesTinyEncrypt = NULL;
	PFN_AESTINYDECRYPT aesTinyDecrypt = NULL;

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
	printf("[i] pSecretText: 0x%p [%d bytes]\n\n", pSecretTextAes, dwSecretSize);

	printf("[+] Texto plano original:\n");
	dumpHexData(pSecretTextAes, dwSecretSize);

	if (!aesBcryptEncrypt(pSecretTextAes, dwSecretSize, pKey, pIv, &pCipherText, &dwCipherSize))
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
		SecureZeroMemory(pCipherText, dwCipherSize);
		HeapFree(GetProcessHeap(), 0, pCipherText); pCipherText = NULL; 
	}
	if (pRecovered) 
	{ 
		SecureZeroMemory(pRecovered, dwRecoveredSize);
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
	printf("[i] pSecretText: 0x%p [%d bytes]\n\n", pSecretTextAes, dwSecretSize);

	printf("[+] Texto plano original:\n");
	dumpHexData(pSecretTextAes, dwSecretSize);

	if (!aesTinyEncrypt(pSecretTextAes, dwSecretSize, pKey, pIv, &pCipherText, &dwCipherSize))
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

	if (pCipherText)
	{
		SecureZeroMemory(pCipherText, dwCipherSize);
		HeapFree(GetProcessHeap(), 0, pCipherText); pCipherText = NULL;
	}
	if (pRecovered)
	{
		SecureZeroMemory(pRecovered, dwRecoveredSize);
		HeapFree(GetProcessHeap(), 0, pRecovered); pRecovered = NULL;
	}
	dwCipherSize = 0;
	dwRecoveredSize = 0;

//__________________________________________________________________________________________________________________________________
//----------------------------------------------------------------------------------------------------------------------------------
// [+] Cifrado ARX: Testeo de las funciones exportadas para encriptacion mediante la familia ARX:
//							- ChaCha20CryptInPlace: cifrado de flujo sin S-box ni dependencias en la IAT.
//----------------------------------------------------------------------------------------------------------------------------------
//----------------------------------------------------------------------------------------------------------------------------------
	BYTE pSecretTextArx[] = "Texto de prueba para operaciones de cifrado y descifrado ARX.";
	dwSecretSize = sizeof(pSecretTextArx);

	BYTE nonce[12] = { 0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08 };

	PFN_CHACHA20CRYPTINPLACE chacha20CryptInPlace = NULL;

//----------------------------------------------------------------------------------------------------------------------------------
// [i] ChaCha20CryptInPlace: Testeo de la funcion ChaCha20CryptInPlace.
//----------------------------------------------------------------------------------------------------------------------------------
	chacha20CryptInPlace = (PFN_CHACHA20CRYPTINPLACE)GetProcAddress(hEncryption, "ChaCha20CryptInPlace");
	if (!chacha20CryptInPlace)
	{
		dwLastError = GetLastError();
		printErrorWin32(dwLastError);
		goto _CLEANUP;
	}

	//--- ChaCha20CryptInPlace ---
	printf("\n==== ChaCha20CryptInPlace ====\n\n");

	BYTE chachaBuffer[sizeof(pSecretTextArx)];
	memcpy(chachaBuffer, pSecretTextArx, sizeof(pSecretTextArx));

	printf("[+] Texto plano original:\n");
	dumpHexData(chachaBuffer, sizeof(chachaBuffer));

	if (!chacha20CryptInPlace(chachaBuffer, sizeof(chachaBuffer), pKey, nonce, 1))
	{
		printf("[-] ChaCha20CryptInPlace (cifrado) fallo\n");
		goto _CLEANUP;
	}
	printf("[+] Texto cifrado:\n");
	dumpHexData(chachaBuffer, sizeof(chachaBuffer));

	if (!chacha20CryptInPlace(chachaBuffer, sizeof(chachaBuffer), pKey, nonce, 1))
	{
		printf("[-] ChaCha20CryptInPlace (descifrado) fallo\n");
		goto _CLEANUP;
	}
	printf("[+] Texto recuperado:\n");
	dumpHexData(chachaBuffer, sizeof(chachaBuffer));

//__________________________________________________________________________________________________________________________________
//----------------------------------------------------------------------------------------------------------------------------------
// [+] Derivacion y capas: Testeo de KDF ARX en memoria + envoltura por capas (ChaCha20 + XOR rodante).
//----------------------------------------------------------------------------------------------------------------------------------
//----------------------------------------------------------------------------------------------------------------------------------
	PFN_DERIVESESSIONKEY32 deriveSessionKey32 = NULL;
	PFN_LAYEREDTRANSFORMINPLACE layeredTransformInPlace = NULL;

//----------------------------------------------------------------------------------------------------------------------------------
// [i] DeriveSessionKey32: Testeo de la funcion DeriveSessionKey32.
//----------------------------------------------------------------------------------------------------------------------------------
	deriveSessionKey32 = (PFN_DERIVESESSIONKEY32)GetProcAddress(hEncryption, "DeriveSessionKey32");
	if (!deriveSessionKey32)
	{
		dwLastError = GetLastError();
		printErrorWin32(dwLastError);
		goto _CLEANUP;
	}

	//--- DeriveSessionKey32 ---
	printf("\n==== DeriveSessionKey32 ====\n\n");

	BYTE seed[] = "mi-semilla-de-prueba";
	BYTE context[] = "test-context";
	BYTE derivedKey[32] = { 0 };

	if (!deriveSessionKey32(seed, sizeof(seed), context, sizeof(context), 4, derivedKey))
	{
		printf("[-] DeriveSessionKey32 fallo\n");
		goto _CLEANUP;
	}
	printf("[+] Clave derivada [32 bytes]:\n");
	dumpHexData(derivedKey, 32);

//----------------------------------------------------------------------------------------------------------------------------------
// [i] LayeredTransformInPlace: Testeo de la funcion LayeredTransformInPlace.
//----------------------------------------------------------------------------------------------------------------------------------
	layeredTransformInPlace = (PFN_LAYEREDTRANSFORMINPLACE)GetProcAddress(hEncryption, "LayeredTransformInPlace");
	if (!layeredTransformInPlace)
	{
		dwLastError = GetLastError();
		printErrorWin32(dwLastError);
		goto _CLEANUP;
	}

	//--- LayeredTransformInPlace ---
	printf("\n==== LayeredTransformInPlace ====\n\n");

	BYTE layeredBuffer[sizeof(pSecretTextArx)];
	memcpy(layeredBuffer, pSecretTextArx, sizeof(pSecretTextArx));
	BYTE xorKey[] = { 0xAA, 0xBB, 0xCC, 0xDD };

	printf("[+] Texto plano original:\n");
	dumpHexData(layeredBuffer, sizeof(layeredBuffer));

	if (!layeredTransformInPlace(TRUE, layeredBuffer, sizeof(layeredBuffer), pKey, nonce, xorKey, sizeof(xorKey)))
	{
		printf("[-] LayeredTransformInPlace (cifrado) fallo\n");
		goto _CLEANUP;
	}
	printf("[+] Texto cifrado (capas):\n");
	dumpHexData(layeredBuffer, sizeof(layeredBuffer));

	if (!layeredTransformInPlace(FALSE, layeredBuffer, sizeof(layeredBuffer), pKey, nonce, xorKey, sizeof(xorKey)))
	{
		printf("[-] LayeredTransformInPlace (descifrado) fallo\n");
		goto _CLEANUP;
	}
	printf("[+] Texto recuperado (capas):\n");
	dumpHexData(layeredBuffer, sizeof(layeredBuffer));

_CLEANUP:
	if (pCipherText)  HeapFree(GetProcessHeap(), 0, pCipherText);
	if (pRecovered)   HeapFree(GetProcessHeap(), 0, pRecovered);
	if (hEncryption)   FreeLibrary(hEncryption);
	if (hHelpers)      FreeLibrary(hHelpers);
	return;

}
