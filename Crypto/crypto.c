#include <Windows.h>
#include <stdio.h>
#include "helpers.h"
#include "CommonMacros.h"

//__________________________________________________________________________________________________________________________________
//----------------------------------------------------------------------------------------------------------------------------------
// [+] CryptoDll - Cifrado y Ofuscacion de Payload:
//                      - Modulo de cifrado y ofuscacion que implementa variantes progresivas de XOR, RC4, AES
//                        y tecnicas de ofuscacion basadas en direcciones IPv4/IPv6, direcciones MAC y cadenas UUID.
//                      - Cada funcion opera in-place o sobre un buffer de salida, 
//                        siguiendo el patron BOOL + SetLastError + single-exit.
//----------------------------------------------------------------------------------------------------------------------------------
//__________________________________________________________________________________________________________________________________

//__________________________________________________________________________________________________________________________________
//----------------------------------------------------------------------------------------------------------------------------------
// [+] Cifrado de Payload - XOR: Variantes progresivas de XOR para cifrado de payload en memoria
//----------------------------------------------------------------------------------------------------------------------------------
//----------------------------------------------------------------------------------------------------------------------------------

//----------------------------------------------------------------------------------------------------------------------------------
// [i] XorByOneKey: Aplica XOR in-place a cada byte del buffer indicado con una clave de 1 byte (bKey).
//					Repetir la operacion con la misma clave restaura los datos originales.
//                  Requiere los siguientes parametros:
//                        - pShellcode: Un puntero al buffer que contiene los datos a procesar.
//                        - szShellcode: El numero de bytes a procesar del buffer de entrada.
//                        - bKey: Clave de 1 byte
//                  Devuelve TRUE si se procesa el buffer; FALSE si los parametros son invalidos.
//----------------------------------------------------------------------------------------------------------------------------------

BOOL XorByOneKey(
    _Inout_ PBYTE pShellcode,
    _In_ SIZE_T szShellcode,
    _In_ const BYTE bKey
)
{
    BOOL bResult = FALSE;

    if (!pShellcode || szShellcode == 0)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        goto _END_OF_FUNCTION;
    }

    for (SIZE_T i = 0; i < szShellcode; i++)
    {
        pShellcode[i] ^= bKey;
    }

    bResult = TRUE;

_END_OF_FUNCTION:
    return bResult;
}

//----------------------------------------------------------------------------------------------------------------------------------
// [i] XorByIndexKey: Aplica XOR in-place a cada byte del buffer usando (bKey + indice i) truncado a BYTE.
//                    Repetir la operacion con la misma clave restaura los datos originales.
//                    Requiere los siguientes parametros:
//                          - pShellcode: Un puntero al buffer que contiene los datos a procesar.
//                          - szShellcode: El numero de bytes a procesar del buffer de entrada.
//                          - bKey: Clave de 1 byte
//                    Devuelve TRUE si se procesa el buffer; FALSE si los parametros son invalidos.
//----------------------------------------------------------------------------------------------------------------------------------

BOOL XorByIndexKey(
    _Inout_ PBYTE pShellcode,
    _In_ SIZE_T szShellcode,
    _In_ const BYTE bKey
)
{
    BOOL bResult = FALSE;

    if (!pShellcode || szShellcode == 0)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        goto _END_OF_FUNCTION;
    }

    for (SIZE_T i = 0; i < szShellcode; i++)
    {
        pShellcode[i] ^= (BYTE)(bKey + (BYTE)i);
    }

    bResult = TRUE;

_END_OF_FUNCTION:
    return bResult;
}

//----------------------------------------------------------------------------------------------------------------------------------
// [i] XorByInputKey: Aplica XOR in-place a cada byte de pShellcode usando ciclicamente la clave pbKey de longitud szKeySize.
//                    Repetir la operacion con la misma clave restaura los datos originales.
//                    Requiere los siguientes parametros:
//                          - pShellcode: Un puntero al buffer que contiene los datos a procesar.
//                          - szShellcode: El numero de bytes a procesar del buffer de entrada.
//                          - pbKey: Un puntero a la clave especificada, en bytes.
//                          - szKeySize: El tamaño de la clave especificada, en bytes.
//                    Devuelve TRUE si se procesa el buffer; FALSE si los parametros son invalidos.
//----------------------------------------------------------------------------------------------------------------------------------
BOOL XorByInputKey(
    _Inout_ PBYTE pShellcode,
    _In_ SIZE_T szShellcode,
    _In_ const BYTE* pbKey,
    _In_ SIZE_T szKeySize
)
{
    BOOL bResult = FALSE;

    if (!pShellcode || !pbKey || szShellcode == 0 || szKeySize == 0)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        goto _END_OF_FUNCTION;
    }

    for (SIZE_T i = 0; i < szShellcode; i++)
    {
        pShellcode[i] ^= pbKey[i % szKeySize];
    }

    bResult = TRUE;

_END_OF_FUNCTION:
    return bResult;
}

//----------------------------------------------------------------------------------------------------------------------------------
// [i] XorRollingByInputKey: Aplica XOR in-place a cada byte de pShellcode usando ciclicamente la clave pbKey de longitud szKeySize
//                           con dos valores derivados del indice actual del array.
//                           Repetir la operacion con la misma clave restaura los datos originales.
//                           Requiere los siguientes parametros:
//                                 - pShellcode: Un puntero al buffer que contiene los datos a procesar.
//                                 - szShellcode: El numero de bytes a procesar del buffer de entrada.
//                                 - pbKey: Un puntero a la clave especificada, en bytes.
//                                 - szKeySize: El tamaño de la clave especificada, en bytes.
//                           Devuelve TRUE si se procesa el buffer; FALSE si los parametros son invalidos.
//----------------------------------------------------------------------------------------------------------------------------------
BOOL XorRollingByInputKey(
    _Inout_ PBYTE pShellcode,
    _In_ SIZE_T szShellcode,
    _In_ const BYTE* pbKey,
    _In_ SIZE_T szKeySize
)
{
    BOOL bResult = FALSE;

    if (!pShellcode || !pbKey || szShellcode == 0 || szKeySize == 0)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        goto _END_OF_FUNCTION;
    }

    for (SIZE_T i = 0, j = 0; i < szShellcode; i++, j++)
    {
        if (j >= szKeySize)
        {
            j = 0;
        }

        pShellcode[i] ^= pbKey[j] ^ (BYTE)(i * 0x9B) ^ (BYTE)(i >> 3);
    }

    bResult = TRUE;

_END_OF_FUNCTION:
    return bResult;
}

//__________________________________________________________________________________________________________________________________
//----------------------------------------------------------------------------------------------------------------------------------
// [+] Cifrado de Payload - RC4: Variantes progresivas de RC4 para cifrado de payload en memoria
//----------------------------------------------------------------------------------------------------------------------------------
//----------------------------------------------------------------------------------------------------------------------------------

//----------------------------------------------------------------------------------------------------------------------------------
// [i] Rc4Init: Inicializa el estado de RC4 usando la clave proporcionada.
//              El estado interno utilizado por la implementacion de RC4 se almacena en el struct Rc4Context.
//                    - Contiene dos indices llamados i y j y un array de permutacion de 256 bytes, llamado permutations.
//              Requiere los siguientes parametros:
//                    - PRc4Context: Un puntero a la estructura Rc4Context que almacenara el estado RC4 inicializado.
//                    - pKey: Un puntero al array de bytes que contiene la clave usada para inicializar el estado RC4.
//                    - szLength: El tamaño de la clave especificada, en bytes.
//              Devuelve TRUE si se procesa el buffer; FALSE si los parametros son invalidos.
//----------------------------------------------------------------------------------------------------------------------------------

typedef struct _Rc4Context
{
    unsigned int i;
    unsigned int j;
    unsigned char permutations[256];
} Rc4Context, *PRc4Context;

BOOL Rc4Init(
    _In_ PRc4Context pRc4Context,
    _In_ const unsigned char* pKey,
    _In_ size_t szLength
)
{
    unsigned int i;
    unsigned int j;
    unsigned char temp;
    BOOL bResult = FALSE;

    if (!pRc4Context || !pKey || szLength == 0)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        goto _END_OF_FUNCTION;
    }

    pRc4Context->i = 0;
    pRc4Context->j = 0;

    for (i = 0; i < ARRAY_COUNT(pRc4Context->permutations); i++)
    {
        pRc4Context->permutations[i] = i;
    }

    for (i = 0, j = 0; i < ARRAY_COUNT(pRc4Context->permutations); i++)
    {
        j = (j + pRc4Context->permutations[i] + pKey[i % szLength]) % ARRAY_COUNT(pRc4Context->permutations);

        temp = pRc4Context->permutations[i];
        pRc4Context->permutations[i] = pRc4Context->permutations[j];
        pRc4Context->permutations[j] = temp;
    }

    bResult = TRUE;

_END_OF_FUNCTION:
    return bResult;
}


//----------------------------------------------------------------------------------------------------------------------------------
// [i] RC4Cipher: Genera el keystream y lo aplica al buffer de entrada.
//                Requiere los siguientes parametros:
//                      - pRc4Context: Un puntero a una estructura Rc4Context inicializada.
//                      - pInput: Un puntero al buffer que contiene los datos a procesar.
//                      - pOutput: Un puntero al buffer que recibira los datos procesados.
//                      - szLength: El numero de bytes a procesar del buffer de entrada.
//                Devuelve TRUE si se procesa el buffer; FALSE si los parametros son invalidos.
//----------------------------------------------------------------------------------------------------------------------------------

BOOL Rc4Cipher(
    _In_ PRc4Context pRc4Context,
    _In_ const unsigned char* pInput,
    _Out_ unsigned char* pOutput,
    _In_ size_t szLength
)
{
    unsigned char temp;
    BOOL bResult = FALSE;

    if (!pRc4Context || !pInput || !pOutput || szLength == 0)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        goto _END_OF_FUNCTION;
    }

    unsigned int i = pRc4Context->i;
    unsigned int j = pRc4Context->j;
    unsigned char* pPermutations = pRc4Context->permutations;

    while (szLength > 0)
    {
        i = (i + 1) % ARRAY_COUNT(pRc4Context->permutations);
        j = (j + pPermutations[i]) % ARRAY_COUNT(pRc4Context->permutations);

        temp = pPermutations[i];
        pPermutations[i] = pPermutations[j];
        pPermutations[j] = temp;

        *pOutput = *pInput ^ pPermutations[(pPermutations[i] + pPermutations[j]) % ARRAY_COUNT(pRc4Context->permutations)];

        pInput++;
        pOutput++;

        szLength--;
    }

    pRc4Context->i = i;
    pRc4Context->j = j;

    bResult = TRUE;

 _END_OF_FUNCTION:
    return bResult;
}

//----------------------------------------------------------------------------------------------------------------------------------
// [i] Rc4ViaSystemFunction032: Prepara los buffers de claves y datos, resuelve la direccion de SystemFunction032 desde Advapi32,
//                              y luego la invoca para transformar el buffer de payload proporcionado in situ.
//                              Requiere los siguientes parametros:
//                                      - pRc4Key: La direccion base de la clave especificada por el usuario.
//                                      - pPayloadData: La direccion base del buffer que sera descifrado o cifrado.
//                                      - dwRc4KeySize: El tamaño de la clave especificada en pRc4Key en bytes.
//                                      - dwPayloadSize: El tamaño del buffer de payload especificado en pPayloadData en bytes.
//                              Devuelve TRUE si se procesa el buffer; FALSE si los parametros son invalidos.
//----------------------------------------------------------------------------------------------------------------------------------
typedef struct _USTRING
{
    DWORD dwLength;
    DWORD dwMaximumLength;
    PVOID pBuffer;
} USTRING, *PUSTRING;

typedef NTSTATUS(NTAPI* fnSystemFunction032)(
    struct USTRING* data,
    struct USTRING* key
    );

BOOL Rc4ViaSystemFunction032(
    _In_ PBYTE pRc4Key,
    _In_ PBYTE pPayloadData,
    _In_ DWORD dwRc4KeySize,
    _In_ DWORD dwPayloadSize
)
{
    NTSTATUS STATUS = 0;
    USTRING keyStruct = { 0 };
    USTRING dataStruct = { 0 };
    HMODULE hAdvapi32 = NULL;
    fnSystemFunction032 systemFunction032 = NULL;
    HMODULE hHelpers = NULL;
    PFN_PRINTERRORWIN32 pfnPrintErrorWin32 = NULL;
    DWORD dwError = ERROR_SUCCESS;
    BOOL bResult = FALSE;

    if (!pRc4Key || !pPayloadData || dwRc4KeySize == 0 || dwPayloadSize == 0)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        goto _END_OF_FUNCTION;
    }

    keyStruct.pBuffer = pRc4Key;
    keyStruct.dwLength = dwRc4KeySize;
    keyStruct.dwMaximumLength = dwRc4KeySize;

    dataStruct.pBuffer = pPayloadData;
    dataStruct.dwLength = dwPayloadSize;
    dataStruct.dwMaximumLength = dwPayloadSize;

    hHelpers = LoadLibraryA("Helpers");
    if (!hHelpers)
    {
        dwError = GetLastError();
        FAIL_AND_EXIT("Helpers", &dwError);
    }

    pfnPrintErrorWin32 = (PFN_PRINTERRORWIN32)GetProcAddress(hHelpers, "PrintErrorWin32");
    if (!pfnPrintErrorWin32)
    {
        dwError = GetLastError();
        FAIL_AND_EXIT("pfnPrintErrorWin32", &dwError);
    }

    hAdvapi32 = LoadLibraryA("Advapi32");
    if (!hAdvapi32)
    {
        dwError = GetLastError();
        FAIL_AND_EXIT_EX("Advapi32", &dwError, pfnPrintErrorWin32);
    }

    systemFunction032 = (fnSystemFunction032)GetProcAddress(hAdvapi32, "SystemFunction032");
    if (!systemFunction032)
    {
        dwError = GetLastError();
        FAIL_AND_EXIT_EX("SystemFunction032", &dwError, pfnPrintErrorWin32);
    }

    STATUS = systemFunction032(&dataStruct, &keyStruct);
    if (STATUS != 0x00)
    {
        dwError = GetLastError();
        FAIL_AND_EXIT("STATUS", &dwError);
    }

    bResult = TRUE;

_END_OF_FUNCTION:
    if (hAdvapi32 != NULL)
    {
        FreeLibrary(hAdvapi32);
    }
    if (hHelpers != NULL)
    {
        FreeLibrary(hHelpers);
    }
    if (!bResult && dwError != ERROR_SUCCESS)
    {
        SetLastError(dwError);
    }
    return bResult;
}
//__________________________________________________________________________________________________________________________________
//----------------------------------------------------------------------------------------------------------------------------------
// [+] Cifrado de Payload - AES
//----------------------------------------------------------------------------------------------------------------------------------
//----------------------------------------------------------------------------------------------------------------------------------






//__________________________________________________________________________________________________________________________________
//----------------------------------------------------------------------------------------------------------------------------------
// [+] Ofuscacion de Payload - Direcciones IPv4/IPv6
//----------------------------------------------------------------------------------------------------------------------------------
//----------------------------------------------------------------------------------------------------------------------------------




//__________________________________________________________________________________________________________________________________
//----------------------------------------------------------------------------------------------------------------------------------
// [+] Ofuscacion de Payload - Direcciones MAC
//----------------------------------------------------------------------------------------------------------------------------------
//----------------------------------------------------------------------------------------------------------------------------------






//__________________________________________________________________________________________________________________________________
//----------------------------------------------------------------------------------------------------------------------------------
// [+] Ofuscacion de Payload - Cadenas UUID
//----------------------------------------------------------------------------------------------------------------------------------
//----------------------------------------------------------------------------------------------------------------------------------