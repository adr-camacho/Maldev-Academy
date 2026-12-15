#include <Windows.h>
#include <stdio.h>
#include "CommonMacros.h"

//----------------------------------------------------------------------------------------------------------------------------------
// [i] GetPayloadFromResource: Obtiene el puntero y el tamaño de un recurso RT_RCDATA mediante las APIs estándar de Win32.
//                             Devuelve TRUE si se localiza y bloquea correctamente; FALSE en caso contrario.
//----------------------------------------------------------------------------------------------------------------------------------
BOOL GetPayloadFromResource(
    HMODULE hModule,
    DWORD dwRscId,
    PVOID* ppPayloadData,
    PDWORD pdwPayloadSize
)
{
    BOOL bResult = FALSE;
    DWORD dwError = ERROR_SUCCESS;
    HRSRC hRsrc = NULL;
    HGLOBAL hGlobal = NULL;
    PVOID pPayloadAddress = NULL;
    DWORD dwPayloadSize = 0;

    // Validación defensiva de parámetros de entrada antes de invocar APIs del sistema
    if (!ppPayloadData || !pdwPayloadSize)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    *ppPayloadData = NULL;
    *pdwPayloadSize = 0;

    // 1. Localizar el recurso en el módulo indicado (NULL = ejecutable actual)
    hRsrc = FindResourceW(hModule, MAKEINTRESOURCEW(dwRscId), RT_RCDATA);
    if (hRsrc == NULL)
    {
        FAIL_AND_EXIT("FindResourceW", &dwError);
    }

    // 2. Obtener el tamaño del recurso
    dwPayloadSize = SizeofResource(hModule, hRsrc);
    if (dwPayloadSize == 0)
    {
        FAIL_AND_EXIT("SizeofResource", &dwError);
    }

    // 3. Cargar el recurso en memoria
    hGlobal = LoadResource(hModule, hRsrc);
    if (hGlobal == NULL)
    {
        FAIL_AND_EXIT("LoadResource", &dwError);
    }

    // 4. Obtener el puntero a los datos del recurso
    pPayloadAddress = LockResource(hGlobal);
    if (pPayloadAddress == NULL)
    {
        FAIL_AND_EXIT("LockResource", &dwError);
    }

    *ppPayloadData = pPayloadAddress;
    *pdwPayloadSize = dwPayloadSize;
    bResult = TRUE;

_END_OF_FUNCTION:
    if (!bResult && dwError != ERROR_SUCCESS)
    {
        SetLastError(dwError);
    }
    return bResult;
}


//----------------------------------------------------------------------------------------------------------------------------------
// [i] ExtractPayloadCopyFromResource: Copia el recurso a un buffer nuevo en el heap del proceso (debe liberarse con HeapFree).
//----------------------------------------------------------------------------------------------------------------------------------
BOOL ExtractPayloadCopyFromResource(
    HMODULE hModule,
    DWORD dwRscId,
    PVOID* ppBufferCopy,
    PDWORD pdwPayloadSize
)
{
    BOOL bResult = FALSE;
    PVOID pRawData = NULL;
    DWORD dwSize = 0;
    PVOID pHeapCopy = NULL;
    DWORD dwError = ERROR_SUCCESS;

    if (!ppBufferCopy || !pdwPayloadSize)
    {
        printf("[-] Uno o mas de los parametros de entrada son incorrectos: %lu\n", (unsigned long)ERROR_INVALID_PARAMETER);
        dwError = ERROR_INVALID_PARAMETER;
        goto _END_OF_FUNCTION;
    }

    *ppBufferCopy = NULL;
    *pdwPayloadSize = 0;

    if (!GetPayloadFromResource(hModule, dwRscId, &pRawData, &dwSize))
    {
        FAIL_AND_EXIT("GetPayloadFromResource", &dwError);
    }

    if (dwSize == 0)
    {
        dwError = ERROR_NO_DATA;
        printf("[-] El recurso tiene tamano 0. Error: %lu\n", (unsigned long)dwError);
        goto _END_OF_FUNCTION;
    }

    pHeapCopy = HeapAlloc(GetProcessHeap(), 0, dwSize);
    if (pHeapCopy == NULL)
    {
        FAIL_AND_EXIT("HeapAlloc", &dwError);
    }

    memcpy(pHeapCopy, pRawData, dwSize);
    *ppBufferCopy = pHeapCopy;
    *pdwPayloadSize = dwSize;
    bResult = TRUE;

_END_OF_FUNCTION:
    if (!bResult)
    {
        if (pHeapCopy != NULL)
        {
            HeapFree(GetProcessHeap(), 0, pHeapCopy);
            pHeapCopy = NULL;
        }
        if (ppBufferCopy != NULL)
        {
            *ppBufferCopy = NULL;
        }
        if (pdwPayloadSize != NULL)
        {
            *pdwPayloadSize = 0;
        }
        if (dwError != ERROR_SUCCESS)
        {
            SetLastError(dwError);
        }
    }

    return bResult;
}