#include <Windows.h>
#include <stdio.h>
#include "CommonMacros.h"

//__________________________________________________________________________________________________________________________________
//----------------------------------------------------------------------------------------------------------------------------------
// [+] Payloads: Extraccion y gestion de payloads embebidos como recursos del ejecutable
//----------------------------------------------------------------------------------------------------------------------------------
//----------------------------------------------------------------------------------------------------------------------------------

//----------------------------------------------------------------------------------------------------------------------------------
// [i] GetPayloadFromResource: Obtiene el puntero y el tamaño de un recurso RT_RCDATA mediante las APIs estándar de Win32.
//                             Requiere los siguientes parametros:
//                                  - hModule: 
//                                  - dwRscId: 
//                                  - ppPayloadData: 
//                                  - pdwPayloadSize
//                             Devuelve TRUE si se localiza y bloquea correctamente; FALSE en caso contrario.
//----------------------------------------------------------------------------------------------------------------------------------
BOOL GetPayloadFromResource(
    _In_opt_ HMODULE hModule,
    _In_ DWORD dwRscId,
    _Outptr_ PVOID* ppPayloadData,
    _Out_ PDWORD pdwPayloadSize
)
{
    BOOL bResult = FALSE;
    DWORD dwError = ERROR_SUCCESS;
    HRSRC hRsrc = NULL;
    HGLOBAL hGlobal = NULL;
    PVOID pPayloadAddress = NULL;
    DWORD dwPayloadSize = 0;

    if (!ppPayloadData || !pdwPayloadSize)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        goto _END_OF_FUNCTION;
    }

    *ppPayloadData = NULL;
    *pdwPayloadSize = 0;


    hRsrc = FindResourceW(hModule, MAKEINTRESOURCEW(dwRscId), RT_RCDATA);
    if (hRsrc == NULL)
    {
        FAIL_AND_EXIT_WIN32("FindResourceW", &dwError);
    }


    dwPayloadSize = SizeofResource(hModule, hRsrc);
    if (dwPayloadSize == 0)
    {
        FAIL_AND_EXIT_WIN32("SizeofResource", &dwError);
    }

    hGlobal = LoadResource(hModule, hRsrc);
    if (hGlobal == NULL)
    {
        FAIL_AND_EXIT_WIN32("LoadResource", &dwError);
    }

    pPayloadAddress = LockResource(hGlobal);
    if (pPayloadAddress == NULL)
    {
        FAIL_AND_EXIT_WIN32("LockResource", &dwError);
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
//                                     Requiere los siguientes parametros:
//                                          - hModule: 
//                                          - dwRscId: 
//                                          - ppBufferCopy: 
//                                          - pdwPayloadSize: 
//                             Devuelve TRUE si se localiza y bloquea correctamente; FALSE en caso contrario.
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
        SetLastError(ERROR_INVALID_PARAMETER);
        goto _END_OF_FUNCTION;
    }

    *ppBufferCopy = NULL;
    *pdwPayloadSize = 0;

    if (!GetPayloadFromResource(hModule, dwRscId, &pRawData, &dwSize))
    {
        FAIL_AND_EXIT_WIN32("GetPayloadFromResource", &dwError);
    }

    if (dwSize == 0)
    {
        SetLastError(ERROR_NO_DATA);
        goto _END_OF_FUNCTION;
    }

    pHeapCopy = HeapAlloc(GetProcessHeap(), 0, dwSize);
    if (pHeapCopy == NULL)
    {
        FAIL_AND_EXIT_WIN32("HeapAlloc", &dwError);
    }

    memcpy(pHeapCopy, pRawData, dwSize);
    *ppBufferCopy = pHeapCopy;
    *pdwPayloadSize = dwSize;
    bResult = TRUE;

_END_OF_FUNCTION:
    if (!bResult)
    {
        SecureZeroMemory(pHeapCopy, dwSize);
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