#include <Windows.h>
#include <stdio.h>
#include "CommonMacros.h"

//__________________________________________________________________________________________________________________________________
//----------------------------------------------------------------------------------------------------------------------------------
// [+] Payloads: Extraccion y gestion de payloads embebidos como recursos del ejecutable
//----------------------------------------------------------------------------------------------------------------------------------
//----------------------------------------------------------------------------------------------------------------------------------

//----------------------------------------------------------------------------------------------------------------------------------
// [i] LoadResourceData: Obtiene el puntero y el tamaño de un recurso RT_RCDATA mediante las APIs estándar de Win32.
// 
//                             Requiere los siguientes parametros:
//                                  - hModule: Handle al modulo que contiene el recurso. Si es NULL,
//                                             se utiliza el modulo ejecutable actual.
//                                  - dwRscId: Identificador numerico del recurso a localizar.
//                                  - ppBufferData: Un puntero a una variable que recibe la direccion
//                                                  del recurso bloqueado en memoria (solo lectura).
//                                  - pcbBuffer: Un puntero a una variable que recibe el tamaño del recurso, en bytes.
// 
//                             Devuelve TRUE si se localiza y bloquea correctamente; FALSE en caso contrario.
//----------------------------------------------------------------------------------------------------------------------------------
BOOL LoadResourceData(
    _In_opt_ HMODULE hModule,
    _In_ DWORD dwRscId,
    _Outptr_ PVOID* ppBufferData,
    _Out_ PSIZE_T pcbBuffer
)
{
    BOOL bResult = FALSE;
    DWORD dwError = ERROR_SUCCESS;
    HRSRC hRsrc = NULL;
    HGLOBAL hGlobal = NULL;
    PVOID pBufferAddress = NULL;
    DWORD dwBufferSize = 0;

    if (!ppBufferData || !pcbBuffer)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        goto _END_OF_FUNCTION;
    }

    *ppBufferData = NULL;
    *pcbBuffer = 0;


    hRsrc = FindResourceW(hModule, MAKEINTRESOURCEW(dwRscId), RT_RCDATA);
    if (hRsrc == NULL)
    {
        dwError = GetLastError();
        FAIL_AND_EXIT_WIN32("FindResourceW", &dwError);
    }


    dwBufferSize = SizeofResource(hModule, hRsrc);
    if (dwBufferSize == 0)
    {
        dwError = GetLastError();
        FAIL_AND_EXIT_WIN32("SizeofResource", &dwError);
    }

    hGlobal = LoadResource(hModule, hRsrc);
    if (hGlobal == NULL)
    {
        dwError = GetLastError();
        FAIL_AND_EXIT_WIN32("LoadResource", &dwError);
    }

    pBufferAddress = LockResource(hGlobal);
    if (pBufferAddress == NULL)
    {
        dwError = GetLastError();
        FAIL_AND_EXIT_WIN32("LockResource", &dwError);
    }

    *ppBufferData = pBufferAddress;
    *pcbBuffer = dwBufferSize;
    bResult = TRUE;

_END_OF_FUNCTION:
    if (!bResult && dwError != ERROR_SUCCESS)
    {
        SetLastError(dwError);
    }

    return bResult;
}

//----------------------------------------------------------------------------------------------------------------------------------
// [i] CopyResourceData: Copia el recurso a un buffer nuevo en el heap del proceso (debe liberarse con HeapFree).
// 
//                                     Requiere los siguientes parametros:
//                                          - hModule: Handle al modulo que contiene el recurso. Si es NULL,
//                                                     se utiliza el modulo ejecutable actual.
//                                          - dwRscId: Identificador numerico del recurso a localizar.
//                                          - ppBufferCopy: Un puntero a una variable que recibe la direccion
//                                                          del buffer copiado en el heap del proceso.
//                                          - pcbBuffer: Un puntero a una variable que recibe el tamaño de la copia, en bytes. 
// 
//                             Devuelve TRUE si se localiza y bloquea correctamente; FALSE en caso contrario.
//----------------------------------------------------------------------------------------------------------------------------------
BOOL CopyResourceData(
    _In_opt_ HMODULE hModule,
    _In_    DWORD dwRscId,
    _Outptr_ PVOID* ppBufferCopy,
    _Out_   PSIZE_T pcbBuffer
)
{
    BOOL bResult = FALSE;
    PVOID pRawData = NULL;
    SIZE_T cbSize = 0;
    PVOID pHeapCopy = NULL;
    DWORD dwError = ERROR_SUCCESS;

    if (!ppBufferCopy || !pcbBuffer)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        goto _END_OF_FUNCTION;
    }

    *ppBufferCopy = NULL;
    *pcbBuffer = 0;

    if (!LoadResourceData(hModule, dwRscId, &pRawData, &cbSize))
    {
        dwError = GetLastError();
        FAIL_AND_EXIT_WIN32("LoadResourceData", &dwError);
    }

    if (cbSize == 0)
    {
        SetLastError(ERROR_NO_DATA);
        goto _END_OF_FUNCTION;
    }

    pHeapCopy = HeapAlloc(GetProcessHeap(), 0, cbSize);
    if (pHeapCopy == NULL)
    {
        dwError = GetLastError();
        FAIL_AND_EXIT_WIN32("HeapAlloc", &dwError);
    }

    memcpy(pHeapCopy, pRawData, cbSize);
    *ppBufferCopy = pHeapCopy;
    *pcbBuffer = cbSize;
    bResult = TRUE;

_END_OF_FUNCTION:
    if (!bResult)
    {
        if (pHeapCopy != NULL)
        {
            SecureZeroMemory(pHeapCopy, cbSize);
            HeapFree(GetProcessHeap(), 0, pHeapCopy);
        }
        if (ppBufferCopy != NULL)
        {
            *ppBufferCopy = NULL;
        }
        if (pcbBuffer != NULL)
        {
            *pcbBuffer = 0;
        }
        if (dwError != ERROR_SUCCESS)
        {
            SetLastError(dwError);
        }
    }
    return bResult;
}