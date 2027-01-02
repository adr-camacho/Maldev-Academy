#include <Windows.h>
#include <stdio.h>
#include "CommonMacros.h"

//__________________________________________________________________________________________________________________________________
//----------------------------------------------------------------------------------------------------------------------------------
// [+] Memoria: Consulta y manipulacion de regiones de memoria virtual en procesos locales y remotos.
//----------------------------------------------------------------------------------------------------------------------------------
//----------------------------------------------------------------------------------------------------------------------------------

//----------------------------------------------------------------------------------------------------------------------------------
// [i] GetMemoryRegionInfo: Consulta la informacion de la region de memoria que contiene lpcAddress en el proceso actual
//                          y rellena la estructura MEMORY_BASIC_INFORMATION indicada en lpMbi.
//                          Requiere los siguientes parametros:
//                              - lpcAddress: Un puntero al espacio de direcciones virtuales del proceso objetivo.
//                              - lpMbi: Un puntero a la estructura MEMORY_BASIC_INFORMATION que devuelve la informacion sobre
//                                       la region de memoria que la contiene.
//                          Devuelve TRUE si la consulta es correcta; FALSE en caso contrario.
//----------------------------------------------------------------------------------------------------------------------------------
BOOL GetMemoryRegionInfo(
    _In_opt_ LPCVOID lpcAddress,
    _Out_ PMEMORY_BASIC_INFORMATION lpMbi
)
{
    BOOL bResult = FALSE;
    DWORD dwError = ERROR_SUCCESS;

    if (!lpMbi)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        goto _END_OF_FUNCTION;
    }

    ZeroMemory(lpMbi, sizeof(*lpMbi));

    if (VirtualQuery(lpcAddress, lpMbi, sizeof(*lpMbi)) == 0)
    {
        dwError = GetLastError();
        FAIL_AND_EXIT_WIN32("VirtualQuery", &dwError);
    }

    bResult = TRUE;

_END_OF_FUNCTION:
    if (!bResult && dwError != ERROR_SUCCESS)
    {
        SetLastError(dwError);
    }
    return bResult;
}

//----------------------------------------------------------------------------------------------------------------------------------
// [i] GetMemoryInfoTargetProcess: Consulta y lee la memoria del proceso objetivo.
//                                 Requiere los siguientes parametros:
//                                 - dwProcessId: Id del proceso objetivo.
//                                 - dwDesiredAccess: Derecho de acceso deseado.
//                                 - lpcRemoteAddress: Un puntero al espacio de direcciones virtuales del proceso objetivo.
//                                 - lpMbi: Un puntero a la estructura MEMORY_BASIC_INFORMATION que devuelve la informacion sobre
//                                          la region de memoria que la contiene.
//                                 Devuelve TRUE si la consulta es correcta; FALSE en caso contrario.
//----------------------------------------------------------------------------------------------------------------------------------
BOOL GetMemoryInfoTargetProcess(
    _In_ DWORD dwProcessId,
    _In_ DWORD dwDesiredAccess,
    _In_opt_ LPCVOID lpcRemoteAddress,
    _Out_ PMEMORY_BASIC_INFORMATION lpMbi
)
{
    BOOL bResult = FALSE;
    DWORD dwError = ERROR_SUCCESS;
    HANDLE hProcess = NULL;

    if (!lpMbi)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        goto _END_OF_FUNCTION;
    }

    ZeroMemory(lpMbi, sizeof(*lpMbi));

    hProcess = OpenProcess(dwDesiredAccess, FALSE, dwProcessId);
    if (!hProcess)
    {
        dwError = GetLastError();
        FAIL_AND_EXIT_WIN32("OpenProcess", &dwError);
    }

    if (VirtualQueryEx(hProcess, lpcRemoteAddress, lpMbi, sizeof(*lpMbi)) == 0)
    {
        dwError = GetLastError();
        FAIL_AND_EXIT_WIN32("VirtualQueryEx", &dwError);
    }

    bResult = TRUE;

_END_OF_FUNCTION:
    if (!bResult && dwError != ERROR_SUCCESS)
    {
        SetLastError(dwError);
    }
    if (hProcess != NULL)
    {
        CloseHandle(hProcess);
    }
    return bResult;
}