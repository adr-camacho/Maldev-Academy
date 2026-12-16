#include <Windows.h>
#include <stdio.h>
#include "CommonMacros.h"

//----------------------------------------------------------------------------------------------------------------------------------
// [i] GetMemoryRegionInfo: Consulta la informacion de la region de memoria que contiene lpcAddress en el proceso actual
//                                  y rellena la estructura MEMORY_BASIC_INFORMATION indicada en lpMbi.
//                                  Devuelve TRUE si la consulta es correcta; FALSE en caso contrario.
//----------------------------------------------------------------------------------------------------------------------------------
BOOL WINAPI GetMemoryRegionInfo(
    _In_opt_ LPCVOID lpcAddress,
    _Out_ PMEMORY_BASIC_INFORMATION lpMbi
)
{
    BOOL bResult = FALSE;
    DWORD dwError = ERROR_SUCCESS;

    // Validación defensiva de parámetros de entrada antes de invocar APIs del sistema
    if (!lpMbi)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    // ZeroMemory es una macro de Win32 que rellena un bloque de memoria con ceros (0x00)
    // a partir de una dirección y durante un tamaño en bytes indicado.
    ZeroMemory(lpMbi, sizeof(*lpMbi));

    // Consultar al sistema operativo cómo está configurada la región de memoria que contiene lpcAddress
    // y pedir que rellene la estructura MEMORY_BASIC_INFORMATION apuntada por lpMbi
    // Si VirtualQuery devuelve 0 (error), activa FAIL_AND_EXIT para registrar el código de error y saltar a _END_OF_FUNCTION:;
    // si todo va bien, marca bResult = TRUE y devuelve ese BOOL.
    if (VirtualQuery(lpcAddress, lpMbi, sizeof(*lpMbi)) == 0)
    {
        FAIL_AND_EXIT("VirtualQuery", &dwError);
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
// [i] GetMemoryInfoTargetProcess: Consulta y lee la memoria del proceso objetivo
//                                           Devuelve TRUE si la consulta es correcta; FALSE en caso contrario.
//----------------------------------------------------------------------------------------------------------------------------------
BOOL WINAPI GetMemoryInfoTargetProcess(
    _In_ DWORD dwProcessId,
    _In_ DWORD dwDesiredAccess,
    _In_ LPCVOID lpcRemoteAddress,
    _Out_ PMEMORY_BASIC_INFORMATION lpMbi
)
{
    BOOL bResult = FALSE;
    DWORD dwError = ERROR_SUCCESS;

    // Validación defensiva de parámetros de entrada antes de invocar APIs del sistema
    if (!dwProcessId && !dwDesiredAccess && !lpcRemoteAddress)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    HANDLE hProcess = OpenProcess(dwDesiredAccess, FALSE, dwProcessId);

    if (!hProcess)
    {
        FAIL_AND_EXIT("OpenProcess", &dwError);
    }

    ZeroMemory(lpMbi, sizeof(*lpMbi));

    if (VirtualQueryEx(hProcess, lpcRemoteAddress, &lpMbi, sizeof(lpMbi)))
    {
        FAIL_AND_EXIT("VirtualQuery", &dwError);
    }

_END_OF_FUNCTION:
    if (!bResult && dwError != ERROR_SUCCESS)
    {
        SetLastError(dwError);

    }
    return bResult;
}