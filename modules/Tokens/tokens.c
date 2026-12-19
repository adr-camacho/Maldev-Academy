#include <Windows.h>
#include <stdio.h>
#include "CommonMacros.h"

typedef VOID(WINAPI* PFN_PRINTERRORWIN32)(_In_ DWORD dwErrorCode);

//__________________________________________________________________________________________________________________________________
//----------------------------------------------------------------------------------------------------------------------------------
// [+] Tokens: Manipulacion de tokens de acceso y ajuste de privilegios de proceso
//----------------------------------------------------------------------------------------------------------------------------------
//----------------------------------------------------------------------------------------------------------------------------------

//----------------------------------------------------------------------------------------------------------------------------------
// [i] EnableProcessPrivilege: Habilita un privilegio concreto en el token de acceso primario
//                             del proceso indicado (por ejemplo, SeDebugPrivilege).
//                             Requiere los siguientes parametros:
//                                  - hProcess: handle a un proceso abierto con permisos suficientes.
//                                  - lpcwNamePrivilege: nombre del privilegio en cadena Unicode (LPCWSTR).
//                             Devuelve TRUE si el privilegio quedo asignado y habilitado; FALSE en caso contrario.
//----------------------------------------------------------------------------------------------------------------------------------
BOOL EnableProcessPrivilege(
    _In_ HANDLE hProcess,
    _In_ LPCWSTR lpcwNamePrivilege
)
{
    HANDLE hToken = NULL;
    HMODULE hHelpers = NULL;
    PFN_PRINTERRORWIN32 pfnPrintErrorWin32 = NULL;
    LUID luid = { 0 };
    TOKEN_PRIVILEGES TokenPrivileges = { 0 };
    BOOL bResult = FALSE;
    DWORD dwError = ERROR_SUCCESS;

    if (!hProcess || !lpcwNamePrivilege)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    hHelpers = LoadLibraryA("HelpersDll.dll");
    if (hHelpers == NULL)
    {
        dwError = GetLastError();
        printf("[-] LoadLibraryA fallo con error: %lu\n", (unsigned long)dwError);
        goto _END_OF_FUNCTION;
    }

    pfnPrintErrorWin32 = (PFN_PRINTERRORWIN32)GetProcAddress(hHelpers, "PrintErrorWin32");
    if (pfnPrintErrorWin32 == NULL)
    {
        dwError = GetLastError();
        printf("[-] GetProcAddress fallo con error: %lu\n", (unsigned long)dwError);
        goto _END_OF_FUNCTION;
    }

    // 1. Abrir el token de acceso primario del proceso con permisos para consultar y ajustar privilegios
    if (!OpenProcessToken(hProcess, TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES, &hToken))
    {
        FAIL_AND_EXIT_EX("OpenProcessToken", &dwError, pfnPrintErrorWin32);
    }

    // 2. Resolver el nombre del privilegio (ej. L"SeDebugPrivilege") a su LUID local en este sistema
    if (!LookupPrivilegeValueW(NULL, lpcwNamePrivilege, &luid))
    {
        FAIL_AND_EXIT_EX("LookupPrivilegeValueW", &dwError, pfnPrintErrorWin32);
    }

    // 3. Preparar la estructura TOKEN_PRIVILEGES para 1 privilegio marcado como SE_PRIVILEGE_ENABLED
    TokenPrivileges.PrivilegeCount = 1;
    TokenPrivileges.Privileges[0].Luid = luid;
    TokenPrivileges.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;

    // Limpiar el ultimo error del hilo antes de AdjustTokenPrivileges para interpretar con fiabilidad
    // casos donde la funcion retorna TRUE pero el privilegio no estaba presente en el token
    SetLastError(ERROR_SUCCESS);

    // 4. Aplicar el cambio de privilegios sobre el token del proceso
    if (!AdjustTokenPrivileges(hToken, FALSE, &TokenPrivileges, sizeof(TOKEN_PRIVILEGES), NULL, NULL))
    {
        FAIL_AND_EXIT_EX("AdjustTokenPrivileges", &dwError, pfnPrintErrorWin32);
    }

    // 5. Comprobar GetLastError() tras AdjustTokenPrivileges:
    //    AdjustTokenPrivileges puede devolver TRUE y aun asi dejar GetLastError() en ERROR_NOT_ALL_ASSIGNED
    dwError = GetLastError();

    if (dwError == ERROR_NOT_ALL_ASSIGNED)
    {
        printf("[-] El privilegio solicitado no esta presente en el Token\n");
        goto _END_OF_FUNCTION;
    }

    if (dwError != ERROR_SUCCESS)
    {
        printf("[-] AdjustTokenPrivileges fallo con error: %lu\n", (unsigned long)dwError);
        pfnPrintErrorWin32(dwError);
        goto _END_OF_FUNCTION;
    }

    printf("[+] El privilegio '%ls' fue habilitado correctamente\n", lpcwNamePrivilege);
    bResult = TRUE;

_END_OF_FUNCTION:
    if (hToken != NULL)
    {
        CloseHandle(hToken);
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