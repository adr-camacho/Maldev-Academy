#include <Windows.h>
#include <stdio.h>
#include <helpers.h>

typedef VOID(WINAPI* PFN_PRINTERRORWIN32)(DWORD dwErrorCode);

//----------------------------------------------------------------------------------------------------------------------------------
// [+] EnableProcessPrivilege: Habilita o deshabilita un privilegio concreto en el token de acceso primario
//                             del proceso indicado (por ejemplo, SeDebugPrivilege).
//                             - hProcess: handle a un proceso abierto con permisos suficientes.
//                             - lpcwNamePrivilege: nombre del privilegio en cadena Unicode (LPCWSTR).
//                             Devuelve TRUE si el privilegio quedó asignado y habilitado; FALSE en caso contrario.
//----------------------------------------------------------------------------------------------------------------------------------

BOOL EnableProcessPrivilege(HANDLE hProcess, LPCWSTR lpcwNamePrivilege)
{
	HANDLE hToken = NULL;
	LUID luid = { 0 };
	TOKEN_PRIVILEGES TokenPrivileges = { 0 };
	BOOL bResult = FALSE;
	DWORD dwError = ERROR_SUCCESS;
	HANDLE hHelpersDLL = LoadLibraryA("HelpersDLL");

	// Validación defensiva de parámetros de entrada antes de invocar APIs del sistema
	if (!hProcess || !lpcwNamePrivilege) return FALSE;

	// // Resolver el puntero a PrintErrorWin32 exportada por HelpersDll.dll para mostrar mensajes de error Win32
	PFN_PRINTERRORWIN32 pfnPrintErrorWin32 = (PFN_PRINTERRORWIN32)GetProcAddress(hHelpersDLL, "PrintErrorWin32");
	if (pfnPrintErrorWin32 == NULL) return FALSE;

	// 1_ Abrir el token de acceso primario del proceso con permisos para consultar y ajustar privilegios
	if (!OpenProcessToken(hProcess, TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES, &hToken))
	{
		// Guardar GetLastError() de inmediato antes de llamar a printf o PrintErrorWin32
		dwError = GetLastError();
		printf("OpenProcessToken fallo con error: %lu\n", dwError);
		pfnPrintErrorWin32(dwError);
		goto _END_OF_FUNCTION;
	}

	// 2_ Resolver el nombre del privilegio (ej. L"SeDebugPrivilege") a su LUID local en este sistema
	if (!LookupPrivilegeValueW(NULL, lpcwNamePrivilege, &luid))
	{
		dwError = GetLastError();
		printf("LookupPrivilegeValueW fallo con error: %lu\n", dwError);
		pfnPrintErrorWin32(dwError);
		goto _END_OF_FUNCTION;
	}

	// 3_ Preparar la estructura TOKEN_PRIVILEGES para 1 privilegio marcado como SE_PRIVILEGE_ENABLED
	TokenPrivileges.PrivilegeCount = 1;
	TokenPrivileges.Privileges[0].Luid = luid;
	TokenPrivileges.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;

	// Limpiar el último error del hilo antes de AdjustTokenPrivileges para interpretar con fiabilidad
	// casos donde la función retorna TRUE pero el privilegio no estaba presente en el token
	SetLastError(ERROR_SUCCESS);

	// 4_ Aplicar el cambio de privilegios sobre el token del proceso
	if (!AdjustTokenPrivileges(hToken, FALSE, &TokenPrivileges, sizeof(TOKEN_PRIVILEGES), NULL, NULL))
	{
		dwError = GetLastError();
		printf("AdjustTokenPrivileges fallo con error: %lu\n", dwError);
		pfnPrintErrorWin32(dwError);
		goto _END_OF_FUNCTION;
	}

	// 5_ Comprobar GetLastError() tras AdjustTokenPrivileges:
	//    AdjustTokenPrivileges puede devolver TRUE y aun así dejar GetLastError() en ERROR_NOT_ALL_ASSIGNED
	dwError = GetLastError();

	if (dwError == ERROR_NOT_ALL_ASSIGNED)
	{
		printf("El privilegio solicitado no esta presente en el Token\n");
		goto _END_OF_FUNCTION;
	}

	if (dwError != ERROR_SUCCESS)
	{
		printf("AdjustTokenPrivileges fallo con error: %lu\n", dwError);
		pfnPrintErrorWin32(dwError);
		goto _END_OF_FUNCTION;
	}

	printf("El privilegio '%ls' fue habilitado correctamente\n", lpcwNamePrivilege);

	bResult = TRUE;

	// Punto único de salida y limpieza: cierra hToken si se abrió para evitar fugas de handles
_END_OF_FUNCTION:
	if (hToken) CloseHandle(hToken);

	return bResult;
}