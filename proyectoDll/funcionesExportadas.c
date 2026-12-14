#include <Windows.h>
#include <stdio.h>

//---------------------------------------------------------------------------------------------------------------------------------
// [+] HelloWorld: Función exportable de prueba que muestra un cuadro de mensaje clásico de Win32.
//                 Usa WINAPI (__stdcall en x86) para seguir la convención estándar de la API de Windows.
//---------------------------------------------------------------------------------------------------------------------------------

VOID WINAPI HelloWorld(VOID)
{
	MessageBoxA(NULL, "HelloWorld", "Mensaje Dll", MB_ICONINFORMATION);
}

//----------------------------------------------------------------------------------------------------------------------------------
// [+] PrintErrorWin32: Función auxiliar interna (static) para traducir un código de error Win32 (DWORD)
//                      a su mensaje descriptivo del sistema operativo.
//                      Al usar FORMAT_MESSAGE_ALLOCATE_BUFFER, Windows reserva memoria en el local heap
//                      y escribe el puntero en lpMsgBuf; esa memoria debe liberarse siempre con LocalFree().
//----------------------------------------------------------------------------------------------------------------------------------

static void PrintErrorWin32(DWORD dwError)
{
	LPWSTR lpMsgBuf = NULL;

	// 1_ Solicitar al sistema el texto de error para dwError y pedir que asigne el búfer automáticamente
	DWORD dwChars = FormatMessageW(
		FORMAT_MESSAGE_ALLOCATE_BUFFER |
		FORMAT_MESSAGE_FROM_SYSTEM |
		FORMAT_MESSAGE_IGNORE_INSERTS,
		NULL,
		dwError,
		MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),
		(LPWSTR)&lpMsgBuf,
		0,
		NULL
	);

	// 2_ Si FormatMessageW devolvió caracteres (> 0) y un puntero válido, mostrar el mensaje
	if (dwChars > 0 && lpMsgBuf != NULL)
	{
		fwprintf(stderr, L"Error %lu: %ls", dwError, lpMsgBuf);

		// 3_ Liberar el búfer asignado por FORMAT_MESSAGE_ALLOCATE_BUFFER usando LocalFree (no free())
		LocalFree(lpMsgBuf);
	}
	else
	{
		fwprintf(stderr, L"Error %lu: sin descripcion disponible.\n", dwError);
	}
}

//----------------------------------------------------------------------------------------------------------------------------------
// [+] EnableProcessPrivilege: Habilita o deshabilita un privilegio concreto en el token de acceso primario
//                             del proceso indicado (por ejemplo, SeDebugPrivilege).
//                             - hProcess: handle a un proceso abierto con permisos suficientes.
//                             - lpcwNamePrivilege: nombre del privilegio en cadena Unicode (LPCWSTR).
//                             Devuelve TRUE si el privilegio quedó asignado y habilitado; FALSE en caso contrario.
//----------------------------------------------------------------------------------------------------------------------------------

BOOL EnableProcessPrivilege(_In_ HANDLE hProcess, _In_ LPCWSTR lpcwNamePrivilege)
{
	HANDLE hToken = NULL;
	LUID luid = { 0 };
	TOKEN_PRIVILEGES TokenPrivileges = { 0 };
	BOOL bResult = FALSE;
	DWORD dwError = ERROR_SUCCESS;

	// Validación defensiva de parámetros de entrada antes de invocar APIs del sistema
	if (!hProcess || !lpcwNamePrivilege) return FALSE;

	// 1_ Abrir el token de acceso primario del proceso con permisos para consultar y ajustar privilegios
	if (!OpenProcessToken(hProcess, TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES, &hToken))
	{
		// Guardar GetLastError() de inmediato antes de llamar a printf o PrintErrorWin32
		dwError = GetLastError();
		printf("OpenProcessToken fallo con error: %lu\n", dwError);
		PrintErrorWin32(dwError);
		goto _END_OF_FUNCTION;
	}

	// 2_ Resolver el nombre del privilegio (ej. L"SeDebugPrivilege") a su LUID local en este sistema
	if (!LookupPrivilegeValueW(NULL, lpcwNamePrivilege, &luid))
	{
		dwError = GetLastError();
		printf("LookupPrivilegeValueW fallo con error: %lu\n", dwError);
		PrintErrorWin32(dwError);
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
		PrintErrorWin32(dwError);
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
		PrintErrorWin32(dwError);
		goto _END_OF_FUNCTION;
	}

	printf("El privilegio '%ls' fue habilitado correctamente\n", lpcwNamePrivilege);

	bResult = TRUE;

	// Punto único de salida y limpieza: cierra hToken si se abrió para evitar fugas de handles
_END_OF_FUNCTION:
	if (hToken) CloseHandle(hToken);

	return bResult;
}