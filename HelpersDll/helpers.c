#include <Windows.h>
#include <stdio.h>

//----------------------------------------------------------------------------------------------------------------------------------
// [+] PrintErrorWin32: Función auxiliar interna (static) para traducir un código de error Win32 (DWORD)
//                      a su mensaje descriptivo del sistema operativo.
//                      Al usar FORMAT_MESSAGE_ALLOCATE_BUFFER, Windows reserva memoria en el local heap
//                      y escribe el puntero en lpMsgBuf; esa memoria debe liberarse siempre con LocalFree().
//----------------------------------------------------------------------------------------------------------------------------------

VOID PrintErrorWin32(DWORD dwError)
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