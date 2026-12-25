#include <Windows.h>
#include <stdio.h>

//__________________________________________________________________________________________________________________________________
//----------------------------------------------------------------------------------------------------------------------------------
// [+] Funciones Helpers: Utilidades compartidas de diagnostico y depuracion para todos los modulos de la solucion
//----------------------------------------------------------------------------------------------------------------------------------
//----------------------------------------------------------------------------------------------------------------------------------

//----------------------------------------------------------------------------------------------------------------------------------
// [i] PrintErrorWin32: Función auxiliar para traducir un código de error Win32 (DWORD) a su mensaje descriptivo del sistema operativo.
//                      Al usar FORMAT_MESSAGE_ALLOCATE_BUFFER, Windows reserva memoria en el local heap
//                      y escribe el puntero en lpMsgBuf; esa memoria debe liberarse siempre con LocalFree().
//						Requiere los siguientes parametros:
//                                  - dwError: El codigo de error Win32 a traducir.
//----------------------------------------------------------------------------------------------------------------------------------
VOID PrintErrorWin32(_In_ DWORD dwError)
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
// [i] DumpHexData: Funcion auxiliar para mostrar el contenido de un buffer en formato hexadecimal y ASCII. 
//                  Imprimir los buffers en hexadecimal hace posible inspeccionar datos binarios que pueden contener bytes 
//                  que no pueden mostrarse directamente como texto.
//                  Procesa el buffer proporcionado en filas de 16 bytes. Cada fila muestra primero los valores de bytes
//                  en hexadecimal, seguidos de su representacion ASCII imprimible. Los bytes fuera de rango ASCII imprimible
//                  se reemplazan con un punto (.).
// 
//                  Requiere los siguientes parametros:
//                         - pBuffer: Un puntero al buffer cuyo contenido sera mostrado. 
//                         - dwBufferSize: El numero de bytes contenidos en el buffer.
// 
//                  Devuelve TRUE si se procesa el buffer; FALSE si los parametros son invalidos.
//----------------------------------------------------------------------------------------------------------------------------------
#define HEX_DUMP_ROW_SIZE    16

BOOL DumpHexData(_In_ PBYTE pBuffer, _In_ DWORD dwBufferSize)
{
    BOOL bResult = FALSE;

    if (!pBuffer || dwBufferSize == 0)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        goto _END_OF_FUNCTION;
    }

    for (DWORD i = 0; i < dwBufferSize; i += HEX_DUMP_ROW_SIZE)
    {
        for (DWORD j = 0; j < HEX_DUMP_ROW_SIZE; j++)
        {
            if (i + j < dwBufferSize)
            {
                printf("%02X ", pBuffer[i + j]);
            }
            else
            {
                printf("   ");
            }
        }

        printf(" ");

        for (DWORD j = 0; j < HEX_DUMP_ROW_SIZE && (i + j) < dwBufferSize; j++)
        {
            BYTE bChar = pBuffer[i + j];
            printf("%c", (bChar >= 0x20 && bChar <= 0x7E) ? bChar : '.');
        }

        printf("\n");
    }
    bResult = TRUE;

_END_OF_FUNCTION:
    return bResult;
}

