#include <Windows.h>
#include <stdio.h>
#include <Shlwapi.h>
#include "encryption.h"
#include "obfuscation.h"
#include "CommonMacros.h"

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
//                         - cbBuffer: El numero de bytes contenidos en el buffer.
// 
//                  Devuelve TRUE si se procesa el buffer; FALSE si los parametros son invalidos.
//----------------------------------------------------------------------------------------------------------------------------------
#define HEX_DUMP_ROW_SIZE    16

BOOL DumpHexData(
    _In_ PBYTE pBuffer, 
    _In_ SIZE_T cbBuffer)
{
    BOOL bResult = FALSE;

    if (!pBuffer || cbBuffer == 0)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        goto _END_OF_FUNCTION;
    }

    for (SIZE_T i = 0; i < cbBuffer; i += HEX_DUMP_ROW_SIZE)
    {
        for (SIZE_T j = 0; j < HEX_DUMP_ROW_SIZE; j++)
        {
            if (i + j < cbBuffer)
            {
                printf("%02X ", pBuffer[i + j]);
            }
            else
            {
                printf("   ");
            }
        }

        printf(" ");

        for (SIZE_T j = 0; j < HEX_DUMP_ROW_SIZE && (i + j) < cbBuffer; j++)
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

//----------------------------------------------------------------------------------------------------------------------------------
// [i] PadBufferPkcs7: Aplica relleno PKCS#7 a un buffer de entrada utilizando un tamaño de bloque especificado por el llamante. 
//                     Calcula el numero de bytes necesarios para alcanzar el siguiente limite del tamaño de bloque indicado, 
//                     asigna un nuevo buffer del tamaño resultante y copia el texto plano original en el. 
//                     Los bytes restantes se rellenan con la longitud del relleno calculada. 
//                     El buffer de entrada original no se modifica. 
//                     Cuando la funcion tiene exito, la propiedad del buffer recien asignado se transfiere al llamante, 
//                     que debe liberarlo posteriormente usando HeapFree.
//
//                     Requiere los siguientes parametros:
//                            - pBuffer: Un puntero al buffer de texto plano original que sera rellenado.
//                            - cbBuffer: El tamaño del buffer de texto plano original, en bytes.
//                            - dwBlockSize: El tamaño de bloque para el calculo del relleno (ej. AES_BLOCK_SIZE, IPV4_BYTES_COUNT, 
//                                           IPV6_HEX_BYTES_COUNT).
//                            - ppPaddedBuffer: Un puntero a una variable que recibe la direccion del buffer con
//                                              relleno recien asignado.
//                            - pcbPadded: Un puntero a una variable que recibe el tamaño total del buffer
//                                             con relleno, en bytes.
//
//                     Devuelve TRUE si se procesa el buffer; FALSE si los parametros son invalidos.
//----------------------------------------------------------------------------------------------------------------------------------
BOOL PadBufferPkcs7(
    _In_ PBYTE pBuffer,
    _In_ SIZE_T cbBuffer,
    _In_ DWORD dwBlockSize,
    _Out_ PBYTE* ppPaddedBuffer,
    _Out_ PSIZE_T pcbPadded
)
{
    PBYTE pbPaddedBuffer = NULL;
    SIZE_T cbPadded = 0x00;
    DWORD dwPadLength = 0x00;
    DWORD dwLastError = ERROR_SUCCESS;
    BOOL bResult = FALSE;

    if (!pBuffer || cbBuffer == 0 || dwBlockSize == 0 || !ppPaddedBuffer || !pcbPadded)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        goto _END_OF_FUNCTION;
    }

    *ppPaddedBuffer = NULL;
    *pcbPadded = 0;

    // La longitud de relleno se calcula restando el residuo de cbBuffer % dwBlockSize del tamaño de bloque indicado.
    // Cuando el tamaño de entrada ya es multiplo del tamaño de bloque, el residuo es 0 y dwPadLength iguala a dwBlockSize,
    // causando que se agregue un bloque de relleno completo segun lo requerido por PKCS#7.
    dwPadLength = dwBlockSize - (cbBuffer % dwBlockSize);
    cbPadded = cbBuffer + dwPadLength;

    pbPaddedBuffer = (PBYTE)HeapAlloc(GetProcessHeap(), 0, cbPadded);
    if (!pbPaddedBuffer)
    {
        dwLastError = GetLastError();
        FAIL_AND_EXIT_WIN32("HeapAlloc", &dwLastError);
    }

    // Despues de que el buffer se asigna, memcpy copia el texto plano original, mientras que memset llena la region
    // final con el valor de relleno.
    memcpy(pbPaddedBuffer, pBuffer, cbBuffer);
    memset(pbPaddedBuffer + cbBuffer, (BYTE)dwPadLength, dwPadLength);

    // Parametros de salida.
    *ppPaddedBuffer = pbPaddedBuffer;
    *pcbPadded = cbPadded;
    bResult = TRUE;

_END_OF_FUNCTION:
    if (pbPaddedBuffer && !bResult)
    {
        SecureZeroMemory(pbPaddedBuffer, cbPadded);
        HeapFree(GetProcessHeap(), 0, pbPaddedBuffer);
    }

    return bResult;
}

//----------------------------------------------------------------------------------------------------------------------------------
// [i] GenerateIpFormat: Formatea un bloque de bytes como una cadena de direccion IP en formato IPv4 o IPv6.
//                          El formato se selecciona mediante el parametro dwIpFormat, que indica el numero de bytes
//                          que componen cada direccion: IPV4_BYTES_COUNT (4) para IPv4 o IPV6_HEX_BYTES_COUNT (16)
//                          para IPv6. La funcion asigna internamente un buffer del tamaño adecuado mediante HeapAlloc
//                          y escribe en el la cadena formateada. La propiedad del buffer se transfiere al llamante,
//                          que debe liberarlo posteriormente usando HeapFree.
//
//                          Requiere los siguientes parametros:
//                                 - pBytes: Un puntero al bloque de bytes que sera formateado como direccion IP.
//                                 - dwIpFormat: El formato de salida deseado (IPV4_BYTES_COUNT o IPV6_HEX_BYTES_COUNT).
//                                 - pszIp: Un puntero a una variable CHAR* que recibe la direccion de la cadena
//                                          formateada recien asignada.
//
//                       Devuelve TRUE si se formatea correctamente; FALSE si los parametros son invalidos.
//----------------------------------------------------------------------------------------------------------------------------------
BOOL GenerateIpFormat(
    _In_ PBYTE pBytes,
    _In_ DWORD dwIpFormat,
    _Out_ PCHAR* pszIp
)
{
    DWORD dwError = ERROR_SUCCESS;
    BOOL bResult = FALSE;

    if (!pBytes || (dwIpFormat != IPV4_BYTES_COUNT && dwIpFormat != IPV6_HEX_BYTES_COUNT) || !pszIp)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        goto _END_OF_FUNCTION;
    }

    *pszIp = NULL;

    if (dwIpFormat == IPV4_BYTES_COUNT)
    {
        // Parametro de salida.
        *pszIp = (CHAR*)HeapAlloc(GetProcessHeap(), 0, IPV4_STRING_SIZE);
        if (!*pszIp)
        {
            dwError = GetLastError();
            FAIL_AND_EXIT_WIN32("HeapAlloc", &dwError);
        }

        wnsprintfA(*pszIp, IPV4_STRING_SIZE, "%d.%d.%d.%d", pBytes[0], pBytes[1], pBytes[2], pBytes[3]);

        bResult = TRUE;
    } else if (dwIpFormat == IPV6_HEX_BYTES_COUNT)
    {
        // Parametro de salida.
        *pszIp = (CHAR*)HeapAlloc(GetProcessHeap(), 0, IPV6_STRING_SIZE);
        if (!*pszIp)
        {
            dwError = GetLastError();
            FAIL_AND_EXIT_WIN32("HeapAlloc", &dwError);
        }

        wnsprintfA(*pszIp, IPV6_STRING_SIZE,
            "%02X%02X:%02X%02X:%02X%02X:%02X%02X:%02X%02X:%02X%02X:%02X%02X:%02X%02X",
            pBytes[0], pBytes[1], pBytes[2], pBytes[3],
            pBytes[4], pBytes[5], pBytes[6], pBytes[7],
            pBytes[8], pBytes[9], pBytes[10], pBytes[11],
            pBytes[12], pBytes[13], pBytes[14], pBytes[15]);

        bResult = TRUE;
    }

_END_OF_FUNCTION:
    if (*pszIp && !bResult)
    {
        // strlen no incluye el terminador null ('\0'), +1 para limpiarlo tambien
        SecureZeroMemory(*pszIp, strlen(*pszIp) + 1);
        HeapFree(GetProcessHeap(), 0, *pszIp);
    }
    return bResult;
}