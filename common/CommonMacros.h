#pragma once

#include <Windows.h>
#include <stdio.h>

//__________________________________________________________________________________________________________________________________
//----------------------------------------------------------------------------------------------------------------------------------
// [+] Macros comunes: Macros compartidas de diagnostico y depuracion para todos los modulos de la solucion
//----------------------------------------------------------------------------------------------------------------------------------
//----------------------------------------------------------------------------------------------------------------------------------

//----------------------------------------------------------------------------------------------------------------------------------
// [i] Macro para fallos de APIs Win32 con salida unica a _END_OF_FUNCTION:
//     Captura GetLastError() de inmediato, muestra el código y salta a la limpieza.
//----------------------------------------------------------------------------------------------------------------------------------
#define FAIL_AND_EXIT_WIN32(apiName, pErr) do { \
    *(pErr) = GetLastError(); \
    printf("[-] %s fallo con error: %lu\n", (apiName), (unsigned long)(*(pErr))); \
    goto _END_OF_FUNCTION; \
} while (0)

//----------------------------------------------------------------------------------------------------------------------------------
// [i] Variante que además invoca pfnPrintErrorWin32 si el puntero está resuelto.
//----------------------------------------------------------------------------------------------------------------------------------
#define FAIL_AND_EXIT_WIN32_PF(apiName, pErr, pfnPrintErr) do { \
    *(pErr) = GetLastError(); \
    printf("[-] %s fallo con error: %lu\n", (apiName), (unsigned long)(*(pErr))); \
    if ((pfnPrintErr) != NULL) { \
        (pfnPrintErr)(*(pErr)); \
    } \
    goto _END_OF_FUNCTION; \
} while (0)

//----------------------------------------------------------------------------------------------------------------------------------
// [i] Macro para funciones que devuelven NTSTATUS (BCrypt, Nt*, etc.) con salida unica a _END_OF_FUNCTION:
//     Almacena el NTSTATUS recibido, muestra el codigo y salta a la limpieza.
//----------------------------------------------------------------------------------------------------------------------------------
#define FAIL_AND_EXIT_NT(apiName, pNtStatus) do { \
    printf("[-] %s fallo con NTSTATUS: 0x%08X\n", (apiName), (unsigned int)(*(pNtStatus))); \
    goto _END_OF_FUNCTION; \
} while (0)

//----------------------------------------------------------------------------------------------------------------------------------
// [i] Macro para devolver el numero de elementos dentro de un array
//----------------------------------------------------------------------------------------------------------------------------------
#define ARRAY_COUNT(arr) (sizeof(arr) / sizeof((arr)[0]))