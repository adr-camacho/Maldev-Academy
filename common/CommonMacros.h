#pragma once

#include <Windows.h>
#include <stdio.h>

//----------------------------------------------------------------------------------------------------------------------------------
// [i] Macro para fallos de APIs Win32 con salida única a _END_OF_FUNCTION:
//     Captura GetLastError() de inmediato, muestra el código y salta a la limpieza.
//----------------------------------------------------------------------------------------------------------------------------------
#define FAIL_AND_EXIT(apiName, pErr) do { \
    *(pErr) = GetLastError(); \
    printf("[-] %s fallo con error: %lu\n", (apiName), (unsigned long)(*(pErr))); \
    goto _END_OF_FUNCTION; \
} while (0)

//----------------------------------------------------------------------------------------------------------------------------------
// [i] Variante que además invoca pfnPrintErrorWin32 si el puntero está resuelto.
//----------------------------------------------------------------------------------------------------------------------------------
#define FAIL_AND_EXIT_EX(apiName, pErr, pfnPrintErr) do { \
    *(pErr) = GetLastError(); \
    printf("[-] %s fallo con error: %lu\n", (apiName), (unsigned long)(*(pErr))); \
    if ((pfnPrintErr) != NULL) { \
        (pfnPrintErr)(*(pErr)); \
    } \
    goto _END_OF_FUNCTION; \
} while (0)

//----------------------------------------------------------------------------------------------------------------------------------
// [i] Macro para devolver el numero de elementos dentro de un array
//----------------------------------------------------------------------------------------------------------------------------------
#define ARRAY_COUNT(arr) (sizeof(arr) / sizeof((arr)[0]))