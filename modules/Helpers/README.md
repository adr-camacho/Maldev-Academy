# Helpers

> **Utilidades compartidas de diagnostico y depuracion para todos los modulos de la solucion.**
> Parte de la solucion [Maldev Academy](../README.md).

## Proposito

Modulo base de utilidades comunes. Proporciona funciones auxiliares de diagnostico
que el resto de modulos cargan dinamicamente en tiempo de ejecucion via
`LoadLibrary` + `GetProcAddress`.

## Funciones exportadas

| Funcion | Descripcion |
|---------|-------------|
| `PrintErrorWin32` | Traduce un codigo de error Win32 (`DWORD`) a su mensaje descriptivo usando `FormatMessageW`. |

## Componentes

| Archivo | Rol |
|---------|-----|
| `helpers.c` | Implementacion de las funciones auxiliares |
| `helpers.h` | Prototipos y typedefs (`PFN_PRINTERRORWIN32`) |
| `helpers.def` | Exports de la DLL (ordinal @1) |
| `dllmain.c` | Punto de entrada de la DLL |

## Dependencias

- `common/CommonMacros.h`
- Win32 API: `FormatMessageW`, `LocalFree`