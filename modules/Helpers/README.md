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
| `DumpHexData` | Muestra el contenido de un buffer en formato hexadecimal y ASCII (filas de 16 bytes). |
| `PadBufferPkcs7` | Aplica relleno PKCS#7 con tamaño de bloque configurable (`AES_BLOCK_SIZE`, `IPV4_BYTES_COUNT`, etc.). |
| `GenerateIpFormat` | Formatea un bloque de bytes como cadena IPv4 o IPv6 segun el discriminador indicado. |

## Componentes

| Archivo | Rol |
|---------|-----|
| `helpers.c` | Implementacion de las funciones auxiliares |
| `helpers.h` | Prototipos y typedefs (`PFN_*`) para carga dinamica |
| `helpers.def` | Exports de la DLL (ordinales @1-@4) |
| `dllmain.c` | Punto de entrada de la DLL |

## Dependencias

- `common/CommonMacros.h`
- `modules/Encryption/encryption.h` (constante `AES_BLOCK_SIZE`)
- `modules/Obfuscation/obfuscation.h` (constantes `IPV4_*`, `IPV6_*`)
- Win32 API: `FormatMessageW`, `LocalFree`, `HeapAlloc`, `HeapFree`
- Shlwapi: `wnsprintfA` (linkado estaticamente via `Shlwapi.lib`)