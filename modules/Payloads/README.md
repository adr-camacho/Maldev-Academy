# Payloads

> **Extraccion y gestion de payloads embebidos como recursos del ejecutable.**
> Parte de la solucion [Maldev Academy](../README.md).

## Proposito

Proporciona funciones para localizar y extraer payloads almacenados como recursos
`RT_RCDATA` dentro de un ejecutable, tanto como puntero directo al recurso como
en copia independiente en heap.

## Funciones exportadas

| Funcion | Descripcion |
|---------|-------------|
| `GetPayloadFromResource` | Obtiene puntero y tamanio de un recurso `RT_RCDATA` via `FindResource` / `LoadResource` / `LockResource` |
| `ExtractPayloadCopyFromResource` | Extrae una copia del recurso en un buffer de heap asignado con `HeapAlloc` |

## Componentes

| Archivo | Rol |
|---------|-----|
| `payloads.c` | Implementacion de las funciones de extraccion de recursos |
| `payloads.h` | Typedefs (`PFN_*`) para carga dinamica |
| `payloads.def` | Exports de la DLL (ordinales @1-@2) |
| `dllmain.c` | Punto de entrada de la DLL |

## Dependencias

- `common/CommonMacros.h`
- Win32 API: `FindResourceW`, `LoadResource`, `LockResource`, `SizeofResource`, `HeapAlloc`, `HeapFree`