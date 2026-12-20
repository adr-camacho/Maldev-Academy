# Memory

> **Consulta y manipulacion de regiones de memoria virtual en procesos locales y remotos.**
> Parte de la solucion [Maldev Academy](../README.md).

## Proposito

Proporciona funciones para inspeccionar regiones de memoria virtual tanto del
proceso actual como de procesos remotos, usando las APIs de memoria de Win32.

## Funciones exportadas

| Funcion | Descripcion |
|---------|-------------|
| `GetMemoryRegionInfo` | Consulta la region de memoria de una direccion en el proceso actual via `VirtualQuery` |
| `GetMemoryInfoTargetProcess` | Consulta la region de memoria de una direccion en un proceso remoto via `VirtualQueryEx` |

## Componentes

| Archivo | Rol |
|---------|-----|
| `memory.c` | Implementacion de las funciones de consulta de memoria |
| `memory.h` | Typedefs (`PFN_*`) para carga dinamica |
| `memory.def` | Exports de la DLL (ordinales @1-@2) |
| `dllmain.c` | Punto de entrada de la DLL |

## Dependencias

- `common/CommonMacros.h`
- Win32 API: `VirtualQuery`, `VirtualQueryEx`, `OpenProcess`, `CloseHandle`