# Tokens

> **Manipulacion de tokens de acceso y ajuste de privilegios de proceso.**
> Parte de la solucion [Maldev Academy](../README.md).

## Proposito

Proporciona funciones para manipular tokens de acceso de procesos, permitiendo
habilitar privilegios especificos necesarios para operaciones con permisos elevados.

## Funciones exportadas

| Funcion | Descripcion |
|---------|-------------|
| `EnableProcessPrivilege` | Habilita un privilegio en el token de acceso primario de un proceso (ej. `SeDebugPrivilege`) |

## Componentes

| Archivo | Rol |
|---------|-----|
| `tokens.c` | Implementacion de las funciones de manipulacion de tokens |
| `tokens.h` | Typedef (`PFN_ENABLEPROCESSPRIVILEGE`) para carga dinamica |
| `tokens.def` | Exports de la DLL (ordinal @1) |
| `dllmain.c` | Punto de entrada de la DLL |

## Dependencias

- `common/CommonMacros.h`
- `Helpers` (carga dinamica para `PrintErrorWin32`)
- Win32 API: `OpenProcessToken`, `LookupPrivilegeValueW`, `AdjustTokenPrivileges`, `CloseHandle`