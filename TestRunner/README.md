# TestRunner

> **Ejecutable de orquestacion de tests.**
> Parte de la solucion [Maldev Academy](../README.md).

## Proposito

Aplicacion de consola que actua como orquestador central de la suite de tests.
Carga cada DLL de test en tiempo de ejecucion via `LoadLibrary`, resuelve su
funcion exportada `RunTests` via `GetProcAddress` y la ejecuta.

## Componentes

| Archivo | Rol |
|---------|-----|
| `main.c` | Funcion `main` (punto de entrada) y `EjecutarTest` (helper de carga dinamica) |

## Funciones internas

| Funcion | Descripcion |
|---------|-------------|
| `EjecutarTest` | Recibe el nombre de una DLL de test, la carga, resuelve `RunTests` y la ejecuta. Libera recursos con `goto _CLEAN`. |

## Dependencias

- Todas las DLLs de test (`tests/`) que exportan `RunTests`
- Win32 API: `LoadLibraryA`, `GetProcAddress`, `FreeLibrary`
