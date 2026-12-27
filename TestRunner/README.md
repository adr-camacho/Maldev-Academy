# ConsoleApplication

> **Ejecutable de orquestacion principal.**
> Parte de la solucion [Maldev Academy](../README.md).

## Proposito

Aplicacion de consola que actua como punto de entrada y orquestador de la solucion.
Carga las DLLs de los modulos en tiempo de ejecucion via `LoadLibrary` +
`GetProcAddress` y ejecuta las funciones exportadas para demostrar su uso.

## Componentes

| Archivo | Rol |
|---------|-----|
| `main.c` | Funcion `main` y logica de orquestacion |

## Dependencias

- Todos los modulos DLL de la solucion (carga dinamica en runtime)
- `common/CommonMacros.h`