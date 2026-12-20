# Obfuscation

> **Ofuscacion de payloads mediante transformaciones de formato.**
> Parte de la solucion [Maldev Academy](../README.md).

## Proposito

Implementa tecnicas de transformacion de payloads a representaciones textuales
basadas en formatos de red estandar, dificultando la deteccion por firmas estaticas.

## Secciones previstas

- Ofuscacion como direcciones IPv4/IPv6
- Ofuscacion como direcciones MAC
- Ofuscacion como cadenas UUID

## Componentes

| Archivo | Rol |
|---------|-----|
| `obfuscation.c` | Implementacion de las funciones de ofuscacion (en desarrollo) |
| `obfuscation.h` | Prototipos y typedefs |
| `obfuscation.def` | Exports de la DLL |
| `dllmain.c` | Punto de entrada de la DLL |

## Dependencias

- `common/CommonMacros.h`
- `Helpers` (carga dinamica para `PrintErrorWin32`)

## Estado

En desarrollo. Estructura de archivos creada, funciones pendientes de implementar.