# Encryption

> **Cifrado de payloads en memoria: variantes progresivas de XOR, RC4 y AES.**
> Parte de la solucion [Maldev Academy](../README.md).

## Proposito

Implementa algoritmos de cifrado simetrico para transformar payloads en memoria.
Cada seccion progresa en complejidad: XOR basico, XOR con clave variable, RC4 manual,
RC4 via API del sistema y AES-256-CBC via BCrypt.

## Funciones exportadas

| Funcion | Descripcion |
|---------|-------------|
| `XorByOneKey` | XOR in-place con clave de 1 byte |
| `XorByIndexKey` | XOR in-place con clave derivada del indice |
| `XorByInputKey` | XOR in-place con clave ciclica de longitud variable |
| `XorRollingByInputKey` | XOR in-place con clave ciclica y derivaciones del indice |
| `Rc4Init` | Inicializa el estado RC4 (KSA) en un struct `Rc4Context` |
| `Rc4Cipher` | Genera keystream y transforma el buffer (PRGA) |
| `Rc4ViaSystemFunction032` | RC4 via `SystemFunction032` de Advapi32, resuelta dinamicamente |
| `AesBCryptEncrypt` | AES-256-CBC via BCrypt API (en desarrollo) |

## Componentes

| Archivo | Rol |
|---------|-----|
| `encryption.c` | Implementacion de todos los algoritmos de cifrado |
| `encryption.h` | Prototipos, typedefs (`PFN_*`), structs (`Rc4Context`, `USTRING`) |
| `encryption.def` | Exports de la DLL (ordinales @1-@8) |
| `dllmain.c` | Punto de entrada de la DLL |

## Dependencias

- `common/CommonMacros.h`
- `Helpers` (carga dinamica para `PrintErrorWin32`)
- Win32 API: `LoadLibraryA`, `GetProcAddress`, `FreeLibrary`
- BCrypt API: `BCryptOpenAlgorithmProvider`, `BCryptEncrypt`, etc.
- Advapi32: `SystemFunction032` (no documentada)