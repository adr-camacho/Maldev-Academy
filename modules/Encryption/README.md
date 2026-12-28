# Encryption

> **Cifrado de payloads en memoria: variantes progresivas de XOR, RC4 y AES.**
> Parte de la solucion [Maldev Academy](../README.md).

## Proposito

Implementa algoritmos de cifrado simetrico para transformar payloads en memoria.
Cada seccion progresa en complejidad: XOR basico, XOR con clave variable, RC4 manual,
RC4 via API del sistema, AES-256-CBC via BCrypt y AES-256-CBC via tiny-AES-c.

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
| `AesBCryptEncrypt` | AES-256-CBC cifrado via BCrypt API |
| `AesBCryptDecrypt` | AES-256-CBC descifrado via BCrypt API |
| `AesTinyEncrypt` | AES-256-CBC cifrado via tiny-AES-c con relleno PKCS#7 |
| `AesTinyDecrypt` | AES-256-CBC descifrado via tiny-AES-c con validacion y eliminacion de relleno PKCS#7 |
| `ChaCha20CryptInPlace` | Cifrado/descifrado ChaCha20 in-place con clave de 32 bytes y nonce de 12 bytes |
| `DeriveSessionKey32` | Deriva una clave de sesion de 32 bytes a partir de seed, contexto y rondas |
| `LayeredTransformInPlace` | Transformacion multicapa in-place: XOR ciclico + ChaCha20 |

## Componentes

| Archivo | Rol |
|---------|-----|
| `encryption.c` | Implementacion de todos los algoritmos de cifrado |
| `encryption.h` | Prototipos, typedefs (`PFN_*`), structs (`Rc4Context`, `USTRING`), constantes AES |
| `encryption.def` | Exports de la DLL (ordinales @1-@11) |
| `aes.c` | Implementacion de tiny-AES-c (biblioteca de terceros) |
| `aes.h` | Prototipos de tiny-AES-c |
| `dllmain.c` | Punto de entrada de la DLL |

## Dependencias

- `common/CommonMacros.h`
- `Helpers` (carga dinamica para `PrintErrorWin32` y `PadBufferPkcs7`)
- Win32 API: `LoadLibraryA`, `GetProcAddress`, `FreeLibrary`, `SecureZeroMemory`
- BCrypt API: `BCryptOpenAlgorithmProvider`, `BCryptEncrypt`, `BCryptDecrypt`, etc.
- Advapi32: `SystemFunction032` (no documentada)
- tiny-AES-c: `AES_init_ctx_iv`, `AES_CBC_encrypt_buffer`, `AES_CBC_decrypt_buffer`