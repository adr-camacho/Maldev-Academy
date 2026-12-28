# Maldev Academy — Laboratorio de desarrollo

> Seguimiento personal del curso **Maldev Academy**. Codigo de laboratorio con
> fines **formativos** y de investigacion en seguridad ofensiva.

![status](https://img.shields.io/badge/estado-en%20progreso-yellow)
![lang](https://img.shields.io/badge/lenguaje-C-blue)
![platform](https://img.shields.io/badge/plataforma-Windows%20x64-lightgrey)

---

## Aviso legal y etico

Este repositorio contiene codigo desarrollado como parte de un itinerario
formativo en seguridad ofensiva (red team). Su unico proposito es el
**aprendizaje y la investigacion en entornos de laboratorio controlados y
aislados**.

- No debe ejecutarse sobre sistemas, redes o datos sin **autorizacion expresa
  y por escrito** del propietario.
- El autor no se responsabiliza del mal uso que terceros puedan hacer de este
  material.
- El uso no autorizado de estas tecnicas puede constituir un delito.

Si trabajas en un compromiso real, hazlo siempre dentro del alcance (*scope*) y
las reglas de enfrentamiento (*rules of engagement*) acordadas.

---

## Atribucion

El diseno de los ejercicios y el material original pertenecen a
[**Maldev Academy**](https://maldevacademy.com). Este repositorio recoge mi
implementacion y mis notas siguiendo el curso; **no redistribuye el contenido
de pago** (temario, videos, slides).

---

## Estructura del proyecto

Solucion de Visual Studio (`MaldevAcademy.slnx`) organizada en modulos
independientes compilados como DLLs, con proyectos de test unitario por modulo
y un ejecutable de orquestacion.

### Modulos (`modules/`)

| Modulo | Area funcional | Funciones exportadas |
|--------|----------------|----------------------|
| `Helpers` | Utilidades de diagnostico y depuracion | `PrintErrorWin32`, `DumpHexData`, `PadBufferPkcs7`, `GenerateIpFormat` |
| `Encryption` | Cifrado de payloads (XOR, RC4, AES, ARX) | `XorByOneKey`, `XorByIndexKey`, `XorByInputKey`, `XorRollingByInputKey`, `Rc4Init`, `Rc4Cipher`, `Rc4ViaSystemFunction032`, `AesBCryptEncrypt`, `AesBCryptDecrypt`, `AesTinyEncrypt`, `AesTinyDecrypt`, `ChaCha20CryptInPlace`, `DeriveSessionKey32`, `LayeredTransformInPlace` |
| `Obfuscation` | Ofuscacion de payloads (IPv4/IPv6, MAC, UUID) | En desarrollo |
| `Memory` | Consulta de regiones de memoria virtual | `GetMemoryRegionInfo`, `GetMemoryInfoTargetProcess` |
| `Payloads` | Extraccion de payloads embebidos como recursos | `GetPayloadFromResource`, `ExtractPayloadCopyFromResource` |
| `Tokens` | Manipulacion de tokens de acceso y privilegios | `EnableProcessPrivilege` |
| `Process` | Enumeracion y manipulacion de procesos | En desarrollo |
| `APIHocking` | Hooking de APIs | En desarrollo |
| `Threads` | Operaciones sobre hilos | En desarrollo |
| `Syscalls` | Invocacion directa de syscalls | En desarrollo |

### Tests (`tests/`)

Una DLL por modulo para testear las funciones exportadas de forma aislada.
Cada test exporta una funcion `RunTests` que el orquestador (`TestRunner`)
carga dinamicamente via `LoadLibrary` + `GetProcAddress`.

| Test | Modulo | Estado |
|------|--------|--------|
| `TestEncryption` | Encryption | Funcional |
| `TestHelpers` | Helpers | Funcional |
| `TestPayloads` | Payloads | Funcional |
| `TestTokens` | Tokens | Funcional |
| `TestMemory` | Memory | Placeholder |
| `TestObfuscation` | Obfuscation | Placeholder |
| `TestProcess` | Process | Placeholder |
| `TestAPIHocking` | APIHocking | Placeholder |
| `TestThreads` | Threads | Placeholder |
| `TestSyscalls` | Syscalls | Placeholder |

### Comun (`common/`)

| Archivo | Descripcion |
|---------|-------------|
| `CommonMacros.h` | Macros compartidas: `FAIL_AND_EXIT_WIN32`, `FAIL_AND_EXIT_WIN32_PF`, `FAIL_AND_EXIT_NT`, `ARRAY_COUNT` |

### Orquestador

| Proyecto | Descripcion |
|----------|-------------|
| `TestRunner` | Ejecutable principal que carga las DLLs de test en tiempo de ejecucion via `LoadLibrary` + `GetProcAddress` y ejecuta sus funciones `RunTests` |

---

## Patron de desarrollo

Todas las funciones siguen un patron consistente:

- **Valor de retorno**: `BOOL` para wrappers Win32, `NTSTATUS` para wrappers Nt/Zw.
- **Anotaciones SAL**: `_In_`, `_Out_`, `_Inout_`, `_Outptr_`, etc.
- **Validacion defensiva**: comprobacion de parametros al inicio.
- **Reporte de errores**: `SetLastError` + macros `FAIL_AND_EXIT_*`.
- **Salida unica**: flujo `goto _END_OF_FUNCTION` con limpieza de recursos.
- **Tipado de punteros a funcion**: cada prototipo tiene su `typedef PFN_*` correspondiente para carga dinamica.
- **Exports explicitos**: cada DLL define sus exports via `.def` con ordinales.

---

## Compilacion

**Requisitos**

- Windows 10/11 x64
- Visual Studio 2022 (toolset C/C++ para escritorio)
- Windows SDK 10.0

**Pasos**

1. Clona el repositorio.
2. Abre `MaldevAcademy.slnx` en Visual Studio.
3. Selecciona la configuracion (`Debug`/`Release`) y la plataforma (`x64`).
4. Compila la solucion.

> Los artefactos compilados (`*.dll`, `*.exe`, `*.bin`) estan excluidos via
> `.gitignore`. No se versionan binarios.

---

## Autor

**Adrian Camacho** — en transicion hacia red team operations.

- LinkedIn: https://linkedin.com/in/adrian-camacho-mora
- GitHub: https://github.com/adr-camacho