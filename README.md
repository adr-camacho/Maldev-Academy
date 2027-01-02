# Maldev Academy — Laboratorio de desarrollo en C/Win32

> Repositorio personal de laboratorio de desarrollo en **C/Win32** para
> seguridad ofensiva. Construido sobre el curso **Maldev Academy** como base
> de aprendizaje, con implementacion, arquitectura y decisiones de ingenieria
> propias.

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

El material didactico original pertenece a
[**Maldev Academy**](https://maldevacademy.com). Este repositorio contiene mi
propia implementacion con arquitectura, nomenclatura, patrones y funciones
desarrolladas de forma independiente; **no redistribuye el contenido de pago**
(temario, videos, slides).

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
| `Process` | Consulta de regiones de memoria virtual | `GetMemoryRegionInfo`, `GetMemoryInfoTargetProcess` |
| `Payloads` | Extraccion de recursos embebidos del ejecutable | `LoadResourceData`, `CopyResourceData` |
| `Tokens` | Manipulacion de tokens de acceso y privilegios | `EnableProcessPrivilege` |
| `Memory` | Operaciones sobre memoria de procesos | En desarrollo |
| `APIHooking` | Hooking de APIs | En desarrollo |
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
| `TestAPIHooking` | APIHooking | Placeholder |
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
- **Validacion defensiva**: comprobacion de parametros al inicio con `SetLastError(ERROR_INVALID_PARAMETER)`.
- **Preservacion de la cadena de errores**: `dwError = GetLastError()` inmediatamente tras el fallo de una API, antes de `FAIL_AND_EXIT_WIN32`.
- **Reporte de errores**: `SetLastError` + macros `FAIL_AND_EXIT_*`.
- **Salida unica**: flujo `goto _END_OF_FUNCTION` con limpieza de recursos.
- **Limpieza segura**: `SecureZeroMemory` antes de `HeapFree`; `*ptr = NULL` tras liberar.
- **Tipado de punteros a funcion**: cada prototipo tiene su `typedef PFN_*` correspondiente para carga dinamica.
- **Exports explicitos**: cada DLL define sus exports via `.def` con ordinales.

### Convenciones del repositorio

| Aspecto | Convencion |
|---------|------------|
| Firma `.c` | Sin `WINAPI` |
| Prototipo `.h` | Sin `WINAPI` |
| `PFN_*` typedef `.h` | Con `WINAPI`; nombre todo en mayusculas (`PFN_LOADRESOURCEDATA`) |
| Orden en `.h` | Prototipo antes de su `PFN_*` |
| Tamaños de buffer | `SIZE_T` con prefijo `cb` (`cbBuffer`, `cbKey`); `DWORD` solo donde la API Win32 lo exige |
| Punteros a NULL | `*ptr = NULL` (no `0x00`) |
| Nomenclatura OPSEC | Nombres genericos que no delaten la intencion en analisis estatico |

---

## Decisiones de ingenieria propias

Aunque el curso Maldev Academy proporciona la base didactica, este repositorio
incorpora decisiones de diseno e implementacion independientes:

- Migracion sistematica de `DWORD` a `SIZE_T` en tamaños de buffer para
  coherencia semantica y portabilidad.
- Renombrado de funciones con criterio OPSEC (p.ej. `LoadResourceData` en
  lugar de `GetPayloadFromResource`).
- Prefijos Hungarian Notation consistentes: `cb` (count of bytes), `p`
  (pointer), `dw` (DWORD), `sz` (zero-terminated string).
- Separacion estricta de `WINAPI` (solo en `PFN_*` typedefs, nunca en firmas
  ni prototipos).
- Preservacion de la cadena de errores (`GetLastError` capturado antes de
  cualquier macro de salida).
- Limpieza segura de memoria: `SecureZeroMemory` antes de `HeapFree`, con
  `strlen + 1` para cubrir el terminador null en strings.
- Suite de tests unitarios por modulo con orquestacion centralizada via
  `TestRunner`.
- Compilacion con `/W4` y `/sdl` habilitados en todos los proyectos.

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