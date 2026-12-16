# Maldev Academy — Laboratorio de desarrollo

> Seguimiento personal del curso **Maldev Academy**. Código de laboratorio con
> fines **formativos** y de investigación en seguridad ofensiva.

![status](https://img.shields.io/badge/estado-en%20progreso-yellow)
![lang](https://img.shields.io/badge/lenguaje-C-blue)
![platform](https://img.shields.io/badge/plataforma-Windows%20x64-lightgrey)

---

## ⚠️ Aviso legal y ético

Este repositorio contiene código desarrollado como parte de un itinerario
formativo en seguridad ofensiva (red team). Su único propósito es el
**aprendizaje y la investigación en entornos de laboratorio controlados y
aislados**.

- No debe ejecutarse sobre sistemas, redes o datos sin **autorización expresa
  y por escrito** del propietario.
- El autor no se responsabiliza del mal uso que terceros puedan hacer de este
  material.
- El uso no autorizado de estas técnicas puede constituir un delito.

Si trabajas en un compromiso real, hazlo siempre dentro del alcance (*scope*) y
las reglas de enfrentamiento (*rules of engagement*) acordadas.

---

## 📚 Atribución

El diseño de los ejercicios y el material original pertenecen a
[**Maldev Academy**](https://maldevacademy.com). Este repositorio recoge mi
implementación y mis notas siguiendo el curso; **no redistribuye el contenido
de pago** (temario, vídeos, slides).

<!-- TODO: revisa los términos del curso antes de hacer público este repo y
     ajusta esta sección / la licencia en consecuencia. -->

---

## 🗂️ Estructura del proyecto

Solución de Visual Studio (`MaldevAcademy.slnx`) organizada en módulos
independientes. Cada módulo se compila como una DLL con su propio `.def`:

| Proyecto             | Área funcional                        | Notas |
|----------------------|---------------------------------------|-------|
| `ConsoleApplication` | Ejecutable de orquestación / pruebas  | _TODO_ |
| `HelpersDll`         | Utilidades y funciones auxiliares     | _TODO_ |
| `MemoryDll`          | Operaciones de memoria                | _TODO_ |
| `CryptoDll`          | Rutinas criptográficas / ofuscación   | _TODO_ |
| `TokensDll`          | Manejo de tokens                      | _TODO_ |
| `ProcessDll`         | Operaciones sobre procesos            | _TODO_ |
| `PayloadsDll`        | Gestión de payloads                   | _TODO_ |

<!-- Rellena la columna "Notas" con una frase tuya por módulo: qué resuelve y
     qué concepto del curso cubre. Es lo que demuestra comprensión. -->

---

## 🔧 Compilación

**Requisitos**

- Windows 10/11 x64
- Visual Studio 2022 (con el toolset de C/C++ para escritorio)
- Windows SDK <!-- TODO: versión -->

**Pasos**

1. Clona el repositorio.
2. Abre `MaldevAcademy.slnx` en Visual Studio.
3. Selecciona la configuración (`Debug`/`Release`) y la plataforma (`x64`).
4. Compila la solución.

> Los artefactos compilados (`*.dll`, `*.exe`, `*.bin`, …) están excluidos vía
> `.gitignore` de forma intencionada. No se versionan binarios.

---

## 🧪 Entorno de laboratorio

<!-- TODO: describe tu laboratorio para que sea reproducible y quede claro que
     trabajas aislado. Ejemplo de puntos a cubrir:
     - Hipervisor / VMs usadas
     - Snapshots y red aislada (host-only)
     - Herramientas de análisis y telemetría
-->

---

## 🛡️ Notas de detección (blue team)

<!-- Esta sección es la que más te diferencia de un fork cualquiera del curso.
     Por cada técnica, anota:
     - Qué telemetría genera (eventos, API, artefactos).
     - Cómo la cazaría un defensor (reglas, indicadores).
     - Referencias (MITRE ATT&CK, etc.).
-->

---

## 👤 Autor

**Adrián Camacho** — en transición hacia red team operations.

- LinkedIn: https://linkedin.com/in/adrian-camacho-mora
- GitHub: https://github.com/adr-camacho

---

## 📄 Licencia

<!-- TODO: elige licencia. Para código formativo propio suele valer MIT, pero
     revisa antes la compatibilidad con los términos de Maldev Academy. -->