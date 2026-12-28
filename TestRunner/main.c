#include <stdio.h>
#include <Windows.h>

typedef VOID(*PFN_RUNTESTS)();

BOOL EjecutarTest(LPCSTR szDll) {

    HMODULE hMod = LoadLibraryA(szDll);
    BOOL bResult = FALSE;

    if (!hMod) {
        printf("[!] Error cargando %s: %d\n", szDll, GetLastError());
        goto _CLEAN;
    }

    PFN_RUNTESTS runTests = (PFN_RUNTESTS)GetProcAddress(hMod, "RunTests");
    if (!runTests) {
        printf("[!] RunTests no encontrada en %s\n", szDll);
        goto _CLEAN;
    }

    printf("[*] Ejecutando %s...\n\n", szDll);
    runTests();
    printf("\n");

    bResult = TRUE;

_CLEAN:
    if (hMod)
        FreeLibrary(hMod);
    return bResult;
}

int main() {
    printf("=== Test Suite ===\n\n");

    EjecutarTest("TestAPIHooking.dll");
    EjecutarTest("TestEncryption.dll");
    EjecutarTest("TestHelpers.dll");
    EjecutarTest("TestMemory.dll");
    EjecutarTest("TestObfuscation.dll");
    EjecutarTest("TestPayloads.dll");
    EjecutarTest("TestProcess.dll");
    EjecutarTest("TestSyscalls.dll");
    EjecutarTest("TestThreads.dll");
    EjecutarTest("TestTokens.dll");

    printf("=== Fin ===\n");
    return 0;
}