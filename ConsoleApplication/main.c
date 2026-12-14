#include <Windows.h>
#include <stdio.h>

typedef VOID(WINAPI* PFN_HELLOWORLD)(VOID);

int main(void)
{
    HMODULE hModule = LoadLibraryA("Dll.dll");
    if (hModule == NULL)
    {
        printf("Error al cargar Dll.dll. Codigo: %lu\n", GetLastError());
        return 1;
    }

    printf("[+] Dll.dll cargada correctamente en: %p\n", (void*)hModule);

    PFN_HELLOWORLD pfnHelloWorld = (PFN_HELLOWORLD)GetProcAddress(hModule, "HelloWorld");
    if (pfnHelloWorld == NULL)
    {
        printf("[-] No se encontro 'HelloWorld'. Codigo: %lu\n", GetLastError());
        FreeLibrary(hModule);
        return 1;
    }

    pfnHelloWorld();
    FreeLibrary(hModule);
    return 0;
}