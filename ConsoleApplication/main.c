#include <Windows.h>
#include <stdio.h>
#include <CommonMacros.h>

typedef BOOL(WINAPI* PFN_ENABLEPROCESSPRIVILEGE)(HANDLE hProcess, LPCWSTR lpcwNamePrivilege);

int main(void)
{

 //---------------------------------------------------------------------------------------------
 // [*] Funcion EnableProcessPrivilege cargada desde TokensDll
 //---------------------------------------------------------------------------------------------

    HMODULE hModuleTokens = LoadLibraryA("TokensDll");

    if (hModuleTokens == NULL)
    {
        printf("Error al cargar TokensDll.dll. Codigo: %lu\n", GetLastError());
        return 1;
    }
    
    printf("[+] TokensDll.dll cargada correctamente en: %p\n", (void*)hModuleTokens);

    PFN_ENABLEPROCESSPRIVILEGE pfnEnableProcessPrivilege = (PFN_ENABLEPROCESSPRIVILEGE)GetProcAddress(hModuleTokens, "EnableProcessPrivilege");
    if (pfnEnableProcessPrivilege == NULL)
    {
        printf("[-] No se encontro 'EnableProcessPrivilege'. Codigo: %lu\n", GetLastError());
        FreeLibrary(hModuleTokens);
        return 1;
    }

    printf("[+] pfnEnableProcessPrivilege cargada correctamente en: %p\n", (void*)pfnEnableProcessPrivilege);

    FreeLibrary(hModuleTokens);

//---------------------------------------------------------------------------------------------
// [*] Funcion EnableProcessPrivilege cargada desde MemoryDll
//---------------------------------------------------------------------------------------------

    

}