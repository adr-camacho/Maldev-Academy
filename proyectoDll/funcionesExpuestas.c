#include <Windows.h>
#include <stdio.h>

//---------------------------------------------------------------------------------------------------------------------------------
// [+] HelloWorld: Función exportable de prueba que muestra un cuadro de mensaje clásico de Win32.
//                 Usa WINAPI (__stdcall en x86) para seguir la convención estándar de la API de Windows.
//---------------------------------------------------------------------------------------------------------------------------------

VOID WINAPI HelloWorld(VOID)
{
	MessageBoxA(NULL, "HelloWorld", "Mensaje Dll", MB_ICONINFORMATION);
}


