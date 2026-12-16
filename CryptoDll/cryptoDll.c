#include <Windows.h>
#include <stdio.h>
#include "CommonMacros.h"

//__________________________________________________________________________________________________________________________________
//----------------------------------------------------------------------------------------------------------------------------------
// [+] Cifrado de Payload - XOR: Variantes clasicas de XOR
//----------------------------------------------------------------------------------------------------------------------------------
//----------------------------------------------------------------------------------------------------------------------------------

//----------------------------------------------------------------------------------------------------------------------------------
// [i] XorByOneKey: Aplica XOR in-place a cada byte del buffer indicado con una clave de 1 byte (bKey).
//					Repetir la operacion con la misma clave restaura los datos originales.
//                  Devuelve TRUE si se procesa el buffer; FALSE si los parametros son invalidos.
//----------------------------------------------------------------------------------------------------------------------------------

BOOL XorByOneKey(
    _Inout_ PBYTE pShellcode,
    _In_ SIZE_T szShellcode,
    _In_ const BYTE bKey
)
{
    BOOL bResult = FALSE;

    if (!pShellcode || szShellcode == 0)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        goto _END_OF_FUNCTION;
    }

    for (SIZE_T i = 0; i < szShellcode; i++)
    {
        pShellcode[i] ^= bKey;
    }

    bResult = TRUE;

_END_OF_FUNCTION:
    return bResult;
}

//----------------------------------------------------------------------------------------------------------------------------------
// [i] XorByIndexKey: Aplica XOR in-place a cada byte del buffer usando (bKey + indice i) truncado a BYTE.
//                    Repetir la operacion con la misma clave restaura los datos originales.
//                    Devuelve TRUE si se procesa el buffer; FALSE si los parametros son invalidos.
//----------------------------------------------------------------------------------------------------------------------------------

BOOL XorByIndexKey(
    _Inout_ PBYTE pShellcode,
    _In_ SIZE_T szShellcode,
    _In_ const BYTE bKey
)
{
    BOOL bResult = FALSE;

    if (!pShellcode || szShellcode == 0)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        goto _END_OF_FUNCTION;
    }

    for (SIZE_T i = 0; i < szShellcode; i++)
    {
        pShellcode[i] ^= (BYTE)(bKey + (BYTE)i);
    }

    bResult = TRUE;

_END_OF_FUNCTION:
    return bResult;
}

//----------------------------------------------------------------------------------------------------------------------------------
// [i] XorByInputKey: Aplica XOR in-place a cada byte de pShellcode usando ciclicamente la clave pbKey de longitud szKeySize.
//                    Repetir la operacion con la misma clave restaura los datos originales.
//                    Devuelve TRUE si se procesa el buffer; FALSE si los parametros son invalidos.
//----------------------------------------------------------------------------------------------------------------------------------
BOOL XorByInputKey(
    _Inout_ PBYTE pShellcode,
    _In_ SIZE_T szShellcode,
    _In_reads_bytes_(szKeySize) const BYTE* pbKey,
    _In_ SIZE_T szKeySize
)
{
    BOOL bResult = FALSE;

    if (!pShellcode || !pbKey || szShellcode == 0 || szKeySize == 0)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        goto _END_OF_FUNCTION;
    }

    for (SIZE_T i = 0; i < szShellcode; i++)
    {
        pShellcode[i] ^= pbKey[i % szKeySize];
    }

    bResult = TRUE;

_END_OF_FUNCTION:
    return bResult;
}

//----------------------------------------------------------------------------------------------------------------------------------
// [i] XorRollingByInputKey: Aplica XOR in-place a cada byte de pShellcode usando ciclicamente la clave pbKey de longitud szKeySize
//                           con dos valores derivados del indice actual del array.
//                           Repetir la operacion con la misma clave restaura los datos originales.
//                           Devuelve TRUE si se procesa el buffer; FALSE si los parametros son invalidos.
//----------------------------------------------------------------------------------------------------------------------------------
BOOL XorRollingByInputKey(
    _Inout_ PBYTE pShellcode,
    _In_ SIZE_T szShellcode,
    _In_ const BYTE* pbKey,
    _In_ SIZE_T szKeySize
)
{
    BOOL bResult = FALSE;

    if (!pShellcode || !pbKey || szShellcode == 0 || szKeySize == 0)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        goto _END_OF_FUNCTION;
    }

    for (SIZE_T i = 0, j = 0; i < szShellcode; i++, j++)
    {
        if (j >= szKeySize)
        {
            j = 0;
        }

        pShellcode[i] ^= pbKey[j] ^ (BYTE)(i * 0x9B) ^ (BYTE)(i >> 3);
    }

    bResult = TRUE;

_END_OF_FUNCTION:
    return bResult;
}

//__________________________________________________________________________________________________________________________________
//----------------------------------------------------------------------------------------------------------------------------------
// [+] Cifrado de Payload - RC4
//----------------------------------------------------------------------------------------------------------------------------------
//----------------------------------------------------------------------------------------------------------------------------------




//__________________________________________________________________________________________________________________________________
//----------------------------------------------------------------------------------------------------------------------------------
// [+] Cifrado de Payload - AES
//----------------------------------------------------------------------------------------------------------------------------------
//----------------------------------------------------------------------------------------------------------------------------------






//__________________________________________________________________________________________________________________________________
//----------------------------------------------------------------------------------------------------------------------------------
// [+] Ofuscacion de Payload - Direcciones IPv4/IPv6
//----------------------------------------------------------------------------------------------------------------------------------
//----------------------------------------------------------------------------------------------------------------------------------




//__________________________________________________________________________________________________________________________________
//----------------------------------------------------------------------------------------------------------------------------------
// [+] Ofuscacion de Payload - Direcciones MAC
//----------------------------------------------------------------------------------------------------------------------------------
//----------------------------------------------------------------------------------------------------------------------------------






//__________________________________________________________________________________________________________________________________
//----------------------------------------------------------------------------------------------------------------------------------
// [+] Ofuscacion de Payload - Cadenas UUID
//----------------------------------------------------------------------------------------------------------------------------------
//----------------------------------------------------------------------------------------------------------------------------------