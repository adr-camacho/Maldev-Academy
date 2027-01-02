#include <Windows.h>
#include "encryption.h"
#include "helpers.h"
#include "CommonMacros.h"
#include "aes.h"

//__________________________________________________________________________________________________________________________________
//----------------------------------------------------------------------------------------------------------------------------------
// [+] Encryption - Modulo de cifrado que implementa variantes progresivas de XOR, RC4 y AES-256-CBC.
//                  Cada funcion opera in-place o sobre un buffer de salida,
//                  siguiendo el patron BOOL + SetLastError + single-exit.
//----------------------------------------------------------------------------------------------------------------------------------
//__________________________________________________________________________________________________________________________________

//__________________________________________________________________________________________________________________________________
//----------------------------------------------------------------------------------------------------------------------------------
// [+] Cifrado XOR: Variantes progresivas de XOR para cifrado/descifrado in-place
//----------------------------------------------------------------------------------------------------------------------------------
//----------------------------------------------------------------------------------------------------------------------------------

//----------------------------------------------------------------------------------------------------------------------------------
// [i] XorByOneKey: Aplica XOR in-place a cada byte del buffer indicado con una clave de 1 byte (bKey).
//					Repetir la operacion con la misma clave restaura los datos originales.
// 
//                  Requiere los siguientes parametros:
//                        - pBuffer: Un puntero al buffer que contiene los datos a procesar.
//                        - cbBuffer: El numero de bytes a procesar del buffer de entrada.
//                        - bKey: Clave de 1 byte
// 
//                  Devuelve TRUE si se procesa el buffer; FALSE si los parametros son invalidos.
//----------------------------------------------------------------------------------------------------------------------------------
BOOL XorByOneKey(
    _Inout_ PBYTE pBuffer,
    _In_ SIZE_T cbBuffer,
    _In_ const BYTE bKey
)
{
    BOOL bResult = FALSE;

    if (!pBuffer || cbBuffer == 0)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        goto _END_OF_FUNCTION;
    }

    for (SIZE_T i = 0; i < cbBuffer; i++)
    {
        pBuffer[i] ^= bKey;
    }

    bResult = TRUE;

_END_OF_FUNCTION:
    return bResult;
}

//----------------------------------------------------------------------------------------------------------------------------------
// [i] XorByIndexKey: Aplica XOR in-place a cada byte del buffer usando (bKey + indice i) truncado a BYTE.
//                    Repetir la operacion con la misma clave restaura los datos originales.
// 
//                    Requiere los siguientes parametros:
//                          - pBuffer: Un puntero al buffer que contiene los datos a procesar.
//                          - cbBuffer: El numero de bytes a procesar del buffer de entrada.
//                          - bKey: Clave de 1 byte
// 
//                    Devuelve TRUE si se procesa el buffer; FALSE si los parametros son invalidos.
//----------------------------------------------------------------------------------------------------------------------------------
BOOL XorByIndexKey(
    _Inout_ PBYTE pBuffer,
    _In_ SIZE_T cbBuffer,
    _In_ const BYTE bKey
)
{
    BOOL bResult = FALSE;

    if (!pBuffer || cbBuffer == 0)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        goto _END_OF_FUNCTION;
    }

    for (SIZE_T i = 0; i < cbBuffer; i++)
    {
        pBuffer[i] ^= (BYTE)(bKey + (BYTE)i);
    }

    bResult = TRUE;

_END_OF_FUNCTION:
    return bResult;
}

//----------------------------------------------------------------------------------------------------------------------------------
// [i] XorByInputKey: Aplica XOR in-place a cada byte de pBuffer usando ciclicamente la clave pbKey de longitud cbKey.
//                    Repetir la operacion con la misma clave restaura los datos originales.
// 
//                    Requiere los siguientes parametros:
//                          - pBuffer: Un puntero al buffer que contiene los datos a procesar.
//                          - cbBuffer: El numero de bytes a procesar del buffer de entrada.
//                          - pbKey: Un puntero a la clave especificada, en bytes.
//                          - cbKey: El tamaño de la clave especificada, en bytes.
// 
//                    Devuelve TRUE si se procesa el buffer; FALSE si los parametros son invalidos.
//----------------------------------------------------------------------------------------------------------------------------------
BOOL XorByInputKey(
    _Inout_ PBYTE pBuffer,
    _In_ SIZE_T cbBuffer,
    _In_ const BYTE* pbKey,
    _In_ SIZE_T cbKey
)
{
    BOOL bResult = FALSE;

    if (!pBuffer || !pbKey || cbBuffer == 0 || cbKey == 0)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        goto _END_OF_FUNCTION;
    }

    for (SIZE_T i = 0; i < cbBuffer; i++)
    {
        pBuffer[i] ^= pbKey[i % cbKey];
    }

    bResult = TRUE;

_END_OF_FUNCTION:
    return bResult;
}

//----------------------------------------------------------------------------------------------------------------------------------
// [i] XorRollingByInputKey: Aplica XOR in-place a cada byte de pBuffer usando ciclicamente la clave pbKey de longitud cbKey
//                           con dos valores derivados del indice actual del array.
//                           Repetir la operacion con la misma clave restaura los datos originales.
// 
//                           Requiere los siguientes parametros:
//                                 - pBuffer: Un puntero al buffer que contiene los datos a procesar.
//                                 - cbBuffer: El numero de bytes a procesar del buffer de entrada.
//                                 - pbKey: Un puntero a la clave especificada, en bytes.
//                                 - cbKey: El tamaño de la clave especificada, en bytes.
// 
//                           Devuelve TRUE si se procesa el buffer; FALSE si los parametros son invalidos.
//----------------------------------------------------------------------------------------------------------------------------------
BOOL XorRollingByInputKey(
    _Inout_ PBYTE pBuffer,
    _In_ SIZE_T cbBuffer,
    _In_ const BYTE* pbKey,
    _In_ SIZE_T cbKey
)
{
    BOOL bResult = FALSE;

    if (!pBuffer || !pbKey || cbBuffer == 0 || cbKey == 0)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        goto _END_OF_FUNCTION;
    }

    for (SIZE_T i = 0, j = 0; i < cbBuffer; i++, j++)
    {
        if (j >= cbKey)
        {
            j = 0;
        }

        pBuffer[i] ^= pbKey[j] ^ (BYTE)(i * 0x9B) ^ (BYTE)(i >> 3);
    }

    bResult = TRUE;

_END_OF_FUNCTION:
    return bResult;
}

//__________________________________________________________________________________________________________________________________
//----------------------------------------------------------------------------------------------------------------------------------
// [+] Cifrado RC4: Implementaciones de cifrado RC4 (manual y via SystemFunction032)
//----------------------------------------------------------------------------------------------------------------------------------
//----------------------------------------------------------------------------------------------------------------------------------

//----------------------------------------------------------------------------------------------------------------------------------
// [i] Rc4Init: Inicializa el estado de RC4 usando la clave proporcionada.
//              El estado interno utilizado por la implementacion de RC4 se almacena en el struct Rc4Context.
//                    - Contiene dos indices llamados i y j y un array de permutacion de 256 bytes, llamado permutations.
// 
//              Requiere los siguientes parametros:
//                    - PRc4Context: Un puntero a la estructura Rc4Context que almacenara el estado RC4 inicializado.
//                    - pKey: Un puntero al array de bytes que contiene la clave usada para inicializar el estado RC4.
//                    - cbKey: El tamaño de la clave especificada, en bytes.
// 
//              Devuelve TRUE si se procesa el buffer; FALSE si los parametros son invalidos.
//----------------------------------------------------------------------------------------------------------------------------------
BOOL Rc4Init(
    _In_ PRc4Context pRc4Context,
    _In_ const BYTE* pKey,
    _In_ SIZE_T cbKey
)
{
    DWORD i;
    DWORD j;
    BYTE temp;
    BOOL bResult = FALSE;

    if (!pRc4Context || !pKey || cbKey == 0)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        goto _END_OF_FUNCTION;
    }

    pRc4Context->i = 0;
    pRc4Context->j = 0;

    for (i = 0; i < ARRAY_COUNT(pRc4Context->permutations); i++)
    {
        pRc4Context->permutations[i] = (BYTE)i;
    }

    for (i = 0, j = 0; i < ARRAY_COUNT(pRc4Context->permutations); i++)
    {
        j = (j + pRc4Context->permutations[i] + pKey[i % cbKey]) % ARRAY_COUNT(pRc4Context->permutations);

        temp = pRc4Context->permutations[i];
        pRc4Context->permutations[i] = pRc4Context->permutations[j];
        pRc4Context->permutations[j] = temp;
    }

    bResult = TRUE;

_END_OF_FUNCTION:
    return bResult;
}

//----------------------------------------------------------------------------------------------------------------------------------
// [i] RC4Cipher: Genera el keystream y lo aplica al buffer de entrada.
// 
//                Requiere los siguientes parametros:
//                      - pRc4Context: Un puntero a una estructura Rc4Context inicializada.
//                      - pInput: Un puntero al buffer que contiene los datos a procesar.
//                      - pOutput: Un puntero al buffer que recibira los datos procesados.
//                      - cbLength: El numero de bytes a procesar del buffer de entrada.
// 
//                Devuelve TRUE si se procesa el buffer; FALSE si los parametros son invalidos.
//----------------------------------------------------------------------------------------------------------------------------------
BOOL Rc4Cipher(
    _In_ PRc4Context pRc4Context,
    _In_ const BYTE* pInput,
    _Out_ PBYTE pOutput,
    _In_ SIZE_T cbLength
)
{
    BYTE temp;
    BOOL bResult = FALSE;

    if (!pRc4Context || !pInput || !pOutput || cbLength == 0)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        goto _END_OF_FUNCTION;
    }

    DWORD i = pRc4Context->i;
    DWORD j = pRc4Context->j;
    PBYTE pPermutations = pRc4Context->permutations;

    while (cbLength > 0)
    {
        i = (i + 1) % ARRAY_COUNT(pRc4Context->permutations);
        j = (j + pPermutations[i]) % ARRAY_COUNT(pRc4Context->permutations);

        temp = pPermutations[i];
        pPermutations[i] = pPermutations[j];
        pPermutations[j] = temp;

        *pOutput = *pInput ^ pPermutations[(pPermutations[i] + pPermutations[j]) % ARRAY_COUNT(pRc4Context->permutations)];

        pInput++;
        pOutput++;

        cbLength--;
    }

    pRc4Context->i = i;
    pRc4Context->j = j;

    bResult = TRUE;

_END_OF_FUNCTION:
    return bResult;
}

//----------------------------------------------------------------------------------------------------------------------------------
// [i] Rc4ViaSystemFunction032: Prepara los buffers de claves y datos, resuelve la direccion de SystemFunction032 desde Advapi32,
//                              y luego la invoca para transformar el buffer proporcionado in situ.
// 
//                              Requiere los siguientes parametros:
//                                      - pRc4Key: La direccion base de la clave especificada por el usuario.
//                                      - pBufferData: La direccion base del buffer que sera descifrado o cifrado.
//                                      - dwRc4KeySize: El tamaño de la clave especificada en pRc4Key en bytes.
//                                      - cbBuffer: El tamaño del buffer especificado en pBufferData en bytes.
// 
//                              Devuelve TRUE si se procesa el buffer; FALSE si los parametros son invalidos.
//----------------------------------------------------------------------------------------------------------------------------------
BOOL Rc4ViaSystemFunction032(
    _In_ PBYTE pRc4Key,
    _In_ PBYTE pBufferData,
    _In_ DWORD dwRc4KeySize,
    _In_ DWORD cbBuffer
)
{
    NTSTATUS STATUS = 0;
    USTRING keyStruct = { 0 };
    USTRING dataStruct = { 0 };
    HMODULE hAdvapi32 = NULL;
    fnSystemFunction032 systemFunction032 = NULL;
    HMODULE hHelpers = NULL;
    PFN_PRINTERRORWIN32 pfnPrintErrorWin32 = NULL;
    DWORD dwError = ERROR_SUCCESS;
    BOOL bResult = FALSE;

    if (!pRc4Key || !pBufferData || dwRc4KeySize == 0 || cbBuffer == 0)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        goto _END_OF_FUNCTION;
    }

    keyStruct.pBuffer = pRc4Key;
    keyStruct.dwLength = dwRc4KeySize;
    keyStruct.dwMaximumLength = dwRc4KeySize;

    dataStruct.pBuffer = pBufferData;
    dataStruct.dwLength = cbBuffer;
    dataStruct.dwMaximumLength = cbBuffer;

    hHelpers = LoadLibraryA("Helpers.dll");
    if (!hHelpers)
    {
        FAIL_AND_EXIT_WIN32("Helpers", &dwError);
    }

    pfnPrintErrorWin32 = (PFN_PRINTERRORWIN32)GetProcAddress(hHelpers, "PrintErrorWin32");
    if (!pfnPrintErrorWin32)
    {
        FAIL_AND_EXIT_WIN32("pfnPrintErrorWin32", &dwError);
    }

    hAdvapi32 = LoadLibraryA("Advapi32");
    if (!hAdvapi32)
    {
        FAIL_AND_EXIT_WIN32_PF("Advapi32", &dwError, pfnPrintErrorWin32);
    }

    systemFunction032 = (fnSystemFunction032)GetProcAddress(hAdvapi32, "SystemFunction032");
    if (!systemFunction032)
    {
        FAIL_AND_EXIT_WIN32_PF("SystemFunction032", &dwError, pfnPrintErrorWin32);
    }

    STATUS = systemFunction032(&dataStruct, &keyStruct);
    if (STATUS != 0x00)
    {
        FAIL_AND_EXIT_NT("SystemFunction032", &STATUS);
    }

    bResult = TRUE;

_END_OF_FUNCTION:
    if (hAdvapi32 != NULL)
    {
        FreeLibrary(hAdvapi32);
    }
    if (hHelpers != NULL)
    {
        FreeLibrary(hHelpers);
    }
    if (!bResult && dwError != ERROR_SUCCESS)
    {
        SetLastError(dwError);
    }
    return bResult;
}

//__________________________________________________________________________________________________________________________________
//----------------------------------------------------------------------------------------------------------------------------------
// [+] Cifrado AES: Operaciones de cifrado/descifrado usando AES-256-CBC mediante la API de criptografia de Windows (BCrypt)
//                  y la biblioteca Tiny-AES-C.
//----------------------------------------------------------------------------------------------------------------------------------
//----------------------------------------------------------------------------------------------------------------------------------

//----------------------------------------------------------------------------------------------------------------------------------
// [i] AesBCryptEncrypt: Cifra un buffer de texto plano de longitud arbitraria usando AES-256-CBC. 
//                       Recibe un buffer de texto plano, una clave de 32 bytes (AES_KEY_SIZE) y un Vector de Inicializacion 
//                       (AES_IV_SIZE) de 16 bytes, luego devuelve un buffer de texto cifrado recien asignado y su tamaño.
// 
//                       Las APIs BCrypt usadas por la funcion son las siguientes:
//                              - BCryptOpenAlgorithmProvider.
//                              - BCryptGetProperty.
//                              - BCryptSetProperty.
//                              - BCryptGenerateSymmetricKey.
//                              - BCryptEncrypt.
//                              - BCryptDestroyKey.
//                              - BCryptCloseAlgorithmProvider.
// 
//                       Requiere los siguientes parametros:
//                              - pPlainText: Un puntero al buffer de texto plano a cifrar.
//                              - cbPlain: El tamaño del texto plano a cifrar, en bytes.
//                              - pKey: Un puntero a la clave AES-256 de 32 bytes.
//                              - pIv: Un puntero al Vector de Inicializacion de 16 bytes usado por el modo CBC.
//                              - ppCypherText: Un puntero a una variable que recibe la direccion del buffer recien asignado.
//                                               El llamador es responsable de liberar este buffer usando HeapFree.
//                              - pcbCypher: Un puntero a una variable que recibe el tamaño del buffer de text cifrado, en bytes.
// 
//                       Cada llamada a BCrypt se valida usando la macro BCRYPT_SUCCESS, que verifica si el valor devuelto
//                       indica exito. En caso de fallo, la funcion salta a una unica etiqueta de limpieza, _END_OF_FUNCTION,
//                       que libera cualquier handle, y asignacion de heap existente hasta ese punto. La funcion solo reporta exito
//                       estableciendo bResult = TRUE al final de la ruta exitosa, lo que significa que cualquier salida temprana
//                       a traves de la etiqueta de limpieza deja bResult como FALSE y los punteros de salida sin modificar.
//----------------------------------------------------------------------------------------------------------------------------------
BOOL AesBCryptEncrypt(
    _In_ PBYTE pPlainText,
    _In_ SIZE_T cbPlain,
    _In_ PBYTE pKey,
    _In_ PBYTE pIv,
    _Out_ PBYTE* ppCypherText,
    _Out_ PSIZE_T pcbCypher
)
{
    NTSTATUS ntStatus = 0x00;
    BCRYPT_ALG_HANDLE hAlgorithm = NULL;
    BCRYPT_KEY_HANDLE hKey = NULL;
    ULONG cbResult = 0;
    ULONG cbKeyObject = 0;
    PBYTE pbKeyObject = NULL;
    PBYTE pbCipherText = NULL;
    ULONG cbCipher = 0;
    BYTE pIvCopy[AES_IV_SIZE] = { 0 };
    BOOL bResult = FALSE;

    if (!pPlainText || cbPlain == 0 || !pKey || !pIv || !ppCypherText || !pcbCypher)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        goto _END_OF_FUNCTION;
    }

    *ppCypherText = NULL;
    *pcbCypher = 0;

    memcpy(pIvCopy, pIv, AES_IV_SIZE);

    // Abre el proveedor para el identificador BCRYPT_AES_ALGORITHM y devuelve un handle de algoritmo (hAlgorithm).
    // Este handle se usa luego para configurar la implementacion AES y crear la llave simetrica.
    ntStatus = BCryptOpenAlgorithmProvider(&hAlgorithm, BCRYPT_AES_ALGORITHM, NULL, 0);
    if (!BCRYPT_SUCCESS(ntStatus))
    {
        FAIL_AND_EXIT_NT("BCryptOpenAlgorithmProvider", &ntStatus);
    }

    // Recupera la propiedad BCRYPT_OBJECT_LENGTH del proveedor de algoritmo. El valor devuelto especifica
    // cuantos bytes deben asignarse para el objeto de clave (pbKeyObject) usado internamente por el proveedor cuando
    // BCryptGenerateSymmetricKey crea la llave.
    ntStatus = BCryptGetProperty(hAlgorithm, BCRYPT_OBJECT_LENGTH, (PBYTE)&cbKeyObject, sizeof(DWORD), &cbResult, 0);
    if (!BCRYPT_SUCCESS(ntStatus))
    {
        FAIL_AND_EXIT_NT("BCryptGetProperty", &ntStatus);
    }

    // Asignar el buffer de clave (pbKeyObject) con el tamaño obtenido previamente.
    pbKeyObject = (PBYTE)HeapAlloc(GetProcessHeap(), 0, cbKeyObject);
    if (!pbKeyObject)
    {
        SetLastError(ERROR_OUTOFMEMORY);
        goto _END_OF_FUNCTION;
    }

    // Establece la propiedad BCRYPT_CHAINING_MODE a BCRYPT_CHAIN_MODE_CBC. Esto configura el proveedor AES para usar
    // Cypher Block Chaining (CBC) en lugar de su modo de encadenamiento predeterminado.
    ntStatus = BCryptSetProperty(hAlgorithm, BCRYPT_CHAINING_MODE, (PBYTE)BCRYPT_CHAIN_MODE_CBC, sizeof(BCRYPT_CHAIN_MODE_CBC), 0);
    if (!BCRYPT_SUCCESS(ntStatus))
    {
        FAIL_AND_EXIT_NT("BCryptSetProperty", &ntStatus);
    }

    // Importa el material de clave de 32 bytes (AES_KEY_SIZE) proporcionado al proveedor AES y crea un handle de clave simetrica (hKey).
    // El proveedor almacena la clave expandida y otros estados internos dentro del objeto de clave previamente asignado (pbKeyObject).
    // El handle devuelto se proporciona entonces a BCryptEncrypt.
    ntStatus = BCryptGenerateSymmetricKey(hAlgorithm, &hKey, pbKeyObject, cbKeyObject, pKey, AES_KEY_SIZE, 0);
    if (!BCRYPT_SUCCESS(ntStatus))
    {
        FAIL_AND_EXIT_NT("BCryptGenerateSymmetricKey", &ntStatus);
    }

    // Cifra el texto plano (pPlainText) usando el handle de clave generado (hKey) y el IV proporcionado (pIvCopy).
    // La funcion se llama primero con el buffer de salida establecido en NULL para que CNG pueda calcular el numero de bytes requeridos
    // para el texto cifrado (cbCipher).
    ntStatus = BCryptEncrypt(hKey, pPlainText, (ULONG)cbPlain, NULL, pIvCopy, AES_IV_SIZE, NULL, 0, &cbCipher, BCRYPT_BLOCK_PADDING);
    if (!BCRYPT_SUCCESS(ntStatus))
    {
        FAIL_AND_EXIT_NT("BCryptEncrypt", &ntStatus);
    }

    // Asignar un buffer con el numero de bytes requeridos para el texto cifrado (pbCipherText).
    pbCipherText = (PBYTE)HeapAlloc(GetProcessHeap(), 0, cbCipher);
    if (!pbCipherText)
    {
        SetLastError(ERROR_OUTOFMEMORY);
        goto _END_OF_FUNCTION;
    }

    // BCryptEncrypt se llama nuevamente para realizar el cifrado y escribir el texto cifrado resultante en el buffer (ppCypherText).
    // Este patron de dos llamadas evita que el llamador tenga que predecir el tamaño de salida (pcbCypher), que puede ser mayor que el texto plano
    // cuando el relleno de bloques esta habilitado.
    ntStatus = BCryptEncrypt(hKey, pPlainText, (ULONG)cbPlain, NULL, pIvCopy, AES_IV_SIZE, pbCipherText, cbCipher, &cbResult, BCRYPT_BLOCK_PADDING);
    if (!BCRYPT_SUCCESS(ntStatus))
    {
        FAIL_AND_EXIT_NT("BCryptEncrypt", &ntStatus);
    }

    // Texto cifrado resultante.
    *ppCypherText = pbCipherText;
    // Tamaño de salida del texto cifrado.
    *pcbCypher = (SIZE_T)cbResult;
    bResult = TRUE;

_END_OF_FUNCTION:
    if (hKey)
    {
        BCryptDestroyKey(hKey);
    }
    if (hAlgorithm)
    {
        BCryptCloseAlgorithmProvider(hAlgorithm, 0);
    }
    if (pbKeyObject)
    {
        SecureZeroMemory(pbKeyObject, cbKeyObject);
        HeapFree(GetProcessHeap(), 0, pbKeyObject);
    }
    if (pbCipherText && !bResult)
    {
        HeapFree(GetProcessHeap(), 0, pbCipherText);
    }

    SecureZeroMemory(pIvCopy, sizeof(pIvCopy));
    return bResult;
}

//----------------------------------------------------------------------------------------------------------------------------------
// [i] AesBCryptDecrypt: La funcion AesBCryptDecrypt replica a AesBCryptEncrypt casi exactamente, con la unica diferencia
//                       sustancial siendo que se usa BCryptDecrypt en lugar de BCryptEncrypt. Se usa el mismo patron de dos
//                       llamadas para primero dimensionar el buffer de salida y luego realizar el descifrado real. Debido a que
//                       BCRYPT_BLOCK_PADDING se pasa a la llamada de descifrado tambien, CNG elimina automaticamente el relleno
//                       PKCS#7 durante la segunda llamada y reporta el verdadero numero de bytes en texto plano recuperados.
//
//                       Requiere los siguientes parametros:
//                              - pCipherText: Un puntero al texto cifrado que sera descifrado.
//                              - cbCipher: La longitud del buffer que sera descifrado, en bytes. Para AES-CBC, este valor
//                                             debe ser multiplo del tamaño de bloque AES de 16 bytes.
//                              - pKey: Un puntero a la misma clave AES-256 de 32 bytes que se uso durante el cifrado.
//                              - pIv: Un puntero al mismo IV de 16 bytes que se proporciono a la operacion de cifrado correspondiente.
//                              - ppPlainText: Recibe la direccion del buffer asignado en heap que contiene el texto plano recuperado.
//                                             Este buffer debe liberarse posteriormente por el llamador usando HeapFree.
//                              - pcbPlain: Recibe el numero de bytes validos de texto plano despues de que CNG elimina
//                                              el relleno de bloques.
//
//                       Cada llamada a BCrypt se valida usando la macro BCRYPT_SUCCESS, que verifica si el valor devuelto
//                       indica exito. En caso de fallo, la funcion salta a una unica etiqueta de limpieza, _END_OF_FUNCTION,
//                       que libera cualquier handle, y asignacion de heap existente hasta ese punto. La funcion solo reporta exito
//                       estableciendo bResult = TRUE al final de la ruta exitosa, lo que significa que cualquier salida temprana
//                       a traves de la etiqueta de limpieza deja bResult como FALSE y los punteros de salida sin modificar.
//----------------------------------------------------------------------------------------------------------------------------------
BOOL AesBCryptDecrypt(
    _In_ PBYTE pCipherText,
    _In_ SIZE_T cbCipher,
    _In_ PBYTE pKey,
    _In_ PBYTE pIv,
    _Out_ PBYTE* ppPlainText,
    _Out_ PSIZE_T pcbPlain
)
{
    NTSTATUS ntStatus = 0x00;
    BCRYPT_ALG_HANDLE hAlgorithm = NULL;
    BCRYPT_KEY_HANDLE hKey = NULL;
    ULONG cbResult = 0;
    ULONG cbKeyObject = 0;
    PBYTE pbKeyObject = NULL;
    PBYTE pbPlainText = NULL;
    ULONG cbPlain = 0;
    BYTE pIvCopy[AES_IV_SIZE] = { 0 };
    BOOL bResult = FALSE;

    if (!pCipherText || cbCipher == 0 || !pKey || !pIv || !ppPlainText || !pcbPlain)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        goto _END_OF_FUNCTION;
    }
    
    *ppPlainText = NULL;
    *pcbPlain = 0;

    memcpy(pIvCopy, pIv, AES_IV_SIZE);

    // Abre el proveedor para el identificador BCRYPT_AES_ALGORITHM y devuelve un handle de algoritmo (hAlgorithm).
    // Este handle se usa luego para configurar la implementacion AES y crear la llave simetrica.
    ntStatus = BCryptOpenAlgorithmProvider(&hAlgorithm, BCRYPT_AES_ALGORITHM, NULL, 0);
    if (!BCRYPT_SUCCESS(ntStatus))
    {
        FAIL_AND_EXIT_NT("BCryptOpenAlgorithmProvider", &ntStatus);
    }

    // Recupera la propiedad BCRYPT_OBJECT_LENGTH del proveedor de algoritmo. El valor devuelto especifica
    // cuantos bytes deben asignarse para el objeto de clave (pbKeyObject) usado internamente por el proveedor cuando
    // BCryptGenerateSymmetricKey crea la llave.
    ntStatus = BCryptGetProperty(hAlgorithm, BCRYPT_OBJECT_LENGTH, (PBYTE)&cbKeyObject, sizeof(DWORD), &cbResult, 0);
    if (!BCRYPT_SUCCESS(ntStatus))
    {
        FAIL_AND_EXIT_NT("BCryptGetProperty", &ntStatus);
    }

    // Asignar el buffer de clave (pbKeyObject) con el tamaño obtenido previamente.
    pbKeyObject = (PBYTE)HeapAlloc(GetProcessHeap(), 0, cbKeyObject);
    if (!pbKeyObject)
    {
        SetLastError(ERROR_OUTOFMEMORY);
        goto _END_OF_FUNCTION;
    }

    // Establece la propiedad BCRYPT_CHAINING_MODE a BCRYPT_CHAIN_MODE_CBC. Esto configura el proveedor AES para usar
    // Cypher Block Chaining (CBC) en lugar de su modo de encadenamiento predeterminado.
    ntStatus = BCryptSetProperty(hAlgorithm, BCRYPT_CHAINING_MODE, (PBYTE)BCRYPT_CHAIN_MODE_CBC, sizeof(BCRYPT_CHAIN_MODE_CBC), 0);
    if (!BCRYPT_SUCCESS(ntStatus))
    {
        FAIL_AND_EXIT_NT("BCryptSetProperty", &ntStatus);
    }

    // Importa el material de clave de 32 bytes (AES_KEY_SIZE) proporcionado al proveedor AES y crea un handle de clave simetrica (hKey).
    // El proveedor almacena la clave expandida y otros estados internos dentro del objeto de clave previamente asignado (pbKeyObject)
    // El handle devuelto se proporciona entonces a BCryptDecrypt.
    ntStatus = BCryptGenerateSymmetricKey(hAlgorithm, &hKey, pbKeyObject, cbKeyObject, pKey, AES_KEY_SIZE, 0);
    if (!BCRYPT_SUCCESS(ntStatus))
    {
        FAIL_AND_EXIT_NT("BCryptGenerateSymmetricKey", &ntStatus);
    }

    // Descifra el texto cifrado (pCipherText) usando el handle de clave generado (hKey) y el IV proporcionado (pIvCopy).
    // La funcion se llama primero con el buffer de salida establecido en NULL para que CNG pueda calcular el numero de bytes requeridos
    // para el texto plano recuperado (cbPlain).
    ntStatus = BCryptDecrypt(hKey, pCipherText, (ULONG)cbCipher, NULL, pIvCopy, AES_IV_SIZE, NULL, 0, &cbPlain, BCRYPT_BLOCK_PADDING);
    if (!BCRYPT_SUCCESS(ntStatus))
    {
        FAIL_AND_EXIT_NT("BCryptDecrypt", &ntStatus);
    }

    // Asignar un buffer con el numero de bytes requeridos para el texto plano (pbPlainText).
    pbPlainText = (PBYTE)HeapAlloc(GetProcessHeap(), 0, cbPlain);
    if (!pbPlainText)
    {
        SetLastError(ERROR_OUTOFMEMORY);
        goto _END_OF_FUNCTION;
    }

    // BCryptDecrypt se llama nuevamente para realizar el descifrado y escribir el texto plano resultante en el buffer (pbPlainText).
    // Este patron de dos llamadas evita que el llamador tenga que predecir el tamaño de salida (pcbPlain), que puede ser menor que
    // el texto cifrado cuando se elimina el relleno de bloques.
    ntStatus = BCryptDecrypt(hKey, pCipherText, (ULONG)cbCipher, NULL, pIvCopy, AES_IV_SIZE, pbPlainText, cbPlain, &cbResult, BCRYPT_BLOCK_PADDING);
    if (!BCRYPT_SUCCESS(ntStatus))
    {
        FAIL_AND_EXIT_NT("BCryptDecrypt", &ntStatus);
    }

    // Texto plano recuperado.
    *ppPlainText = pbPlainText;
    // Tamaño de salida del texto plano.
    *pcbPlain = (SIZE_T)cbResult;
    bResult = TRUE;

_END_OF_FUNCTION:
    if (hKey)
    {
        BCryptDestroyKey(hKey);
    }
    if (hAlgorithm)
    {
        BCryptCloseAlgorithmProvider(hAlgorithm, 0);
    }
    if (pbKeyObject)
    {
        SecureZeroMemory(pbKeyObject, cbKeyObject);
        HeapFree(GetProcessHeap(), 0, pbKeyObject);
    }
    if (pbPlainText && !bResult)
    {
        SecureZeroMemory(pbPlainText, cbPlain);
        HeapFree(GetProcessHeap(), 0, pbPlainText);
    }

    SecureZeroMemory(pIvCopy, sizeof(pIvCopy));
    return bResult;
}

//----------------------------------------------------------------------------------------------------------------------------------
// [i] AesTinyEncrypt: La funcion AesTinyEncrypt combina la funcion auxiliar de relleno PadBufferPkcs7 del modulo Helpers
//                     con tiny-AES para cifrar un buffer de texto plano de cualquier longitud no nula.
//                     AesTinyEncrypt preserva el texto plano del llamador. La funcion primero llama a PadBufferPkcs7 para crear
//                     una copia con relleno separada y luego cifra esa copia en situ.
//                     El proceso de cifrado comienza pasando el texto plano a PadBufferPkcs7. El buffer devuelto tiene garantizado
//                     un tamaño que es multiplo de 16, haciendolo adecuado para el cifrado CBC.
//                     AES_init_ctx_iv entonces expande la clave AES proporcionada y copia el IV en la estructura AES_ctx.
//                     El contexto inicializado se pasa a AES_CBC_encrypt_buffer, que reemplaza los bytes de texto plano por texto
//                     cifrado.
// 
//                     Requiere los siguientes parametros:
//                            - pPlainText: Un puntero al texto plano que sera cifrado.
//                            - cbPlain: El tamaño del buffer de texto plano, en bytes.
//                            - pKey: Un puntero a la clave AES-256 de 32 bytes.
//                            - pIv: Un puntero al IV de 16 bytes usado para el modo CBC.
//                            - ppCipherText: Recibe la direccion del buffer de texto cifrado asignado.
//                            - pcbCipher: Recibe el tamaño del buffer de texto cifrado, en bytes.
// 
//                     Devuelve TRUE si se procesa el buffer; FALSE si los parametros son invalidos.
//----------------------------------------------------------------------------------------------------------------------------------
BOOL AesTinyEncrypt(
    _In_ PBYTE pPlainText,
    _In_ SIZE_T cbPlain,
    _In_ PBYTE pKey,
    _In_ PBYTE pIv,
    _Out_ PBYTE* ppCipherText,
    _Out_ PSIZE_T pcbCipher
)
{
    struct AES_ctx ctx = { 0 };
    PBYTE pbCipherText = NULL;
    SIZE_T cbCipherText = 0x00;
    HMODULE hHelpers = NULL;
    PFN_PADBUFFERPKCS7 padBufferPkcs7 = NULL;
    BOOL bResult = FALSE;
    DWORD dwLastError = ERROR_SUCCESS;

    if (!pPlainText || cbPlain == 0 || !pKey || !pIv || !ppCipherText || !pcbCipher)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        goto _END_OF_FUNCTION;
    }

    *ppCipherText = NULL;
    *pcbCipher = 0;

    hHelpers = LoadLibraryA("Helpers.dll");
    if (!hHelpers)
    {
        dwLastError = GetLastError();
        FAIL_AND_EXIT_WIN32("LoadLibraryA", &dwLastError);
    }

    padBufferPkcs7 = (PFN_PADBUFFERPKCS7)GetProcAddress(hHelpers, "PadBufferPkcs7");
    if (!padBufferPkcs7)
    {
        dwLastError = GetLastError();
        FAIL_AND_EXIT_WIN32("GetProcAddress", &dwLastError);
    }
    
    // Crear una copia con relleno separada cuyo tamaño es multiplo de 16.
    if (!padBufferPkcs7(pPlainText, cbPlain, AES_BLOCK_SIZE, &pbCipherText, &cbCipherText) ||
        !pbCipherText || cbCipherText == 0 || (cbCipherText % AES_BLOCK_SIZE) != 0)
    {
        dwLastError = (GetLastError() != ERROR_SUCCESS) ? GetLastError() : ERROR_INVALID_DATA;
        FAIL_AND_EXIT_WIN32("PadBufferPkcs7", &dwLastError);
    }

    // Inicializar tinyAES context con la clave AES e IV.
    AES_init_ctx_iv(&ctx, pKey, pIv);

    // Encriptacion CBC de 'pbCipherText' in situ.
    AES_CBC_encrypt_buffer(&ctx, pbCipherText, cbCipherText);

    // Texto cifrado resultante de salida.
    *ppCipherText = pbCipherText;
    // Tamaño de salida del texto cifrado.
    *pcbCipher = cbCipherText;

    bResult = TRUE;

_END_OF_FUNCTION:
    // limpieza del contexto AES de la pila al salir, para no dejar la clave expandida en memoria.
    SecureZeroMemory(&ctx, sizeof(ctx));

    if (hHelpers)
    {
        FreeLibrary(hHelpers);
    }

    if (pbCipherText && !bResult) {
        SecureZeroMemory(pbCipherText, cbCipherText);
        HeapFree(GetProcessHeap(), 0, pbCipherText);
    }

    return bResult;
}

//----------------------------------------------------------------------------------------------------------------------------------
// [i] AesTinyDecrypt: La funcion AesTinyDecrypt invierte el proceso de cifrado. Copia el texto cifrado en un buffer
//                     recien asignado, inicializa un nuevo contexto de tiny-AES y descifra los datos copiados in situ.
//                     Crear una copia es necesario porque AES_CBC_decrypt_buffer modifica el buffer que se le proporciona.
//                     Esto permite que la funcion devuelva el texto plano recuperado sin alterar el texto cifrado del llamador.
//                     Despues del descrifrado, la funcion valida y elimina el relleno PKCS#7. El byte final identifica el numero
//                     esperado de bytes de relleno, y cada byte dentro de esa region final debe contener el mismo valor.
// 
//                     Requiere los siguientes parametros:
//                            - pCipherText: Un puntero al texto cifrado que será descifrado.
//                            - cbCipher: El tamaño del buffer de texto cifrado, en bytes.
//                            - pKey: Un puntero a la clave AES-256 de 32 bytes.
//                            - pIv: Un puntero al IV de 16 bytes usado para el modo CBC.
//                            - ppPlainText: Recibe la dirección del buffer de texto plano recuperado.
//                            - pcbPlain: Recibe el tamaño del texto plano recuperado, en bytes.
// 
//                      Devuelve TRUE si se procesa el buffer; FALSE si los parametros son invalidos.
//----------------------------------------------------------------------------------------------------------------------------------
BOOL AesTinyDecrypt(
    _In_ PBYTE pCipherText,
    _In_ SIZE_T cbCipher,
    _In_ PBYTE pKey,
    _In_ PBYTE pIv,
    _Out_ PBYTE* ppPlainText,
    _Out_ PSIZE_T pcbPlain
)
{
    struct AES_ctx ctx = { 0 };
    PBYTE pbPlainText = NULL;
    SIZE_T cbPlainText = 0x00;
    BYTE bPadLength = 0x00;
    BOOL bResult = FALSE;
    DWORD dwLastError = ERROR_SUCCESS;

    if (!pCipherText || cbCipher == 0 || !pKey || !pIv || !ppPlainText || !pcbPlain)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        goto _END_OF_FUNCTION;
    }

    *ppPlainText = NULL;
    *pcbPlain = 0;

    // El tamaño del texto cifrado debe ser un multiplo no nulo de AES_BLOCK_SIZE (16).
    if (cbCipher % AES_BLOCK_SIZE != 0)
    {
        SetLastError(ERROR_INVALID_DATA);
        goto _END_OF_FUNCTION;
    }

    pbPlainText = (PBYTE)HeapAlloc(GetProcessHeap(), 0, cbCipher);
    if (!pbPlainText)
    {
        dwLastError = (GetLastError() != ERROR_SUCCESS) ? GetLastError() : ERROR_INVALID_DATA;
        FAIL_AND_EXIT_WIN32("HeapAlloc", &dwLastError);
    }

    memcpy(pbPlainText, pCipherText, cbCipher);

    AES_init_ctx_iv(&ctx, pKey, pIv);

    AES_CBC_decrypt_buffer(&ctx, pbPlainText, cbCipher);

    bPadLength = pbPlainText[cbCipher - 1];
    if (bPadLength == 0 || bPadLength > AES_BLOCK_SIZE)
    {
        SetLastError(ERROR_INVALID_DATA);
        goto _END_OF_FUNCTION;
    }

    for (SIZE_T i = cbCipher - bPadLength; i < cbCipher; i++)
    {
        if (pbPlainText[i] != bPadLength)
        {
            // Limpiar el texto plano descifrado antes de liberar el buffer para no dejar datos sensibles en memoria.
            SecureZeroMemory(pbPlainText, cbCipher);
            SetLastError(ERROR_INVALID_DATA);
            goto _END_OF_FUNCTION;
        }
    }

    cbPlainText = cbCipher - bPadLength;

    // Parametros de salida.
    *ppPlainText = pbPlainText;
    *pcbPlain = cbPlainText;

    bResult = TRUE;

_END_OF_FUNCTION:
    // Limpieza del contexto AES de la pila al salir, para no dejar la clave expandida en memoria.
    SecureZeroMemory(&ctx, sizeof(ctx));

    if (pbPlainText && !bResult)
    {
        SecureZeroMemory(pbPlainText, cbCipher);
        HeapFree(GetProcessHeap(), 0, pbPlainText);
    }

    return bResult;
}

//__________________________________________________________________________________________________________________________________
//----------------------------------------------------------------------------------------------------------------------------------
// [+] Cifrado ARX (Add-Rotate-XOR): Familia basada en tres operaciones sobre palabras:
//       - Suma modular (mod 2^n)  : no linealidad
//       - Rotación de bits        : difusión
//       - XOR                     : mezcla lineal
//
//     Sin S-boxes ni tablas — código compacto, rápido en software, tiempo constante en la mayoría de CPU.
//     Ejemplos: ChaCha20, Salsa20, Speck.
//----------------------------------------------------------------------------------------------------------------------------------
//----------------------------------------------------------------------------------------------------------------------------------

//__________________________________________________________________________________________________________________________________
//----------------------------------------------------------------------------------------------------------------------------------
// [+] Cifrado ARX - ChaCha20: Cifrado de flujo sin S-box ni dependencias en la IAT
//----------------------------------------------------------------------------------------------------------------------------------
//----------------------------------------------------------------------------------------------------------------------------------

#define CHACHA_ROTL32(x, n) (((x) << (n)) | ((x) >> (32 - (n))))

#define CHACHA_QR(a, b, c, d) do { \
    (a) += (b); (d) ^= (a); (d) = CHACHA_ROTL32((d), 16); \
    (c) += (d); (b) ^= (c); (b) = CHACHA_ROTL32((b), 12); \
    (a) += (b); (d) ^= (a); (d) = CHACHA_ROTL32((d),  8); \
    (c) += (d); (b) ^= (c); (b) = CHACHA_ROTL32((b),  7); \
} while (0)

static DWORD LoadLe32(_In_reads_bytes_(4) const BYTE* pByte)
{
    return ((DWORD)pByte[0]) |
        ((DWORD)pByte[1] << 8) |
        ((DWORD)pByte[2] << 16) |
        ((DWORD)pByte[3] << 24);
}

static VOID StoreLe32(_Out_writes_bytes_(4) BYTE* pByte, _In_ DWORD v)
{
    pByte[0] = (BYTE)(v & 0xFF);
    pByte[1] = (BYTE)((v >> 8) & 0xFF);
    pByte[2] = (BYTE)((v >> 16) & 0xFF);
    pByte[3] = (BYTE)((v >> 24) & 0xFF);
}

static VOID ChaCha20Block(
    _In_reads_(16) const DWORD state[16],
    _Out_writes_bytes_(64) BYTE outBlock[64]
)
{
    DWORD x[16];
    for (DWORD i = 0; i < 16; i++)
    {
        x[i] = state[i];
    }

    for (DWORD round = 0; round < 10; round++)
    {
        // Columnas
        CHACHA_QR(x[0], x[4], x[8], x[12]);
        CHACHA_QR(x[1], x[5], x[9], x[13]);
        CHACHA_QR(x[2], x[6], x[10], x[14]);
        CHACHA_QR(x[3], x[7], x[11], x[15]);
        // Diagonales
        CHACHA_QR(x[0], x[5], x[10], x[15]);
        CHACHA_QR(x[1], x[6], x[11], x[12]);
        CHACHA_QR(x[2], x[7], x[8], x[13]);
        CHACHA_QR(x[3], x[4], x[9], x[14]);
    }

    for (DWORD i = 0; i < 16; i++)
    {
        StoreLe32(outBlock + (i * 4), x[i] + state[i]);
    }

    SecureZeroMemory(x, sizeof(x));
}

//----------------------------------------------------------------------------------------------------------------------------------
// [i] ChaCha20CryptInPlace: Cifra o descifra un buffer in-place con clave de 32 bytes y nonce de 12 bytes.
//                           Sin tablas de busqueda ni imports criptograficos.
// 
//                           Requiere los siguientes parametros:
//                                  - pBuffer: Un puntero al buffer.
//                                  - cbBuffer: El tamaño del buffer, en bytes.
//                                  - pKey32: Un puntero a la clave ChaCha20 de 32 bytes.
//                                  - pNonce12: Un puntero al nonce de 12 bytes. Debe ser unico por operacion con la misma clave.
//                                  - dwCounter: Valor inicial del contador de bloque (normalmente 1).
// 
//                           Devuelve TRUE si se procesa el buffer; FALSE si los parametros son invalidos.
//----------------------------------------------------------------------------------------------------------------------------------
BOOL ChaCha20CryptInPlace(
    _Inout_updates_bytes_(cbBuffer) PBYTE pBuffer,
    _In_ SIZE_T cbBuffer,
    _In_reads_bytes_(32) const BYTE* pKey32,
    _In_reads_bytes_(12) const BYTE* pNonce12,
    _In_ DWORD dwCounter
)
{
    BOOL bResult = FALSE;
    DWORD state[16] = { 0 };
    BYTE keystream[64] = { 0 };
    SIZE_T offset = 0;

    if (!pBuffer || !pKey32 || !pNonce12 || cbBuffer == 0)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        goto _END_OF_FUNCTION;
    }

    // Constante "expand 32-byte k" construida en pila para evitar cadenas literales obvias
    state[0] = 0x61707865;
    state[1] = 0x3320646e;
    state[2] = 0x79622d32;
    state[3] = 0x6b206574;

    for (DWORD i = 0; i < 8; i++)
    {
        state[4 + i] = LoadLe32(pKey32 + (i * 4));
    }

    state[12] = dwCounter;
    state[13] = LoadLe32(pNonce12 + 0);
    state[14] = LoadLe32(pNonce12 + 4);
    state[15] = LoadLe32(pNonce12 + 8);

    while (offset < cbBuffer)
    {
        ChaCha20Block(state, keystream);
        SIZE_T chunk = cbBuffer - offset;
        if (chunk > sizeof(keystream))
        {
            chunk = sizeof(keystream);
        }

        for (SIZE_T i = 0; i < chunk; i++)
        {
            pBuffer[offset + i] ^= keystream[i];
        }

        offset += chunk;
        state[12]++;
    }

    bResult = TRUE;

_END_OF_FUNCTION:
    SecureZeroMemory(state, sizeof(state));
    SecureZeroMemory(keystream, sizeof(keystream));
    return bResult;
}

//__________________________________________________________________________________________________________________________________
//----------------------------------------------------------------------------------------------------------------------------------
// [+] Derivacion y capas: KDF ARX en memoria + envoltura por capas (ChaCha20 + XOR rodante)
//----------------------------------------------------------------------------------------------------------------------------------
//----------------------------------------------------------------------------------------------------------------------------------

//----------------------------------------------------------------------------------------------------------------------------------
// [i] DeriveSessionKey32: Deriva una clave de 32 bytes en memoria a partir de semilla, contexto y rondas.
//                         Util para evitar claves estaticas en claro (no sustituye a un KDF criptografico estandar).
// 
//                         Requiere los siguientes parametros:
//                              - pSeed: Un puntero al buffer que contiene la semilla a partir de la cual se derivara la clave.
//                              - cbSeed: El tamaño de la semilla, en bytes.
//                              - pContext: Un puntero opcional a datos de contexto que diversifican la clave derivada. 
//                                          Puede ser NULL si cbContext es 0.
//                              - cbContext: El tamaño del contexto, en bytes. Puede ser 0 si no se usa contexto.
//                              - dwRounds:Numero de rondas de mezcla. Mas rondas aumentan la difusion.
//                              - pOutKey32: Un puntero al buffer de 32 bytes que recibira la clave derivada
// 
//                         Devuelve TRUE si se procesa el buffer; FALSE si los parametros son invalidos.
//----------------------------------------------------------------------------------------------------------------------------------
BOOL DeriveSessionKey32(
    _In_reads_bytes_(cbSeed) const BYTE* pSeed,
    _In_ SIZE_T cbSeed,
    _In_reads_bytes_(cbContext) const BYTE* pContext,
    _In_ SIZE_T cbContext,
    _In_ DWORD dwRounds,
    _Out_writes_bytes_(32) PBYTE pOutKey32
)
{
    BOOL bResult = FALSE;
    DWORD state[16] = { 0 };
    BYTE block[64] = { 0 };

    if (!pSeed || cbSeed == 0 || !pOutKey32 || dwRounds == 0)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        goto _END_OF_FUNCTION;
    }

    state[0] = 0x61707865;
    state[1] = 0x3320646e;
    state[2] = 0x79622d32;
    state[3] = 0x6b206574;

    for (SIZE_T i = 0; i < cbSeed; i++)
    {
        DWORD idx = (DWORD)(4 + (i % 12));
        state[idx] = CHACHA_ROTL32(state[idx] ^ pSeed[i], (DWORD)((i % 24) + 1)) + 0x9E3779B9u;
    }

    if (pContext && cbContext > 0)
    {
        for (SIZE_T i = 0; i < cbContext; i++)
        {
            DWORD idx = (DWORD)(4 + (i % 12));
            state[idx] ^= ((DWORD)pContext[i] << ((i % 4) * 8));
        }
    }

    for (DWORD r = 0; r < dwRounds; r++)
    {
        state[12] ^= r;
        ChaCha20Block(state, block);
        for (DWORD i = 0; i < 16; i++)
        {
            state[i] ^= LoadLe32(block + (i * 4));
        }
    }

    ChaCha20Block(state, block);
    memcpy(pOutKey32, block, 32);
    bResult = TRUE;

_END_OF_FUNCTION:
    SecureZeroMemory(state, sizeof(state));
    SecureZeroMemory(block, sizeof(block));
    return bResult;
}

//----------------------------------------------------------------------------------------------------------------------------------
// [i] LayeredTransformInPlace: Aplica o revierte una capa didactica (ChaCha20 + XOR rodante).
//                              IMPORTANTE: Para revertir exacto, el orden de llamadas debe invertirse:
//                                      - Cifrar:   ChaCha20CryptInPlace -> XorRollingByInputKey.
//                                      - Descifrar: XorRollingByInputKey -> ChaCha20CryptInPlace.
// 
//                              Requiere los siguientes parametros:
//                                      - bEncrypt: TRUE para cifrar (ChaCha20 primero, XOR despues); 
//                                                  FALSE para descifrar (orden inverso).
//                                      - pBuffer: Un puntero al buffer que sera transformado in-place.
//                                      - cbBuffer: El tamaño del buffer, en bytes.
//                                      - pKey32: Un puntero a la clave ChaCha20 de 32 bytes
//                                      - pNonce12: Un puntero al nonce de 12 bytes pasado a ChaCha20CryptInPlace.
//                                      - pXorKey: Un puntero a la clave especificada, en bytes.
//                                      - cbXorKey: El tamaño de la clave especificada, en bytes.
// 
//                              Devuelve TRUE si se procesa el buffer; FALSE si los parametros son invalidos.
//----------------------------------------------------------------------------------------------------------------------------------
BOOL LayeredTransformInPlace(
    _In_ BOOL bEncrypt,
    _Inout_updates_bytes_(cbBuffer) PBYTE pBuffer,
    _In_ SIZE_T cbBuffer,
    _In_reads_bytes_(32) const BYTE* pKey32,
    _In_reads_bytes_(12) const BYTE* pNonce12,
    _In_reads_bytes_(cbXorKey) const BYTE* pXorKey,
    _In_ SIZE_T cbXorKey
)
{
    BOOL bResult = FALSE;

    if (!pBuffer || !pKey32 || !pNonce12 || !pXorKey || cbBuffer == 0 || cbXorKey == 0)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        goto _END_OF_FUNCTION;
    }

    if (bEncrypt)
    {
        if (!ChaCha20CryptInPlace(pBuffer, cbBuffer, pKey32, pNonce12, 1))
        {
            goto _END_OF_FUNCTION;
        }
        if (!XorRollingByInputKey(pBuffer, cbBuffer, pXorKey, cbXorKey))
        {
            goto _END_OF_FUNCTION;
        }
    }
    else
    {
        if (!XorRollingByInputKey(pBuffer, cbBuffer, pXorKey, cbXorKey))
        {
            goto _END_OF_FUNCTION;
        }
        if (!ChaCha20CryptInPlace(pBuffer, cbBuffer, pKey32, pNonce12, 1))
        {
            goto _END_OF_FUNCTION;
        }
    }

    bResult = TRUE;

_END_OF_FUNCTION:
    return bResult;
}