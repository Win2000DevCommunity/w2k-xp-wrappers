/*============================================================================
 * exntos_helpers.c -- the small things several parts of ExNtos.sys need:
 *                     UTF-16 text in fixed buffers, and registry keys and
 *                     values by name.
 *
 * Text is compared without regard to case by the kernel's own table
 * (RtlUpcaseUnicodeChar), which holds every language's letters, whatever
 * language version of Windows 2000 is running.
 *
 * The registry routines run at PASSIVE_LEVEL; the text routines at any IRQL
 * their buffers allow, except the comparisons (the kernel's table is
 * pageable).
 *============================================================================*/
#include "exntos.h"

__declspec(dllimport) WCHAR     __stdcall RtlUpcaseUnicodeChar(WCHAR sourceCharacter);

/*----------------------------------------------------------------------------
 * UTF-16 text.
 *--------------------------------------------------------------------------*/
ULONG ExnWideLength(const WCHAR *text)
{
    ULONG length = 0;
    while (text[length] != 0) length++;
    return length;
}

BOOLEAN ExnWideEqualCaseless(const WCHAR *first, ULONG firstLength, const WCHAR *second, ULONG secondLength)
{
    ULONG index;
    if (firstLength != secondLength) return FALSE;
    for (index = 0; index < firstLength; index++)
        if (RtlUpcaseUnicodeChar(first[index]) != RtlUpcaseUnicodeChar(second[index])) return FALSE;
    return TRUE;
}

LONG ExnWideFindCaseless(const WCHAR *text, ULONG textLength, const WCHAR *part)
{
    ULONG partLength = ExnWideLength(part), start;
    if (partLength == 0) return -1;
    for (start = 0; start + partLength <= textLength; start++)
        if (ExnWideEqualCaseless(text + start, partLength, part, partLength)) return (LONG)start;
    return -1;
}

BOOLEAN ExnAppendText(WCHAR *buffer, ULONG capacity, ULONG *used, const WCHAR *text, ULONG length)
{
    ULONG index;
    if (*used + length + 1 > capacity) return FALSE;
    for (index = 0; index < length; index++) buffer[*used + index] = text[index];
    *used += length;
    buffer[*used] = 0;
    return TRUE;
}

BOOLEAN ExnAppendDecimal(WCHAR *buffer, ULONG capacity, ULONG *used, ULONG number)
{
    WCHAR digits[10];                       /* a ULONG has at most ten */
    ULONG count = 0;
    do {
        digits[count++] = (WCHAR)('0' + number % 10);
        number /= 10;
    } while (number != 0);
    while (count != 0) {
        WCHAR digit = digits[--count];
        if (!ExnAppendText(buffer, capacity, used, &digit, 1)) return FALSE;
    }
    return TRUE;
}

/*----------------------------------------------------------------------------
 * The registry.
 *--------------------------------------------------------------------------*/
void ExnInitializeAttributes(OBJECT_ATTRIBUTES *attributes, UNICODE_STRING *name, HANDLE root)
{
    attributes->Length = sizeof(*attributes);
    attributes->RootDirectory = root;
    attributes->ObjectName = name;
    attributes->Attributes = OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE;
    attributes->SecurityDescriptor = NULL;
    attributes->SecurityQualityOfService = NULL;
}

NTSTATUS ExnOpenKey(HANDLE *key, const WCHAR *path, ULONG desiredAccess)
{
    UNICODE_STRING name;
    OBJECT_ATTRIBUTES attributes;
    RtlInitUnicodeString(&name, path);
    ExnInitializeAttributes(&attributes, &name, NULL);
    return ZwOpenKey(key, desiredAccess, &attributes);
}

BOOLEAN ExnReadDword(HANDLE key, const WCHAR *valueName, ULONG *value)
{
    ULONG information[4];                   /* KEY_VALUE_PARTIAL_INFORMATION: title index, type, length, the DWORD */
    ULONG resultLength = 0;
    UNICODE_STRING name;
    RtlInitUnicodeString(&name, valueName);
    if (!NT_SUCCESS(ZwQueryValueKey(key, &name, KEY_VALUE_PARTIAL_INFORMATION_CLASS, information, sizeof(information),
                                    &resultLength)) ||
        information[1] != REG_DWORD_TYPE || information[2] != sizeof(ULONG)) return FALSE;
    *value = information[3];
    return TRUE;
}
