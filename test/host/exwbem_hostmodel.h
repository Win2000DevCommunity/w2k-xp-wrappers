/*===========================================================================
  exwbem_hostmodel.h -- what the drivers of ExWbem.dll's queries share (exwbem_hostmodel.c).
===========================================================================*/
#ifndef EXWBEM_HOSTMODEL_H
#define EXWBEM_HOSTMODEL_H

#include <stddef.h>

#include "exwbem_query.h"

/* Blocks of memory not given back yet; the request that is to fail, counted down (0: none). */
extern long g_blocks, g_failAt;
void *TakeBlock(size_t bytes);
void  GiveBlock(void *block);

INT   lstrlenW(LPCWSTR text);
BSTR  SysAllocString(LPCWSTR text);
void  SysFreeString(BSTR text);

/* WMI objects, by the numbers the test gives them. */
#define OBJECTS_AT_MOST                 1000
#define PROPERTIES_AT_MOST              20
typedef struct { WCHAR Name[40]; LONG Type; WMI_VALUE Value; } MODEL_PROPERTY;
typedef struct {
    const WBEM_OBJECT_METHODS *Methods;
    LONG                       References;
    WCHAR                      ClassNames[200]; /* its own and those it inherits from: "A/B/" */
    DWORD                      PropertyCount;
    MODEL_PROPERTY             Properties[PROPERTIES_AT_MOST];
} MODEL_OBJECT;
extern MODEL_OBJECT g_objects[OBJECTS_AT_MOST];
/* The number of the object, or of the one it is a copy of. */
DWORD NumberOfObject(const WBEM_OBJECT *object, BOOL *isCopy);
/* "number class name=kind:type:value ...", its words divided by tabs; says "ok". */
void DefineObject(char *words);

/* A text as its characters' hexadecimal numbers ("-": none); FromHex's lives until the next. */
LPWSTR FromHex(const char *digits);
void   PrintHex(LPCWSTR text);
/* A copy exactly as large as the text, so that a step beyond its end is seen; for free(). */
LPWSTR CopyText(LPCWSTR text);

#endif /* EXWBEM_HOSTMODEL_H */
