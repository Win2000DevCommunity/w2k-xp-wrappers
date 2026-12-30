/*===========================================================================
  exwbem_query_hostdriver.c -- WQL's LIKE as ExWbem.dll does it, on the build host:
  exwbem_query_hosttest.py builds this 32-bit, with the address and undefined behaviour
  sanitizers, and talks to it.

  The project's own sources
      modules/exwbem/exwbem_query.c       a query read, and the one for the service made
      modules/exwbem/exwbem_condition.c   whether an object meets it
  run here with exwbem_hostmodel.c.

  One command a line, its words divided by tabs; texts as their characters' hexadecimal
  numbers ("-": none). One line for an answer:
      OBJECT number class name=kind:type:value ...    "ok"
      QUERY flags text        "wrong" (the service is to say so), "memory", or the query for
                              the service, whether it gives some properties more than asked
                              for, and whether it gives all
      ASK number              "1" when the object is an answer to the last QUERY, else "0"
      WITHOUT-MEMORY text     the query with each request for memory failing in turn: how
                              many there were
      CLASSES stop text       the classes the query names, up to the one called `stop`
      BLOCKS                  how many blocks of memory have not been given back
===========================================================================*/
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "exwbem_hostmodel.h"

/* No WMI library here: moments cannot be compared. */
HMODULE GetModuleHandleW(LPCWSTR name) { (void)name; return NULL; }
PVOID   GetProcAddress(HMODULE module, LPCSTR name) { (void)module; (void)name; return NULL; }
INT     WideCharToMultiByte(DWORD codePage, DWORD flags, LPCWSTR text, INT length, LPSTR bytes, INT room, LPCSTR unknown, BOOL *isUnknownUsed)
{
    (void)codePage; (void)flags; (void)text; (void)length; (void)bytes; (void)room; (void)unknown; (void)isUnknownUsed;
    return 0;
}

static BOOL PrintClass(LPCWSTR className, PVOID stop)
{
    PrintHex(className);
    putchar(' ');
    return !ExWmiSameName(className, (LPCWSTR)stop);
}

/*---------------------------------------------------------------------------
  The commands.
---------------------------------------------------------------------------*/
int main(void)
{
    static char line[1 << 22];
    LIKE_QUERY *query = NULL;
    setvbuf(stdout, NULL, _IOLBF, 0);
    while (fgets(line, sizeof(line), stdin) != NULL) {
        char *rest = strchr(line, '\t');
        line[strcspn(line, "\n")] = 0;
        if (rest != NULL) *rest++ = 0;
        if (strcmp(line, "OBJECT") == 0) {
            DefineObject(rest);
        } else if (strcmp(line, "QUERY") == 0) {
            char *text = strchr(rest, '\t') + 1;
            LPWSTR own = CopyText(FromHex(text));
            BSTR forTheService;
            HRESULT result;
            if (query != NULL) ReleaseLikeQuery(query);
            result = ReadLikeQuery(L"wql", own, atoi(rest), &query, &forTheService);
            free(own);                          /* nothing of it may be needed later */
            if (result == S_OK_) {
                PrintHex(forTheService);
                printf("\t%d\t%d\n", query != NULL ? query->Added != NULL : -1, query != NULL && query->HasAll);
                SysFreeString(forTheService);
            } else {
                puts(result == S_FALSE_ ? "wrong" : "memory");
            }
        } else if (strcmp(line, "ASK") == 0) {
            printf("%d\n", query != NULL && IsAnswer(query, (WBEM_OBJECT *)&g_objects[atoi(rest)]));
        } else if (strcmp(line, "WITHOUT-MEMORY") == 0) {
            LPWSTR own = CopyText(FromHex(rest));
            long at, before = g_blocks;
            BOOL hasFailed = TRUE;
            HRESULT result = S_OK_;
            for (at = 1; hasFailed; at++) {
                LIKE_QUERY *made = NULL;
                BSTR forTheService = NULL;
                g_failAt = at;
                result = ReadLikeQuery(L"WQL", own, 0, &made, &forTheService);
                hasFailed = g_failAt == 0;
                g_failAt = 0;
                if (hasFailed != (result == WBEM_E_OUT_OF_MEMORY_) || (hasFailed && (made != NULL || forTheService != NULL))) break;
                if (made != NULL) ReleaseLikeQuery(made);
                SysFreeString(forTheService);
                if (g_blocks != before) break;
            }
            free(own);
            printf("%ld\t%d\n", at, !hasFailed && g_blocks == before && result == S_OK_);
        } else if (strcmp(line, "CLASSES") == 0) {
            char *text = strchr(rest, '\t') + 1;
            LPWSTR stop, own;
            text[-1] = 0;
            stop = CopyText(FromHex(rest));
            own = CopyText(FromHex(text));
            puts(LookAtClasses(own, PrintClass, stop) ? "all" : "stopped");
            free(own);
            free(stop);
        } else if (strcmp(line, "BLOCKS") == 0) {
            if (query != NULL) ReleaseLikeQuery(query);
            query = NULL;
            printf("%ld\n", g_blocks);
        } else {
            puts("?");
        }
    }
    return 0;
}
