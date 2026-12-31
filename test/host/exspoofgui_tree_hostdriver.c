/*===========================================================================
  exspoofgui_tree_hostdriver.c -- host driver for the tree of processes a program
  has started (modules/exspoofgui/exspoofgui_tree.c), used by
  exspoofgui_tree_hosttest.py.

  One command per line on stdin, one answer line on stdout:

    begin LAUNCHER:CREATED PROGRAM:CREATED    -> "ok"
    update BEFORE AFTER [ID:PARENT:CREATED ...]
        -> the running members after it, "ID ID ..." (or "-"), then " | ", then
           "running" or "ended"
    line ID    -> "ended", "running" or "unknown": the last member that had the
                  number and everything it descends from
===========================================================================*/
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "exspoofgui_tree.h"

static char g_line[1 << 20];

int main(void)
{
    static EXG_TREE tree;

    while (fgets(g_line, sizeof(g_line), stdin) != NULL) {
        char *command = strtok(g_line, " \r\n");
        if (command == NULL) {
            puts("?");
        } else if (strcmp(command, "begin") == 0) {
            EXG_PROCESS first[2];
            int i;
            for (i = 0; i < 2; i++) {
                unsigned long id;
                unsigned long long created;
                sscanf(strtok(NULL, " \r\n"), "%lu:%llu", &id, &created);
                first[i].Id       = (DWORD)id;
                first[i].ParentId = 0;
                first[i].Created  = created;
            }
            ExgTreeBegin(&tree, &first[0], &first[1]);
            puts("ok");
        } else if (strcmp(command, "update") == 0) {
            ULONGLONG    before = strtoull(strtok(NULL, " \r\n"), NULL, 10);
            ULONGLONG    after = strtoull(strtok(NULL, " \r\n"), NULL, 10);
            EXG_PROCESS *processes = NULL;               /* exactly as many: ASan watches */
            ULONG        count = 0;
            char        *token;
            int          i, any = 0;
            while ((token = strtok(NULL, " \r\n")) != NULL) {
                unsigned long id, parent;
                unsigned long long created;
                sscanf(token, "%lu:%lu:%llu", &id, &parent, &created);
                processes = (EXG_PROCESS *)realloc(processes, (count + 1) * sizeof(*processes));
                processes[count].Id       = (DWORD)id;
                processes[count].ParentId = (DWORD)parent;
                processes[count].Created  = created;
                count++;
            }
            ExgTreeUpdate(&tree, processes, count, before, after);
            free(processes);
            for (i = 0; i < tree.Count; i++) {
                if (tree.Members[i].EndedBefore != 0) continue;
                printf("%s%lu", any ? " " : "", (unsigned long)tree.Members[i].Id);
                any = 1;
            }
            printf("%s | %s\n", any ? "" : "-", ExgTreeIsRunning(&tree) ? "running" : "ended");
        } else if (strcmp(command, "line") == 0) {
            DWORD id = (DWORD)strtoul(strtok(NULL, " \r\n"), NULL, 10);
            int   i = tree.Count - 1;
            while (i >= 0 && tree.Members[i].Id != id) i--;
            puts(i < 0 ? "unknown" : ExgTreeLineHasEnded(&tree, i) ? "ended" : "running");
        } else {
            puts("?");
        }
        fflush(stdout);
    }
    return 0;
}
