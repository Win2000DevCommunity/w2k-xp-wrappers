/*===========================================================================
  exspoofgui_common.h -- what the parts of ExSpoofGui.exe share: texts, and
                         where the command-line tools are (exspoofgui_common.c).
===========================================================================*/
#ifndef EXSPOOFGUI_COMMON_H
#define EXSPOOFGUI_COMMON_H

#include "excore.h"

ULONG ExgLength(const WCHAR *text);

/* Append to a text, whose end is at *position; it has to have the room. */
void ExgAppend(WCHAR *target, ULONG *position, const WCHAR *text);
void ExgAppendAscii(WCHAR *target, ULONG *position, const char *text);
void ExgAppendNumber(WCHAR *target, ULONG *position, unsigned number);

/* The name of the file at the end of a path. */
const WCHAR *ExgBaseName(const WCHAR *path);

/* The tools that do the work: they stand beside this program. */
#define EXG_PATH_CAPACITY  600
typedef enum _EXG_TOOL { ExgToolSpoof, ExgToolConfigure } EXG_TOOL;
void ExgFindTool(EXG_TOOL tool, WCHAR path[EXG_PATH_CAPACITY]);

#endif /* EXSPOOFGUI_COMMON_H */
