/*===========================================================================
  exspoofgui_tree.h -- the processes a program has started, and those they have
                       started (exspoofgui_tree.c).
===========================================================================*/
#ifndef EXSPOOFGUI_TREE_H
#define EXSPOOFGUI_TREE_H

#include "excore.h"

/* A process as Windows lists it. */
typedef struct _EXG_PROCESS {
    DWORD     Id;
    DWORD     ParentId;                  /* who started it; may have ended, and its number be another's now */
    ULONGLONG Created;                   /* when, in Windows' units of 100 ns */
} EXG_PROCESS;

#define EXG_TREE_CAPACITY  256           /* more processes of one program are not followed */
#define EXG_NOT_IN_TREE    (-1)

typedef struct _EXG_TREE_MEMBER {
    DWORD     Id;
    int       Parent;                    /* its place in the tree; EXG_NOT_IN_TREE for the first one */
    ULONGLONG Created;
    ULONGLONG EndedBefore;               /* 0: it is running */
} EXG_TREE_MEMBER;

typedef struct _EXG_TREE {
    ULONGLONG       JudgedBefore;        /* who was created before this has been judged already */
    int             Count;
    EXG_TREE_MEMBER Members[EXG_TREE_CAPACITY];
} EXG_TREE;

/* Begin with a process and one it has started (which may have ended already). */
void ExgTreeBegin(EXG_TREE *tree, const EXG_PROCESS *process, const EXG_PROCESS *child);

/* Bring the tree up to date with a list of all processes there are, made between
   `before` and `after` (the units of EXG_PROCESS.Created). */
void ExgTreeUpdate(EXG_TREE *tree, const EXG_PROCESS *processes, ULONG count, ULONGLONG before, ULONGLONG after);

/* The place of a running process in the tree, or EXG_NOT_IN_TREE. */
int ExgTreeFind(const EXG_TREE *tree, DWORD processId);

/* Whether a process of the tree has ended, and all it descends from. */
BOOL ExgTreeLineHasEnded(const EXG_TREE *tree, int member);

/* Whether any process of the tree is running. */
BOOL ExgTreeIsRunning(const EXG_TREE *tree);

#endif /* EXSPOOFGUI_TREE_H */
