/*===========================================================================
  exspoofgui_tree.c -- the processes a program has started, and those they have
                       started.

  Setup programs are seldom one process: the file that is opened unpacks another
  one, starts it and waits, or does not wait. Windows says of each process who
  started it, but only by the number -- which is given to another process when
  that one has ended, often at once. So the number is not enough: a process
  belongs to the tree if the one that has the number of its parent, and is older
  than it, is a member; or, when there is no such any more, if it was created
  while a member with that number was running -- after the member itself was, and
  before it was seen to be gone. Each process is judged once, when it is new:
  later its parent may be gone, and not to be told from a member any more.

  (A job object would do it without asking again and again. But a process in a
  job cannot be put into another one before Windows 8, and programs that use
  jobs themselves -- browsers, for example -- would fail.)

  Pure computation: test/host/exspoofgui_tree_hosttest.py plays the processes.
===========================================================================*/
#include "exspoofgui_tree.h"

static int ExgTreeAdd(EXG_TREE *tree, DWORD id, int parent, ULONGLONG created)
{
    EXG_TREE_MEMBER *member;
    if (tree->Count == EXG_TREE_CAPACITY) return EXG_NOT_IN_TREE;
    member = &tree->Members[tree->Count];
    member->Id          = id;
    member->Parent      = parent;
    member->Created     = created;
    member->EndedBefore = 0;
    return tree->Count++;
}

void ExgTreeBegin(EXG_TREE *tree, const EXG_PROCESS *process, const EXG_PROCESS *child)
{
    tree->JudgedBefore = 0;
    tree->Count = 0;
    ExgTreeAdd(tree, process->Id, EXG_NOT_IN_TREE, process->Created);
    ExgTreeAdd(tree, child->Id, 0, child->Created);
}

int ExgTreeFind(const EXG_TREE *tree, DWORD processId)
{
    int i;
    for (i = 0; i < tree->Count; i++)
        if (tree->Members[i].Id == processId && tree->Members[i].EndedBefore == 0) return i;
    return EXG_NOT_IN_TREE;
}

/* The member that has started a process of the list, by the number it says and
   by time. */
static int ExgTreeParentOf(const EXG_TREE *tree, const EXG_PROCESS *process, const EXG_PROCESS *processes, ULONG count)
{
    ULONG i;
    int   k;

    /* It is still running: a member, or somebody else. */
    for (i = 0; i < count; i++)
        if (processes[i].Id == process->ParentId && processes[i].Created <= process->Created)
            return ExgTreeFind(tree, process->ParentId);
    /* It has ended: the last member that had the number then. */
    for (k = tree->Count - 1; k >= 0; k--) {
        const EXG_TREE_MEMBER *member = &tree->Members[k];
        if (member->Id == process->ParentId && member->EndedBefore != 0 &&
            process->Created >= member->Created && process->Created <= member->EndedBefore)
            return k;
    }
    return EXG_NOT_IN_TREE;
}

void ExgTreeUpdate(EXG_TREE *tree, const EXG_PROCESS *processes, ULONG count, ULONGLONG before, ULONGLONG after)
{
    ULONG i;
    int   k, formerCount;

    /* Who has ended. */
    for (k = 0; k < tree->Count; k++) {
        EXG_TREE_MEMBER *member = &tree->Members[k];
        if (member->EndedBefore != 0) continue;
        for (i = 0; i < count; i++)
            if (processes[i].Id == member->Id && processes[i].Created == member->Created) break;
        if (i == count) member->EndedBefore = after;
    }

    /* Who is new. (One that was started by a new one may stand before it.) */
    do {
        formerCount = tree->Count;
        for (i = 0; i < count; i++) {
            int parent;
            if (processes[i].Created < tree->JudgedBefore ||
                ExgTreeFind(tree, processes[i].Id) != EXG_NOT_IN_TREE)
                continue;
            parent = ExgTreeParentOf(tree, &processes[i], processes, count);
            if (parent != EXG_NOT_IN_TREE) ExgTreeAdd(tree, processes[i].Id, parent, processes[i].Created);
        }
    } while (tree->Count != formerCount);
    tree->JudgedBefore = before;
}

BOOL ExgTreeLineHasEnded(const EXG_TREE *tree, int member)
{
    for (; member != EXG_NOT_IN_TREE; member = tree->Members[member].Parent)
        if (tree->Members[member].EndedBefore == 0) return FALSE;
    return TRUE;
}

BOOL ExgTreeIsRunning(const EXG_TREE *tree)
{
    int i;
    for (i = 0; i < tree->Count; i++) if (tree->Members[i].EndedBefore == 0) return TRUE;
    return FALSE;
}
