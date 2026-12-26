/*============================================================================
 * exntdll_avltable.c -- Windows XP's AVL generic tables
 *                       (RtlInitializeGenericTableAvl and its family): one
 *                       code for ntdll and the kernel, as on Windows XP.
 *
 * WHY
 * ---
 * Windows 2000 has the generic tables only as splay trees
 * (RtlInitializeGenericTable and its family). Windows XP added a second kind
 * whose tree is kept balanced (AVL), with its own routines and its own table
 * structure, RTL_AVL_TABLE, in both ntdll (user mode) and ntoskrnl (drivers).
 * Programs built for Windows XP import them from ntdll; drivers built for
 * Windows XP import them from the kernel -- Kaspersky Anti-Virus's file
 * system and network drivers (klif, klflt, kltdi, klbackupflt,
 * klbackupdisk) keep their per-file, per-process and per-connection state in
 * them and do not load at all without them.
 *
 * ExNtdll builds this file for the augmented ntdll; ExNtos.sys builds it too
 * (EXNTOS_KERNEL_BUILD) and publishes the kernel's set in the kernel's export
 * table (modules/exntos/exntos_exports.c). Windows XP's own rtl library is
 * likewise compiled into both.
 *
 * WHAT WINDOWS XP DOES (ntoskrnl 5.1.2600.5512, read with its symbols)
 * ---------------------------------------------------------------------
 * The table and its nodes are the caller's memory, laid out as the SDK and
 * the DDK declare them, so the code below uses exactly those layouts:
 *
 *   RTL_AVL_TABLE (0x38 bytes)
 *     +0x00 BalancedRoot     a sentinel node: the tree's real root is
 *                            BalancedRoot.RightChild, and BalancedRoot.Parent
 *                            points at BalancedRoot itself (that is how the
 *                            walks know they reached the top)
 *     +0x10 OrderedPointer, +0x14 WhichOrderedElement
 *                            the node RtlGetElementGenericTableAvl found last
 *                            and its index, so a walk by index is linear
 *     +0x18 NumberGenericTableElements, +0x1C DepthOfTree
 *     +0x20 RestartKey       RtlEnumerateGenericTableAvl's position
 *     +0x24 DeleteCount      counted up by every delete
 *     +0x28 CompareRoutine, +0x2C AllocateRoutine, +0x30 FreeRoutine,
 *     +0x34 TableContext
 *   every node: RTL_BALANCED_LINKS (Parent, LeftChild, RightChild, a signed
 *   Balance of -1 / 0 / +1, 16 bytes) followed by the caller's data, which is
 *   what every routine hands back.
 *
 * The algorithms are XP's own (Knuth's AVL insertion and deletion):
 * FindNodeOrParent descends with the compare routine and reports where the
 * buffer is or would go; insertion links the node and walks up fixing the
 * balance factors until one subtree's height stops changing, rebalancing with
 * one or two rotations (PromoteNode) where a factor would reach two; deletion
 * removes the node, or the in-order neighbour on the heavier side that takes
 * its place, and walks up the same way. The sentinel's Balance serves both
 * walks as a marker: it stops the insertion walk at the top and records there
 * whether the whole tree grew (DepthOfTree + 1) or shrank (DepthOfTree - 1).
 *
 * The compare, allocate and free routines are the caller's, called exactly
 * where and with exactly the arguments XP calls them (an allocation is the
 * caller's size plus the 16-byte node header), so a caller sees no
 * difference.
 *============================================================================*/
#ifdef EXNTOS_KERNEL_BUILD
/* ExNtos.sys builds this file too: Windows XP's kernel exports the same
   routines. The few user-mode names the file uses, over the driver's own
   header. */
#include "exntos.h"
#define WINAPI        __stdcall
typedef ULONG        *PULONG;
#else
#include "excore.h"
#endif

/*----------------------------------------------------------------------------
 * The SDK's layouts and enumerations.
 *--------------------------------------------------------------------------*/
typedef struct _RTL_BALANCED_LINKS {
    struct _RTL_BALANCED_LINKS *Parent;
    struct _RTL_BALANCED_LINKS *LeftChild;
    struct _RTL_BALANCED_LINKS *RightChild;
    CHAR                        Balance;        /* -1 left higher, +1 right higher */
    UCHAR                       Reserved[3];
} RTL_BALANCED_LINKS;

typedef enum _RTL_GENERIC_COMPARE_RESULTS {
    GenericLessThan    = 0,
    GenericGreaterThan = 1,
    GenericEqual       = 2
} RTL_GENERIC_COMPARE_RESULTS;

typedef enum _TABLE_SEARCH_RESULT {
    TableEmptyTree     = 0,
    TableFoundNode     = 1,
    TableInsertAsLeft  = 2,
    TableInsertAsRight = 3
} TABLE_SEARCH_RESULT;

struct _RTL_AVL_TABLE;
typedef RTL_GENERIC_COMPARE_RESULTS (WINAPI *RTL_AVL_COMPARE_ROUTINE)(struct _RTL_AVL_TABLE *table,
                                                                     PVOID firstStruct, PVOID secondStruct);
typedef PVOID (WINAPI *RTL_AVL_ALLOCATE_ROUTINE)(struct _RTL_AVL_TABLE *table, ULONG byteSize);
typedef void  (WINAPI *RTL_AVL_FREE_ROUTINE)(struct _RTL_AVL_TABLE *table, PVOID buffer);

/* RtlEnumerateGenericTableLikeADirectory's predicate: STATUS_SUCCESS takes
   the element, STATUS_NO_MORE_MATCHES goes on to the next one, any other
   status stops the enumeration. */
typedef NTSTATUS (WINAPI *RTL_AVL_MATCH_FUNCTION)(struct _RTL_AVL_TABLE *table, PVOID userData,
                                                  PVOID matchData);
#define AVL_STATUS_SUCCESS          ((NTSTATUS)0x00000000L)
#define AVL_STATUS_NO_MORE_MATCHES  ((NTSTATUS)0xC0000272L)

typedef struct _RTL_AVL_TABLE {
    RTL_BALANCED_LINKS       BalancedRoot;
    PVOID                    OrderedPointer;
    ULONG                    WhichOrderedElement;
    ULONG                    NumberGenericTableElements;
    ULONG                    DepthOfTree;
    RTL_BALANCED_LINKS      *RestartKey;
    ULONG                    DeleteCount;
    RTL_AVL_COMPARE_ROUTINE  CompareRoutine;
    RTL_AVL_ALLOCATE_ROUTINE AllocateRoutine;
    RTL_AVL_FREE_ROUTINE     FreeRoutine;
    PVOID                    TableContext;
} RTL_AVL_TABLE;

/* The caller's data follows the node header. */
#define USER_DATA_OF(node)      ((PVOID)((RTL_BALANCED_LINKS *)(node) + 1))
#define TREE_ROOT_OF(table)     ((table)->BalancedRoot.RightChild)

/* Byte loops of this file's own: ntdll's modules carry no C runtime. */
static void AvlZeroBytes(void *destination, ULONG count)
{
    UCHAR *to = (UCHAR *)destination;
    while (count-- != 0) *to++ = 0;
}

static void AvlCopyBytes(void *destination, const void *source, ULONG count)
{
    UCHAR *to = (UCHAR *)destination;
    const UCHAR *from = (const UCHAR *)source;
    while (count-- != 0) *to++ = *from++;
}

/*----------------------------------------------------------------------------
 * Tree walks (XP: RtlRealSuccessor and the AVL table's own RealPredecessor).
 *--------------------------------------------------------------------------*/

/* The next node in order, or NULL after the last. Climbing from a node
   without a right subtree ends at the sentinel, whose parent is itself and
   which has no left child, so it is never answered. */
static RTL_BALANCED_LINKS *AvlSuccessor(RTL_BALANCED_LINKS *node)
{
    RTL_BALANCED_LINKS *child;
    if (node->RightChild != NULL) {
        node = node->RightChild;
        while (node->LeftChild != NULL) node = node->LeftChild;
        return node;
    }
    child = node;
    node = node->Parent;
    while (node->RightChild == child) {
        child = node;
        node = node->Parent;
    }
    return node->LeftChild == child ? node : NULL;
}

/* The previous node in order, or NULL before the first: climbing from the
   first node reaches the sentinel as a right parent, which XP recognizes by
   its parent being itself. */
static RTL_BALANCED_LINKS *AvlPredecessor(RTL_BALANCED_LINKS *node)
{
    RTL_BALANCED_LINKS *child;
    if (node->LeftChild != NULL) {
        node = node->LeftChild;
        while (node->RightChild != NULL) node = node->RightChild;
        return node;
    }
    child = node;
    node = node->Parent;
    while (node->LeftChild == child) {
        child = node;
        node = node->Parent;
    }
    if (node->RightChild != child || node->Parent == node) return NULL;
    return node;
}

static RTL_BALANCED_LINKS *AvlFirst(RTL_AVL_TABLE *table)
{
    RTL_BALANCED_LINKS *node = TREE_ROOT_OF(table);
    while (node->LeftChild != NULL) node = node->LeftChild;
    return node;
}

static RTL_BALANCED_LINKS *AvlLast(RTL_AVL_TABLE *table)
{
    RTL_BALANCED_LINKS *node = TREE_ROOT_OF(table);
    while (node->RightChild != NULL) node = node->RightChild;
    return node;
}

/*----------------------------------------------------------------------------
 * XP's FindNodeOrParent: where `buffer` is in the tree, or where it would be
 * inserted (the parent and the side). Nothing is written for an empty tree.
 *--------------------------------------------------------------------------*/
static TABLE_SEARCH_RESULT AvlFindNodeOrParent(RTL_AVL_TABLE *table, PVOID buffer,
                                               RTL_BALANCED_LINKS **nodeOrParent)
{
    RTL_BALANCED_LINKS *node;
    if (table->NumberGenericTableElements == 0) return TableEmptyTree;
    node = TREE_ROOT_OF(table);
    for (;;) {
        RTL_GENERIC_COMPARE_RESULTS order = table->CompareRoutine(table, buffer, USER_DATA_OF(node));
        if (order == GenericLessThan) {
            if (node->LeftChild == NULL) { *nodeOrParent = node; return TableInsertAsLeft; }
            node = node->LeftChild;
        } else if (order == GenericGreaterThan) {
            if (node->RightChild == NULL) { *nodeOrParent = node; return TableInsertAsRight; }
            node = node->RightChild;
        } else {
            *nodeOrParent = node;
            return TableFoundNode;
        }
    }
}

/*----------------------------------------------------------------------------
 * Rotations (XP's PromoteNode, RebalanceNode).
 *--------------------------------------------------------------------------*/

/* Move `child` one level up, above its parent, keeping the order. */
static void AvlPromoteNode(RTL_BALANCED_LINKS *child)
{
    RTL_BALANCED_LINKS *parent = child->Parent;
    RTL_BALANCED_LINKS *grandParent = parent->Parent;

    if (parent->LeftChild == child) {
        parent->LeftChild = child->RightChild;
        if (child->RightChild != NULL) child->RightChild->Parent = parent;
        child->RightChild = parent;
    } else {
        parent->RightChild = child->LeftChild;
        if (child->LeftChild != NULL) child->LeftChild->Parent = parent;
        child->LeftChild = parent;
    }
    parent->Parent = child;
    if (grandParent->LeftChild == parent) grandParent->LeftChild = child;
    else grandParent->RightChild = child;
    child->Parent = grandParent;
}

/* `node`'s balance factor would reach two on the side its Balance names:
   restore the AVL property with one rotation or two. TRUE when the subtree's
   height did not change (the single rotation over a balanced child, which
   only deletion meets), FALSE when it shrank back by one. */
static BOOLEAN AvlRebalanceNode(RTL_BALANCED_LINKS *node)
{
    CHAR side = node->Balance;
    RTL_BALANCED_LINKS *heavyChild = side == 1 ? node->RightChild : node->LeftChild;
    RTL_BALANCED_LINKS *newTop;

    if (heavyChild->Balance == side) {
        /* the heavy child leans the same way: one rotation */
        AvlPromoteNode(heavyChild);
        heavyChild->Balance = 0;
        newTop = node;                              /* XP clears node's factor below */
    } else if (heavyChild->Balance == -side) {
        /* it leans the other way: its inner child goes to the top */
        newTop = side == 1 ? heavyChild->LeftChild : heavyChild->RightChild;
        AvlPromoteNode(newTop);
        AvlPromoteNode(newTop);
        node->Balance = 0;
        heavyChild->Balance = 0;
        if (newTop->Balance == side) node->Balance = (CHAR)-side;
        else if (newTop->Balance == -side) heavyChild->Balance = side;
    } else {
        /* a balanced heavy child (deletion only): one rotation, the height stays */
        AvlPromoteNode(heavyChild);
        heavyChild->Balance = (CHAR)-side;
        return TRUE;
    }
    newTop->Balance = 0;
    return FALSE;
}

/*----------------------------------------------------------------------------
 * XP's DeleteNodeFromTree: unlink `nodeToDelete`, keeping the tree balanced.
 *--------------------------------------------------------------------------*/
static void AvlDeleteNodeFromTree(RTL_AVL_TABLE *table, RTL_BALANCED_LINKS *nodeToDelete)
{
    RTL_BALANCED_LINKS *easyDelete = nodeToDelete;
    RTL_BALANCED_LINKS *parent;
    CHAR side;

    /* A node with two children gives way to its in-order neighbour on the
       heavier side, which has at most one child. */
    if (nodeToDelete->LeftChild != NULL && nodeToDelete->RightChild != NULL) {
        if (nodeToDelete->Balance < 0) {
            easyDelete = nodeToDelete->LeftChild;
            while (easyDelete->RightChild != NULL) easyDelete = easyDelete->RightChild;
        } else {
            easyDelete = nodeToDelete->RightChild;
            while (easyDelete->LeftChild != NULL) easyDelete = easyDelete->LeftChild;
        }
    }

    /* Unlink it; `side` is the side of its parent that became lower. */
    side = -1;
    parent = easyDelete->Parent;
    if (easyDelete->LeftChild == NULL) {
        if (parent->LeftChild == easyDelete) parent->LeftChild = easyDelete->RightChild;
        else { parent->RightChild = easyDelete->RightChild; side = 1; }
        if (easyDelete->RightChild != NULL) easyDelete->RightChild->Parent = easyDelete->Parent;
    } else {
        if (parent->LeftChild == easyDelete) parent->LeftChild = easyDelete->LeftChild;
        else { parent->RightChild = easyDelete->LeftChild; side = 1; }
        easyDelete->LeftChild->Parent = easyDelete->Parent;
    }

    /* Walk up while the subtree heights keep shrinking. Reaching the sentinel
       (its Balance cleared here) means the whole tree became lower. */
    table->BalancedRoot.Balance = 0;
    parent = easyDelete->Parent;
    for (;;) {
        if (parent->Balance == side) {
            parent->Balance = 0;                    /* it was higher there: it shrank, go on */
        } else if (parent->Balance == 0) {
            parent->Balance = (CHAR)-side;          /* now the other side is higher: height kept */
            if (table->BalancedRoot.Balance != 0) table->DepthOfTree--;
            break;
        } else {
            if (AvlRebalanceNode(parent)) break;    /* height kept */
            parent = parent->Parent;                /* the rotated subtree's new top */
        }
        side = parent->Parent->RightChild == parent ? 1 : -1;
        parent = parent->Parent;
    }

    /* The neighbour takes the deleted node's place, links and balance. */
    if (easyDelete != nodeToDelete) {
        easyDelete->Parent      = nodeToDelete->Parent;
        easyDelete->LeftChild   = nodeToDelete->LeftChild;
        easyDelete->RightChild  = nodeToDelete->RightChild;
        easyDelete->Balance     = nodeToDelete->Balance;
        easyDelete->Reserved[0] = nodeToDelete->Reserved[0];
        easyDelete->Reserved[1] = nodeToDelete->Reserved[1];
        easyDelete->Reserved[2] = nodeToDelete->Reserved[2];
        if (easyDelete->Parent->LeftChild == nodeToDelete) easyDelete->Parent->LeftChild = easyDelete;
        else easyDelete->Parent->RightChild = easyDelete;
        if (easyDelete->LeftChild != NULL) easyDelete->LeftChild->Parent = easyDelete;
        if (easyDelete->RightChild != NULL) easyDelete->RightChild->Parent = easyDelete;
    }
}

/*============================================================================
 * The exports (ntdll's names in ExNtdll's definition file, the kernel's in
 * ExNtos's export table).
 *==========================================================================*/

void WINAPI ExNtdllRtlInitializeGenericTableAvl(RTL_AVL_TABLE *table, RTL_AVL_COMPARE_ROUTINE compareRoutine,
                                                RTL_AVL_ALLOCATE_ROUTINE allocateRoutine,
                                                RTL_AVL_FREE_ROUTINE freeRoutine, PVOID tableContext)
{
    AvlZeroBytes(table, sizeof(*table));
    table->BalancedRoot.Parent = &table->BalancedRoot;
    table->CompareRoutine  = compareRoutine;
    table->AllocateRoutine = allocateRoutine;
    table->FreeRoutine     = freeRoutine;
    table->TableContext    = tableContext;
}

PVOID WINAPI ExNtdllRtlLookupElementGenericTableFullAvl(RTL_AVL_TABLE *table, PVOID buffer,
                                                        RTL_BALANCED_LINKS **nodeOrParent,
                                                        TABLE_SEARCH_RESULT *searchResult)
{
    *searchResult = AvlFindNodeOrParent(table, buffer, nodeOrParent);
    return *searchResult == TableFoundNode ? USER_DATA_OF(*nodeOrParent) : NULL;
}

PVOID WINAPI ExNtdllRtlLookupElementGenericTableAvl(RTL_AVL_TABLE *table, PVOID buffer)
{
    RTL_BALANCED_LINKS *nodeOrParent;
    TABLE_SEARCH_RESULT searchResult;
    return ExNtdllRtlLookupElementGenericTableFullAvl(table, buffer, &nodeOrParent, &searchResult);
}

/* Insert at the place a lookup reported (XP's
   RtlInsertElementGenericTableFullAvl); an element already there is
   answered as it is. */
PVOID WINAPI ExNtdllRtlInsertElementGenericTableFullAvl(RTL_AVL_TABLE *table, PVOID buffer, ULONG bufferSize,
                                                        BOOLEAN *newElement, RTL_BALANCED_LINKS *nodeOrParent,
                                                        TABLE_SEARCH_RESULT searchResult)
{
    RTL_BALANCED_LINKS *node = nodeOrParent;

    if (searchResult != TableFoundNode) {
        node = (RTL_BALANCED_LINKS *)table->AllocateRoutine(table, bufferSize + sizeof(RTL_BALANCED_LINKS));
        if (node == NULL) {
            if (newElement != NULL) *newElement = FALSE;
            return NULL;
        }
        AvlZeroBytes(node, sizeof(RTL_BALANCED_LINKS));
        table->NumberGenericTableElements++;

        if (searchResult == TableEmptyTree) {
            TREE_ROOT_OF(table) = node;
            node->Parent = &table->BalancedRoot;
            table->DepthOfTree = 1;
        } else {
            RTL_BALANCED_LINKS *child = node;
            RTL_BALANCED_LINKS *parent = nodeOrParent;
            CHAR side;

            if (searchResult == TableInsertAsLeft) nodeOrParent->LeftChild = node;
            else nodeOrParent->RightChild = node;
            node->Parent = nodeOrParent;

            /* Walk up while the subtree heights grow; the sentinel's -1 stops
               the walk at the top. */
            table->BalancedRoot.Balance = -1;
            for (;;) {
                side = child->Parent->LeftChild == child ? -1 : 1;
                if (parent->Balance != 0) break;
                parent->Balance = side;
                child = parent;
                parent = parent->Parent;
            }
            if (parent->Balance == side) {
                AvlRebalanceNode(parent);           /* it was already higher there */
            } else {
                parent->Balance = 0;                /* the lower side caught up */
                if (table->BalancedRoot.Balance == 0) table->DepthOfTree++;   /* reached the top */
            }
        }
        AvlCopyBytes(USER_DATA_OF(node), buffer, bufferSize);
    }
    if (newElement != NULL) *newElement = searchResult != TableFoundNode;
    return USER_DATA_OF(node);
}

PVOID WINAPI ExNtdllRtlInsertElementGenericTableAvl(RTL_AVL_TABLE *table, PVOID buffer, ULONG bufferSize,
                                                    BOOLEAN *newElement)
{
    RTL_BALANCED_LINKS *nodeOrParent = NULL;
    TABLE_SEARCH_RESULT searchResult = AvlFindNodeOrParent(table, buffer, &nodeOrParent);
    return ExNtdllRtlInsertElementGenericTableFullAvl(table, buffer, bufferSize, newElement, nodeOrParent,
                                                      searchResult);
}

BOOLEAN WINAPI ExNtdllRtlDeleteElementGenericTableAvl(RTL_AVL_TABLE *table, PVOID buffer)
{
    RTL_BALANCED_LINKS *node;
    if (AvlFindNodeOrParent(table, buffer, &node) != TableFoundNode) return FALSE;

    /* An enumeration positioned on the node goes on from its predecessor. */
    if (node == table->RestartKey) table->RestartKey = AvlPredecessor(node);
    table->DeleteCount++;
    AvlDeleteNodeFromTree(table, node);
    table->NumberGenericTableElements--;
    table->WhichOrderedElement = 0;
    table->OrderedPointer = NULL;
    table->FreeRoutine(table, node);
    return TRUE;
}

/* The element after *restartKey (the first when it is NULL), which becomes
   the new *restartKey; NULL after the last. */
PVOID WINAPI ExNtdllRtlEnumerateGenericTableWithoutSplayingAvl(RTL_AVL_TABLE *table, PVOID *restartKey)
{
    RTL_BALANCED_LINKS *node;
    if (table->NumberGenericTableElements == 0) return NULL;
    if (*restartKey == NULL) {
        node = AvlFirst(table);
    } else {
        node = AvlSuccessor((RTL_BALANCED_LINKS *)*restartKey);
        if (node == NULL) return NULL;
    }
    *restartKey = node;
    return USER_DATA_OF(node);
}

PVOID WINAPI ExNtdllRtlEnumerateGenericTableAvl(RTL_AVL_TABLE *table, BOOLEAN restart)
{
    if (restart) table->RestartKey = NULL;
    return ExNtdllRtlEnumerateGenericTableWithoutSplayingAvl(table, (PVOID *)&table->RestartKey);
}

/* The element of index `index` in order (0 the first), walking from the
   element found last when that is nearer (XP's OrderedPointer). */
PVOID WINAPI ExNtdllRtlGetElementGenericTableAvl(RTL_AVL_TABLE *table, ULONG index)
{
    RTL_BALANCED_LINKS *node = (RTL_BALANCED_LINKS *)table->OrderedPointer;
    ULONG current = table->WhichOrderedElement;
    ULONG steps;

    if (index == 0xFFFFFFFFUL || index + 1 > table->NumberGenericTableElements) return NULL;
    if (node == NULL) {
        node = AvlFirst(table);
        table->WhichOrderedElement = 0;
        table->OrderedPointer = node;
        current = 0;
    }
    if (current != index) {
        if (index < current) {
            if (index < current / 2) {
                /* nearer the beginning: from the first element forwards */
                node = AvlFirst(table);
                for (steps = index; steps != 0; steps--) node = AvlSuccessor(node);
            } else {
                for (steps = current - index; steps != 0; steps--) node = AvlPredecessor(node);
            }
        } else {
            ULONG forward = index - current;
            ULONG fromEnd = table->NumberGenericTableElements - index;
            if (fromEnd < forward) {
                /* nearer the end: from the last element backwards */
                node = AvlLast(table);
                for (steps = fromEnd - 1; steps != 0; steps--) node = AvlPredecessor(node);
            } else {
                for (steps = forward; steps != 0; steps--) node = AvlSuccessor(node);
            }
        }
        table->OrderedPointer = node;
        table->WhichOrderedElement = index;
    }
    return USER_DATA_OF(node);
}

ULONG WINAPI ExNtdllRtlNumberGenericTableElementsAvl(RTL_AVL_TABLE *table)
{
    return table->NumberGenericTableElements;
}

BOOLEAN WINAPI ExNtdllRtlIsGenericTableEmptyAvl(RTL_AVL_TABLE *table)
{
    return table->NumberGenericTableElements == 0;
}

/*----------------------------------------------------------------------------
 * RtlEnumerateGenericTableLikeADirectory (Windows XP's ntdll and kernel both
 * export it; the kernel's is published by modules/exntos/exntos_exports.c --
 * file systems keep directory entries in AVL tables): an ordered, resumable
 * walk from a key, filtered by a predicate, that survives deletions between
 * the calls.
 *
 *   *RestartKey == NULL, or *DeleteCount no longer the table's: the walk
 *   (re)starts at `buffer` -- at its element when the table has one, else at
 *   the first element after it (and then NextFlag is ignored: the caller has
 *   not seen that element yet). Otherwise it goes on from *RestartKey.
 *   NextFlag: step one element forward before matching.
 *   Each element is offered to the predicate (NULL: take every element);
 *   STATUS_NO_MORE_MATCHES goes on to the next one. The element the walk
 *   stops on (taken or not) becomes *RestartKey, with the table's
 *   DeleteCount; running off the end leaves both as they were. The taken
 *   element's data is returned, otherwise NULL.
 *--------------------------------------------------------------------------*/
static NTSTATUS WINAPI AvlTakeEveryElement(RTL_AVL_TABLE *table, PVOID userData, PVOID matchData)
{
    (void)table; (void)userData; (void)matchData;
    return AVL_STATUS_SUCCESS;
}

PVOID WINAPI ExNtdllRtlEnumerateGenericTableLikeADirectory(RTL_AVL_TABLE *table, RTL_AVL_MATCH_FUNCTION matchFunction,
                                                           PVOID matchData, ULONG nextFlag, PVOID *restartKey,
                                                           PULONG deleteCount, PVOID buffer)
{
    RTL_BALANCED_LINKS *node = (RTL_BALANCED_LINKS *)*restartKey;
    NTSTATUS matchStatus = AVL_STATUS_SUCCESS;

    if (table->NumberGenericTableElements == 0) {
        *restartKey = NULL;
        return NULL;
    }
    if (matchFunction == NULL) matchFunction = AvlTakeEveryElement;
    if (*deleteCount != table->DeleteCount) node = NULL;        /* the position may be gone */

    if (node == NULL) {
        RTL_BALANCED_LINKS *nodeOrParent = NULL;
        TABLE_SEARCH_RESULT where = AvlFindNodeOrParent(table, buffer, &nodeOrParent);
        if (where == TableFoundNode) {
            node = nodeOrParent;
        } else {
            nextFlag = 0;
            node = where == TableInsertAsLeft ? nodeOrParent : AvlSuccessor(nodeOrParent);
        }
    }
    if (nextFlag != 0 && node != NULL) node = AvlSuccessor(node);

    while (node != NULL) {
        matchStatus = matchFunction(table, USER_DATA_OF(node), matchData);
        if (matchStatus != AVL_STATUS_NO_MORE_MATCHES) break;   /* taken, or stopped */
        node = AvlSuccessor(node);
    }
    if (node == NULL) return NULL;
    *restartKey = node;
    *deleteCount = table->DeleteCount;
    return matchStatus == AVL_STATUS_SUCCESS ? USER_DATA_OF(node) : NULL;
}
