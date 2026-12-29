/*===========================================================================
  exwmiprv_objectblock_hostdriver.c -- WMI objects as pieces of memory, on the build
  host: exwmiprv_objectblock_hosttest.py builds this 32-bit, with the address and
  undefined behaviour sanitizers, and runs it.

  modules/exwmiprv/exwmiprv_objectblock.c says of a block whether Windows 2000's WMI
  can read it without leaving it. Around that source stand here:
      * a writer, which makes classes and instances by chance -- every type, lists,
        objects in objects, qualifiers, methods, ancestors, both forms of a heap;
      * a reader, which goes through a block the way wbemcomn.dll does and, like it,
        believes everything. Each block is in memory of exactly its size, so a step
        outside is seen.

  What is checked:
      * what the writer makes is taken;
      * each beginning of it, cut off anywhere, is refused;
      * with something in it changed it is refused, or the reader stays inside;
      * the blocks a hostile computer would send are refused, and soon: an object in
        itself, too many in each other, lists that name one object a thousand times,
        a text with no end, numbers that wrap around.

  Output: "FAIL ..." for a check that fails, "RESULT checks failures" at the end.
  Usage: exwmiprv_objectblock_hostdriver ROUNDS SEED
===========================================================================*/
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "exwmiprv_objectblock.h"

static unsigned long g_checks, g_failures;
static void Check(int isGood, const char *what, unsigned long value)
{
    g_checks++;
    if (isGood) return;
    if (++g_failures <= 40) printf("FAIL %s (%lu)\n", what, value);
}

static unsigned g_seed;
static unsigned Chance(unsigned below)                      /* 0 ... below - 1 */
{
    g_seed = g_seed * 1103515245u + 12345u;
    return (g_seed >> 8) % below;
}

/*---------------------------------------------------------------------------
  The writer.
---------------------------------------------------------------------------*/
typedef struct { BYTE *Bytes; DWORD Count, Room; } PIECE;

static DWORD Add(PIECE *piece, const void *bytes, DWORD count)          /* where they are now */
{
    DWORD place = piece->Count;
    if (piece->Count + count > piece->Room) {
        piece->Room = (piece->Count + count) * 2;
        piece->Bytes = (BYTE *)realloc(piece->Bytes, piece->Room);
    }
    if (count != 0) memcpy(piece->Bytes + place, bytes, count);
    piece->Count += count;
    return place;
}
static DWORD AddNumber(PIECE *piece, DWORD number, DWORD bytes) { return Add(piece, &number, bytes); }
static void  SetNumber(PIECE *piece, DWORD place, DWORD number) { memcpy(piece->Bytes + place, &number, 4); }
static void  Empty(PIECE *piece) { free(piece->Bytes); memset(piece, 0, sizeof(*piece)); }

static DWORD AddText(PIECE *piece)
{
    DWORD place = piece->Count, length = Chance(4) == 0 ? 0 : Chance(12), isWide = Chance(3) == 0;
    AddNumber(piece, isWide, 1);
    while (length-- != 0) AddNumber(piece, 1 + Chance(isWide ? 0xFFFF : 0xFF), isWide ? 2 : 1);
    AddNumber(piece, 0, isWide ? 2 : 1);
    return place;
}
static DWORD AddName(PIECE *heap) { return Chance(4) == 0 ? 0x80000000u + Chance(11) : AddText(heap); }

static void AddObject(PIECE *piece, unsigned depth);

static const DWORD kTypes[] = { 16, 17, 2, 18, 11, 103, 3, 19, 4, 20, 21, 5, 8, 101, 102, 13 };
#define TYPES (sizeof(kTypes) / sizeof(kTypes[0]))
static DWORD BytesOf(DWORD type)
{
    static const BYTE bytes[TYPES] = { 1, 1, 2, 2, 2, 2, 4, 4, 4, 8, 8, 8, 4, 4, 4, 4 };
    unsigned index;
    if ((type & 0x2000) != 0) return 4;
    for (index = 0; index < TYPES; index++) if (kTypes[index] == (type & 0xFFF)) return bytes[index];
    return 0;
}
static BOOL IsPlace(DWORD type) { type &= 0xFFF; return type == 8 || type == 13 || type == 101 || type == 102; }

static DWORD AddInHeap(PIECE *heap, DWORD type, unsigned depth)
{
    PIECE object = { 0 };
    DWORD place;
    if ((type & 0xFFF) != 13) return AddName(heap);
    if (depth != 0 && Chance(3) != 0) AddObject(&object, depth - 1);
    place = AddNumber(heap, object.Count, 4);
    Add(heap, object.Bytes, object.Count);
    Empty(&object);
    return place;
}

/* The value as it is written where its owner has it, 8 bytes at most. */
static void MakeValue(PIECE *heap, DWORD type, unsigned depth, BYTE value[8])
{
    DWORD place, index, count, one = type & 0xFFF;
    for (index = 0; index < 8; index++) value[index] = (BYTE)Chance(256);
    if ((type & 0x2000) == 0) {
        if (!IsPlace(one)) return;
        place = AddInHeap(heap, one, depth);
    } else {
        PIECE list = { 0 };
        count = Chance(5);
        AddNumber(&list, count, 4);
        for (index = 0; index < count; index++) AddNumber(&list, IsPlace(one) ? AddInHeap(heap, one, depth) : Chance(256), BytesOf(one) < 4 ? BytesOf(one) : 4);
        for (index = 0; !IsPlace(one) && BytesOf(one) == 8 && index < count; index++) AddNumber(&list, 0, 4);
        place = Add(heap, list.Bytes, list.Count);
        Empty(&list);
    }
    memcpy(value, &place, 4);
}
static DWORD ChanceType(void) { return kTypes[Chance(TYPES)] | (Chance(4) == 0 ? 0x2000u : 0); }

static void AddQualifierSet(PIECE *piece, PIECE *heap, unsigned depth)
{
    PIECE set = { 0 };
    unsigned count = Chance(3) == 0 ? Chance(4) : 0;
    AddNumber(&set, 0, 4);
    while (count-- != 0) {
        DWORD type = ChanceType(), name = Chance(12) == 0 ? 0xFFFFFFFFu : AddName(heap);
        BYTE value[8];
        MakeValue(heap, type, depth, value);
        AddNumber(&set, name, 4);
        AddNumber(&set, Chance(256), 1);
        AddNumber(&set, type, 4);
        Add(&set, value, BytesOf(type));
    }
    SetNumber(&set, 0, set.Count);
    Add(piece, set.Bytes, set.Count);
    Empty(&set);
}

static void AddHeap(PIECE *piece, const PIECE *heap)
{
    if (Chance(3) != 0) {
        AddNumber(piece, heap->Count | 0x80000000u, 4);
        Add(piece, heap->Bytes, heap->Count);
    } else {                                                            /* with room left */
        unsigned room = Chance(20);
        AddNumber(piece, heap->Count + room, 4);
        AddNumber(piece, heap->Count, 4);
        AddNumber(piece, Chance(256), 4);
        Add(piece, heap->Bytes, heap->Count);
        while (room-- != 0) AddNumber(piece, Chance(256), 1);
    }
}

#define PROPERTIES_AT_MOST  9
typedef struct { unsigned Count, Ancestors; DWORD Type[PROPERTIES_AT_MOST], Place[PROPERTIES_AT_MOST], ValueBytes; } SHAPE;

static void AddValues(PIECE *piece, const SHAPE *shape, PIECE *heap, BOOL isInstance, unsigned depth)
{
    BYTE *table = (BYTE *)calloc(1, shape->ValueBytes + 8), value[8];
    unsigned index, stateBytes = (shape->Count + 3) / 4;
    for (index = 0; index < shape->ValueBytes; index++) table[index] = (BYTE)Chance(256);
    memset(table, 0, stateBytes);
    for (index = 0; index < shape->Count; index++) {
        unsigned state = Chance(4);                         /* 1: none; 2: the class's, a class's: its parent's */
        table[index / 4] |= (BYTE)(state << (index % 4 * 2));
        if ((state & 1) != 0 || (isInstance && state != 0)) continue;
        MakeValue(heap, shape->Type[index], depth, value);
        memcpy(table + stateBytes + shape->Place[index], value, BytesOf(shape->Type[index]));
    }
    Add(piece, table, shape->ValueBytes);
    free(table);
}

static void AddClassPart(PIECE *piece, SHAPE *shape, unsigned depth)
{
    PIECE part = { 0 }, heap = { 0 }, names = { 0 }, set = { 0 }, lookup = { 0 };
    unsigned index;
    DWORD room = 0, name;
    shape->Count = Chance(PROPERTIES_AT_MOST + 1);
    shape->Ancestors = Chance(4);
    AddNumber(&names, 0, 4);
    for (index = 0; index < shape->Ancestors; index++) {
        DWORD place = AddText(&names);
        AddNumber(&names, names.Count - place, 4);
    }
    SetNumber(&names, 0, names.Count);
    name = Chance(8) == 0 ? 0xFFFFFFFFu : AddName(&heap);
    AddQualifierSet(&set, &heap, depth);
    for (index = 0; index < shape->Count; index++) {
        PIECE property = { 0 };
        DWORD propertyName = AddName(&heap);
        shape->Type[index] = ChanceType();
        shape->Place[index] = room;
        room += BytesOf(shape->Type[index]);
        AddNumber(&property, shape->Type[index] | (Chance(2) ? 0x4000u : 0), 4);
        AddNumber(&property, index, 2);
        AddNumber(&property, shape->Place[index], 4);
        AddNumber(&property, Chance(16) == 0 ? 0xFFFFFFFFu >> Chance(8) : Chance(shape->Ancestors + 1), 4);
        AddQualifierSet(&property, &heap, depth);
        AddNumber(&lookup, propertyName, 4);
        AddNumber(&lookup, Add(&heap, property.Bytes, property.Count), 4);
        Empty(&property);
    }
    shape->ValueBytes = (shape->Count + 3) / 4 + room;

    AddNumber(&part, 0, 4);
    AddNumber(&part, Chance(256), 1);
    AddNumber(&part, name, 4);
    AddNumber(&part, shape->ValueBytes, 4);
    Add(&part, names.Bytes, names.Count);
    Add(&part, set.Bytes, set.Count);
    AddNumber(&part, shape->Count, 4);
    Add(&part, lookup.Bytes, lookup.Count);
    AddValues(&part, shape, &heap, FALSE, depth);
    AddHeap(&part, &heap);
    SetNumber(&part, 0, part.Count);
    Add(piece, part.Bytes, part.Count);
    Empty(&part); Empty(&heap); Empty(&names); Empty(&set); Empty(&lookup);
}

static void AddInstancePart(PIECE *piece, const SHAPE *shape, unsigned depth)
{
    PIECE part = { 0 }, heap = { 0 }, sets = { 0 };
    unsigned index;
    AddNumber(&part, 0, 4);
    AddNumber(&part, Chance(256), 1);
    AddNumber(&part, AddName(&heap), 4);
    AddValues(&part, shape, &heap, TRUE, depth);
    AddQualifierSet(&sets, &heap, depth);
    if (Chance(2) == 0) {
        AddNumber(&sets, 1, 1);
    } else {
        AddNumber(&sets, 2, 1);
        for (index = 0; index < shape->Count; index++) AddQualifierSet(&sets, &heap, depth);
    }
    Add(&part, sets.Bytes, sets.Count);
    AddHeap(&part, &heap);
    SetNumber(&part, 0, part.Count);
    Add(piece, part.Bytes, part.Count);
    Empty(&part); Empty(&heap); Empty(&sets);
}

static void AddMethodPart(PIECE *piece, unsigned ancestors, unsigned depth)
{
    PIECE part = { 0 }, heap = { 0 };
    unsigned count = Chance(3) == 0 ? 1 + Chance(3) : 0, index;
    AddNumber(&part, 0, 4);
    AddNumber(&part, count, 2);
    AddNumber(&part, Chance(256), 2);
    for (index = 0; index < count; index++) {
        PIECE set = { 0 };
        DWORD qualifiers = 0xFFFFFFFFu, name = AddName(&heap);
        if (Chance(2) == 0) {
            AddQualifierSet(&set, &heap, depth);
            qualifiers = Add(&heap, set.Bytes, set.Count);
            Empty(&set);
        }
        AddNumber(&part, name, 4);
        AddNumber(&part, qualifiers != 0xFFFFFFFFu ? 0x20 : 0, 4);
        AddNumber(&part, Chance(ancestors + 1), 4);
        AddNumber(&part, qualifiers, 4);
        AddNumber(&part, AddInHeap(&heap, 13, depth), 4);
        AddNumber(&part, AddInHeap(&heap, 13, depth), 4);
    }
    AddHeap(&part, &heap);
    SetNumber(&part, 0, part.Count);
    Add(piece, part.Bytes, part.Count);
    Empty(&part); Empty(&heap);
}

static void AddObject(PIECE *piece, unsigned depth)
{
    BOOL isClass = Chance(4) == 0, isDecorated = Chance(2);
    SHAPE shape;
    unsigned half;
    AddNumber(piece, (isClass ? 1u : 2u) | (isDecorated ? 4u : 0) | (Chance(2) ? 0x40u : 0), 1);
    if (isDecorated) { AddText(piece); AddText(piece); }
    if (!isClass) {
        AddClassPart(piece, &shape, depth);
        AddInstancePart(piece, &shape, depth);
        return;
    }
    for (half = 0; half < 2; half++) {
        AddClassPart(piece, &shape, depth);
        AddMethodPart(piece, shape.Ancestors, depth);
    }
}

/*---------------------------------------------------------------------------
  The reader: Windows 2000's (wbemcomn.dll 1.50.1085.100), whose functions the names in
  the comments are. It adds up what it reads, so that nothing is left out.
---------------------------------------------------------------------------*/
static unsigned long g_sum;
static const char *const kKnown[11] = { "\"", "key", "", "read", "write", "volatile", "provider", "dynamic", "cimwin32", "DWORD", "CIMTYPE" };

static DWORD Number(const BYTE *bytes) { DWORD number; memcpy(&number, bytes, 4); return number; }
static void  Touch(const BYTE *bytes, DWORD count) { while (count-- != 0) g_sum += *bytes++; }

static DWORD ReadText(const BYTE *text)                                 /* CCompressedString::GetLength */
{
    DWORD at = 1;
    if (text[0] == 1) { while (text[at] != 0 || text[at + 1] != 0) { g_sum += text[at]; at += 2; } return at + 2; }
    while (text[at] != 0) g_sum += text[at++];
    return at + 1;
}
typedef struct { const BYTE *Bytes; DWORD Whole; } HEAP;
static HEAP ReadHeap(const BYTE *head)                                  /* CFastHeap::SetData, GetLength */
{
    HEAP heap;
    DWORD bytes = Number(head);
    heap.Bytes = head + ((bytes & 0x80000000u) != 0 ? 4 : 12);
    heap.Whole = (DWORD)(heap.Bytes - head) + (bytes & 0x7FFFFFFFu);
    if ((bytes & 0x80000000u) == 0) Touch(heap.Bytes, Number(head + 4));
    return heap;
}
static void ReadName(const HEAP *heap, DWORD name)                      /* CFastHeap::ResolveString */
{
    if ((name & 0x80000000u) != 0) g_sum += (unsigned long)kKnown[name & 0x7FFFFFFFu][0]; else ReadText(heap->Bytes + name);
}

static void ReadObject(const BYTE *block);
static void ReadInHeap(const HEAP *heap, DWORD type, DWORD place)       /* CEmbeddedObject::GetEmbedded: a copy */
{
    DWORD bytes;
    BYTE *copy;
    if ((type & 0xFFF) != 13) { ReadName(heap, place); return; }
    bytes = Number(heap->Bytes + place);
    if (bytes == 0) return;
    copy = (BYTE *)malloc(bytes);
    memcpy(copy, heap->Bytes + place + 4, bytes);
    ReadObject(copy);
    free(copy);
}
static void ReadValue(const HEAP *heap, DWORD type, const BYTE *value)
{
    DWORD one = type & 0xFFF, count, index;
    const BYTE *list;
    if ((type & 0x2000) == 0) {
        if (IsPlace(one)) ReadInHeap(heap, one, Number(value)); else Touch(value, BytesOf(one));
        return;
    }
    list = heap->Bytes + Number(value);
    count = Number(list);
    for (index = 0; index < count; index++) {
        const BYTE *element = list + 4 + index * BytesOf(one);
        if (IsPlace(one)) ReadInHeap(heap, one, Number(element)); else Touch(element, BytesOf(one));
    }
}
static DWORD ReadQualifiers(const BYTE *set, const HEAP *heap)          /* CBasicQualifierSet */
{
    DWORD bytes = Number(set), at = 4;
    while (at < bytes) {
        DWORD name = Number(set + at), type = Number(set + at + 5);
        if (name != 0xFFFFFFFFu) { ReadName(heap, name); ReadValue(heap, type, set + at + 9); }
        at += 9 + BytesOf(type);
    }
    return bytes;
}

typedef struct { HEAP Heap; const BYTE *Lookup, *Names; DWORD Count, ValueBytes, Whole; } READ_CLASS;

static void ReadAncestor(const READ_CLASS *class, int fromLast)         /* CCompressedStringList::GetAtFromLast */
{
    const BYTE *behind = class->Names + Number(class->Names), *text = NULL;
    int step;
    if (Number(class->Names) != 4) text = behind - 4 - Number(behind - 4);
    for (step = 0; step < fromLast && text != NULL; step++) text = text == class->Names + 4 ? NULL : text - 4 - Number(text - 4);
    if (text != NULL) ReadText(text);                                   /* otherwise it is from the class itself */
}
static BOOL HasState(const BYTE *values, DWORD number, DWORD bit) { return values[number / 4] >> (number % 4 * 2 + bit) & 1; }

static void ReadClassPart(const BYTE *part, READ_CLASS *class)          /* CClassPart::SetData */
{
    const BYTE *set, *values, *text;
    DWORD index;
    class->Whole = Number(part);
    class->ValueBytes = Number(part + 9);
    class->Names = part + 13;
    set = class->Names + Number(class->Names);
    class->Count = Number(set + Number(set));
    class->Lookup = set + Number(set) + 4;
    values = class->Lookup + class->Count * 8;
    class->Heap = ReadHeap(values + class->ValueBytes);
    if (Number(part + 5) != 0xFFFFFFFFu) ReadName(&class->Heap, Number(part + 5));
    for (text = class->Names + 4; text < class->Names + Number(class->Names); ) text += ReadText(text) + 4;
    ReadQualifiers(set, &class->Heap);
    for (index = 0; index < class->Count; index++) {
        const BYTE *property = class->Heap.Bytes + Number(class->Lookup + index * 8 + 4);
        DWORD number = property[4] | (DWORD)property[5] << 8;
        ReadName(&class->Heap, Number(class->Lookup + index * 8));
        ReadAncestor(class, Number(property + 10));
        ReadQualifiers(property + 14, &class->Heap);
        if (!HasState(values, number, 0)) ReadValue(&class->Heap, Number(property), values + (class->Count + 3) / 4 + Number(property + 6));
        else g_sum += HasState(values, number, 1);
    }
}
static void ReadInstancePart(const BYTE *part, const READ_CLASS *class) /* CInstancePart::SetData */
{
    const BYTE *values = part + 9, *set = values + class->ValueBytes, *sets = set + Number(set), *at = sets + 1;
    DWORD index;
    HEAP heap;
    for (index = 0; *sets != 1 && index < class->Count; index++) at += Number(at);
    heap = ReadHeap(at);
    if (Number(part + 5) != 0xFFFFFFFFu) ReadName(&heap, Number(part + 5));
    ReadQualifiers(set, &heap);
    for (at = sets + 1, index = 0; *sets != 1 && index < class->Count; index++) at += ReadQualifiers(at, &heap);
    for (index = 0; index < class->Count; index++) {
        const BYTE *property = class->Heap.Bytes + Number(class->Lookup + index * 8 + 4);
        DWORD number = property[4] | (DWORD)property[5] << 8;
        if (!HasState(values, number, 0) && !HasState(values, number, 1))
            ReadValue(&heap, Number(property), values + (class->Count + 3) / 4 + Number(property + 6));
    }
}
static DWORD ReadMethodPart(const BYTE *part, const READ_CLASS *class)  /* CMethodPart */
{
    DWORD count = part[4] | (DWORD)part[5] << 8, index;
    HEAP heap = ReadHeap(part + 8 + count * 24);
    for (index = 0; index < count; index++) {
        const BYTE *method = part + 8 + index * 24;
        ReadName(&heap, Number(method));
        ReadAncestor(class, Number(method + 8));
        if ((method[4] & 0x20) != 0 && Number(method + 12) != 0xFFFFFFFFu) ReadQualifiers(heap.Bytes + Number(method + 12), &heap);
        ReadInHeap(&heap, 13, Number(method + 16));
        ReadInHeap(&heap, 13, Number(method + 20));
    }
    return Number(part);
}
static void ReadObject(const BYTE *block)                               /* CWbemObject::CreateFromMemory */
{
    const BYTE *part = block + 1;
    READ_CLASS class;
    unsigned half;
    if ((block[0] & 4) != 0) { part += ReadText(part); part += ReadText(part); }
    if ((block[0] & 3) != 1) {
        ReadClassPart(part, &class);
        ReadInstancePart(part + class.Whole, &class);
        return;
    }
    for (half = 0; half < 2; half++) {
        ReadClassPart(part, &class);
        part += class.Whole;
        part += ReadMethodPart(part, &class);
    }
}

/*---------------------------------------------------------------------------
  The checks.
---------------------------------------------------------------------------*/
/* The answer for a copy in memory of exactly its size; with `isRead` a taken one is read. */
static BOOL IsTaken(const BYTE *bytes, DWORD count, BOOL isRead)
{
    BYTE *copy = (BYTE *)malloc(count != 0 ? count : 1);
    BOOL isTaken;
    memcpy(copy, bytes, count);
    isTaken = IsObjectBlock(copy, count);
    if (isTaken && isRead) ReadObject(copy);
    free(copy);
    return isTaken;
}

static void CheckObjects(unsigned rounds)
{
    unsigned round, change;
    unsigned long taken = 0, tried = 0;
    for (round = 0; round < rounds; round++) {
        PIECE object = { 0 };
        DWORD cut, decoration;
        AddObject(&object, Chance(4));
        Check(IsTaken(object.Bytes, object.Count, TRUE), "an object is taken", round);
        decoration = DecorationBytes(object.Bytes, object.Count);
        Check(decoration != 0 && decoration < object.Count, "it says where it comes from", round);
        if (object.Count < 3000)
            for (cut = 0; cut < object.Count; cut++)
                if (IsTaken(object.Bytes, cut, FALSE)) { Check(FALSE, "one cut short is refused", cut); break; }
        Check(TRUE, "one cut short is refused", round);
        for (change = 0; change < 60; change++) {
            BYTE *changed = (BYTE *)malloc(object.Count);
            unsigned count = 1 + Chance(3);
            memcpy(changed, object.Bytes, object.Count);
            while (count-- != 0) {
                DWORD place = Chance(object.Count);
                switch (Chance(5)) {
                case 0:  changed[place] ^= (BYTE)(1u << Chance(8)); break;
                case 1:  changed[place] = (BYTE)Chance(256); break;
                case 2:  changed[place] = 0xFF; break;
                case 3:  changed[place] = (BYTE)(changed[place] + 1 - Chance(3)); break;
                default: if (place + 4 <= object.Count) { DWORD number = Chance(object.Count + 8); memcpy(changed + place, &number, 4); }
                }
            }
            tried++;
            if (IsTaken(changed, object.Count, TRUE)) taken++;
            g_checks++;                                     /* the sanitizers would have ended this */
            free(changed);
        }
        Empty(&object);
    }
    Check(taken > tried / 50 && taken < tried, "some changes do no harm, others do", taken);
}

/* The smallest instance: no properties. `heap` becomes the heap of its class. */
static void MakeInstance(PIECE *piece, const PIECE *heap, const PIECE *lookup, const PIECE *values)
{
    PIECE part = { 0 };
    DWORD count = lookup->Count / 8;
    AddNumber(piece, 2, 1);
    AddNumber(&part, 0, 4); AddNumber(&part, 0, 1); AddNumber(&part, 0xFFFFFFFFu, 4); AddNumber(&part, values->Count, 4);
    AddNumber(&part, 4, 4);                                             /* no ancestors  */
    AddNumber(&part, 4, 4);                                             /* no qualifiers */
    AddNumber(&part, count, 4);
    Add(&part, lookup->Bytes, lookup->Count);
    Add(&part, values->Bytes, values->Count);
    AddNumber(&part, heap->Count | 0x80000000u, 4);
    Add(&part, heap->Bytes, heap->Count);
    SetNumber(&part, 0, part.Count);
    Add(piece, part.Bytes, part.Count);
    part.Count = 0;
    AddNumber(&part, 0, 4); AddNumber(&part, 0, 1); AddNumber(&part, 0xFFFFFFFFu, 4);
    while (part.Count < 9 + values->Count) AddNumber(&part, 0xFF, 1);   /* every value: none, the class's */
    AddNumber(&part, 4, 4); AddNumber(&part, 1, 1); AddNumber(&part, 0x80000000u, 4);
    SetNumber(&part, 0, part.Count);
    Add(piece, part.Bytes, part.Count);
    Empty(&part);
}

/* An instance with one property of `type`, whose value in the class is `value`. */
static void MakeWithValue(PIECE *piece, PIECE *heap, DWORD type, DWORD value)
{
    PIECE lookup = { 0 }, values = { 0 };
    AddNumber(&lookup, 0x80000001u, 4);
    AddNumber(&lookup, heap->Count, 4);
    AddNumber(heap, type, 4); AddNumber(heap, 0, 2); AddNumber(heap, 0, 4); AddNumber(heap, 0, 4); AddNumber(heap, 4, 4);
    AddNumber(&values, 0, 1);
    AddNumber(&values, value, 4);
    AddNumber(&values, 0, 4);
    MakeInstance(piece, heap, &lookup, &values);
    Empty(&lookup); Empty(&values);
}

static BOOL IsWithValueTaken(PIECE *heap, DWORD type, DWORD value)
{
    PIECE object = { 0 };
    BOOL isTaken;
    MakeWithValue(&object, heap, type, value);
    isTaken = IsTaken(object.Bytes, object.Count, TRUE);
    Empty(&object);
    Empty(heap);
    return isTaken;
}

/* A class with one method, whose qualifier set is `bytes` long, and in the end of the
   object only the first `there` bytes of it. */
static BOOL IsCutQualifierTaken(DWORD bytes, DWORD there)
{
    PIECE object = { 0 }, part = { 0 }, nothing = { 0 }, minimal = { 0 }, set = { 0 };
    DWORD classBytes;
    BOOL isTaken;
    MakeInstance(&minimal, &nothing, &nothing, &nothing);
    classBytes = Number(minimal.Bytes + 1);
    AddNumber(&object, 1, 1);
    Add(&object, minimal.Bytes + 1, classBytes);
    AddNumber(&object, 12, 4); AddNumber(&object, 0, 4); AddNumber(&object, 0x80000000u, 4);    /* no methods */
    Add(&object, minimal.Bytes + 1, classBytes);
    AddNumber(&set, bytes, 4);
    AddNumber(&set, 0x80000001u, 4); AddNumber(&set, 0, 1); AddNumber(&set, 19, 4); AddNumber(&set, 7, 4);
    AddNumber(&part, 0, 4); AddNumber(&part, 1, 4);
    AddNumber(&part, 0x80000001u, 4); AddNumber(&part, 0x20, 4); AddNumber(&part, 0, 4);
    AddNumber(&part, 4, 4); AddNumber(&part, 0, 4); AddNumber(&part, 0, 4);
    AddNumber(&part, (4 + there) | 0x80000000u, 4);
    AddNumber(&part, 0, 4);                                             /* no object: its input and output */
    Add(&part, set.Bytes, there);
    SetNumber(&part, 0, part.Count);
    Add(&object, part.Bytes, part.Count);
    isTaken = IsTaken(object.Bytes, object.Count, TRUE);
    Empty(&object); Empty(&part); Empty(&minimal); Empty(&set);
    return isTaken;
}

/* `count` properties, and no room for their two bits each. */
static BOOL IsWithoutBitsTaken(DWORD count, DWORD valueBytes)
{
    PIECE object = { 0 }, heap = { 0 }, lookup = { 0 }, values = { 0 };
    DWORD index;
    BOOL isTaken;
    AddNumber(&heap, 17, 4); AddNumber(&heap, 0, 2); AddNumber(&heap, 0, 4); AddNumber(&heap, 0, 4); AddNumber(&heap, 4, 4);
    for (index = 0; index < count; index++) { AddNumber(&lookup, 0x80000001u, 4); AddNumber(&lookup, 0, 4); }
    for (index = 0; index < valueBytes; index++) AddNumber(&values, 0, 1);
    MakeInstance(&object, &heap, &lookup, &values);
    isTaken = IsTaken(object.Bytes, object.Count, TRUE);
    Empty(&object); Empty(&heap); Empty(&lookup); Empty(&values);
    return isTaken;
}

/* `depth` objects in each other, each named `times` times in a list. */
static BOOL AreNestedTaken(unsigned depth, unsigned times)
{
    PIECE inner = { 0 }, nothing = { 0 };
    BOOL isTaken;
    MakeInstance(&inner, &nothing, &nothing, &nothing);
    while (depth-- != 0) {
        PIECE heap = { 0 }, outer = { 0 };
        DWORD place = AddNumber(&heap, inner.Count, 4), list;
        unsigned index;
        Add(&heap, inner.Bytes, inner.Count);
        list = AddNumber(&heap, times, 4);
        for (index = 0; index < times; index++) AddNumber(&heap, place, 4);
        MakeWithValue(&outer, &heap, 0x200D, list);
        Empty(&heap);
        Empty(&inner);
        inner = outer;
    }
    isTaken = IsTaken(inner.Bytes, inner.Count, FALSE);
    Empty(&inner);
    return isTaken;
}

static void CheckHarm(void)
{
    PIECE heap = { 0 }, object = { 0 };
    clock_t begin;
    DWORD number;
    Check(!IsObjectBlock((const BYTE *)"", 0), "nothing at all", 0);
    Check(IsWithValueTaken(&heap, 19, 5), "a number", 0);
    AddText(&heap); Check(IsWithValueTaken(&heap, 8, 0), "a text", 0);
    for (number = 0; number < 14; number++) Check(IsWithValueTaken(&heap, 8, 0x80000000u + number) == (number < 11), "a text every system knows", number);
    Check(!IsWithValueTaken(&heap, 8, 0xFFFFFFFFu), "a text that is nowhere", 0);
    Check(!IsWithValueTaken(&heap, 8, 18), "a text behind the heap", 0);
    Check(!IsWithValueTaken(&heap, 8, 0x7FFFFFFFu), "a text far away", 0);
    AddNumber(&heap, 2, 1); AddNumber(&heap, 0, 4); Check(!IsWithValueTaken(&heap, 8, 0), "a text of no kind", 0);
    AddNumber(&heap, 0x41414100u, 4); Check(IsWithValueTaken(&heap, 8, 0), "a text whose end is in what follows", 0);
    Add(&heap, "\0ABCDEFG", 8); MakeWithValue(&object, &heap, 8, heap.Count + 14 + 4); Check(!IsTaken(object.Bytes, object.Count, TRUE), "a text at the end of the heap", 0);
    Empty(&heap); Empty(&object);
    AddNumber(&heap, 0x40000001u, 4); Check(!IsWithValueTaken(&heap, 0x2013, 0), "a list whose length wraps around", 0);
    AddNumber(&heap, 0x20000001u, 4); Check(!IsWithValueTaken(&heap, 0x2015, 0), "... of long numbers", 0);
    AddNumber(&heap, 0, 4); Check(IsWithValueTaken(&heap, 0x2013, 0), "a list with nothing in it", 0);
    AddNumber(&heap, 0, 4); Check(IsWithValueTaken(&heap, 13, 0), "no object", 0);
    AddNumber(&heap, 0xFFFFFFF0u, 4); Check(!IsWithValueTaken(&heap, 13, 0), "an object whose length wraps around", 0);
    for (number = 0; number < 0x100; number++) {
        BOOL isKnown = BytesOf(number) != 0;
        AddNumber(&heap, 0, 4);
        Check(IsWithValueTaken(&heap, number, 0) == isKnown, "the types", number);
        AddNumber(&heap, 0, 4);
        Check(IsWithValueTaken(&heap, 0x2000u | number, 0) == isKnown, "... and lists of them", number);
    }
    for (number = 4; number <= 17; number++) Check(IsCutQualifierTaken(number, number) == (number == 4 || number == 17), "a qualifier cut short", number);
    for (number = 4; number < 17; number++) Check(!IsCutQualifierTaken(17, number), "... by the end of the object", number);
    for (number = 0; number < 6; number++) Check(IsWithoutBitsTaken(16, number) == (number == 5), "no room for the properties' bits", number);
    Check(AreNestedTaken(20, 1), "twenty objects in each other", 0);
    Check(!AreNestedTaken(30, 1), "thirty", 0);
    begin = clock();
    Check(!AreNestedTaken(12, 1000), "lists that name one object a thousand times", 0);
    Check((clock() - begin) / CLOCKS_PER_SEC < 5, "... are refused soon", (unsigned long)((clock() - begin) / CLOCKS_PER_SEC));
    {
        BYTE *large = (BYTE *)calloc(1, OBJECT_BYTES_AT_MOST + 1);
        large[0] = 2;
        Check(!IsObjectBlock(large, OBJECT_BYTES_AT_MOST + 1), "one that is too large", 0);
        Check(!IsObjectBlock(large, OBJECT_BYTES_AT_MOST), "zeros", 0);
        free(large);
    }
}

int main(int argc, char **argv)
{
    unsigned rounds = argc > 1 ? (unsigned)strtoul(argv[1], NULL, 0) : 100;
    g_seed = argc > 2 ? (unsigned)strtoul(argv[2], NULL, 0) : 1;
    CheckHarm();
    CheckObjects(rounds);
    printf("RESULT %lu %lu\n", g_checks, g_failures);
    return 0;
}
