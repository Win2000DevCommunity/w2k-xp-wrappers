/*===========================================================================
  exwmiprv_objectblock.c -- a WMI object as a piece of memory, looked through
                            before Windows 2000's WMI reads it.

  WHY
  ---
  A class or an instance of WMI's is one block of memory, and the same block goes
  to other programs and other computers. It is full of places: at this offset is the
  name, so many bytes from here begins the next part. Windows 2000 reads a block
  that has come from elsewhere and believes every one of them; since its Service
  Pack 2 Windows XP looks first. With Windows XP's forwarded events (fwdprov.dll)
  such blocks come from any computer whose user the system knows, into a program
  that may do everything. So here, too, nothing is read that has not been looked
  through: every place a block names has to be in it, with all that is said to be
  there. What a block means does not matter, only that reading it stays inside.

  THE BLOCK
  ---------
  (Microsoft's "[MS-WMIO]: Windows Management Instrumentation Encoding Version 1.0",
  and Windows 2000's wbemcomn.dll, which reads it.) Numbers are unaligned, the lowest
  byte first.

    object       flags (1): 1 a class or 2 an instance, 4 with a decoration
                 decoration: the text of the computer's name, that of the namespace's
                 an instance: class part, instance part
                 a class: class part and method part of its parent, then its own
                 behind it, where the block is longer: the memory the object has had to
                 spare, which nobody reads
    class part   bytes of it all (4), reserved (1), its name (4), bytes of its values (4)
                 its ancestors: bytes (4), then each one's text and how long that is (4)
                 qualifier set
                 number of properties (4), then for each its name (4) and what it is (4),
                 a place in the heap: type (4), number (2), place of its value (4),
                 ancestor it is from (4), qualifier set
                 the values: two bits for each property -- it has none; it is
                 inherited --, then the values, each at the place its property says
                 heap
    instance     bytes of it all (4), flags (1), its class's name (4)
    part         values, as many bytes as in the class part
                 qualifier set
                 the properties' qualifiers: 1 there are none, 2 a set for each
                 heap
    method part  bytes of it all (4), number of methods (2), unused (2)
                 for each: its name (4), flags (1), unused (3), ancestor (4), and in the
                 heap its qualifier set (4), its input (4) and output (4), objects
                 heap
    heap         bytes of it (4) with the highest bit set, then they; or, as Windows 2000
                 has it while an object is written to, room (4), used (4), unused (4)
    qualifier    bytes of it all (4), then for each its name (4), flavor (1), type (4)
    set          and value
    text         0 and one byte for each character, or 1 and two, up to a zero
    name         the place of a text in the heap, or with the highest bit set the number
                 of one of eleven texts every system knows; -1 is none
    value        a number, or the place in the heap of a text, of an object -- its bytes
                 (4) and its block -- or of a list: how many (4), and then they
===========================================================================*/
#include "exwmiprv_objectblock.h"

/* The part of the block that something has to stay in: a part of the object, or its heap. */
typedef struct { const BYTE *Start; DWORD Bytes; } REGION;

/* What is left of the patience with one block. In an object that WMI has made nothing is
   there twice, so the number of its bytes is more than enough; in one made to do harm each
   list may name the same object a thousand times, and that one the next. */
typedef struct { DWORD Steps; DWORD Depth; } PATIENCE;
#define STEPS_FOR(bytes)                (8u * (bytes) + 1024u)
#define OBJECTS_IN_OBJECTS              24u

#define NOWHERE                         0xFFFFFFFFu
#define KNOWN_TEXT                      0x80000000u     /* a name: the number of a text every system has */
#define KNOWN_TEXTS                     11u
#define SHORT_HEAP                      0x80000000u     /* a heap's first number: there is no other one   */
#define OBJECT_KIND                     0x03u
#define KIND_CLASS                      0x01u
#define KIND_INSTANCE                   0x02u
#define IS_DECORATED                    0x04u

#define TYPE_OF_ONE                     0x0FFFu
#define TYPE_IS_LIST                    0x2000u
#define TYPE_TEXT                       8u
#define TYPE_OBJECT                     13u
#define TYPE_DATETIME                   101u
#define TYPE_REFERENCE                  102u

#define CLASS_HEADER_BYTES              13u
#define INSTANCE_HEADER_BYTES           9u
#define METHOD_HEADER_BYTES             8u
#define METHOD_BYTES                    24u
#define LOOKUP_BYTES                    8u
#define PROPERTY_BYTES                  14u             /* before its qualifier set */
#define QUALIFIER_BYTES                 9u              /* before its value         */

static DWORD NumberAt(const BYTE *bytes) { return bytes[0] | (DWORD)bytes[1] << 8 | (DWORD)bytes[2] << 16 | (DWORD)bytes[3] << 24; }
static BOOL  Fits(const REGION *region, DWORD place, DWORD bytes) { return place <= region->Bytes && bytes <= region->Bytes - place; }

static BOOL Step(PATIENCE *patience, DWORD steps)
{
    if (patience->Steps < steps) return FALSE;
    patience->Steps -= steps;
    return TRUE;
}

/* A length that counts itself stands at `place`; 0: it leads out of the region. */
static DWORD LengthAt(const REGION *region, DWORD place, DWORD atLeast)
{
    DWORD bytes;
    if (!Fits(region, place, 4)) return 0;
    bytes = NumberAt(region->Start + place);
    return bytes >= atLeast && Fits(region, place, bytes) ? bytes : 0;
}

/* The part of the object that begins at `place` with its length. */
static BOOL PartAt(const REGION *region, DWORD place, DWORD atLeast, REGION *part)
{
    part->Bytes = LengthAt(region, place, atLeast);
    if (part->Bytes == 0) return FALSE;
    part->Start = region->Start + place;
    return TRUE;
}

/* The bytes of the text at `place`, with what is before and behind it; 0: it is none. */
static DWORD TextBytes(const REGION *region, DWORD place)
{
    const BYTE *text;
    DWORD room, at;
    if (!Fits(region, place, 2)) return 0;
    text = region->Start + place;
    room = region->Bytes - place;
    if (text[0] > 1) return 0;
    if (text[0] == 0) {
        for (at = 1; at < room; at++) if (text[at] == 0) return at + 1;
    } else {
        for (at = 1; at + 1 < room; at += 2) if (text[at] == 0 && text[at + 1] == 0) return at + 2;
    }
    return 0;
}

static BOOL IsName(PATIENCE *patience, const REGION *heap, DWORD name)
{
    DWORD bytes;
    if ((name & KNOWN_TEXT) != 0) return (name & ~KNOWN_TEXT) < KNOWN_TEXTS;
    bytes = TextBytes(heap, name);
    return bytes != 0 && Step(patience, bytes);
}

/*---------------------------------------------------------------------------
  Values.
---------------------------------------------------------------------------*/
static BOOL IsObject(PATIENCE *patience, const REGION *region);

static BOOL IsInHeap(DWORD type)                /* of one value: its place is written, not itself */
{
    return type == TYPE_TEXT || type == TYPE_OBJECT || type == TYPE_DATETIME || type == TYPE_REFERENCE;
}

/* The bytes of a value where it is written; 0: there is no such type. */
static DWORD ValueBytes(DWORD type)
{
    if ((type & TYPE_IS_LIST) != 0) return ValueBytes(type & TYPE_OF_ONE) != 0 ? 4 : 0;
    switch (type & TYPE_OF_ONE) {
    case 16: case 17:                               return 1;       /* 8 bits             */
    case 2: case 18: case 11: case 103:             return 2;       /* 16, truth, char16  */
    case 3: case 19: case 4:                        return 4;       /* 32, real32         */
    case 20: case 21: case 5:                       return 8;       /* 64, real64         */
    case TYPE_TEXT: case TYPE_OBJECT: case TYPE_DATETIME: case TYPE_REFERENCE: return 4;
    default:                                        return 0;
    }
}

static BOOL IsOneInHeap(PATIENCE *patience, const REGION *heap, DWORD type, DWORD place)
{
    REGION object;
    BOOL isObject;
    if (type != TYPE_OBJECT) return IsName(patience, heap, place);
    if (!Fits(heap, place, 4)) return FALSE;
    object.Start = heap->Start + place + 4;
    object.Bytes = NumberAt(heap->Start + place);
    if (!Fits(heap, place + 4, object.Bytes)) return FALSE;
    if (object.Bytes == 0) return TRUE;                             /* no object */
    if (patience->Depth == 0) return FALSE;
    patience->Depth--;
    isObject = IsObject(patience, &object);
    patience->Depth++;
    return isObject;
}

/* The value written at `value`, of a type that ValueBytes knows. */
static BOOL IsValue(PATIENCE *patience, const REGION *heap, DWORD type, const BYTE *value)
{
    DWORD one = type & TYPE_OF_ONE, place, count, bytes = ValueBytes(one), index;
    if (!Step(patience, 1)) return FALSE;
    if ((type & TYPE_IS_LIST) == 0) return !IsInHeap(one) || IsOneInHeap(patience, heap, one, NumberAt(value));
    place = NumberAt(value);
    if (!Fits(heap, place, 4)) return FALSE;
    count = NumberAt(heap->Start + place);
    place += 4;
    if (count > (heap->Bytes - place) / bytes) return FALSE;
    if (!IsInHeap(one)) return TRUE;
    for (index = 0; index < count; index++)
        if (!Step(patience, 1) || !IsOneInHeap(patience, heap, one, NumberAt(heap->Start + place + index * bytes))) return FALSE;
    return TRUE;
}

/* The bytes of the qualifier set at `place`, whose texts are in `heap`; 0: it is none. */
static DWORD QualifierSetBytes(PATIENCE *patience, const REGION *region, DWORD place, const REGION *heap)
{
    DWORD bytes = LengthAt(region, place, 4), at;
    const BYTE *set;
    if (bytes == 0 || !Step(patience, 1)) return 0;
    set = region->Start + place;
    for (at = 4; at < bytes; ) {
        DWORD name, type, valueBytes;
        if (bytes - at < QUALIFIER_BYTES) return 0;
        name = NumberAt(set + at);
        type = NumberAt(set + at + 5);
        valueBytes = ValueBytes(type);
        at += QUALIFIER_BYTES;
        if (valueBytes == 0 || valueBytes > bytes - at) return 0;
        /* one that was deleted has no name, and nobody looks at its value */
        if (name != NOWHERE && (!IsName(patience, heap, name) || !IsValue(patience, heap, type, set + at))) return 0;
        at += valueBytes;
    }
    return bytes;
}

/* The heap that begins at `place`; 0, or its bytes with the numbers before it. */
static DWORD HeapBytes(const REGION *region, DWORD place, REGION *heap)
{
    DWORD head, bytes;
    if (!Fits(region, place, 4)) return 0;
    bytes = NumberAt(region->Start + place);
    head = 4;
    if ((bytes & SHORT_HEAP) == 0) {
        head = 12;
        if (!Fits(region, place, head) || NumberAt(region->Start + place + 4) > bytes) return 0;
    }
    bytes &= ~SHORT_HEAP;
    if (!Fits(region, place + head, bytes)) return 0;
    heap->Start = region->Start + place + head;
    heap->Bytes = bytes;
    return head + bytes;
}

/*---------------------------------------------------------------------------
  The parts.
---------------------------------------------------------------------------*/
typedef struct {
    REGION      Heap;
    const BYTE *Lookup;                         /* the table of the properties */
    DWORD       PropertyCount;
    DWORD       ValueBytes;                     /* with the two bits for each  */
} CLASS_PART;

static DWORD StateBytes(DWORD propertyCount) { return propertyCount / 4 + (propertyCount % 4 != 0); }
static BOOL  StateBit(const BYTE *values, DWORD number, DWORD bit) { return values[number / 4] >> (number % 4 * 2 + bit) & 1; }

/* The values that are there, and not the class's: each is in `values` and what it names in
   `heap`. The properties themselves have been looked at. */
static BOOL AreValues(PATIENCE *patience, const CLASS_PART *class, const BYTE *values, const REGION *heap, BOOL isInstance)
{
    DWORD index;
    for (index = 0; index < class->PropertyCount; index++) {
        const BYTE *property = class->Heap.Start + NumberAt(class->Lookup + index * LOOKUP_BYTES + 4);
        DWORD number = property[4] | (DWORD)property[5] << 8;
        if (StateBit(values, number, 0) || (isInstance && StateBit(values, number, 1))) continue;
        if (!IsValue(patience, heap, NumberAt(property), values + StateBytes(class->PropertyCount) + NumberAt(property + 6))) return FALSE;
    }
    return TRUE;
}

static BOOL AreProperties(PATIENCE *patience, const CLASS_PART *class)
{
    DWORD room = class->ValueBytes - StateBytes(class->PropertyCount), index;
    for (index = 0; index < class->PropertyCount; index++) {
        const BYTE *lookup = class->Lookup + index * LOOKUP_BYTES, *property;
        DWORD place = NumberAt(lookup + 4), bytes, valuePlace;
        if (!IsName(patience, &class->Heap, NumberAt(lookup)) || !Fits(&class->Heap, place, PROPERTY_BYTES)) return FALSE;
        property = class->Heap.Start + place;
        bytes = ValueBytes(NumberAt(property));
        valuePlace = NumberAt(property + 6);
        if (bytes == 0 || valuePlace > room || bytes > room - valuePlace) return FALSE;
        if ((property[4] | (DWORD)property[5] << 8) >= class->PropertyCount) return FALSE;
        if (QualifierSetBytes(patience, &class->Heap, place + PROPERTY_BYTES, &class->Heap) == 0) return FALSE;
    }
    return TRUE;
}

/* The ancestors' names: each is followed by its length, by which they are read backwards.
   (A property may name one that is not there: it is taken to be from the class itself.) */
static BOOL AreAncestors(PATIENCE *patience, const REGION *names)
{
    DWORD at, bytes;
    for (at = 0; at < names->Bytes; at += bytes + 4) {
        bytes = TextBytes(names, at);
        if (bytes == 0 || !Step(patience, bytes) || !Fits(names, at + bytes, 4) || NumberAt(names->Start + at + bytes) != bytes) return FALSE;
    }
    return TRUE;
}

/* The bytes of the class part at `place`; 0: it is none. */
static DWORD ClassPartBytes(PATIENCE *patience, const REGION *region, DWORD place, CLASS_PART *class)
{
    REGION part, names;
    DWORD ancestorBytes, qualifiers, at, bytes, name;
    const BYTE *values;
    if (!PartAt(region, place, CLASS_HEADER_BYTES, &part)) return 0;
    name = NumberAt(part.Start + 5);
    class->ValueBytes = NumberAt(part.Start + 9);

    ancestorBytes = LengthAt(&part, CLASS_HEADER_BYTES, 4);
    if (ancestorBytes == 0) return 0;
    names.Start = part.Start + CLASS_HEADER_BYTES + 4;
    names.Bytes = ancestorBytes - 4;
    if (!AreAncestors(patience, &names)) return 0;

    /* The heap is behind all that names places in it, so it has to be found first. */
    qualifiers = CLASS_HEADER_BYTES + ancestorBytes;
    bytes = LengthAt(&part, qualifiers, 4);
    if (bytes == 0) return 0;
    at = qualifiers + bytes;
    if (!Fits(&part, at, 4)) return 0;
    class->PropertyCount = NumberAt(part.Start + at);
    at += 4;
    if (class->PropertyCount > (part.Bytes - at) / LOOKUP_BYTES) return 0;
    class->Lookup = part.Start + at;
    at += class->PropertyCount * LOOKUP_BYTES;
    if (!Fits(&part, at, class->ValueBytes) || class->ValueBytes < StateBytes(class->PropertyCount)) return 0;
    values = part.Start + at;
    if (HeapBytes(&part, at + class->ValueBytes, &class->Heap) == 0) return 0;

    if (name != NOWHERE && !IsName(patience, &class->Heap, name)) return 0;
    if (QualifierSetBytes(patience, &part, qualifiers, &class->Heap) == 0) return 0;
    if (!AreProperties(patience, class) || !AreValues(patience, class, values, &class->Heap, FALSE)) return 0;
    return part.Bytes;
}

static BOOL IsInstancePart(PATIENCE *patience, const REGION *region, DWORD place, const CLASS_PART *class)
{
    REGION part, heap;
    DWORD qualifiers, at, index, bytes, name;
    BOOL hasSets;
    if (!PartAt(region, place, INSTANCE_HEADER_BYTES, &part)) return FALSE;
    qualifiers = INSTANCE_HEADER_BYTES + class->ValueBytes;             /* its values before that are as many bytes */
    bytes = LengthAt(&part, qualifiers, 4);
    if (bytes == 0) return FALSE;
    at = qualifiers + bytes;
    if (!Fits(&part, at, 1)) return FALSE;
    hasSets = part.Start[at++] != 1;
    for (index = 0; hasSets && index < class->PropertyCount; index++) {
        bytes = LengthAt(&part, at, 4);
        if (bytes == 0) return FALSE;
        at += bytes;
    }
    if (HeapBytes(&part, at, &heap) == 0) return FALSE;

    name = NumberAt(part.Start + 5);
    if (name != NOWHERE && !IsName(patience, &heap, name)) return FALSE;
    bytes = QualifierSetBytes(patience, &part, qualifiers, &heap);
    if (bytes == 0) return FALSE;
    at = qualifiers + bytes + 1;
    for (index = 0; hasSets && index < class->PropertyCount; index++) {
        bytes = QualifierSetBytes(patience, &part, at, &heap);
        if (bytes == 0) return FALSE;
        at += bytes;
    }
    return AreValues(patience, class, part.Start + INSTANCE_HEADER_BYTES, &heap, TRUE);
}

/* The bytes of the method part at `place`; 0: it is none. */
static DWORD MethodPartBytes(PATIENCE *patience, const REGION *region, DWORD place)
{
    REGION part, heap;
    DWORD count, index;
    if (!PartAt(region, place, METHOD_HEADER_BYTES, &part)) return 0;
    count = part.Start[4] | (DWORD)part.Start[5] << 8;
    if (!Fits(&part, METHOD_HEADER_BYTES, count * METHOD_BYTES)) return 0;
    if (HeapBytes(&part, METHOD_HEADER_BYTES + count * METHOD_BYTES, &heap) == 0) return 0;
    for (index = 0; index < count; index++) {
        const BYTE *method = part.Start + METHOD_HEADER_BYTES + index * METHOD_BYTES;
        DWORD qualifiers = NumberAt(method + 12);
        if (!Step(patience, 1) || !IsName(patience, &heap, NumberAt(method))) return 0;
        if (qualifiers != NOWHERE && QualifierSetBytes(patience, &heap, qualifiers, &heap) == 0) return 0;
        if (!IsOneInHeap(patience, &heap, TYPE_OBJECT, NumberAt(method + 16)) ||
            !IsOneInHeap(patience, &heap, TYPE_OBJECT, NumberAt(method + 20))) return 0;
    }
    return part.Bytes;
}

/*---------------------------------------------------------------------------
  The object.
---------------------------------------------------------------------------*/
static BOOL IsObject(PATIENCE *patience, const REGION *region)
{
    DWORD at = DecorationBytes(region->Start, region->Bytes), kind, bytes, half;
    CLASS_PART class;
    if (at == 0 || !Step(patience, 1)) return FALSE;
    kind = region->Start[0] & OBJECT_KIND;
    if (kind == KIND_INSTANCE) {
        bytes = ClassPartBytes(patience, region, at, &class);
        return bytes != 0 && IsInstancePart(patience, region, at + bytes, &class);
    }
    if (kind != KIND_CLASS) return FALSE;
    for (half = 0; half < 2; half++) {
        bytes = ClassPartBytes(patience, region, at, &class);
        if (bytes == 0) return FALSE;
        at += bytes;
        bytes = MethodPartBytes(patience, region, at);
        if (bytes == 0) return FALSE;
        at += bytes;
    }
    return TRUE;
}

DWORD DecorationBytes(const BYTE *block, DWORD bytes)
{
    REGION region = { block, bytes };
    DWORD computer, space;
    if (bytes == 0) return 0;
    if ((block[0] & IS_DECORATED) == 0) return 1;
    computer = TextBytes(&region, 1);
    space = computer != 0 ? TextBytes(&region, 1 + computer) : 0;
    return space != 0 ? 1 + computer + space : 0;
}

BOOL IsObjectBlock(const BYTE *block, DWORD bytes)
{
    REGION region = { block, bytes };
    PATIENCE patience;
    if (bytes > OBJECT_BYTES_AT_MOST) return FALSE;
    patience.Steps = STEPS_FOR(bytes);
    patience.Depth = OBJECTS_IN_OBJECTS;
    return IsObject(&patience, &region);
}
