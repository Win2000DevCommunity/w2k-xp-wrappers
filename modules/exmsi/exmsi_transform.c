/*===========================================================================
  exmsi_transform.c -- the transform that tells a package its Windows version.

  A transform (.mst) is a set of changes to a package's tables that Windows
  Installer applies in memory: the package's file stays as it is. This one
  puts three actions at the beginning of a sequence, which set
        VersionNT, WindowsBuild and ServicePackLevel
  before the package's first condition is looked at -- its launch conditions
  among them. They are custom actions of the kind 51, "set a property".
  (The property table cannot do it: the engine writes the properties of the
  platform over it when it starts. CMsiEngine::DoInitialize,
  CMsiServices::SetPlatformProperties.)

  WHAT A TRANSFORM LOOKS LIKE
  A compound file with one stream for each table that changes, and the two of
  the string pool. Everything below is Windows Installer's own format
  (CMsiDatabase::TransformTable, CTransformStreamRead):
    * a stream's name is the table's, two characters packed into one Unicode
      character, after the character 0x4840 that marks a table;
    * a row to be inserted: a word with the number of columns in its high byte
      and 1 in the low one, then the columns; a string is its number in the
      string pool (0: none), a short integer has 0x8000 added;
    * the string pool: the code page (0: text every code page has), then the
      length of each string and how often it is used; the characters of all
      strings, one after another, are the other stream.
  A package without custom actions has no CustomAction table: the transform
  brings the table along, with the columns every package gives it. In a package
  that has one the engine leaves its own (it applies transforms of the
  compatibility database without minding what exists already).

  Everything here is computation, without Windows; test/host/
  exmsi_transform_hosttest.py reads the result back.
===========================================================================*/
#include "exmsi_private.h"

/* How a column is described in _Columns. */
#define EXM_COLUMN_PERSISTENT  0x0100u
#define EXM_COLUMN_SHORT       0x0400u
#define EXM_COLUMN_STRING      0x0C00u
#define EXM_COLUMN_NULLABLE    0x1000u
#define EXM_COLUMN_KEY         0x2000u

#define EXM_ACTION_SET_PROPERTY  51u          /* CustomAction.Type            */
#define EXM_ACTION_SEQUENCE      1u           /* before any other             */
#define EXM_SHORT_BIAS           0x8000u      /* what is added to an integer  */

#define EXM_TABLE_NAME_MARK      0x4840u
#define EXM_NAME_PAIR            0x3800u      /* + first + second * 64        */
#define EXM_NAME_SINGLE          0x4800u      /* + the last one, when alone   */

#define EXM_POOL_STRINGS         24u

const char *ExmSequenceTable(EXM_SEQUENCE sequence)
{
    return sequence == ExmSequenceExecute ? "InstallExecuteSequence" : "InstallUISequence";
}

const char *ExmSequenceAction(EXM_SEQUENCE sequence)
{
    return sequence == ExmSequenceExecute ? "CostInitialize" : "ExecuteAction";
}

/*---------------------------------------------------------------------------
  The string pool: a number for each string, and how often it is used.
---------------------------------------------------------------------------*/
typedef struct _EXM_STRING_POOL {
    const char *Text[EXM_POOL_STRINGS];
    USHORT      Uses[EXM_POOL_STRINGS];
    ULONG       Count;
    BOOL        IsFull;
} EXM_STRING_POOL;

static BOOL ExmSameText(const char *first, const char *second)
{
    while (*first != 0 && *first == *second) { first++; second++; }
    return *first == *second;
}

static ULONG ExmTextLength(const char *text)
{
    ULONG length = 0;
    while (text[length] != 0) length++;
    return length;
}

/* The string's number, from 1. */
static USHORT ExmPoolString(EXM_STRING_POOL *pool, const char *text)
{
    ULONG i;
    for (i = 0; i < pool->Count; i++) {
        if (ExmSameText(pool->Text[i], text)) {
            pool->Uses[i]++;
            return (USHORT)(i + 1);
        }
    }
    if (pool->Count == EXM_POOL_STRINGS) { pool->IsFull = TRUE; return 0; }
    pool->Text[pool->Count] = text;
    pool->Uses[pool->Count] = 1;
    return (USHORT)++pool->Count;
}

/*---------------------------------------------------------------------------
  Streams.
---------------------------------------------------------------------------*/

/* A character's place in the 64 a stream name is packed from. */
static ULONG ExmNameDigit(char character)
{
    if (character >= '0' && character <= '9') return (ULONG)(character - '0');
    if (character >= 'A' && character <= 'Z') return (ULONG)(character - 'A' + 10);
    if (character >= 'a' && character <= 'z') return (ULONG)(character - 'a' + 36);
    return character == '.' ? 62u : 63u;                       /* and '_' */
}

static void ExmBeginStream(EXM_TRANSFORM_STREAM *stream, const char *table)
{
    ULONG length = 0, i;

    stream->Name[length++] = EXM_TABLE_NAME_MARK;
    for (i = 0; table[i] != 0 && length + 1 < EXM_STREAM_NAME_CAPACITY; i++) {
        if (table[i + 1] != 0) {
            stream->Name[length++] = (WCHAR)(EXM_NAME_PAIR + ExmNameDigit(table[i]) + (ExmNameDigit(table[i + 1]) << 6));
            i++;
        } else {
            stream->Name[length++] = (WCHAR)(EXM_NAME_SINGLE + ExmNameDigit(table[i]));
        }
    }
    stream->Name[length] = 0;
    stream->Bytes = 0;
}

static void ExmPutByte(EXM_TRANSFORM_STREAM *stream, ULONG value)
{
    if (stream->Bytes < EXM_STREAM_BYTES) stream->Data[stream->Bytes] = (BYTE)value;
    stream->Bytes++;                                           /* above the limit: does not fit */
}

static void ExmPutWord(EXM_TRANSFORM_STREAM *stream, ULONG value)
{
    ExmPutByte(stream, value & 0xFFu);
    ExmPutByte(stream, (value >> 8) & 0xFFu);
}

static void ExmPutInteger(EXM_TRANSFORM_STREAM *stream, ULONG value)
{
    ExmPutWord(stream, value + EXM_SHORT_BIAS);
}

static void ExmPutNewRow(EXM_TRANSFORM_STREAM *stream, ULONG columnCount)
{
    ExmPutWord(stream, (columnCount << 8) | 1u);
}

/* The number as text, for the target of an action. */
static const char *ExmNumberText(ULONG number, char text[12])
{
    char *digit = &text[11];
    *digit = 0;
    do { *--digit = (char)('0' + number % 10); number /= 10; } while (number != 0);
    return digit;
}

BOOL ExmBuildTransform(EXM_SEQUENCE sequence, EXM_VERSION version,
                       EXM_TRANSFORM_STREAM streams[EXM_TRANSFORM_STREAMS])
{
    static const struct { const char *Name; ULONG Type; } columns[] = {
        { "Action", EXM_COLUMN_KEY | EXM_COLUMN_STRING | EXM_COLUMN_PERSISTENT | 72 },
        { "Type",   EXM_COLUMN_SHORT | EXM_COLUMN_PERSISTENT | 2 },
        { "Source", EXM_COLUMN_NULLABLE | EXM_COLUMN_STRING | EXM_COLUMN_PERSISTENT | 72 },
        { "Target", EXM_COLUMN_NULLABLE | EXM_COLUMN_STRING | EXM_COLUMN_PERSISTENT | 255 }
    };
    static const char kCustomAction[] = "CustomAction";
    /* The action's name for each property; the log of an installation shows it. */
    static const struct { const char *Action, *Property; } settings[3] = {
        { "ExWrapper.VersionNT",        "VersionNT" },
        { "ExWrapper.WindowsBuild",     "WindowsBuild" },
        { "ExWrapper.ServicePackLevel", "ServicePackLevel" }
    };
    EXM_TRANSFORM_STREAM *poolStream = &streams[0], *dataStream = &streams[1], *tables = &streams[2],
                         *columnList = &streams[3], *actions = &streams[4], *order = &streams[5];
    EXM_STRING_POOL pool;
    char  numberText[3][12];
    ULONG numbers[3], i, k;

    numbers[0] = ExmMajor(version) * 100 + ExmMinor(version);
    numbers[1] = ExmBuild(version);
    numbers[2] = ExmServicePack(version);
    pool.Count  = 0;
    pool.IsFull = FALSE;

    ExmBeginStream(tables, "_Tables");
    ExmPutNewRow(tables, 1);
    ExmPutWord(tables, ExmPoolString(&pool, kCustomAction));

    ExmBeginStream(columnList, "_Columns");
    for (i = 0; i < sizeof(columns) / sizeof(columns[0]); i++) {
        ExmPutNewRow(columnList, 4);
        ExmPutWord(columnList, ExmPoolString(&pool, kCustomAction));
        ExmPutInteger(columnList, i + 1);
        ExmPutWord(columnList, ExmPoolString(&pool, columns[i].Name));
        ExmPutInteger(columnList, columns[i].Type);
    }

    ExmBeginStream(actions, kCustomAction);
    ExmBeginStream(order, ExmSequenceTable(sequence));
    for (i = 0; i < 3; i++) {
        ExmPutNewRow(actions, 4);
        ExmPutWord(actions, ExmPoolString(&pool, settings[i].Action));
        ExmPutInteger(actions, EXM_ACTION_SET_PROPERTY);
        ExmPutWord(actions, ExmPoolString(&pool, settings[i].Property));
        ExmPutWord(actions, ExmPoolString(&pool, ExmNumberText(numbers[i], numberText[i])));

        ExmPutNewRow(order, 3);                                /* Action, Condition, Sequence */
        ExmPutWord(order, ExmPoolString(&pool, settings[i].Action));
        ExmPutWord(order, 0);
        ExmPutInteger(order, EXM_ACTION_SEQUENCE);
    }

    ExmBeginStream(poolStream, "_StringPool");
    ExmBeginStream(dataStream, "_StringData");
    ExmPutWord(poolStream, 0);                                 /* code page: none in particular */
    ExmPutWord(poolStream, 0);                                 /* numbers of two bytes */
    for (i = 0; i < pool.Count; i++) {
        ExmPutWord(poolStream, ExmTextLength(pool.Text[i]));
        ExmPutWord(poolStream, pool.Uses[i]);
        for (k = 0; pool.Text[i][k] != 0; k++) ExmPutByte(dataStream, (BYTE)pool.Text[i][k]);
    }

    if (pool.IsFull) return FALSE;
    for (i = 0; i < EXM_TRANSFORM_STREAMS; i++)
        if (streams[i].Bytes > EXM_STREAM_BYTES) return FALSE;
    return TRUE;
}
