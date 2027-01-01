/*===========================================================================
  exsetup_infmodels.c -- the models section of a driver's INF that is meant for
                         this Windows (exsetup_infmodels.h says what and why).

  The text is read by the rules of Windows 2000's setupapi (5.0.2195.6622), step for
  step where it matters: what ends a field (778C4D17), what a line is (778C4EBE,
  778C5277), what a section's name is (778C513A). The compiled form is the one that
  setupapi writes and reads (778817FA).
===========================================================================*/
#include "exsetup_infmodels.h"

/* A section's name has up to 255 characters, as setupapi cuts it. */
#define NAME_CHARACTERS             255u
/* The longest name of a system, such as NTx86.5.1.0x00000001.0x00000100. */
#define SYSTEM_NAME_CHARACTERS      40u
/* The systems for this processor one manufacturer's line may name; those behind are not
   looked at. */
#define SYSTEMS_OF_A_MANUFACTURER   16u

/* A field of an INF: its characters without quotation marks. In an ANSI text every
   byte counts as a character here, both bytes of a two-byte one too: a name is only
   compared with names of the same text, and written back as it was. */
typedef struct _INF_FIELD {
    WCHAR Text[NAME_CHARACTERS];
    DWORD Length;               /* more than NAME_CHARACTERS: too long to be a name */
    DWORD Start;                /* where it begins in the file ...                  */
    DWORD End;                  /* ... and the place behind its last character      */
    BOOL  HasQuotationMarks;
} INF_FIELD;

/* A system a manufacturer's line names ("NTx86.5.1"). */
typedef struct _NAMED_SYSTEM {
    WCHAR Text[SYSTEM_NAME_CHARACTERS];
    DWORD Length;
    DWORD MajorVersion;         /* 0: every version                  */
    DWORD MinorVersion;
    DWORD ProductType;          /* 0: every product type             */
    DWORD SuiteMask;            /* 0: none asked for                 */
    DWORD Exactness;            /* NAMES_...                         */
    BOOL  HasDevices;           /* the INF has such a section, and lines in it */
    DWORD Place;                /* text: the place behind it; compiled INF: the section's name, by number */
} NAMED_SYSTEM;
#define NAMES_THE_PROCESSOR         4u
#define NAMES_THE_PRODUCT_TYPE      2u
#define NAMES_SUITES                1u

/* A line of [Manufacturer] that names systems. */
typedef struct _MANUFACTURER {
    INF_FIELD    Models;                    /* the section's name as the line has it      */
    BOOL         ModelsHaveDevices;         /* [Models] itself is there and has lines     */
    ULONG        SystemCount;
    NAMED_SYSTEM Systems[SYSTEMS_OF_A_MANUFACTURER];
} MANUFACTURER;

/*===========================================================================
  Names and numbers.
===========================================================================*/
static WCHAR LowerCaseLetter(WCHAR character)
{
    return character >= 'A' && character <= 'Z' ? (WCHAR)(character + ('a' - 'A')) : character;
}

/* Whether the first `length` characters are `name`, whatever the case of the letters. */
static BOOL IsNamed(const WCHAR *text, DWORD length, const char *name)
{
    DWORD i;
    for (i = 0; i < length && name[i] != 0; i++)
        if (LowerCaseLetter(text[i]) != LowerCaseLetter((WCHAR)(BYTE)name[i])) return FALSE;
    return i == length && name[i] == 0;
}

static BOOL AreSameText(const WCHAR *first, const WCHAR *second, DWORD length)
{
    DWORD i;
    for (i = 0; i < length; i++)
        if (LowerCaseLetter(first[i]) != LowerCaseLetter(second[i])) return FALSE;
    return TRUE;
}

/* Windows XP's reading of a number (pAToI, 7798779A) up to `length` characters: a
   sign, then decimal digits, or hexadecimal ones behind "0x", and nothing else. No
   digit at all is 0. */
static BOOL NumberFromText(const WCHAR *text, DWORD length, LONG *number)
{
    BOOL  isNegative = FALSE, isHexadecimal = FALSE;
    DWORD at = 0, digits = 0, value = 0, before;
    WCHAR digit;

    if (length > 0 && (text[0] == '-' || text[0] == '+')) { isNegative = text[0] == '-'; at = 1; }
    if (length - at >= 2 && text[at] == '0' && LowerCaseLetter(text[at + 1]) == 'x') { isHexadecimal = TRUE; at += 2; }
    for (; at < length; at++) {
        digit = LowerCaseLetter(text[at]);
        if (digit >= '0' && digit <= '9') digit = (WCHAR)(digit - '0');
        else if (isHexadecimal && digit >= 'a' && digit <= 'f') digit = (WCHAR)(digit - 'a' + 10);
        else return FALSE;
        before = value;
        value = value * (isHexadecimal ? 16u : 10u) + digit;
        if (isHexadecimal ? ++digits > 8 : (LONG)value < (LONG)before) return FALSE;    /* too large */
    }
    *number = isNegative ? (LONG)(0u - value) : (LONG)value;
    return TRUE;
}

/* The number behind the dot at *at, up to the next dot or the end; *at is moved there. */
static BOOL NextNumber(const WCHAR *text, DWORD length, DWORD *at, LONG largest, DWORD *number)
{
    DWORD first = ++*at;
    LONG  value;

    while (*at < length && text[*at] != '.') (*at)++;
    if (!NumberFromText(text + first, *at - first, &value) || value < 0 || value > largest) return FALSE;
    *number = (DWORD)value;
    return TRUE;
}

/* Read the name of a system. FALSE for what Windows XP does not take for one, or for
   another processor's. */
static BOOL SystemFromText(const WCHAR *text, DWORD length, NAMED_SYSTEM *system)
{
    DWORD at, i;

    system->MajorVersion = system->MinorVersion = system->ProductType = system->SuiteMask = 0;
    system->Exactness = 0;
    system->HasDevices = FALSE;
    if (length > SYSTEM_NAME_CHARACTERS) return FALSE;
    for (at = 0; at < length && text[at] != '.'; at++) {}
    if (IsNamed(text, at, "NTx86")) system->Exactness = NAMES_THE_PROCESSOR;
    else if (!IsNamed(text, at, "NT")) return FALSE;

    if (at < length && !NextNumber(text, length, &at, 0x7FFFFFFF, &system->MajorVersion)) return FALSE;
    if (at < length && (!NextNumber(text, length, &at, 0x7FFFFFFF, &system->MinorVersion) ||
                        (system->MinorVersion != 0 && system->MajorVersion == 0))) return FALSE;
    if (at < length && !NextNumber(text, length, &at, 0xFF, &system->ProductType)) return FALSE;
    if (at < length && !NextNumber(text, length, &at, 0xFFFF, &system->SuiteMask)) return FALSE;
    if (at < length) return FALSE;                          /* something behind the suites */
    if (system->ProductType != 0) system->Exactness |= NAMES_THE_PRODUCT_TYPE;
    if (system->SuiteMask != 0) system->Exactness |= NAMES_SUITES;

    for (i = 0; i < length; i++) system->Text[i] = text[i];
    system->Length = length;
    return TRUE;
}

/*===========================================================================
  The choice.
===========================================================================*/
static BOOL IsMeantFor(const NAMED_SYSTEM *named, const EXS_DRIVER_SYSTEM *system)
{
    if (named->MajorVersion != 0 &&
        (system->MajorVersion < named->MajorVersion ||
         (system->MajorVersion == named->MajorVersion && system->MinorVersion < named->MinorVersion))) return FALSE;
    if (named->ProductType != 0 && named->ProductType != system->ProductType) return FALSE;
    return (named->SuiteMask & system->SuiteMask) == named->SuiteMask;
}

/* Windows XP's choice for one system, or NULL. */
static const NAMED_SYSTEM *BestFor(const MANUFACTURER *manufacturer, const EXS_DRIVER_SYSTEM *system)
{
    const NAMED_SYSTEM *best = NULL, *named;
    ULONG i;

    for (i = 0; i < manufacturer->SystemCount; i++) {
        named = &manufacturer->Systems[i];
        if (!IsMeantFor(named, system)) continue;
        if (best == NULL || named->MajorVersion > best->MajorVersion ||
            (named->MajorVersion == best->MajorVersion &&
             (named->MinorVersion > best->MinorVersion ||
              (named->MinorVersion == best->MinorVersion && named->Exactness >= best->Exactness)))) best = named;
    }
    return best;
}

/* The system whose section is to be read instead of the line's first one; NULL when
   that one has devices, or no section fits. */
static const NAMED_SYSTEM *SystemToRead(const MANUFACTURER *manufacturer, const EXS_DRIVER_SYSTEMS *systems)
{
    const NAMED_SYSTEM *best;
    ULONG i;

    if (manufacturer->ModelsHaveDevices) return NULL;
    for (i = 0; i < systems->Count; i++) {
        best = BestFor(manufacturer, &systems->Systems[i]);
        if (best != NULL && best->HasDevices) return best;
    }
    return NULL;
}

/* Note that the INF has a section of this name with lines in it, if it is one of the
   manufacturer's ("Models" itself or "Models.System"; `models` is the former, with its
   strings put in). `place` is kept for the one it belongs to when it is not 0. */
static void NoteSection(MANUFACTURER *manufacturer, const INF_FIELD *models, const WCHAR *name, DWORD length, DWORD place)
{
    NAMED_SYSTEM *named;
    ULONG i;

    if (length > NAME_CHARACTERS || models->Length > NAME_CHARACTERS || length < models->Length ||
        !AreSameText(name, models->Text, models->Length)) return;
    if (length == models->Length) { manufacturer->ModelsHaveDevices = TRUE; return; }
    if (name[models->Length] != '.') return;
    name += models->Length + 1;
    length -= models->Length + 1;
    for (i = 0; i < manufacturer->SystemCount; i++) {
        named = &manufacturer->Systems[i];
        if (named->Length != length || !AreSameText(named->Text, name, length)) continue;
        named->HasDevices = TRUE;
        if (place != 0) named->Place = place;
    }
}

/*===========================================================================
  The text.
===========================================================================*/
typedef struct _INF_TEXT {
    BYTE                    *Bytes;
    DWORD                    Length;        /* in characters, up to the end-of-file character (Ctrl+Z) */
    const EXS_TEXT_ENCODING *Encoding;
} INF_TEXT;

#define END_OF_FILE_CHARACTER       0x1A

static WCHAR CharacterAt(const INF_TEXT *text, DWORD at)
{
    return text->Encoding->IsUnicode ? (WCHAR)(text->Bytes[2 * at] | (text->Bytes[2 * at + 1] << 8))
                                     : (WCHAR)text->Bytes[at];
}

static void PutCharacter(const INF_TEXT *text, DWORD at, WCHAR character)
{
    if (text->Encoding->IsUnicode) {
        text->Bytes[2 * at] = (BYTE)character;
        text->Bytes[2 * at + 1] = (BYTE)(character >> 8);
    } else {
        text->Bytes[at] = (BYTE)character;
    }
}

/* Whether the character at `at` is the first byte of a two-byte one: its second byte may
   look like any sign. */
static BOOL IsFirstOfTwo(const INF_TEXT *text, DWORD at)
{
    return !text->Encoding->IsUnicode && text->Encoding->LeadBytes != NULL && at + 1 < text->Length &&
           text->Encoding->LeadBytes[text->Bytes[at]] != 0;
}

/* The characters setupapi takes for blanks: the character type C1_SPACE of Windows 2000,
   and NUL. A line's end is one too where it does not count as a line's end. */
static BOOL IsBlank(WCHAR character)
{
    return character == ' ' || (character >= 0x09 && character <= 0x0D) || character == 0 || character == 0xA0 ||
           character == 0x3000 || (character >= 0x2000 && character <= 0x200B);
}

static void SkipBlanks(const INF_TEXT *text, DWORD *at)
{
    while (*at < text->Length && CharacterAt(text, *at) != '\n' && !IsFirstOfTwo(text, *at) &&
           IsBlank(CharacterAt(text, *at))) (*at)++;
}

static void SkipLine(const INF_TEXT *text, DWORD *at)
{
    while (*at < text->Length && CharacterAt(text, *at) != '\n') (*at)++;
    if (*at < text->Length) (*at)++;
}

/*
 * Read the field at *at; *at is moved to what ended it: a comma, the line's end, a
 * comment, the equals sign behind a key (`isKey`), or the end of the text. Quotation
 * marks hide all of these but the line's end; "" between them is one. Blanks and
 * backslashes at the end are not part of the field, and a backslash as the last thing
 * of a line makes the next line go on with it. `field` may be NULL.
 */
static void ReadField(const INF_TEXT *text, DWORD *at, BOOL isKey, INF_FIELD *field)
{
    BOOL  isQuoted = FALSE, hasQuotationMarks = FALSE;
    BOOL  endsWithBackslash = FALSE;            /* unquoted, and only blanks behind it so far   */
    DWORD stored = 0, kept = 0;                 /* characters, and those up to the last that counts */
    DWORD start = *at, end = *at, width, i;
    WCHAR character;

    while (*at < text->Length) {
        character = CharacterAt(text, *at);
        width = IsFirstOfTwo(text, *at) ? 2 : 1;
        if (width == 1) {
            if (character == '\n' || (character == ';' && !isQuoted)) {
                if (!endsWithBackslash) break;
                stored = kept;
                SkipLine(text, at);
                SkipBlanks(text, at);
                endsWithBackslash = FALSE;
                continue;
            }
            if (character == '\r') { (*at)++; continue; }
            if (character == '"') {
                hasQuotationMarks = TRUE;
                (*at)++;
                if (!isQuoted) { isQuoted = TRUE; continue; }
                if (*at >= text->Length || CharacterAt(text, *at) != '"') { isQuoted = FALSE; end = *at; continue; }
            } else if (!isQuoted && (character == ',' || (character == '=' && isKey))) {
                break;
            }
        }
        for (i = 0; i < width; i++) {
            character = CharacterAt(text, *at + i);
            if (field != NULL && stored < NAME_CHARACTERS) field->Text[stored] = character == 0 ? ' ' : character;
            stored++;
        }
        if (isQuoted || width == 2 || (character != '\\' && !IsBlank(character))) {
            kept = stored;
            end = *at + width;
            endsWithBackslash = FALSE;
        } else if (character == '\\') {
            endsWithBackslash = TRUE;
        }
        *at += width;
    }
    if (field == NULL) return;
    field->Length = kept;
    field->Start = start;
    field->End = end;
    field->HasQuotationMarks = hasQuotationMarks;
}

/* Skip the rest of a line with fields, and the lines it goes on with. */
static void SkipFields(const INF_TEXT *text, DWORD *at)
{
    for (;;) {
        ReadField(text, at, FALSE, NULL);
        if (*at >= text->Length || CharacterAt(text, *at) != ',') break;
        (*at)++;
    }
    SkipLine(text, at);
}

typedef enum _INF_LINE {
    LINE_NO_MORE,                           /* the end of the text                              */
    LINE_SECTION,                           /* [Name]; the place behind it                      */
    LINE_FIELDS                             /* a line of the section; its first character        */
} INF_LINE;

/* The next line with anything on it. */
static INF_LINE NextLine(const INF_TEXT *text, DWORD *at, INF_FIELD *section)
{
    WCHAR character;

    for (;;) {
        SkipBlanks(text, at);
        if (*at >= text->Length) return LINE_NO_MORE;
        character = CharacterAt(text, *at);
        if (character == '\n' || character == ';') { SkipLine(text, at); continue; }
        if (character != '[') return LINE_FIELDS;
        section->Length = 0;
        for ((*at)++; *at < text->Length; (*at)++) {
            character = CharacterAt(text, *at);
            if (character == ']' || character == '\n') break;
            if (section->Length < NAME_CHARACTERS) section->Text[section->Length] = character == 0 ? ' ' : character;
            section->Length++;
            if (!IsFirstOfTwo(text, *at)) continue;
            (*at)++;
            if (section->Length < NAME_CHARACTERS) section->Text[section->Length] = CharacterAt(text, *at);
            section->Length++;
        }
        SkipLine(text, at);
        return LINE_SECTION;
    }
}

/* The value of a key in [Strings], the section for every language. */
static BOOL FindString(const INF_TEXT *text, const WCHAR *key, DWORD keyLength, INF_FIELD *value)
{
    INF_FIELD name;
    BOOL      isInStrings = FALSE;
    DWORD     at = 0;

    for (;;) {
        switch (NextLine(text, &at, &name)) {
        case LINE_NO_MORE:
            return FALSE;
        case LINE_SECTION:
            isInStrings = IsNamed(name.Text, name.Length, "Strings");
            break;
        case LINE_FIELDS:
            if (isInStrings) {
                ReadField(text, &at, TRUE, &name);
                if (name.Length == keyLength && keyLength <= NAME_CHARACTERS && AreSameText(name.Text, key, keyLength) &&
                    at < text->Length && CharacterAt(text, at) == '=') {
                    at++;
                    SkipBlanks(text, &at);
                    ReadField(text, &at, FALSE, value);
                    return value->Length <= NAME_CHARACTERS;
                }
            }
            SkipFields(text, &at);
            break;
        }
    }
}

/* A field with its strings put in (%Key%; %% is one percent sign), as setupapi reads it. What
   no string stands for stays as it is. */
static void PutStringsIn(const INF_TEXT *text, const INF_FIELD *field, INF_FIELD *result)
{
    INF_FIELD value;
    DWORD     at = 0, end, i;
    const WCHAR *source;
    DWORD     count;

    result->Length = 0;
    if (field->Length > NAME_CHARACTERS) { result->Length = field->Length; return; }
    while (at < field->Length) {
        source = &field->Text[at];
        count = 1;
        if (field->Text[at] == '%') {
            for (end = at + 1; end < field->Length && field->Text[end] != '%'; end++) {}
            if (end == at + 1) {
                at++;                                       /* "%%" */
            } else if (end < field->Length && FindString(text, &field->Text[at + 1], end - at - 1, &value)) {
                source = value.Text;
                count = value.Length;
                at = end;
            }
        }
        at++;
        for (i = 0; i < count; i++, result->Length++)
            if (result->Length < NAME_CHARACTERS) result->Text[result->Length] = source[i];
    }
}

/* Read a line of [Manufacturer]; *at is moved behind it. Whether it names systems. */
static BOOL ReadManufacturer(const INF_TEXT *text, DWORD *at, MANUFACTURER *manufacturer)
{
    INF_FIELD     field;
    NAMED_SYSTEM *system;

    manufacturer->SystemCount = 0;
    manufacturer->ModelsHaveDevices = FALSE;
    ReadField(text, at, TRUE, NULL);                        /* the manufacturer's name */
    if (*at < text->Length && CharacterAt(text, *at) == '=') {
        (*at)++;
        SkipBlanks(text, at);
        ReadField(text, at, FALSE, &manufacturer->Models);
        while (*at < text->Length && CharacterAt(text, *at) == ',') {
            (*at)++;
            SkipBlanks(text, at);
            ReadField(text, at, FALSE, &field);
            if (manufacturer->SystemCount == SYSTEMS_OF_A_MANUFACTURER || field.Length > NAME_CHARACTERS) continue;
            system = &manufacturer->Systems[manufacturer->SystemCount];
            if (!SystemFromText(field.Text, field.Length, system)) continue;
            system->Place = field.End;
            manufacturer->SystemCount++;
        }
    }
    SkipFields(text, at);
    return manufacturer->SystemCount != 0 && manufacturer->Models.Length != 0;
}

/* Find which of the manufacturer's sections the text has, with devices in them. (Not inlined:
   a function's variables stay below a page of the stack, as everywhere in ExWrapper, which
   has no runtime to probe it.) */
static __attribute__((noinline)) void FindModels(const INF_TEXT *text, MANUFACTURER *manufacturer)
{
    INF_FIELD models, section;
    BOOL      isNoted = TRUE;                               /* the section the lines are in */
    DWORD     at = 0;

    PutStringsIn(text, &manufacturer->Models, &models);
    for (;;) {
        switch (NextLine(text, &at, &section)) {
        case LINE_NO_MORE:
            return;
        case LINE_SECTION:
            isNoted = FALSE;
            break;
        case LINE_FIELDS:
            if (!isNoted) NoteSection(manufacturer, &models, section.Text, section.Length, 0);
            isNoted = TRUE;
            SkipFields(text, &at);
            break;
        }
    }
}

/* Write "Models.System" where the line has "Models, ..., System". It always fits: the
   comma's place is the dot's, and quotation marks are only written where the line had
   them. What is left over becomes blanks. */
static void WriteModelsName(const INF_TEXT *text, const INF_FIELD *models, const NAMED_SYSTEM *system)
{
    DWORD at = models->Start, i;

    if (models->HasQuotationMarks) PutCharacter(text, at++, '"');
    for (i = 0; i < models->Length; i++) {
        if (models->Text[i] == '"') PutCharacter(text, at++, '"');
        PutCharacter(text, at++, models->Text[i]);
    }
    PutCharacter(text, at++, '.');
    for (i = 0; i < system->Length; i++) PutCharacter(text, at++, system->Text[i]);
    if (models->HasQuotationMarks) PutCharacter(text, at++, '"');
    while (at < system->Place) PutCharacter(text, at++, ' ');
}

BOOL ExsChooseModelsInText(BYTE *bytes, DWORD byteCount, const EXS_TEXT_ENCODING *encoding,
                           const EXS_DRIVER_SYSTEMS *systems, BOOL apply)
{
    INF_TEXT            text;
    INF_FIELD           section;
    MANUFACTURER        manufacturer;
    const NAMED_SYSTEM *system;
    BOOL                isInManufacturers = FALSE, isNeeded = FALSE;
    DWORD               at = 0;

    text.Bytes = bytes;
    text.Encoding = encoding;
    text.Length = encoding->IsUnicode ? byteCount / 2 : byteCount;
    for (at = 0; at < text.Length && CharacterAt(&text, at) != END_OF_FILE_CHARACTER; at++) {}
    text.Length = at;

    for (at = 0;;) {
        switch (NextLine(&text, &at, &section)) {
        case LINE_NO_MORE:
            return isNeeded;
        case LINE_SECTION:
            isInManufacturers = IsNamed(section.Text, section.Length, "Manufacturer");
            break;
        case LINE_FIELDS:
            if (!isInManufacturers) { SkipFields(&text, &at); break; }
            if (!ReadManufacturer(&text, &at, &manufacturer)) break;
            FindModels(&text, &manufacturer);
            system = SystemToRead(&manufacturer, systems);
            if (system == NULL) break;
            isNeeded = TRUE;
            if (!apply) return TRUE;
            WriteModelsName(&text, &manufacturer.Models, system);
            break;
        }
    }
}

/*===========================================================================
  The compiled INF.
===========================================================================*/
/* The header of a .PNF (version 1.1), as far as it is needed. Offsets count from the
   start of the file. */
typedef struct _COMPILED_INF {
    BYTE  MinorVersion;                     /* 1                                                */
    BYTE  MajorVersion;                     /* 1                                                */
    WORD  Style;
    DWORD Flags;                            /* COMPILED_IS_UNICODE, ...                         */
    DWORD ReplacedValuesOffset;
    WORD  ReplacedValueCount;
    WORD  VersionDatumCount;
    DWORD VersionDataSize;
    DWORD VersionDataOffset;
    DWORD InfLastWriteTime[2];
    DWORD StringTableOffset;
    DWORD StringTableSize;
    DWORD SectionCount;
    DWORD SectionsOffset;
    DWORD SectionsSize;
    DWORD LinesOffset;
    DWORD LinesSize;
    DWORD ValuesOffset;
    DWORD ValuesSize;
} COMPILED_INF;
#define COMPILED_MAJOR_VERSION      1u
#define COMPILED_IS_UNICODE         0x0001u

typedef struct _COMPILED_SECTION {
    DWORD Name;                             /* a string's number: its place in the string table */
    DWORD LineCount;
    DWORD FirstLine;
} COMPILED_SECTION;

typedef struct _COMPILED_LINE {
    WORD  ValueCount;
    WORD  Flags;
    DWORD FirstValue;                       /* the values are strings' numbers                  */
} COMPILED_LINE;
#define LINE_HAS_KEY                0x0001u /* "key = values": its first two values are the key, for
                                               searching and for showing                        */
#define VALUES_OF_A_KEY             2u

/* A string in the table stands behind the link to the next one of its group. */
#define STRING_LINK_BYTES           4u

/* The parts of a compiled INF, each checked to lie within the file. */
typedef struct _COMPILED_PARTS {
    const BYTE             *Strings;
    DWORD                   StringBytes;
    const COMPILED_SECTION *Sections;
    DWORD                   SectionCount;
    const COMPILED_LINE    *Lines;
    DWORD                   LineCount;
    DWORD                  *Values;
    DWORD                   ValueCount;
} COMPILED_PARTS;

BOOL ExsIsCompiledInf(const BYTE *file, DWORD byteCount)
{
    const COMPILED_INF *header = (const COMPILED_INF *)file;
    return byteCount >= sizeof(*header) && header->MajorVersion == COMPILED_MAJOR_VERSION && header->MinorVersion <= 1 &&
           (header->Flags & COMPILED_IS_UNICODE) != 0;
}

static BOOL IsInside(DWORD offset, DWORD size, DWORD byteCount)
{
    return (offset & 3) == 0 && offset <= byteCount && size <= byteCount - offset;
}

static BOOL FindParts(BYTE *file, DWORD byteCount, COMPILED_PARTS *parts)
{
    const COMPILED_INF *header = (const COMPILED_INF *)file;

    if (!ExsIsCompiledInf(file, byteCount) || !IsInside(header->StringTableOffset, header->StringTableSize, byteCount) ||
        !IsInside(header->SectionsOffset, header->SectionsSize, byteCount) ||
        !IsInside(header->LinesOffset, header->LinesSize, byteCount) ||
        !IsInside(header->ValuesOffset, header->ValuesSize, byteCount) ||
        header->SectionCount > header->SectionsSize / sizeof(COMPILED_SECTION)) return FALSE;
    parts->Strings = file + header->StringTableOffset;
    parts->StringBytes = header->StringTableSize;
    parts->Sections = (const COMPILED_SECTION *)(file + header->SectionsOffset);
    parts->SectionCount = header->SectionCount;
    parts->Lines = (const COMPILED_LINE *)(file + header->LinesOffset);
    parts->LineCount = header->LinesSize / sizeof(COMPILED_LINE);
    parts->Values = (DWORD *)(file + header->ValuesOffset);
    parts->ValueCount = header->ValuesSize / sizeof(DWORD);
    return TRUE;
}

/* A string by its number, with its length; NULL for a number that leads nowhere. */
static const WCHAR *StringOfNumber(const COMPILED_PARTS *parts, DWORD number, DWORD *length)
{
    const WCHAR *string;
    DWORD        room, i;

    if ((number & 3) != 0 || number >= parts->StringBytes || parts->StringBytes - number <= STRING_LINK_BYTES) return NULL;
    string = (const WCHAR *)(parts->Strings + number + STRING_LINK_BYTES);
    room = (parts->StringBytes - number - STRING_LINK_BYTES) / sizeof(WCHAR);
    for (i = 0; i < room; i++)
        if (string[i] == 0) { *length = i; return string; }
    return NULL;
}

/* A section's lines; NULL when they do not lie in the table of lines. */
static const COMPILED_LINE *LinesOfSection(const COMPILED_PARTS *parts, const COMPILED_SECTION *section)
{
    if (section->FirstLine > parts->LineCount || section->LineCount > parts->LineCount - section->FirstLine) return NULL;
    return parts->Lines + section->FirstLine;
}

/* Read a compiled line of [Manufacturer]. Whether it names systems. */
static BOOL ReadCompiledManufacturer(const COMPILED_PARTS *parts, const COMPILED_LINE *line, MANUFACTURER *manufacturer)
{
    const WCHAR *text;
    DWORD        length, i;

    manufacturer->SystemCount = 0;
    manufacturer->ModelsHaveDevices = FALSE;
    if ((line->Flags & LINE_HAS_KEY) == 0 || line->ValueCount <= VALUES_OF_A_KEY + 1 ||
        line->FirstValue > parts->ValueCount || line->ValueCount > parts->ValueCount - line->FirstValue) return FALSE;
    text = StringOfNumber(parts, parts->Values[line->FirstValue + VALUES_OF_A_KEY], &length);
    if (text == NULL || length == 0 || length > NAME_CHARACTERS) return FALSE;
    for (i = 0; i < length; i++) manufacturer->Models.Text[i] = text[i];
    manufacturer->Models.Length = length;
    for (i = VALUES_OF_A_KEY + 1; i < line->ValueCount && manufacturer->SystemCount < SYSTEMS_OF_A_MANUFACTURER; i++) {
        text = StringOfNumber(parts, parts->Values[line->FirstValue + i], &length);
        if (text != NULL && SystemFromText(text, length, &manufacturer->Systems[manufacturer->SystemCount]))
            manufacturer->SystemCount++;
    }
    return manufacturer->SystemCount != 0;
}

BOOL ExsChooseModelsInCompiledInf(BYTE *file, DWORD byteCount, const EXS_DRIVER_SYSTEMS *systems, BOOL apply)
{
    COMPILED_PARTS          parts;
    MANUFACTURER            manufacturer;
    const COMPILED_SECTION *section, *other, *end;
    const COMPILED_LINE    *line;
    const NAMED_SYSTEM     *system;
    const WCHAR            *name;
    BOOL                    isNeeded = FALSE;
    DWORD                   length, i;

    if (!FindParts(file, byteCount, &parts)) return FALSE;
    end = parts.Sections + parts.SectionCount;
    for (section = parts.Sections; section != end; section++) {
        name = StringOfNumber(&parts, section->Name, &length);
        if (name == NULL || !IsNamed(name, length, "Manufacturer")) continue;
        line = LinesOfSection(&parts, section);
        for (i = 0; line != NULL && i < section->LineCount; i++, line++) {
            if (!ReadCompiledManufacturer(&parts, line, &manufacturer)) continue;
            for (other = parts.Sections; other != end; other++) {
                name = other->LineCount != 0 ? StringOfNumber(&parts, other->Name, &length) : NULL;
                if (name != NULL) NoteSection(&manufacturer, &manufacturer.Models, name, length, other->Name);
            }
            system = SystemToRead(&manufacturer, systems);
            if (system == NULL) continue;
            isNeeded = TRUE;
            if (!apply) return TRUE;
            parts.Values[line->FirstValue + VALUES_OF_A_KEY] = system->Place;
        }
    }
    return isNeeded;
}
