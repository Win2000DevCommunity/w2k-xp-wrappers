/*============================================================================
 * exadvapi_sddl.c -- security descriptors as text, converted as Windows XP's
 * advapi32 converts them:
 *     ConvertStringSecurityDescriptorToSecurityDescriptorW / A
 *     ConvertSecurityDescriptorToStringSecurityDescriptorW / A
 *
 * WHO NEEDS IT
 * ------------
 * The text -- the Security Descriptor Definition Language, e.g.
 *     O:BAG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;0x1200a9;;;LS)S:(AU;FA;GW;;;WD)
 * -- was younger in Windows 2000. Its parser does not know
 *   * the accounts "LS" and "NS" (Local Service, Network Service) and the groups
 *     "RD" and "NO", which Windows XP added: ERROR_INVALID_SID for the whole
 *     descriptor;
 *   * the control flags "AR" and "AI" of an access list (its entries are, or are
 *     to be, inherited by what lies below): ERROR_INVALID_PARAMETER.
 * Programs and drivers made for Windows XP use both. Microsoft's User-Mode
 * Driver Framework creates its log directory with a descriptor that names "LS",
 * the account its driver hosts run as, and its installation ended there; Office
 * 2010's licensing describes its store with "D:PAI(...)".
 *
 * WHAT WINDOWS XP DOES (advapi32 5.1.2600.5512 with its symbols)
 * --------------------------------------------------------------
 *   text to descriptor (LocalConvertStringSDToSD_Rev1     @ 0x77de2f34)
 *     The parts "O:", "G:", "D:" and "S:", each once, in any order, with blanks
 *     between them; anything else is ERROR_INVALID_PARAMETER. An owner or group
 *     is a SID in letters or numbers (LocalGetSidForString @ 0x77de38f1). A list
 *     may begin with its control flags (LocalGetSDControlForString @ 0x77e13968)
 *     and goes on to the next part (LocalGetAclForString @ 0x77de3bbb): five
 *     semicolons for each entry, or ERROR_INVALID_PARAMETER; no entry at all is
 *     an empty list, which admits nobody. An entry is
 *         (type;flags;rights;object GUID;inherited object GUID;SID)
 *     with the letters of the tables below, in either case; the rights are
 *     letters or one number, as strtoul reads it. The result is a self-relative
 *     descriptor from LocalAlloc.
 *   descriptor to text (LocalConvertSDToStringSD_Rev1     @ 0x77de32fb,
 *                       LocalConvertAclToString           @ 0x77e142ab)
 *     The parts the caller asks for and the descriptor has, in the order O, G, D,
 *     S; rights as one name when they are exactly it, else as the names of their
 *     bits, else -- a bit has none -- as "0x" and the number; a SID by its two
 *     letters when the table has it. The length XP returns with it is its own
 *     count of the room, one character more for every entry than the text has
 *     (and for rights written as a number, the longest number).
 *   Every path sets the last error, to 0 on success.
 *
 * WHAT WINDOWS 2000 KEEPS
 * -----------------------
 * Its security configuration engine (scesrv.dll, scecli.dll) writes the text of
 * descriptors into its database and its templates, which are read again long
 * afterwards -- perhaps after ExWrapper is gone, by Windows 2000's own parser.
 * The engine therefore gets Windows 2000's text: the original routines stay at
 * ordinal-only aliases of the augmented advapi32. Everyone else gets Windows
 * XP's. The text is the same on every language of Windows.
 *============================================================================*/
#include "excore.h"
#include "exadvapi_sidstring.h"

typedef PVOID PSECURITY_DESCRIPTOR;
typedef PVOID PACL;

/*---------------------------------------------------------------------------
  Win32 values (SDK).
---------------------------------------------------------------------------*/
#define SDDL_REVISION_1_                    1UL
#define SECURITY_DESCRIPTOR_REVISION_       1UL
#define SECURITY_DESCRIPTOR_BYTES           20      /* an absolute one, x86 */
#define ACL_REVISION_                       2
#define ACL_REVISION_DS_                    4       /* a list with object entries */
#define ACL_HEADER_BYTES                    8UL
#define LIST_BYTES_AT_MOST                  0xFFFCUL    /* ACL.AclSize is a WORD */

#define OWNER_SECURITY_INFORMATION_         0x00000001UL
#define GROUP_SECURITY_INFORMATION_         0x00000002UL
#define DACL_SECURITY_INFORMATION_          0x00000004UL
#define SACL_SECURITY_INFORMATION_          0x00000008UL

#define SUCCESSFUL_ACCESS_ACE_FLAG_         0x40UL
#define FAILED_ACCESS_ACE_FLAG_             0x80UL
#define ACE_OBJECT_TYPE_PRESENT_            0x1UL
#define ACE_INHERITED_OBJECT_TYPE_PRESENT_  0x2UL

#define ERROR_NOT_ENOUGH_MEMORY_            8UL
#define ERROR_INVALID_FLAGS_                1004UL
#define ERROR_UNKNOWN_REVISION_             1305UL
#define ERROR_INVALID_ACL_                  1336UL
#define ERROR_INVALID_DATATYPE_             1804UL
#define RPC_S_INVALID_STRING_UUID_          1705UL
#define LMEM_ZERO                           0x0040U /* LMEM_FIXED | LMEM_ZEROINIT */

typedef struct _ACL_HEADER {
    BYTE AclRevision;
    BYTE Sbz1;
    WORD AclSize;
    WORD AceCount;
    WORD Sbz2;
} ACL_HEADER;

/* An entry as it lies in a list. An object entry has its flags after the rights,
   then the GUIDs the flags say are there, then the SID; any other has the SID
   right after the rights. */
typedef struct _ACE_START {
    BYTE  Type;
    BYTE  Flags;
    WORD  Size;
    DWORD Rights;
} ACE_START;
#define ACE_START_BYTES                     8UL
#define OBJECT_FLAGS_BYTES                  4UL
#define GUID_BYTES                          16UL

typedef struct _GUID_FIELDS {
    DWORD Data1;
    WORD  Data2;
    WORD  Data3;
    BYTE  Data4[8];
} GUID_FIELDS;
#define GUID_TEXT_CHARS                     36UL    /* 8-4-4-4-12 digits */

#define SEMICOLONS_OF_AN_ENTRY              5UL     /* in the text */
#define LONGEST_NUMBER_CHARS                10UL    /* "0x" and eight digits */

__declspec(dllimport) VOID    WINAPI SetLastError(DWORD error);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) PVOID   WINAPI LocalAlloc(UINT flags, SIZE_T bytes);
__declspec(dllimport) PVOID   WINAPI LocalFree(PVOID block);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR name);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE module, LPCSTR name);
__declspec(dllimport) int     WINAPI WideCharToMultiByte(UINT codePage, DWORD flags, LPCWSTR wide, int wideChars, LPSTR bytes,
                                                         int capacity, LPCSTR defaultChar, BOOL *usedDefault);

__declspec(dllimport) DWORD   WINAPI GetLengthSid(PSID sid);
__declspec(dllimport) BOOL    WINAPI ConvertSidToStringSidW(PSID sid, LPWSTR *text);
__declspec(dllimport) BOOL    WINAPI AddAccessAllowedAceEx(PACL list, DWORD revision, DWORD flags, DWORD rights, PSID sid);
__declspec(dllimport) BOOL    WINAPI AddAccessDeniedAceEx(PACL list, DWORD revision, DWORD flags, DWORD rights, PSID sid);
__declspec(dllimport) BOOL    WINAPI AddAuditAccessAceEx(PACL list, DWORD revision, DWORD flags, DWORD rights, PSID sid,
                                                         BOOL auditSuccess, BOOL auditFailure);
__declspec(dllimport) BOOL    WINAPI AddAccessAllowedObjectAce(PACL list, DWORD revision, DWORD flags, DWORD rights,
                                                               GUID_FIELDS *object, GUID_FIELDS *inheritedObject, PSID sid);
__declspec(dllimport) BOOL    WINAPI AddAccessDeniedObjectAce(PACL list, DWORD revision, DWORD flags, DWORD rights,
                                                              GUID_FIELDS *object, GUID_FIELDS *inheritedObject, PSID sid);
__declspec(dllimport) BOOL    WINAPI AddAuditAccessObjectAce(PACL list, DWORD revision, DWORD flags, DWORD rights,
                                                             GUID_FIELDS *object, GUID_FIELDS *inheritedObject, PSID sid,
                                                             BOOL auditSuccess, BOOL auditFailure);
__declspec(dllimport) BOOL    WINAPI InitializeSecurityDescriptor(PSECURITY_DESCRIPTOR descriptor, DWORD revision);
__declspec(dllimport) BOOL    WINAPI SetSecurityDescriptorOwner(PSECURITY_DESCRIPTOR descriptor, PSID owner, BOOL defaulted);
__declspec(dllimport) BOOL    WINAPI SetSecurityDescriptorGroup(PSECURITY_DESCRIPTOR descriptor, PSID group, BOOL defaulted);
__declspec(dllimport) BOOL    WINAPI SetSecurityDescriptorDacl(PSECURITY_DESCRIPTOR descriptor, BOOL present, PACL list, BOOL defaulted);
__declspec(dllimport) BOOL    WINAPI SetSecurityDescriptorSacl(PSECURITY_DESCRIPTOR descriptor, BOOL present, PACL list, BOOL defaulted);
__declspec(dllimport) BOOL    WINAPI GetSecurityDescriptorOwner(PSECURITY_DESCRIPTOR descriptor, PSID *owner, BOOL *defaulted);
__declspec(dllimport) BOOL    WINAPI GetSecurityDescriptorGroup(PSECURITY_DESCRIPTOR descriptor, PSID *group, BOOL *defaulted);
__declspec(dllimport) BOOL    WINAPI GetSecurityDescriptorDacl(PSECURITY_DESCRIPTOR descriptor, BOOL *present, PACL *list, BOOL *defaulted);
__declspec(dllimport) BOOL    WINAPI GetSecurityDescriptorSacl(PSECURITY_DESCRIPTOR descriptor, BOOL *present, PACL *list, BOOL *defaulted);
__declspec(dllimport) BOOL    WINAPI GetSecurityDescriptorControl(PSECURITY_DESCRIPTOR descriptor, WORD *control, DWORD *revision);
__declspec(dllimport) BOOL    WINAPI MakeSelfRelativeSD(PSECURITY_DESCRIPTOR absolute, PSECURITY_DESCRIPTOR relative, DWORD *bytes);

/*===========================================================================
  The names of the language: Windows XP's four tables, entry for entry and in
  their order, which decides where two names could be meant.
===========================================================================*/

/* The list a name can be used in. */
#define IN_DACL     1u          /* who may do what                            */
#define IN_SACL     2u          /* what is recorded in the security log       */
#define IN_BOTH     (IN_DACL | IN_SACL)

typedef struct _SDDL_NAME {
    WCHAR letters[3];
    DWORD value;
    DWORD lists;                /* IN_DACL, IN_SACL */
} SDDL_NAME;

static const SDDL_NAME kEntryTypes[] = {            /* ACE_HEADER.AceType */
    { {'A',0},       0, IN_DACL },                  /* access allowed                     */
    { {'D',0},       1, IN_DACL },                  /* access denied                      */
    { {'O','A',0},   5, IN_DACL },                  /* access allowed, for one object type */
    { {'O','D',0},   6, IN_DACL },                  /* access denied, for one object type */
    { {'A','U',0},   2, IN_SACL },                  /* audit                              */
    { {'A','L',0},   3, IN_SACL },                  /* alarm                              */
    { {'O','U',0},   7, IN_SACL },                  /* audit, for one object type         */
    { {'O','L',0},   8, IN_SACL },                  /* alarm, for one object type         */
};
#define TYPE_ACCESS_ALLOWED         0u
#define TYPE_ACCESS_DENIED          1u
#define TYPE_AUDIT                  2u
#define TYPE_LAST_PLAIN             3u              /* alarm: the last type without object GUIDs */
#define TYPE_FIRST_OBJECT           5u
#define TYPE_ACCESS_ALLOWED_OBJECT  5u
#define TYPE_ACCESS_DENIED_OBJECT   6u
#define TYPE_AUDIT_OBJECT           7u
#define TYPE_LAST_OBJECT            8u

static const SDDL_NAME kEntryFlags[] = {            /* ACE_HEADER.AceFlags */
    { {'C','I',0}, 0x02, IN_BOTH },                 /* containers inherit it              */
    { {'O','I',0}, 0x01, IN_BOTH },                 /* objects inherit it                 */
    { {'N','P',0}, 0x04, IN_BOTH },                 /* ... and do not pass it on          */
    { {'I','O',0}, 0x08, IN_BOTH },                 /* only for what inherits it          */
    { {'I','D',0}, 0x10, IN_BOTH },                 /* was inherited                      */
    { {'S','A',0}, 0x40, IN_SACL },                 /* audit what succeeds                */
    { {'F','A',0}, 0x80, IN_SACL },                 /* audit what fails                   */
};
/* The flags in the order they are written in. */
static const BYTE kFlagsAsWritten[] = { 0x01, 0x02, 0x04, 0x08, 0x10, 0x40, 0x80 };

static const SDDL_NAME kRights[] = {                /* ACCESS_MASK */
    { {'R','P',0}, 0x00000010, IN_BOTH },           /* read a property                    */
    { {'W','P',0}, 0x00000020, IN_BOTH },           /* write a property                   */
    { {'C','C',0}, 0x00000001, IN_BOTH },           /* create a child                     */
    { {'D','C',0}, 0x00000002, IN_BOTH },           /* delete a child                     */
    { {'L','C',0}, 0x00000004, IN_BOTH },           /* list the children                  */
    { {'S','W',0}, 0x00000008, IN_BOTH },           /* write to oneself                   */
    { {'L','O',0}, 0x00000080, IN_BOTH },           /* list the object                    */
    { {'D','T',0}, 0x00000040, IN_BOTH },           /* delete a tree                      */
    { {'C','R',0}, 0x00000100, IN_BOTH },           /* control access                     */
    { {'R','C',0}, 0x00020000, IN_BOTH },           /* READ_CONTROL                       */
    { {'W','D',0}, 0x00040000, IN_BOTH },           /* WRITE_DAC                          */
    { {'W','O',0}, 0x00080000, IN_BOTH },           /* WRITE_OWNER                        */
    { {'S','D',0}, 0x00010000, IN_BOTH },           /* DELETE                             */
    { {'G','A',0}, 0x10000000, IN_BOTH },           /* GENERIC_ALL                        */
    { {'G','R',0}, 0x80000000, IN_BOTH },           /* GENERIC_READ                       */
    { {'G','W',0}, 0x40000000, IN_BOTH },           /* GENERIC_WRITE                      */
    { {'G','X',0}, 0x20000000, IN_BOTH },           /* GENERIC_EXECUTE                    */
    { {'F','A',0}, 0x001F01FF, IN_BOTH },           /* FILE_ALL_ACCESS                    */
    { {'F','R',0}, 0x00120089, IN_BOTH },           /* FILE_GENERIC_READ                  */
    { {'F','W',0}, 0x00120116, IN_BOTH },           /* FILE_GENERIC_WRITE                 */
    { {'F','X',0}, 0x001200A0, IN_BOTH },           /* FILE_GENERIC_EXECUTE               */
    { {'K','A',0}, 0x000F003F, IN_BOTH },           /* KEY_ALL_ACCESS                     */
    { {'K','R',0}, 0x00020019, IN_BOTH },           /* KEY_READ                           */
    { {'K','W',0}, 0x00020006, IN_BOTH },           /* KEY_WRITE                          */
    { {'K','X',0}, 0x00020019, IN_BOTH },           /* KEY_EXECUTE                        */
};

static const SDDL_NAME kControlFlags[] = {          /* SECURITY_DESCRIPTOR_CONTROL */
    { {'P',0},     0x1000, IN_DACL },               /* SE_DACL_PROTECTED: inherits nothing */
    { {'A','R',0}, 0x0100, IN_DACL },               /* SE_DACL_AUTO_INHERIT_REQ           */
    { {'A','I',0}, 0x0400, IN_DACL },               /* SE_DACL_AUTO_INHERITED             */
    { {'P',0},     0x2000, IN_SACL },               /* SE_SACL_PROTECTED                  */
    { {'A','R',0}, 0x0200, IN_SACL },               /* SE_SACL_AUTO_INHERIT_REQ           */
    { {'A','I',0}, 0x0800, IN_SACL },               /* SE_SACL_AUTO_INHERITED             */
};

#define COUNT_OF(table)  (sizeof(table) / sizeof((table)[0]))

/*---------------------------------------------------------------------------
  Small helpers.
---------------------------------------------------------------------------*/
static ULONG TextLength(LPCWSTR text)
{
    ULONG length = 0;
    while (text[length] != 0) length++;
    return length;
}

static WCHAR UpperCase(WCHAR character)
{
    return (character >= 'a' && character <= 'z') ? (WCHAR)(character - ('a' - 'A')) : character;
}

static LPCWSTR SkipBlanks(LPCWSTR text)
{
    while (*text == ' ') text++;
    return text;
}

static void CopyMemoryBytes(PVOID destination, const void *source, ULONG count)
{
    BYTE       *to = (BYTE *)destination;
    const BYTE *from = (const BYTE *)source;
    while (count-- != 0) *to++ = *from++;
}

/* The name of the table that `text` starts with, letters in either case; NULL
   when there is none for this list. */
static const SDDL_NAME *NameInText(const SDDL_NAME *table, ULONG count, LPCWSTR text, DWORD list)
{
    ULONG index, letter;
    for (index = 0; index < count; index++) {
        if ((table[index].lists & list) != list) continue;
        for (letter = 0; table[index].letters[letter] != 0; letter++)
            if (UpperCase(text[letter]) != table[index].letters[letter]) break;
        if (table[index].letters[letter] == 0) return &table[index];
    }
    return NULL;
}

/* The name of exactly this value; NULL when there is none for this list. */
static const SDDL_NAME *NameOfValue(const SDDL_NAME *table, ULONG count, DWORD value, DWORD list)
{
    ULONG index;
    for (index = 0; index < count; index++)
        if ((table[index].lists & list) == list && table[index].value == value) return &table[index];
    return NULL;
}

/* The value of a digit in bases up to 16; 16 for any other character. */
static DWORD DigitValue(WCHAR character)
{
    character = UpperCase(character);
    if (character >= '0' && character <= '9') return (DWORD)(character - '0');
    if (character >= 'A' && character <= 'F') return (DWORD)(character - 'A' + 10);
    return 16;
}

/*
 * A number as the C runtime's wcstoul(text, &end, 0) reads it, which Windows XP
 * uses for rights: blanks, a sign, "0x" for base 16, "0" for base 8, else base
 * 10; the greatest number when it does not fit. Returns where the number ends --
 * `text` itself when there is none.
 */
static LPCWSTR ReadNumber(LPCWSTR text, DWORD *number)
{
    LPCWSTR digits = text, end;
    DWORD   base = 10, value = 0, digit;
    BOOL    negative = FALSE, tooGreat = FALSE;

    while (*digits == ' ' || (*digits >= '\t' && *digits <= '\r')) digits++;
    if (*digits == '-' || *digits == '+') negative = (*digits++ == '-');
    if (*digits == '0') {
        base = 8;
        if (UpperCase(digits[1]) == 'X') {
            base = 16;
            digits += 2;
        }
    }
    for (end = digits; (digit = DigitValue(*end)) < base; end++) {
        if (value > (0xFFFFFFFFUL - digit) / base) tooGreat = TRUE;
        value = value * base + digit;
    }
    *number = 0;
    if (end == digits) return text;
    *number = tooGreat ? 0xFFFFFFFFUL : negative ? 0 - value : value;
    return end;
}

/* The GUID written in the next 36 characters, as UuidFromString reads it. */
static BOOL ReadGuid(LPCWSTR text, GUID_FIELDS *guid)
{
    BYTE  bytes[GUID_BYTES];
    ULONG position, byteCount = 0;

    for (position = 0; position < GUID_TEXT_CHARS; ) {
        DWORD high, low;
        if (position == 8 || position == 13 || position == 18 || position == 23) {
            if (text[position++] != '-') return FALSE;
            continue;
        }
        high = DigitValue(text[position]);
        if (high > 15) return FALSE;                /* also the end of the text */
        low = DigitValue(text[position + 1]);
        if (low > 15) return FALSE;
        bytes[byteCount++] = (BYTE)(high * 16 + low);
        position += 2;
    }
    guid->Data1 = ((DWORD)bytes[0] << 24) | ((DWORD)bytes[1] << 16) | ((DWORD)bytes[2] << 8) | bytes[3];
    guid->Data2 = (WORD)((bytes[4] << 8) | bytes[5]);
    guid->Data3 = (WORD)((bytes[6] << 8) | bytes[7]);
    CopyMemoryBytes(guid->Data4, bytes + 8, sizeof(guid->Data4));
    return TRUE;
}

/*===========================================================================
  From text to a descriptor.
===========================================================================*/

/* The control flags at the beginning of a list (LocalGetSDControlForString);
   returns where they end. */
static LPCWSTR ReadControlFlags(LPCWSTR text, DWORD list, WORD *control)
{
    const SDDL_NAME *flag;

    text = SkipBlanks(text);
    while ((flag = NameInText(kControlFlags, COUNT_OF(kControlFlags), text, list)) != NULL) {
        *control |= (WORD)flag->value;
        text = SkipBlanks(text + TextLength(flag->letters));
    }
    return text;
}

/* One entry of a list, read from its text. */
typedef struct _LIST_ENTRY_TEXT {
    DWORD       type;
    DWORD       flags;
    DWORD       rights;
    BOOL        hasObject, hasInheritedObject;
    GUID_FIELDS object, inheritedObject;
    PSID        sid;                                /* from LocalAlloc */
} LIST_ENTRY_TEXT;

/* Read the entry that begins at *cursor and move the cursor behind its closing
   parenthesis. `listEnd` is where the text of the list ends. */
static DWORD ReadEntry(LPCWSTR *cursor, LPCWSTR listEnd, DWORD list, EXS_ALIAS_SIDS *aliases, LIST_ENTRY_TEXT *entry)
{
    LPCWSTR          text = SkipBlanks(*cursor), end;
    const SDDL_NAME *name;
    DWORD            error, number;
    ULONG            part;

    entry->flags = entry->rights = 0;
    entry->hasObject = entry->hasInheritedObject = FALSE;
    entry->sid = NULL;

    if (*text == '(') text = SkipBlanks(text + 1);
    name = NameInText(kEntryTypes, COUNT_OF(kEntryTypes), text, list);
    if (name == NULL) return ERROR_INVALID_DATATYPE_;
    entry->type = name->value;
    text = SkipBlanks(text + TextLength(name->letters) + 1);   /* and its semicolon */

    /* flags */
    while (text != listEnd && *text != ';') {
        text = SkipBlanks(text);
        name = NameInText(kEntryFlags, COUNT_OF(kEntryFlags), text, list);
        if (name == NULL) return ERROR_INVALID_FLAGS_;
        entry->flags |= name->value;
        text += TextLength(name->letters);
    }
    if (text != listEnd) text++;
    text = SkipBlanks(text);

    /* rights: names, or a number, which counts alone */
    while (*text != ';') {
        text = SkipBlanks(text);
        name = NameInText(kRights, COUNT_OF(kRights), text, list);
        if (name != NULL) {
            entry->rights |= name->value;
            text += TextLength(name->letters);
        } else {
            end = ReadNumber(text, &number);
            if (end == text) return ERROR_INVALID_ACL_;
            entry->rights = number;
            text = end;
        }
    }
    text++;

    /* the GUID of an object type, and of the type of the objects that inherit it */
    for (part = 0; part < 2; part++) {
        text = SkipBlanks(text);
        if (*text != ';') {
            if (!ReadGuid(text, part == 0 ? &entry->object : &entry->inheritedObject)) return RPC_S_INVALID_STRING_UUID_;
            if (part == 0) entry->hasObject = TRUE;
            else           entry->hasInheritedObject = TRUE;
            text += GUID_TEXT_CHARS;
            if (*text != ';' && *text != ' ') return RPC_S_INVALID_STRING_UUID_;
        }
        text++;
    }

    /* whom it is about */
    error = ExsSidFromText(aliases, SkipBlanks(text), &entry->sid, &end);
    if (error != ERROR_SUCCESS) return error;
    end = SkipBlanks(end);
    if (*end != ')') {
        LocalFree(entry->sid);
        entry->sid = NULL;
        return ERROR_INVALID_ACL_;
    }
    *cursor = end + 1;
    return ERROR_SUCCESS;
}

/* The bytes an entry takes in a list, and the most any entry can take: an object
   entry with both GUIDs and the longest SID. */
static ULONG EntryBytes(const LIST_ENTRY_TEXT *entry)
{
    ULONG bytes = ACE_START_BYTES + GetLengthSid(entry->sid);

    if (entry->type >= TYPE_FIRST_OBJECT)
        bytes += OBJECT_FLAGS_BYTES + (entry->hasObject ? GUID_BYTES : 0) + (entry->hasInheritedObject ? GUID_BYTES : 0);
    return bytes;
}
#define SID_BYTES_AT_MOST       68UL            /* 8 + 15 sub-authorities * 4 */
#define ENTRY_BYTES_AT_MOST     (ACE_START_BYTES + OBJECT_FLAGS_BYTES + 2 * GUID_BYTES + SID_BYTES_AT_MOST)

static BOOL AddEntry(PACL list, LIST_ENTRY_TEXT *entry)
{
    GUID_FIELDS *object          = entry->hasObject ? &entry->object : NULL;
    GUID_FIELDS *inheritedObject = entry->hasInheritedObject ? &entry->inheritedObject : NULL;
    BOOL         auditSuccess    = (entry->flags & SUCCESSFUL_ACCESS_ACE_FLAG_) != 0;
    BOOL         auditFailure    = (entry->flags & FAILED_ACCESS_ACE_FLAG_) != 0;

    switch (entry->type) {
    case TYPE_ACCESS_ALLOWED:
        return AddAccessAllowedAceEx(list, ACL_REVISION_, entry->flags, entry->rights, entry->sid);
    case TYPE_ACCESS_DENIED:
        return AddAccessDeniedAceEx(list, ACL_REVISION_, entry->flags, entry->rights, entry->sid);
    case TYPE_AUDIT:
        return AddAuditAccessAceEx(list, ACL_REVISION_,
                                   entry->flags & ~(SUCCESSFUL_ACCESS_ACE_FLAG_ | FAILED_ACCESS_ACE_FLAG_),
                                   entry->rights, entry->sid, auditSuccess, auditFailure);
    case TYPE_ACCESS_ALLOWED_OBJECT:
        return AddAccessAllowedObjectAce(list, ACL_REVISION_DS_, entry->flags, entry->rights, object, inheritedObject, entry->sid);
    case TYPE_ACCESS_DENIED_OBJECT:
        return AddAccessDeniedObjectAce(list, ACL_REVISION_DS_, entry->flags, entry->rights, object, inheritedObject, entry->sid);
    case TYPE_AUDIT_OBJECT:
        return AddAuditAccessObjectAce(list, ACL_REVISION_DS_, entry->flags, entry->rights, object, inheritedObject, entry->sid,
                                       auditSuccess, auditFailure);
    default:                                    /* an alarm: in the language, but in no Windows */
        SetLastError(ERROR_INVALID_DATATYPE_);
        return FALSE;
    }
}

/* The list `text` holds, up to the next part of the descriptor, whose beginning
   goes into *end (LocalGetAclForString). The list comes from LocalAlloc. */
static DWORD ReadList(LPCWSTR text, DWORD list, EXS_ALIAS_SIDS *aliases, ACL_HEADER **result, LPCWSTR *end)
{
    LPCWSTR         scan;
    ACL_HEADER     *entries;
    ULONG           semicolons = 0, entryCount, room, used = ACL_HEADER_BYTES;
    BOOL            anythingElse = FALSE;
    DWORD           error = ERROR_SUCCESS;
    LIST_ENTRY_TEXT entry;

    /* The letter of the next part stands before the next colon. */
    for (scan = text; *scan != 0 && *scan != ':'; scan++) {}
    if (scan == text && *scan == ':') return ERROR_INVALID_PARAMETER;
    *end = *scan == ':' ? scan - 1 : scan;

    for (scan = text; scan < *end; scan++) {
        if (*scan == ';')      semicolons++;
        else if (*scan != ' ') anythingElse = TRUE;
    }
    entryCount = semicolons / SEMICOLONS_OF_AN_ENTRY;
    if (semicolons % SEMICOLONS_OF_AN_ENTRY != 0 || (semicolons == 0 && anythingElse)) return ERROR_INVALID_PARAMETER;

    room = entryCount < (LIST_BYTES_AT_MOST - ACL_HEADER_BYTES) / ENTRY_BYTES_AT_MOST
           ? ACL_HEADER_BYTES + entryCount * ENTRY_BYTES_AT_MOST : LIST_BYTES_AT_MOST;
    entries = (ACL_HEADER *)LocalAlloc(LMEM_ZERO, room);
    if (entries == NULL) return ERROR_NOT_ENOUGH_MEMORY_;
    entries->AclRevision = ACL_REVISION_;
    entries->AclSize     = (WORD)room;

    for (scan = text; entryCount != 0 && error == ERROR_SUCCESS; entryCount--) {
        error = ReadEntry(&scan, *end, list, aliases, &entry);
        if (error != ERROR_SUCCESS) break;
        if (entry.type >= TYPE_FIRST_OBJECT) entries->AclRevision = ACL_REVISION_DS_;
        used += EntryBytes(&entry);
        if (!AddEntry(entries, &entry)) error = GetLastError();
        LocalFree(entry.sid);
    }
    if (error != ERROR_SUCCESS) {
        LocalFree(entries);
        return error;
    }
    entries->AclSize = (WORD)used;              /* the room that is used */
    *result = entries;
    return ERROR_SUCCESS;
}

/* The parts of a descriptor while its text is read; the SIDs and lists come from
   LocalAlloc. */
typedef struct _DESCRIPTOR_PARTS {
    PSID        owner;
    PSID        group;
    ACL_HEADER *dacl;
    ACL_HEADER *sacl;
    WORD        control;                        /* the flags of both lists */
} DESCRIPTOR_PARTS;

static DWORD ReadParts(LPCWSTR text, EXS_ALIAS_SIDS *aliases, DESCRIPTOR_PARTS *parts)
{
    DWORD error;

    for (text = SkipBlanks(text); *text != 0; text = SkipBlanks(text)) {
        WCHAR        part = text[0];
        PSID        *sid  = part == 'O' ? &parts->owner : &parts->group;
        ACL_HEADER **list = part == 'D' ? &parts->dacl : &parts->sacl;

        if (text[1] != ':') return ERROR_INVALID_PARAMETER;
        text += 2;
        switch (part) {
        case 'O': case 'G':
            if (*sid != NULL) return ERROR_INVALID_PARAMETER;       /* the second one */
            error = ExsSidFromText(aliases, text, sid, &text);
            break;
        case 'D': case 'S':
            if (*list != NULL) return ERROR_INVALID_PARAMETER;
            if (*text != '(') text = ReadControlFlags(text, part == 'D' ? IN_DACL : IN_SACL, &parts->control);
            error = ReadList(text, part == 'D' ? IN_DACL : IN_SACL, aliases, list, &text);
            break;
        default:
            return ERROR_INVALID_PARAMETER;
        }
        if (error != ERROR_SUCCESS) return error;
    }
    return ERROR_SUCCESS;
}

/* The self-relative descriptor of these parts, from LocalAlloc. */
static DWORD DescriptorOfParts(const DESCRIPTOR_PARTS *parts, PSECURITY_DESCRIPTOR *descriptor, DWORD *descriptorBytes)
{
    DWORD absolute[SECURITY_DESCRIPTOR_BYTES / sizeof(DWORD)];
    DWORD bytes = 0, error;
    PSECURITY_DESCRIPTOR relative;

    if (!InitializeSecurityDescriptor(absolute, SECURITY_DESCRIPTOR_REVISION_)) return GetLastError();
    ((WORD *)absolute)[1] |= parts->control;    /* SECURITY_DESCRIPTOR.Control */
    if ((parts->owner != NULL && !SetSecurityDescriptorOwner(absolute, parts->owner, FALSE)) ||
        (parts->group != NULL && !SetSecurityDescriptorGroup(absolute, parts->group, FALSE)) ||
        (parts->dacl != NULL && !SetSecurityDescriptorDacl(absolute, TRUE, parts->dacl, FALSE)) ||
        (parts->sacl != NULL && !SetSecurityDescriptorSacl(absolute, TRUE, parts->sacl, FALSE)))
        return GetLastError();

    if (!MakeSelfRelativeSD(absolute, NULL, &bytes)) {
        error = GetLastError();
        if (error != ERROR_INSUFFICIENT_BUFFER) return error;
    }
    relative = LocalAlloc(LMEM_ZERO, bytes);
    if (relative == NULL) return ERROR_NOT_ENOUGH_MEMORY_;
    if (!MakeSelfRelativeSD(absolute, relative, &bytes)) {
        error = GetLastError();
        LocalFree(relative);
        return error;
    }
    *descriptor = relative;
    if (descriptorBytes != NULL) *descriptorBytes = bytes;
    return ERROR_SUCCESS;
}

BOOL WINAPI ExAdvapiConvertStringSecurityDescriptorToSecurityDescriptorW(LPCWSTR text, DWORD revision,
                                                                         PSECURITY_DESCRIPTOR *descriptor, DWORD *descriptorBytes)
{
    EXS_ALIAS_SIDS   aliases;
    DESCRIPTOR_PARTS parts = { NULL, NULL, NULL, NULL, 0 };
    DWORD            error;

    if (text == NULL || descriptor == NULL) {
        error = ERROR_INVALID_PARAMETER;
    } else if (revision != SDDL_REVISION_1_) {
        error = ERROR_UNKNOWN_REVISION_;
    } else {
        if (descriptorBytes != NULL) *descriptorBytes = 0;
        ExsBeginAliasUse(&aliases);
        error = ReadParts(text, &aliases, &parts);
        if (error == ERROR_SUCCESS) error = DescriptorOfParts(&parts, descriptor, descriptorBytes);
        LocalFree(parts.owner);
        LocalFree(parts.group);
        LocalFree(parts.dacl);
        LocalFree(parts.sacl);
    }
    SetLastError(error);
    return error == ERROR_SUCCESS;
}

BOOL WINAPI ExAdvapiConvertStringSecurityDescriptorToSecurityDescriptorA(LPCSTR text, DWORD revision,
                                                                         PSECURITY_DESCRIPTOR *descriptor, DWORD *descriptorBytes)
{
    WCHAR *wideText;
    int    wideLength;
    BOOL   converted;

    if (text == NULL || descriptor == NULL) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    wideLength = ExCoreAnsiToWide(text, -1, NULL, 0);
    if (wideLength <= 0) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    wideText = (WCHAR *)LocalAlloc(LMEM_ZERO, (SIZE_T)wideLength * sizeof(WCHAR));
    if (wideText == NULL) {
        SetLastError(ERROR_NOT_ENOUGH_MEMORY_);
        return FALSE;
    }
    ExCoreAnsiToWide(text, -1, wideText, wideLength);
    converted = ExAdvapiConvertStringSecurityDescriptorToSecurityDescriptorW(wideText, revision, descriptor, descriptorBytes);
    /* LocalFree leaves the last error of a failed conversion as it is. */
    LocalFree(wideText);
    return converted;
}

/*===========================================================================
  From a descriptor to text. It is written twice by the same code: first into
  no buffer, to learn its length.
===========================================================================*/
typedef struct _TEXT_WRITER {
    WCHAR *buffer;                              /* NULL: only count              */
    ULONG  length;                              /* characters so far             */
    ULONG  xpLength;                            /* ... as Windows XP counts them */
} TEXT_WRITER;

static void WriteCharacter(TEXT_WRITER *writer, WCHAR character)
{
    if (writer->buffer != NULL) writer->buffer[writer->length] = character;
    writer->length++;
    writer->xpLength++;
}

static void WriteText(TEXT_WRITER *writer, LPCWSTR text)
{
    for (; *text != 0; text++) WriteCharacter(writer, *text);
}

/* A number in base 16, lower case, with the digits it has, and at least `digits`. */
static void WriteHexadecimal(TEXT_WRITER *writer, DWORD number, int digits)
{
    int shift;
    for (shift = 28; shift >= 0; shift -= 4) {
        if (digits * 4 <= shift && (number >> shift) == 0) continue;
        WriteCharacter(writer, (WCHAR)"0123456789abcdef"[(number >> shift) & 0xF]);
    }
}

static void WriteGuid(TEXT_WRITER *writer, const GUID_FIELDS *guid)
{
    ULONG index;

    WriteHexadecimal(writer, guid->Data1, 8);
    WriteCharacter(writer, '-');
    WriteHexadecimal(writer, guid->Data2, 4);
    WriteCharacter(writer, '-');
    WriteHexadecimal(writer, guid->Data3, 4);
    WriteCharacter(writer, '-');
    for (index = 0; index < sizeof(guid->Data4); index++) {
        if (index == 2) WriteCharacter(writer, '-');
        WriteHexadecimal(writer, guid->Data4[index], 2);
    }
}

/* A user or group: its two letters, else its SID in numbers. */
static DWORD WriteSid(TEXT_WRITER *writer, EXS_ALIAS_SIDS *aliases, PSID sid)
{
    WCHAR  letters[EXS_ALIAS_LETTERS + 1];
    LPWSTR numbers;

    if (ExsLettersOfSid(aliases, sid, letters)) {
        WriteText(writer, letters);
        return ERROR_SUCCESS;
    }
    if (!ConvertSidToStringSidW(sid, &numbers)) return GetLastError();
    WriteText(writer, numbers);
    LocalFree(numbers);
    return ERROR_SUCCESS;
}

/* Rights: one name for all of them, else the names of the bits, else a number. */
static void WriteRights(TEXT_WRITER *writer, DWORD rights, DWORD list)
{
    const SDDL_NAME *name = NameOfValue(kRights, COUNT_OF(kRights), rights, list);
    DWORD            bit;

    if (name != NULL) {
        WriteText(writer, name->letters);
        return;
    }
    for (bit = 1; bit != 0; bit <<= 1)
        if ((rights & bit) != 0 && NameOfValue(kRights, COUNT_OF(kRights), bit, list) == NULL) break;
    if (bit != 0) {                             /* a right without a name */
        static const WCHAR kHexadecimalPrefix[] = { '0','x',0 };
        ULONG start = writer->length;
        WriteText(writer, kHexadecimalPrefix);
        WriteHexadecimal(writer, rights, 1);
        writer->xpLength += LONGEST_NUMBER_CHARS - (writer->length - start);
        return;
    }
    for (bit = 1; bit != 0; bit <<= 1)
        if ((rights & bit) != 0) WriteText(writer, NameOfValue(kRights, COUNT_OF(kRights), bit, list)->letters);
}

/* The entries of a list (LocalConvertAclToString). */
static DWORD WriteEntries(TEXT_WRITER *writer, EXS_ALIAS_SIDS *aliases, const ACL_HEADER *entries, DWORD list)
{
    const BYTE *position = (const BYTE *)entries + ACL_HEADER_BYTES;
    ULONG       entryIndex, flagIndex;
    DWORD       error;

    for (entryIndex = 0; entryIndex < entries->AceCount; entryIndex++) {
        const ACE_START   *entry = (const ACE_START *)position;
        const SDDL_NAME   *name = NameOfValue(kEntryTypes, COUNT_OF(kEntryTypes), entry->Type, list);
        const GUID_FIELDS *object = NULL, *inheritedObject = NULL;
        const BYTE        *rest = position + ACE_START_BYTES;

        if (name == NULL) return ERROR_INVALID_ACL_;
        WriteCharacter(writer, '(');
        WriteText(writer, name->letters);
        WriteCharacter(writer, ';');
        for (flagIndex = 0; flagIndex < sizeof(kFlagsAsWritten); flagIndex++) {
            if ((entry->Flags & kFlagsAsWritten[flagIndex]) == 0) continue;
            name = NameOfValue(kEntryFlags, COUNT_OF(kEntryFlags), kFlagsAsWritten[flagIndex], list);
            if (name != NULL) WriteText(writer, name->letters);
        }
        WriteCharacter(writer, ';');
        WriteRights(writer, entry->Rights, list);
        WriteCharacter(writer, ';');

        if (entry->Type > TYPE_LAST_PLAIN) {
            DWORD objectFlags = *(const DWORD *)rest;
            rest += OBJECT_FLAGS_BYTES;
            if (objectFlags & ACE_OBJECT_TYPE_PRESENT_) {
                object = (const GUID_FIELDS *)rest;
                rest += GUID_BYTES;
            }
            if (objectFlags & ACE_INHERITED_OBJECT_TYPE_PRESENT_) {
                inheritedObject = (const GUID_FIELDS *)rest;
                rest += GUID_BYTES;
            }
        }
        if (object != NULL) WriteGuid(writer, object);
        WriteCharacter(writer, ';');
        if (inheritedObject != NULL) WriteGuid(writer, inheritedObject);
        WriteCharacter(writer, ';');
        error = WriteSid(writer, aliases, (PSID)rest);
        if (error != ERROR_SUCCESS) return error;
        WriteCharacter(writer, ')');
        writer->xpLength++;                     /* Windows XP counts a terminator for each entry */
        position += entry->Size;
    }
    return ERROR_SUCCESS;
}

/* What of a descriptor is to be written. */
typedef struct _DESCRIPTOR_VIEW {
    PSID              owner;
    PSID              group;
    BOOL              daclPresent, saclPresent;
    const ACL_HEADER *dacl;                     /* NULL: a list that admits everybody */
    const ACL_HEADER *sacl;
    WORD              control;
} DESCRIPTOR_VIEW;

static DWORD WriteDescriptor(TEXT_WRITER *writer, EXS_ALIAS_SIDS *aliases, const DESCRIPTOR_VIEW *view)
{
    DWORD error = ERROR_SUCCESS, list;

    if (view->owner != NULL) {
        WriteCharacter(writer, 'O');
        WriteCharacter(writer, ':');
        error = WriteSid(writer, aliases, view->owner);
    }
    if (error == ERROR_SUCCESS && view->group != NULL) {
        WriteCharacter(writer, 'G');
        WriteCharacter(writer, ':');
        error = WriteSid(writer, aliases, view->group);
    }
    for (list = IN_DACL; list <= IN_SACL && error == ERROR_SUCCESS; list++) {
        const ACL_HEADER *entries = list == IN_DACL ? view->dacl : view->sacl;
        ULONG             index;
        if (!(list == IN_DACL ? view->daclPresent : view->saclPresent)) continue;
        WriteCharacter(writer, list == IN_DACL ? 'D' : 'S');
        WriteCharacter(writer, ':');
        for (index = 0; index < COUNT_OF(kControlFlags); index++)
            if (kControlFlags[index].lists == list && (view->control & kControlFlags[index].value) != 0)
                WriteText(writer, kControlFlags[index].letters);
        if (entries != NULL) error = WriteEntries(writer, aliases, entries, list);
    }
    return error;
}

/* LocalConvertSDToStringSD_Rev1: the text comes from LocalAlloc; *textLength gets
   Windows XP's count of its characters. */
static DWORD TextOfDescriptor(PSECURITY_DESCRIPTOR descriptor, DWORD information, LPWSTR *text, DWORD *textLength)
{
    EXS_ALIAS_SIDS  aliases;
    DESCRIPTOR_VIEW view = { NULL, NULL, FALSE, FALSE, NULL, NULL, 0 };
    TEXT_WRITER     writer = { NULL, 0, 0 };
    BOOL            defaulted;
    DWORD           revision, error;

    if (((information & OWNER_SECURITY_INFORMATION_) != 0 && !GetSecurityDescriptorOwner(descriptor, &view.owner, &defaulted)) ||
        ((information & GROUP_SECURITY_INFORMATION_) != 0 && !GetSecurityDescriptorGroup(descriptor, &view.group, &defaulted)) ||
        ((information & DACL_SECURITY_INFORMATION_) != 0 &&
         !GetSecurityDescriptorDacl(descriptor, &view.daclPresent, (PACL *)&view.dacl, &defaulted)) ||
        ((information & SACL_SECURITY_INFORMATION_) != 0 &&
         !GetSecurityDescriptorSacl(descriptor, &view.saclPresent, (PACL *)&view.sacl, &defaulted)) ||
        !GetSecurityDescriptorControl(descriptor, &view.control, &revision))
        return GetLastError();

    ExsBeginAliasUse(&aliases);
    error = WriteDescriptor(&writer, &aliases, &view);
    if (error != ERROR_SUCCESS) return error;
    /* As much room as Windows XP gives, all of it zero behind the text: its ANSI
       function converts the room, not the text. */
    writer.buffer = (WCHAR *)LocalAlloc(LMEM_ZERO, (writer.xpLength + 1) * sizeof(WCHAR));
    if (writer.buffer == NULL) return ERROR_NOT_ENOUGH_MEMORY_;
    writer.length = writer.xpLength = 0;
    error = WriteDescriptor(&writer, &aliases, &view);
    if (error != ERROR_SUCCESS) {
        LocalFree(writer.buffer);
        return error;
    }
    *text = writer.buffer;
    if (textLength != NULL) *textLength = writer.xpLength;
    return ERROR_SUCCESS;
}

/*---------------------------------------------------------------------------
  Windows 2000's security configuration engine, and its own routines.
---------------------------------------------------------------------------*/
typedef BOOL (WINAPI *PFN_DESCRIPTOR_TO_TEXT)(PSECURITY_DESCRIPTOR descriptor, DWORD revision, DWORD information, PVOID *text,
                                              DWORD *textLength);

/* The alias ordinals of the originals (tools/augment_sysrepl_office.py,
   ADVAPI32_SIDSTRING_REDIRECTS: entries 4 and 5 from ordinal 1150). */
#define ORIGINAL_DESCRIPTOR_TO_TEXT_W   1154
#define ORIGINAL_DESCRIPTOR_TO_TEXT_A   1155

/* TRUE when `address` lies in the module of this name. */
static BOOL AddressIsInModule(const void *address, LPCWSTR moduleName)
{
    const BYTE *image = (const BYTE *)GetModuleHandleW(moduleName);
    DWORD       imageBytes;

    if (image == NULL) return FALSE;
    /* IMAGE_DOS_HEADER.e_lfanew; IMAGE_NT_HEADERS32.OptionalHeader.SizeOfImage */
    imageBytes = *(const DWORD *)(image + *(const LONG *)(image + 0x3C) + 24 + 56);
    return (ULONG_PTR)address - (ULONG_PTR)image < imageBytes;
}

/* Windows 2000's own routine, when the caller is its security configuration
   engine; NULL for everyone else. */
static PFN_DESCRIPTOR_TO_TEXT OriginalForSecurityConfiguration(const void *caller, ULONG_PTR aliasOrdinal)
{
    static const WCHAR kSecurityConfigurationServer[] = { 's','c','e','s','r','v','.','d','l','l', 0 };
    static const WCHAR kSecurityConfigurationClient[] = { 's','c','e','c','l','i','.','d','l','l', 0 };
    static const WCHAR kAdvapi32[] = { 'a','d','v','a','p','i','3','2','.','d','l','l', 0 };
    HMODULE            advapi32;

    if (!AddressIsInModule(caller, kSecurityConfigurationServer) && !AddressIsInModule(caller, kSecurityConfigurationClient))
        return NULL;
    advapi32 = GetModuleHandleW(kAdvapi32);
    return advapi32 != NULL ? (PFN_DESCRIPTOR_TO_TEXT)GetProcAddress(advapi32, (LPCSTR)aliasOrdinal) : NULL;
}

static BOOL DescriptorToText(PSECURITY_DESCRIPTOR descriptor, DWORD revision, DWORD information, LPWSTR *text, DWORD *textLength)
{
    DWORD error;

    if (text == NULL) {
        error = ERROR_INVALID_PARAMETER;
    } else if (descriptor == NULL || information == 0) {        /* nothing to write: an empty text */
        *text = (LPWSTR)LocalAlloc(LMEM_ZERO, sizeof(WCHAR));
        error = *text != NULL ? ERROR_SUCCESS : ERROR_NOT_ENOUGH_MEMORY_;
        if (error == ERROR_SUCCESS && textLength != NULL) *textLength = 0;
    } else if (revision != SDDL_REVISION_1_) {
        error = ERROR_UNKNOWN_REVISION_;
    } else {
        error = TextOfDescriptor(descriptor, information, text, textLength);
    }
    SetLastError(error);
    return error == ERROR_SUCCESS;
}

BOOL WINAPI ExAdvapiConvertSecurityDescriptorToStringSecurityDescriptorW(PSECURITY_DESCRIPTOR descriptor, DWORD revision,
                                                                         DWORD information, LPWSTR *text, DWORD *textLength)
{
    PFN_DESCRIPTOR_TO_TEXT original =
        OriginalForSecurityConfiguration(__builtin_return_address(0), ORIGINAL_DESCRIPTOR_TO_TEXT_W);

    if (original != NULL) return original(descriptor, revision, information, (PVOID *)text, textLength);
    return DescriptorToText(descriptor, revision, information, text, textLength);
}

BOOL WINAPI ExAdvapiConvertSecurityDescriptorToStringSecurityDescriptorA(PSECURITY_DESCRIPTOR descriptor, DWORD revision,
                                                                         DWORD information, LPSTR *text, DWORD *textLength)
{
    PFN_DESCRIPTOR_TO_TEXT original =
        OriginalForSecurityConfiguration(__builtin_return_address(0), ORIGINAL_DESCRIPTOR_TO_TEXT_A);
    LPWSTR wideText;
    LPSTR  narrowText = NULL;
    DWORD  wideLength = 0;
    int    bytes;

    if (original != NULL) return original(descriptor, revision, information, (PVOID *)text, textLength);
    if (text == NULL) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!DescriptorToText(descriptor, revision, information, &wideText, &wideLength)) return FALSE;

    /* Windows XP converts the whole room of the text and reports its bytes. */
    bytes = WideCharToMultiByte(CP_ACP, 0, wideText, (int)wideLength + 1, NULL, 0, NULL, NULL);
    if (bytes != 0) {
        narrowText = (LPSTR)LocalAlloc(0, (SIZE_T)bytes);
        if (narrowText == NULL) SetLastError(ERROR_NOT_ENOUGH_MEMORY_);
        else if (WideCharToMultiByte(CP_ACP, 0, wideText, (int)wideLength + 1, narrowText, bytes, NULL, NULL) == 0) {
            LocalFree(narrowText);
            narrowText = NULL;
        }
    }
    LocalFree(wideText);
    if (narrowText == NULL) return FALSE;
    *text = narrowText;
    if (textLength != NULL) *textLength = (DWORD)bytes;
    SetLastError(ERROR_SUCCESS);
    return TRUE;
}
