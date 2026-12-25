/*===========================================================================
  exuser_dialogtemplate.c -- Windows XP's versioned window classes in
                             dialog boxes: the dialog manager given each
                             control's class under the name the calling
                             thread's activation context maps it to.

  WHAT WINDOWS XP DOES (user32.dll 5.1.2600.5512, reverse engineered with
  its symbols; lab only)
  --------------------------------------------------------------------------
  CreateDialogParam and DialogBoxParam find the template among the module's
  resources (FindResourceExW(module, RT_DIALOG, name, 0) -- the neutral
  language, so the loader's language order picks it -- LoadResource,
  LockResource) and hand it to CreateDialogIndirectParamAorW /
  DialogBoxIndirectParamAorW, which the Indirect functions call directly.
  These measure the template (GetSizeDialogTemplate) and create the dialog
  (InternalCreateDialog): the dialog window and then every control through
  VerNtUserCreateWindowEx -- the routine of CreateWindowEx, which maps each
  class name through the calling thread's activation contexts
  (exuser_versionedclass.c). A control's class given as an ordinal (0xFFFF
  and 0x80 Button, 0x81 Edit, 0x82 Static, 0x83 ListBox, 0x84 ScrollBar,
  0x85 ComboBox, ... -- the index of the system class, gpsi->atomSysClass[
  ordinal & ~0x80]) is that class's atom, whose name is looked up the same
  way. So a program whose context names Common Controls 6.0 gets 6.0's
  button for "Button" in its dialogs as in its CreateWindowEx calls, and any
  other program user32's.

  The template, as GetSizeDialogTemplate walks it:
    header  DLGTEMPLATE (18 bytes: style, extended style, item count,
            x, y, cx, cy) or DLGTEMPLATEEX (26 bytes: version 1, signature
            0xFFFF, help id, extended style, style, item count, x, y, cx, cy);
            then the menu, the class and the title, each a NUL-terminated
            string or 0xFFFF and an ordinal (a lone 0 for none); with
            DS_SETFONT the point size (and for DLGTEMPLATEEX the weight, the
            italic and the character set bytes) and the face name;
    items   each at the next DWORD boundary: DLGITEMTEMPLATE (18 bytes:
            style, extended style, x, y, cx, cy, id) or DLGITEMTEMPLATEEX
            (24 bytes: help id, extended style, style, x, y, cx, cy, id);
            the class and the title (string or ordinal); a WORD count of
            creation-data bytes, which follow it.
  Two of InternalCreateDialog's rules look at the class as it is in the
  template, before any mapping: in a dialog with DS_3DLOOK -- which every
  program written for Windows 4.0 or later gets -- a control with WS_BORDER,
  and the ComboBox ordinal, is given WS_EX_CLIENTEDGE in place of WS_BORDER
  (a combo box draws its 3-D look from it); and DS_LOCALEDIT applies to the
  Edit class (16-bit programs only).

  ON WINDOWS 2000
  ---------------
  Windows 2000's dialog manager creates the controls through its own
  internal CreateWindowEx, which no layer reaches: the class names in the
  template are taken as they are. The augmented user32.dll repoints the ten
  dialog functions here. Each maps the template's classes through the
  calling thread's activation contexts exactly as Windows XP's would --
  every control's class, string or ordinal, and the dialog's own class
  string -- and, when a class receives a version-specific name, gives
  Windows 2000's routine a copy of the template in which that class is the
  version-specific string; an ordinal that is not mapped stays an ordinal,
  so Windows 2000's own rules for it are unchanged. Where Windows XP's
  3-D rule would have seen the ComboBox ordinal that the copy no longer
  carries, the copy carries its effect (WS_EX_CLIENTEDGE, no WS_BORDER). A
  template in which nothing is mapped -- every template of a program and a
  thread without such a context -- goes to Windows 2000's routine untouched.
  The copy is freed when the call returns: the dialog manager reads the
  template only while it creates the dialog.

  WHERE IT DIFFERS FROM WINDOWS XP
    * A mapping that fails (the activation-context engine out of memory)
      leaves the class as it is; Windows XP fails that control's creation.
    * A template that cannot be read to its end within its resource, or that
      is not on a WORD boundary, goes to Windows 2000's routine as it is.
===========================================================================*/
#include "excore.h"
#include "exuser_native.h"
#include "exuser_versionedclass.h"

typedef HANDLE HWND;
typedef HANDLE HRSRC;
typedef HANDLE HGLOBAL;
typedef LONG_PTR INT_PTR;
typedef INT_PTR (CALLBACK *EXUSER_DLGPROC)(HWND dialog, UINT message, UINT wParam, LPARAM lParam);

__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR moduleName);
__declspec(dllimport) HRSRC   WINAPI FindResourceExW(HMODULE module, LPCWSTR type, LPCWSTR name, WORD language);
__declspec(dllimport) HRSRC   WINAPI FindResourceExA(HMODULE module, LPCSTR type, LPCSTR name, WORD language);
__declspec(dllimport) HGLOBAL WINAPI LoadResource(HMODULE module, HRSRC resource);
__declspec(dllimport) LPVOID  WINAPI LockResource(HGLOBAL resource);
__declspec(dllimport) DWORD   WINAPI SizeofResource(HMODULE module, HRSRC resource);
__declspec(dllimport) DWORD   WINAPI GetLastError(void);
__declspec(dllimport) VOID    WINAPI SetLastError(DWORD errorCode);
__declspec(dllimport) HANDLE  WINAPI GetProcessHeap(void);
__declspec(dllimport) LPVOID  WINAPI HeapAlloc(HANDLE heap, DWORD flags, SIZE_T bytes);
__declspec(dllimport) BOOL    WINAPI HeapFree(HANDLE heap, DWORD flags, LPVOID memory);

#define ERROR_PROC_NOT_FOUND_      127UL

/* RT_DIALOG, and the neutral language Windows XP finds a template in. */
#define RESOURCE_TYPE_DIALOG       5
#define LANGUAGE_NEUTRAL           0

/* Template layout (winuser.h). */
#define DS_3DLOOK_                 0x0004UL
#define DS_SETFONT_                0x0040UL
#define DS_NOIDLEMSG_              0x0100UL
#define DIALOG_STYLE_OLD_UNUSED    0x4000UL    /* XP clears DS_3DLOOK for it in an old process */
#define DIALOG_STYLE_REFUSED       0x8000UL    /* GetSizeDialogTemplate refuses a template with it */
#define WS_BORDER_                 0x00800000UL
#define WS_EX_CLIENTEDGE_          0x00000200UL
#define TEMPLATE_HEADER_BYTES      0x12
#define TEMPLATE_EX_HEADER_BYTES   0x1A
#define ITEM_BYTES                 0x12
#define ITEM_EX_BYTES              0x18
#define FIELD_ORDINAL_MARK         0xFFFF
#define WINDOWS_4_0                0x0400

/* The control classes a dialog template names by ordinal: Windows XP's
   dialog manager takes ordinal & ~0x80 as the index of user32's system
   class (gpsi->atomSysClass), in this order. */
#define FIRST_CLASS_ORDINAL        0x80
#define COMBOBOX_CLASS_ORDINAL     0x85
static const WCHAR kButtonClass[]    = { 'B','u','t','t','o','n', 0 };
static const WCHAR kEditClass[]      = { 'E','d','i','t', 0 };
static const WCHAR kStaticClass[]    = { 'S','t','a','t','i','c', 0 };
static const WCHAR kListBoxClass[]   = { 'L','i','s','t','B','o','x', 0 };
static const WCHAR kScrollBarClass[] = { 'S','c','r','o','l','l','B','a','r', 0 };
static const WCHAR kComboBoxClass[]  = { 'C','o','m','b','o','B','o','x', 0 };
static const WCHAR kMdiClientClass[] = { 'M','D','I','C','l','i','e','n','t', 0 };
static const WCHAR kComboLBoxClass[] = { 'C','o','m','b','o','L','B','o','x', 0 };
static const WCHAR *const kOrdinalClassNames[] = {
    kButtonClass, kEditClass, kStaticClass, kListBoxClass, kScrollBarClass, kComboBoxClass,
    kMdiClientClass, kComboLBoxClass
};
#define ORDINAL_CLASS_COUNT (sizeof(kOrdinalClassNames) / sizeof(kOrdinalClassNames[0]))

/* Windows 2000's own routines (the aliases of the augmented user32). */
typedef HWND    (WINAPI *PFN_CreateDialogParamW)(HINSTANCE instance, LPCWSTR templateName, HWND owner,
                                                 EXUSER_DLGPROC procedure, LPARAM initParameter);
typedef HWND    (WINAPI *PFN_CreateDialogParamA)(HINSTANCE instance, LPCSTR templateName, HWND owner,
                                                 EXUSER_DLGPROC procedure, LPARAM initParameter);
typedef HWND    (WINAPI *PFN_CreateDialogIndirectParam)(HINSTANCE instance, LPCVOID dialogTemplate, HWND owner,
                                                        EXUSER_DLGPROC procedure, LPARAM initParameter);
typedef HWND    (WINAPI *PFN_CreateDialogIndirectParamAorW)(HINSTANCE instance, LPCVOID dialogTemplate, HWND owner,
                                                            EXUSER_DLGPROC procedure, LPARAM initParameter,
                                                            DWORD flags);
typedef INT_PTR (WINAPI *PFN_DialogBoxParamW)(HINSTANCE instance, LPCWSTR templateName, HWND owner,
                                              EXUSER_DLGPROC procedure, LPARAM initParameter);
typedef INT_PTR (WINAPI *PFN_DialogBoxParamA)(HINSTANCE instance, LPCSTR templateName, HWND owner,
                                              EXUSER_DLGPROC procedure, LPARAM initParameter);
typedef INT_PTR (WINAPI *PFN_DialogBoxIndirectParam)(HINSTANCE instance, LPCVOID dialogTemplate, HWND owner,
                                                     EXUSER_DLGPROC procedure, LPARAM initParameter);
typedef INT_PTR (WINAPI *PFN_DialogBoxIndirectParamAorW)(HINSTANCE instance, LPCVOID dialogTemplate, HWND owner,
                                                         EXUSER_DLGPROC procedure, LPARAM initParameter,
                                                         DWORD flags);

#define NATIVE(type, routine) ((type)ExUserNativeRoutine(routine))

/*===========================================================================
  The expected Windows version of a module (user32's GetExpWinVer): the
  subsystem version its PE header asks for, 0x0400 for Windows 4.0.
===========================================================================*/
static DWORD ExpectedWindowsVersion(HMODULE module)
{
    const BYTE *image = (const BYTE *)((ULONG_PTR)module & ~(ULONG_PTR)1);   /* a data-file mapping is marked with bit 0 */
    const BYTE *peHeader;
    if (image == NULL || *(const WORD *)image != 0x5A4D) return 0;           /* "MZ" */
    peHeader = image + *(const LONG *)(image + 0x3C);                        /* IMAGE_DOS_HEADER.e_lfanew */
    if (*(const DWORD *)peHeader != 0x00004550) return 0;                    /* "PE\0\0" */
    /* IMAGE_OPTIONAL_HEADER32.MajorSubsystemVersion / MinorSubsystemVersion */
    return ((DWORD)*(const WORD *)(peHeader + 0x18 + 0x30) << 8) | (*(const WORD *)(peHeader + 0x18 + 0x32) & 0xFF);
}

/*===========================================================================
  The walk: GetSizeDialogTemplate's, measuring the copy or writing it.
===========================================================================*/
#define MAPPED_CLASSES_TRACKED  32      /* distinct control classes of one dialog: far fewer */
typedef struct _TEMPLATE_WALK {
    const BYTE *source;         /* the caller's template                                 */
    const BYTE *sourceLimit;    /* one past its last byte, NULL when its size is unknown */
    HMODULE     module;         /* the dialog's module, for the 3-D rule                 */
    BYTE       *output;         /* the copy being written; NULL while measuring          */
    SIZE_T      outputSize;     /* bytes written, or that would be                       */
    BOOL        anyMapped;      /* a class was given a version-specific name             */
    BOOL        unreadable;     /* the template ended inside a field, or is not usable   */
    /* the plain names of the classes given version-specific names while the
       copy was written: each is made registered before the dialog manager
       creates the controls (ExUserEnsureVersionedClassRegistered) */
    const WCHAR *mappedClasses[MAPPED_CLASSES_TRACKED];
    int          mappedClassCount;
} TEMPLATE_WALK;

/* Can `count` bytes be read at `position`? */
static BOOL Readable(TEMPLATE_WALK *walk, const BYTE *position, SIZE_T count)
{
    if (walk->sourceLimit != NULL && (position < walk->source || position + count > walk->sourceLimit ||
                                      position + count < position)) {
        walk->unreadable = TRUE;
        return FALSE;
    }
    return TRUE;
}

static WORD ReadWord(const BYTE *position)  { return *(const WORD *)position; }
static DWORD ReadDword(const BYTE *position) { return *(const DWORD *)position; }

static void Emit(TEMPLATE_WALK *walk, const void *bytes, SIZE_T count)
{
    if (walk->output != NULL) {
        SIZE_T index;
        for (index = 0; index < count; index++) walk->output[walk->outputSize + index] = ((const BYTE *)bytes)[index];
    }
    walk->outputSize += count;
}

/* The copy's next item starts on a DWORD boundary, as the source's does. */
static void EmitDwordPadding(TEMPLATE_WALK *walk)
{
    static const BYTE zero[3] = { 0, 0, 0 };
    SIZE_T padding = (4 - (walk->outputSize & 3)) & 3;
    Emit(walk, zero, padding);
}

/* The end of a string-or-ordinal field starting at `field` (user32's
   SkipIDorString): 0xFFFF and an ordinal take four bytes, a string runs to
   its terminator. NULL when the template ends first. */
static const BYTE *SkipStringOrOrdinal(TEMPLATE_WALK *walk, const BYTE *field)
{
    if (!Readable(walk, field, sizeof(WORD))) return NULL;
    if (ReadWord(field) == FIELD_ORDINAL_MARK) return Readable(walk, field, 2 * sizeof(WORD)) ? field + 2 * sizeof(WORD) : NULL;
    for (;;) {
        if (!Readable(walk, field, sizeof(WORD))) return NULL;
        if (ReadWord(field) == 0) return field + sizeof(WORD);
        field += sizeof(WORD);
    }
}

/* Copy the field [start, end) as it is. */
static void EmitField(TEMPLATE_WALK *walk, const BYTE *start, const BYTE *end)
{
    Emit(walk, start, (SIZE_T)(end - start));
}

/* A class field [start, end): its version-specific name when the calling
   thread's context maps it, as it is otherwise. A control's ordinal is
   looked up by its system class's name; the dialog's own class only as a
   string (Windows XP takes it as a name). TRUE when the field was mapped;
   `classOrdinal` receives the field's ordinal (0 for a string). */
static BOOL EmitClassField(TEMPLATE_WALK *walk, const BYTE *start, const BYTE *end, BOOL isControl,
                           WORD *classOrdinal)
{
    EXUSER_CLASS_NAME_MAPPING mapping;
    const WCHAR *className;
    WORD firstWord = ReadWord(start);
    int length;

    *classOrdinal = 0;
    if (firstWord == FIELD_ORDINAL_MARK) {
        WORD ordinal = ReadWord(start + sizeof(WORD));
        *classOrdinal = ordinal;
        if (!isControl || ordinal < FIRST_CLASS_ORDINAL || ordinal >= FIRST_CLASS_ORDINAL + ORDINAL_CLASS_COUNT) {
            EmitField(walk, start, end);
            return FALSE;
        }
        className = kOrdinalClassNames[ordinal - FIRST_CLASS_ORDINAL];
    } else if (firstWord == 0) {
        EmitField(walk, start, end);                    /* no class: the dialog manager's default */
        return FALSE;
    } else {
        className = (const WCHAR *)start;
    }
    if (!ExUserMapClassName(className, FALSE, &mapping) || !mapping.isVersioned) {
        EmitField(walk, start, end);
        return FALSE;
    }
    for (length = 0; mapping.versionedWide[length] != 0; length++) { }
    Emit(walk, mapping.versionedWide, (SIZE_T)(length + 1) * sizeof(WCHAR));
    walk->anyMapped = TRUE;
    if (walk->output != NULL) {                         /* the writing pass: remember the class once */
        int index;
        for (index = 0; index < walk->mappedClassCount && walk->mappedClasses[index] != className; index++) { }
        if (index == walk->mappedClassCount && walk->mappedClassCount < MAPPED_CLASSES_TRACKED)
            walk->mappedClasses[walk->mappedClassCount++] = className;
    }
    return TRUE;
}

/* Is the dialog drawn in 3-D -- DS_3DLOOK as Windows XP's InternalCreateDialog
   sets it: forced for a module and a process written for Windows 4.0 or
   later (cleared for such a module in an older process when the template
   has style bit 0x4000), the template's own bit otherwise. */
static BOOL DialogIs3D(const TEMPLATE_WALK *walk, DWORD dialogStyle)
{
    HMODULE module = (walk->module != NULL) ? walk->module : GetModuleHandleW(NULL);
    DWORD moduleVersion = ExpectedWindowsVersion(module);
    DWORD processVersion = ExpectedWindowsVersion(GetModuleHandleW(NULL));
    if (moduleVersion >= WINDOWS_4_0) {
        if (processVersion >= WINDOWS_4_0) return TRUE;
        if (dialogStyle & DIALOG_STYLE_OLD_UNUSED) return FALSE;
    }
    return (dialogStyle & DS_3DLOOK_) != 0;
}

static void WalkTemplate(void *argument)
{
    TEMPLATE_WALK *walk = (TEMPLATE_WALK *)argument;
    const BYTE *source = walk->source, *field, *end;
    BOOL isExtended, is3D;
    DWORD dialogStyle;
    WORD itemCount, classOrdinal;
    SIZE_T headerBytes, itemBytes;

    if (((ULONG_PTR)source & 1) != 0 || !Readable(walk, source, TEMPLATE_HEADER_BYTES)) { walk->unreadable = TRUE; return; }
    isExtended = ReadWord(source + 2) == FIELD_ORDINAL_MARK;
    headerBytes = isExtended ? TEMPLATE_EX_HEADER_BYTES : TEMPLATE_HEADER_BYTES;
    itemBytes = isExtended ? ITEM_EX_BYTES : ITEM_BYTES;
    if (!Readable(walk, source, headerBytes)) return;
    dialogStyle = isExtended ? ReadDword(source + 0x0C) : ReadDword(source);
    itemCount = isExtended ? ReadWord(source + 0x10) : ReadWord(source + 0x08);
    /* the templates Windows refuses: left to its routine, which refuses them */
    if (dialogStyle & DIALOG_STYLE_REFUSED) { walk->unreadable = TRUE; return; }
    is3D = DialogIs3D(walk, dialogStyle);

    /* the header: fixed part, menu, class, title, font */
    Emit(walk, source, headerBytes);
    field = source + headerBytes;
    if ((end = SkipStringOrOrdinal(walk, field)) == NULL) return;           /* menu */
    EmitField(walk, field, end);
    field = end;
    if ((end = SkipStringOrOrdinal(walk, field)) == NULL) return;           /* the dialog's class */
    EmitClassField(walk, field, end, FALSE, &classOrdinal);
    field = end;
    if ((end = SkipStringOrOrdinal(walk, field)) == NULL) return;           /* title */
    EmitField(walk, field, end);
    field = end;
    if (dialogStyle & DS_SETFONT_) {
        SIZE_T fontBytes = isExtended ? 3 * sizeof(WORD) : sizeof(WORD);   /* point size [, weight, italic, charset] */
        if (!Readable(walk, field, fontBytes)) return;
        EmitField(walk, field, field + fontBytes);
        field += fontBytes;
        if ((end = SkipStringOrOrdinal(walk, field)) == NULL) return;       /* face name */
        EmitField(walk, field, end);
        field = end;
    }

    /* the items, each on a DWORD boundary */
    while (itemCount-- != 0) {
        BYTE fixedPart[ITEM_EX_BYTES];
        const BYTE *classField, *classEnd, *titleEnd;
        WORD creationDataBytes;
        SIZE_T index, outputClassStart;

        field = (const BYTE *)(((ULONG_PTR)field + 3) & ~(ULONG_PTR)3);
        EmitDwordPadding(walk);
        if (!Readable(walk, field, itemBytes)) return;
        for (index = 0; index < itemBytes; index++) fixedPart[index] = field[index];
        classField = field + itemBytes;
        if ((classEnd = SkipStringOrOrdinal(walk, classField)) == NULL) return;
        if ((titleEnd = SkipStringOrOrdinal(walk, classEnd)) == NULL) return;
        if (!Readable(walk, titleEnd, sizeof(WORD))) return;
        creationDataBytes = ReadWord(titleEnd);
        if (!Readable(walk, titleEnd, sizeof(WORD) + creationDataBytes)) return;

        /* the fixed part is emitted after the class is known: the 3-D rule
           Windows XP applies to the ComboBox ordinal goes with it */
        outputClassStart = walk->outputSize + itemBytes;
        walk->outputSize = outputClassStart;
        if (EmitClassField(walk, classField, classEnd, TRUE, &classOrdinal) &&
            classOrdinal == COMBOBOX_CLASS_ORDINAL && is3D) {
            SIZE_T styleOffset = isExtended ? 8 : 0, exStyleOffset = 4;
            DWORD style = ReadDword(fixedPart + styleOffset) & ~WS_BORDER_;
            DWORD exStyle = ReadDword(fixedPart + exStyleOffset) | WS_EX_CLIENTEDGE_;
            *(DWORD *)(fixedPart + styleOffset) = style;
            *(DWORD *)(fixedPart + exStyleOffset) = exStyle;
        }
        if (walk->output != NULL)
            for (index = 0; index < itemBytes; index++) walk->output[outputClassStart - itemBytes + index] = fixedPart[index];

        EmitField(walk, classEnd, titleEnd);                                /* title */
        EmitField(walk, titleEnd, titleEnd + sizeof(WORD) + creationDataBytes);  /* creation data */
        field = titleEnd + sizeof(WORD) + creationDataBytes;
    }
}

/* The template to give Windows 2000's routine for this thread: `dialogTemplate`
   itself, or -- when a class maps to a version-specific name -- a copy,
   returned in `copy` for the caller to free after the call (HeapFree). */
static LPCVOID TemplateForThread(HMODULE module, LPCVOID dialogTemplate, SIZE_T knownSize, void **copy)
{
    TEMPLATE_WALK walk;
    SIZE_T measuredSize;
    DWORD callerError;

    *copy = NULL;
    if (dialogTemplate == NULL) return dialogTemplate;
    callerError = GetLastError();

    walk.source = (const BYTE *)dialogTemplate;
    walk.sourceLimit = (knownSize != 0) ? walk.source + knownSize : NULL;
    walk.module = module;
    walk.output = NULL;
    walk.outputSize = 0;
    walk.anyMapped = FALSE;
    walk.unreadable = FALSE;
    walk.mappedClassCount = 0;
    if (ExCoreGuardedCall(WalkTemplate, &walk) != 0 || walk.unreadable || !walk.anyMapped) {
        SetLastError(callerError);
        return dialogTemplate;
    }
    measuredSize = walk.outputSize;
    walk.output = (BYTE *)HeapAlloc(GetProcessHeap(), 0, measuredSize + sizeof(DWORD));
    if (walk.output == NULL) { SetLastError(callerError); return dialogTemplate; }
    walk.outputSize = 0;
    walk.anyMapped = FALSE;
    if (ExCoreGuardedCall(WalkTemplate, &walk) != 0 || walk.unreadable || walk.outputSize != measuredSize) {
        HeapFree(GetProcessHeap(), 0, walk.output);
        SetLastError(callerError);
        return dialogTemplate;
    }
    /* Windows 2000's dialog manager creates the controls through its own
       path: each version-specific class is made registered first, as Windows
       XP's VerNtUserCreateWindowEx makes it at each control's creation. */
    {
        int index;
        for (index = 0; index < walk.mappedClassCount; index++) {
            EXUSER_CLASS_NAME_MAPPING mapping;
            if (ExUserMapClassName(walk.mappedClasses[index], FALSE, &mapping))
                ExUserEnsureVersionedClassRegistered(&mapping);
        }
    }
    SetLastError(callerError);
    *copy = walk.output;
    return walk.output;
}

static void FreeTemplateCopy(void *copy)
{
    if (copy != NULL) {
        DWORD resultError = GetLastError();
        HeapFree(GetProcessHeap(), 0, copy);
        SetLastError(resultError);
    }
}

/* A dialog template among `module`'s resources, as Windows XP finds it, and
   its size; NULL when there is none (Windows 2000's routine is then called
   with the name, and answers as it does). */
static LPCVOID FindTemplateW(HMODULE module, LPCWSTR templateName, SIZE_T *size)
{
    HRSRC resource;
    HGLOBAL loaded;
    DWORD callerError = GetLastError();
    LPCVOID found = NULL;
    *size = 0;
    resource = FindResourceExW(module, (LPCWSTR)(ULONG_PTR)RESOURCE_TYPE_DIALOG, templateName, LANGUAGE_NEUTRAL);
    if (resource != NULL && (loaded = LoadResource(module, resource)) != NULL) {
        found = LockResource(loaded);
        *size = SizeofResource(module, resource);
    }
    SetLastError(callerError);
    return found;
}

static LPCVOID FindTemplateA(HMODULE module, LPCSTR templateName, SIZE_T *size)
{
    HRSRC resource;
    HGLOBAL loaded;
    DWORD callerError = GetLastError();
    LPCVOID found = NULL;
    *size = 0;
    resource = FindResourceExA(module, (LPCSTR)(ULONG_PTR)RESOURCE_TYPE_DIALOG, templateName, LANGUAGE_NEUTRAL);
    if (resource != NULL && (loaded = LoadResource(module, resource)) != NULL) {
        found = LockResource(loaded);
        *size = SizeofResource(module, resource);
    }
    SetLastError(callerError);
    return found;
}

/*===========================================================================
  The dialog functions.
===========================================================================*/
HWND WINAPI ExUserCreateDialogIndirectParamAorW(HINSTANCE instance, LPCVOID dialogTemplate, HWND owner,
                                                EXUSER_DLGPROC procedure, LPARAM initParameter, DWORD flags)
{
    PFN_CreateDialogIndirectParamAorW create = NATIVE(PFN_CreateDialogIndirectParamAorW,
                                                      ExNativeCreateDialogIndirectParamAorW);
    void *copy;
    LPCVOID versioned;
    HWND dialog;
    if (create == NULL) { SetLastError(ERROR_PROC_NOT_FOUND_); return NULL; }
    versioned = TemplateForThread(instance, dialogTemplate, 0, &copy);
    dialog = create(instance, versioned, owner, procedure, initParameter, flags);
    FreeTemplateCopy(copy);
    return dialog;
}

static HWND CreateDialogIndirectThrough(EX_NATIVE_USER32_ROUTINE routine, HINSTANCE instance,
                                        LPCVOID dialogTemplate, SIZE_T knownSize, HWND owner,
                                        EXUSER_DLGPROC procedure, LPARAM initParameter)
{
    PFN_CreateDialogIndirectParam create = NATIVE(PFN_CreateDialogIndirectParam, routine);
    void *copy;
    LPCVOID versioned;
    HWND dialog;
    if (create == NULL) { SetLastError(ERROR_PROC_NOT_FOUND_); return NULL; }
    versioned = TemplateForThread(instance, dialogTemplate, knownSize, &copy);
    dialog = create(instance, versioned, owner, procedure, initParameter);
    FreeTemplateCopy(copy);
    return dialog;
}

HWND WINAPI ExUserCreateDialogIndirectParamW(HINSTANCE instance, LPCVOID dialogTemplate, HWND owner,
                                             EXUSER_DLGPROC procedure, LPARAM initParameter)
{
    return CreateDialogIndirectThrough(ExNativeCreateDialogIndirectParamW, instance, dialogTemplate, 0, owner,
                                       procedure, initParameter);
}

HWND WINAPI ExUserCreateDialogIndirectParamA(HINSTANCE instance, LPCVOID dialogTemplate, HWND owner,
                                             EXUSER_DLGPROC procedure, LPARAM initParameter)
{
    return CreateDialogIndirectThrough(ExNativeCreateDialogIndirectParamA, instance, dialogTemplate, 0, owner,
                                       procedure, initParameter);
}

/* The resource functions: the template found as Windows XP finds it; when
   nothing in it maps, Windows 2000's routine is called by name, as before. */
HWND WINAPI ExUserCreateDialogParamW(HINSTANCE instance, LPCWSTR templateName, HWND owner,
                                     EXUSER_DLGPROC procedure, LPARAM initParameter)
{
    PFN_CreateDialogParamW createByName = NATIVE(PFN_CreateDialogParamW, ExNativeCreateDialogParamW);
    PFN_CreateDialogIndirectParam create = NATIVE(PFN_CreateDialogIndirectParam, ExNativeCreateDialogIndirectParamW);
    SIZE_T size;
    void *copy;
    LPCVOID dialogTemplate;
    HWND dialog;
    if (createByName == NULL || create == NULL) { SetLastError(ERROR_PROC_NOT_FOUND_); return NULL; }
    dialogTemplate = FindTemplateW(instance, templateName, &size);
    if (dialogTemplate == NULL || TemplateForThread(instance, dialogTemplate, size, &copy) == dialogTemplate)
        return createByName(instance, templateName, owner, procedure, initParameter);
    dialog = create(instance, copy, owner, procedure, initParameter);
    FreeTemplateCopy(copy);
    return dialog;
}

HWND WINAPI ExUserCreateDialogParamA(HINSTANCE instance, LPCSTR templateName, HWND owner,
                                     EXUSER_DLGPROC procedure, LPARAM initParameter)
{
    PFN_CreateDialogParamA createByName = NATIVE(PFN_CreateDialogParamA, ExNativeCreateDialogParamA);
    PFN_CreateDialogIndirectParam create = NATIVE(PFN_CreateDialogIndirectParam, ExNativeCreateDialogIndirectParamA);
    SIZE_T size;
    void *copy;
    LPCVOID dialogTemplate;
    HWND dialog;
    if (createByName == NULL || create == NULL) { SetLastError(ERROR_PROC_NOT_FOUND_); return NULL; }
    dialogTemplate = FindTemplateA(instance, templateName, &size);
    if (dialogTemplate == NULL || TemplateForThread(instance, dialogTemplate, size, &copy) == dialogTemplate)
        return createByName(instance, templateName, owner, procedure, initParameter);
    dialog = create(instance, copy, owner, procedure, initParameter);
    FreeTemplateCopy(copy);
    return dialog;
}

INT_PTR WINAPI ExUserDialogBoxIndirectParamAorW(HINSTANCE instance, LPCVOID dialogTemplate, HWND owner,
                                                EXUSER_DLGPROC procedure, LPARAM initParameter, DWORD flags)
{
    PFN_DialogBoxIndirectParamAorW dialogBox = NATIVE(PFN_DialogBoxIndirectParamAorW,
                                                      ExNativeDialogBoxIndirectParamAorW);
    void *copy;
    LPCVOID versioned;
    INT_PTR result;
    if (dialogBox == NULL) { SetLastError(ERROR_PROC_NOT_FOUND_); return -1; }
    versioned = TemplateForThread(instance, dialogTemplate, 0, &copy);
    result = dialogBox(instance, versioned, owner, procedure, initParameter, flags);
    FreeTemplateCopy(copy);
    return result;
}

static INT_PTR DialogBoxIndirectThrough(EX_NATIVE_USER32_ROUTINE routine, HINSTANCE instance,
                                        LPCVOID dialogTemplate, SIZE_T knownSize, HWND owner,
                                        EXUSER_DLGPROC procedure, LPARAM initParameter)
{
    PFN_DialogBoxIndirectParam dialogBox = NATIVE(PFN_DialogBoxIndirectParam, routine);
    void *copy;
    LPCVOID versioned;
    INT_PTR result;
    if (dialogBox == NULL) { SetLastError(ERROR_PROC_NOT_FOUND_); return -1; }
    versioned = TemplateForThread(instance, dialogTemplate, knownSize, &copy);
    result = dialogBox(instance, versioned, owner, procedure, initParameter);
    FreeTemplateCopy(copy);
    return result;
}

INT_PTR WINAPI ExUserDialogBoxIndirectParamW(HINSTANCE instance, LPCVOID dialogTemplate, HWND owner,
                                             EXUSER_DLGPROC procedure, LPARAM initParameter)
{
    return DialogBoxIndirectThrough(ExNativeDialogBoxIndirectParamW, instance, dialogTemplate, 0, owner, procedure,
                                    initParameter);
}

INT_PTR WINAPI ExUserDialogBoxIndirectParamA(HINSTANCE instance, LPCVOID dialogTemplate, HWND owner,
                                             EXUSER_DLGPROC procedure, LPARAM initParameter)
{
    return DialogBoxIndirectThrough(ExNativeDialogBoxIndirectParamA, instance, dialogTemplate, 0, owner, procedure,
                                    initParameter);
}

INT_PTR WINAPI ExUserDialogBoxParamW(HINSTANCE instance, LPCWSTR templateName, HWND owner,
                                     EXUSER_DLGPROC procedure, LPARAM initParameter)
{
    PFN_DialogBoxParamW dialogBoxByName = NATIVE(PFN_DialogBoxParamW, ExNativeDialogBoxParamW);
    PFN_DialogBoxIndirectParam dialogBox = NATIVE(PFN_DialogBoxIndirectParam, ExNativeDialogBoxIndirectParamW);
    SIZE_T size;
    void *copy;
    LPCVOID dialogTemplate;
    INT_PTR result;
    if (dialogBoxByName == NULL || dialogBox == NULL) { SetLastError(ERROR_PROC_NOT_FOUND_); return -1; }
    dialogTemplate = FindTemplateW(instance, templateName, &size);
    if (dialogTemplate == NULL || TemplateForThread(instance, dialogTemplate, size, &copy) == dialogTemplate)
        return dialogBoxByName(instance, templateName, owner, procedure, initParameter);
    result = dialogBox(instance, copy, owner, procedure, initParameter);
    FreeTemplateCopy(copy);
    return result;
}

INT_PTR WINAPI ExUserDialogBoxParamA(HINSTANCE instance, LPCSTR templateName, HWND owner,
                                     EXUSER_DLGPROC procedure, LPARAM initParameter)
{
    PFN_DialogBoxParamA dialogBoxByName = NATIVE(PFN_DialogBoxParamA, ExNativeDialogBoxParamA);
    PFN_DialogBoxIndirectParam dialogBox = NATIVE(PFN_DialogBoxIndirectParam, ExNativeDialogBoxIndirectParamA);
    SIZE_T size;
    void *copy;
    LPCVOID dialogTemplate;
    INT_PTR result;
    if (dialogBoxByName == NULL || dialogBox == NULL) { SetLastError(ERROR_PROC_NOT_FOUND_); return -1; }
    dialogTemplate = FindTemplateA(instance, templateName, &size);
    if (dialogTemplate == NULL || TemplateForThread(instance, dialogTemplate, size, &copy) == dialogTemplate)
        return dialogBoxByName(instance, templateName, owner, procedure, initParameter);
    result = dialogBox(instance, copy, owner, procedure, initParameter);
    FreeTemplateCopy(copy);
    return result;
}
