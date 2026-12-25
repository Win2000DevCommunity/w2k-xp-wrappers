/*============================================================================
 * exsxs.h -- shared Side-by-Side (SxS) activation-context model for ExWrapper.
 *
 * Windows XP implements activation contexts in two layers: ntdll owns the
 * engine (the ACTIVATION_CONTEXT object, the per-thread activation stack, and
 * the section lookups) and exposes it through the Rtl*ActivationContext family;
 * kernel32's CreateActCtx / ActivateActCtx / ... are thin wrappers over those
 * Rtl* routines. Windows 2000 has neither layer.
 *
 * ExWrapper mirrors that split. The engine lives in ExNtdll (exntdll_sxs.c) and
 * is published as the Rtl*ActivationContext family; ExKernel (exsxs.c) parses
 * manifests and wraps the same engine as the kernel32 Act* entry points. This
 * header is the contract they share: the activation-context object, its parsed
 * content, the per-thread frame, and the function-pointer types ExKernel uses to
 * call into the ExNtdll engine.
 *
 * The object field layout (refCount@0, flags@4, data@8, notifyRoutine@0xC,
 * notifyContext@0x10) matches the order Windows XP's ntdll uses, confirmed by
 * reverse-engineering, so the notification contract and any offset-based
 * inspection behave as on XP. ExWrapper models the compiled manifest as a parsed
 * entry list (its "activation-context data") rather than the byte-exact binary
 * ACTIVATION_CONTEXT_DATA blob; the observable API behaviour is identical.
 *============================================================================*/
#ifndef EXSXS_H
#define EXSXS_H

#include "excore.h"

/*---------------------------------------------------------------------------
  Section identifiers (ACTIVATION_CONTEXT_SECTION_*, SDK values). Window
  classes are section 3, the number Windows XP's user32 asks for
  (ClassNameToVersion: RtlFindActivationContextSectionString(0, NULL, 3, ...));
  10 is Vista's application-settings section.
---------------------------------------------------------------------------*/
#define EXSXS_SECTION_DLL_REDIRECTION           2
#define EXSXS_SECTION_WINDOW_CLASS_REDIRECTION  3
#define EXSXS_SECTION_COM_SERVER_REDIRECTION    4

/*---------------------------------------------------------------------------
  Object flags (stored at object offset 0x04, matching XP's layout).
---------------------------------------------------------------------------*/
#define EXSXS_ACTCTX_FLAG_ZOMBIE   0x00000001u   /* set by RtlZombifyActivationContext */

/* Sanity tag stored in the object so a stray handle is rejected, not chased. */
#define EXSXS_MAGIC                0x53585345u   /* 'ESXS' */

/*---------------------------------------------------------------------------
  Notification reasons passed to a context's notification routine (the subset
  this engine raises; values match the SDK ACTIVATION_CONTEXT_NOTIFICATION_*).
---------------------------------------------------------------------------*/
#define EXSXS_NOTIFY_DESTROY       1
#define EXSXS_NOTIFY_ZOMBIFY       2
#define EXSXS_NOTIFY_USED          3

/* Activation-context notification routine (as the Rtl API defines it). */
typedef void (WINAPI *EXSXS_PFN_NOTIFY)(ULONG reason, PVOID context, PVOID data,
                                        PVOID notificationContext, PVOID reserved,
                                        BOOL *disableThisNotification);

/*---------------------------------------------------------------------------
  One parsed manifest entry: a key (redirected DLL name, window-class name or
  COM CLSID string) in a given section, with an optional associated value.
---------------------------------------------------------------------------*/
typedef struct EXSXS_ENTRY {
    struct EXSXS_ENTRY *next;
    ULONG               sectionId;     /* EXSXS_SECTION_*                    */
    WCHAR              *key;           /* lookup string (NUL-terminated)      */
    WCHAR              *value;         /* associated data, or NULL            */
    PVOID               sectionData;   /* Windows XP's data record for a hit in
                                          this section, or NULL (the lookup
                                          then returns the entry itself): a
                                          window class's
                                          EXSXS_WINDOW_CLASS_REDIRECTION      */
    ULONG               sectionDataLength;  /* its bytes                      */
} EXSXS_ENTRY;

/*---------------------------------------------------------------------------
  A window class's record in section 3, laid out as Windows XP's
  ACTIVATION_CONTEXT_DATA_WINDOW_CLASS_REDIRECTION, which user32 reads
  (XP SP3 user32's ClassNameToVersion, and VerNtUserCreateWindowEx for the
  DLL it loads when the class is not registered yet):

    the version-specific class name, "<assembly version>!<class>" --
    "6.0.2600.5512!SysListView32" -- the name the assembly's DLL registers
    the class under while a context naming it is active, and the name a
    window of that class is created by; and the DLL that registers it.

  Both strings follow the header, NUL-terminated (lengths in bytes, without
  the terminator). VersionSpecificClassNameOffset counts from the record, as
  in XP; DllNameOffset counts from the lookup's lpSectionBase, which the
  engine sets to the record for these hits, so XP's reading works unchanged.
  The DLL is named by its full path in the assembly's folder (XP keeps the
  file name and lets the load go through the context's DLL redirection,
  which leads to the same file).
---------------------------------------------------------------------------*/
typedef struct EXSXS_WINDOW_CLASS_REDIRECTION {
    ULONG Size;                              /* sizeof(EXSXS_WINDOW_CLASS_REDIRECTION) */
    ULONG Flags;                             /* 0 */
    ULONG VersionSpecificClassNameLength;    /* bytes, without the terminator         */
    ULONG VersionSpecificClassNameOffset;    /* from the record                       */
    ULONG DllNameLength;                     /* bytes, without the terminator         */
    ULONG DllNameOffset;                     /* from lpSectionBase (= the record)     */
} EXSXS_WINDOW_CLASS_REDIRECTION;

/*---------------------------------------------------------------------------
  The compiled-manifest content an activation context wraps (XP: the
  ACTIVATION_CONTEXT_DATA). Ownership of the strings and the entry list passes
  to the object when RtlCreateActivationContext adopts this content.
---------------------------------------------------------------------------*/
typedef struct EXSXS_ACTCTX_DATA {
    WCHAR       *assemblyName;         /* from <assemblyIdentity name=...>     */
    EXSXS_ENTRY *entries;              /* section entries, singly linked       */
} EXSXS_ACTCTX_DATA;

/*---------------------------------------------------------------------------
  The activation-context object (XP: the ntdll ACTIVATION_CONTEXT). The field
  order up to notificationContext matches XP's so the notification contract and
  offset-based inspection are faithful.
---------------------------------------------------------------------------*/
typedef struct EXSXS_ACTCTX {
    LONG               refCount;       /* +0x00 AddRef/Release lifetime        */
    ULONG              flags;          /* +0x04 EXSXS_ACTCTX_FLAG_*            */
    EXSXS_ACTCTX_DATA *data;           /* +0x08 compiled content               */
    EXSXS_PFN_NOTIFY   notifyRoutine;  /* +0x0C optional notification routine  */
    PVOID              notifyContext;  /* +0x10 caller context for the above   */
    ULONG              magic;          /* +0x14 EXSXS_MAGIC sanity tag         */
} EXSXS_ACTCTX;

/*---------------------------------------------------------------------------
  One per-thread activation frame. The top frame's context is the active one.
  Layout (previous@0, context@4, flags@8) matches XP's
  RTL_ACTIVATION_CONTEXT_STACK_FRAME so the stack walks identically.
---------------------------------------------------------------------------*/
typedef struct EXSXS_FRAME {
    struct EXSXS_FRAME *previous;      /* +0x00 next frame down the stack      */
    EXSXS_ACTCTX       *context;       /* +0x04 activated context (NULL=empty) */
    ULONG               flags;         /* +0x08 activation flags               */
    ULONG_PTR           cookie;        /* +0x0C cookie returned to the caller  */
} EXSXS_FRAME;

/*---------------------------------------------------------------------------
  UNICODE_STRING, as RtlFindActivationContextSectionString receives its key.
---------------------------------------------------------------------------*/
typedef struct EXSXS_UNICODE_STRING {
    USHORT  Length;                    /* bytes, excluding any terminator      */
    USHORT  MaximumLength;
    WCHAR  *Buffer;
} EXSXS_UNICODE_STRING;

/*---------------------------------------------------------------------------
  ACTIVATION_CONTEXT_BASIC_INFORMATION, returned by the basic query class.
---------------------------------------------------------------------------*/
#define EXSXS_ActivationContextBasicInformation   1

/* QueryActCtxW's flags (kernel32's QUERY_ACTCTX_FLAG_*) ... */
#define EXSXS_QUERY_FLAG_USE_ACTIVE_ACTCTX        0x00000004u
#define EXSXS_QUERY_FLAG_ACTCTX_IS_HMODULE        0x00000008u
#define EXSXS_QUERY_FLAG_ACTCTX_IS_ADDRESS        0x00000010u
#define EXSXS_QUERY_FLAG_FORM_MASK                0x0000001Cu
#define EXSXS_QUERY_FLAG_LEGACY_FORM_MASK         0x00000003u   /* XP still accepts 1, 2, 3 for the three */
#define EXSXS_QUERY_FLAG_NO_ADDREF                0x80000000u
/* ... and the ntdll values RtlQueryInformationActivationContext takes, which
   XP's QueryActCtxW maps them to (kernel32 5.1.2600.5512). */
#define EXSXS_RTL_QUERY_FLAG_USE_ACTIVE           0x00000001u
#define EXSXS_RTL_QUERY_FLAG_IS_HMODULE           0x00000002u
#define EXSXS_RTL_QUERY_FLAG_IS_ADDRESS           0x00000004u
#define EXSXS_RTL_QUERY_FORM_MASK                 0x00000007u
#define EXSXS_RTL_QUERY_FLAG_NO_ADDREF            0x80000000u

typedef struct EXSXS_ACTCTX_BASIC_INFORMATION {
    HANDLE hActCtx;
    DWORD  dwFlags;
} EXSXS_ACTCTX_BASIC_INFORMATION;

/*---------------------------------------------------------------------------
  ACTCTX_SECTION_KEYED_DATA, filled by the find-section routines.
---------------------------------------------------------------------------*/
#define EXSXS_FIND_RETURN_HACTCTX   0x01   /* FIND_ACTCTX_SECTION_KEY_RETURN_HACTCTX */

typedef struct EXSXS_SECTION_KEYED_DATA {
    ULONG   cbSize;
    ULONG   ulDataFormatVersion;
    PVOID   lpData;
    ULONG   ulLength;
    PVOID   lpSectionGlobalData;
    ULONG   ulSectionGlobalDataLength;
    PVOID   lpSectionBase;
    ULONG   ulSectionTotalLength;
    HANDLE  hActCtx;
    ULONG   ulAssemblyRosterIndex;
} EXSXS_SECTION_KEYED_DATA;

/*---------------------------------------------------------------------------
  NTSTATUS codes used across the SxS engine (values match ntstatus.h).
---------------------------------------------------------------------------*/
#define EXSXS_STATUS_SUCCESS                ((NTSTATUS)0x00000000)
#define EXSXS_STATUS_INVALID_PARAMETER      ((NTSTATUS)0xC000000D)
#define EXSXS_STATUS_INVALID_PARAMETER_1    ((NTSTATUS)0xC00000EF)
#define EXSXS_STATUS_INVALID_PARAMETER_2    ((NTSTATUS)0xC00000F0)
#define EXSXS_STATUS_DLL_NOT_FOUND          ((NTSTATUS)0xC0000135)
#define EXSXS_STATUS_NO_MEMORY              ((NTSTATUS)0xC0000017)
#define EXSXS_STATUS_BUFFER_TOO_SMALL       ((NTSTATUS)0xC0000023)
#define EXSXS_STATUS_NOT_FOUND              ((NTSTATUS)0xC0000225)
#define EXSXS_STATUS_SXS_SECTION_NOT_FOUND          ((NTSTATUS)0xC0150001)
#define EXSXS_STATUS_SXS_CANT_GEN_ACTCTX            ((NTSTATUS)0xC0150002)
#define EXSXS_STATUS_SXS_ASSEMBLY_NOT_FOUND         ((NTSTATUS)0xC0150004)
#define EXSXS_STATUS_SXS_KEY_NOT_FOUND              ((NTSTATUS)0xC0150008)
#define EXSXS_STATUS_SXS_PROCESS_DEFAULT_ALREADY_SET ((NTSTATUS)0xC015000E)

/*---------------------------------------------------------------------------
  The process default activation context.

  On Windows XP every process may carry a default activation context, built by
  CreateProcess from the application manifest and kept in the PEB; the loader
  and every lookup use it whenever a thread has no other context active. The
  Windows 2000 PEB has no such field, so the ExNtdll engine keeps the process
  default itself and publishes these two ExWrapper-internal entry points
  (ExKernel's CreateActCtx(ACTCTX_FLAG_SET_PROCESS_DEFAULT) and its loader
  integration are the callers). Set returns STATUS_SXS_PROCESS_DEFAULT_ALREADY_SET
  when a default exists, as XP does; Get returns it with a reference added (the
  caller releases), or NULL.
---------------------------------------------------------------------------*/
typedef NTSTATUS (WINAPI *EXSXS_PFN_SetProcessDefaultActivationContext)(PVOID Handle);
typedef PVOID    (WINAPI *EXSXS_PFN_GetProcessDefaultActivationContext)(void);

/*---------------------------------------------------------------------------
  The system default activation context.

  Windows XP gives every process a second implicit context: the system
  default (PEB->SystemDefaultActivationContextData), built from the
  Microsoft.Windows.SystemCompatible manifest of the assembly store. Every
  lookup walks the active frame's context, then the process default, then the
  system default (XP SP3 ntdll, RtlFindActivationContextSectionString). The
  engine keeps it as it keeps the process default; ExKernel builds it and
  installs it once (Set returns STATUS_SXS_PROCESS_DEFAULT_ALREADY_SET for a
  second one); Get returns it with a reference added, or NULL.
---------------------------------------------------------------------------*/
typedef NTSTATUS (WINAPI *EXSXS_PFN_SetSystemDefaultActivationContext)(PVOID Handle);
typedef PVOID    (WINAPI *EXSXS_PFN_GetSystemDefaultActivationContext)(void);

/*---------------------------------------------------------------------------
  The ExNtdll activation-context engine, as ExKernel resolves and calls it. The
  names (RtlCreateActivationContext, ...) are exported from ExNtdll.dll; these
  pointer types let ExKernel's kernel32 wrappers delegate to them.
---------------------------------------------------------------------------*/
typedef NTSTATUS (WINAPI *EXSXS_PFN_RtlCreateActivationContext)(
    ULONG Flags, PVOID Data, ULONG ExtraBytes,
    EXSXS_PFN_NOTIFY NotificationRoutine, PVOID NotificationContext, PVOID *Handle);
typedef void     (WINAPI *EXSXS_PFN_RtlAddRefActivationContext)(PVOID Handle);
typedef void     (WINAPI *EXSXS_PFN_RtlReleaseActivationContext)(PVOID Handle);
typedef NTSTATUS (WINAPI *EXSXS_PFN_RtlZombifyActivationContext)(PVOID Handle);
typedef NTSTATUS (WINAPI *EXSXS_PFN_RtlActivateActivationContext)(
    ULONG Flags, PVOID Handle, ULONG_PTR *Cookie);
typedef void     (WINAPI *EXSXS_PFN_RtlDeactivateActivationContext)(
    ULONG Flags, ULONG_PTR Cookie);
typedef NTSTATUS (WINAPI *EXSXS_PFN_RtlGetActiveActivationContext)(PVOID *Handle);
typedef UCHAR    (WINAPI *EXSXS_PFN_RtlIsActivationContextActive)(PVOID Handle);
typedef NTSTATUS (WINAPI *EXSXS_PFN_RtlQueryInformationActivationContext)(
    ULONG Flags, PVOID Handle, PVOID SubInstanceIndex, ULONG InfoClass,
    PVOID Buffer, SIZE_T BufferSize, SIZE_T *ReturnLength);
typedef NTSTATUS (WINAPI *EXSXS_PFN_RtlFindActivationContextSectionString)(
    ULONG Flags, const void *ExtensionGuid, ULONG SectionId,
    const EXSXS_UNICODE_STRING *StringToFind, PVOID ReturnedData);
typedef NTSTATUS (WINAPI *EXSXS_PFN_RtlFindActivationContextSectionGuid)(
    ULONG Flags, const void *ExtensionGuid, ULONG SectionId,
    const void *GuidToFind, PVOID ReturnedData);

/*---------------------------------------------------------------------------
  Every module's own activation context (Windows XP keeps it in the loader
  entry, LDR_DATA_TABLE_ENTRY.EntryPointActivationContext; ExNtdll keeps it
  for Windows 2000, modules/exntdll/exntdll_sxsmodule.c):
    * the manifest prober -- XP's kernel32!BasepProbeForDllManifest, given to
      the loader with ntdll's LdrSetDllManifestProber: the context of a
      module's RT_MANIFEST resource 2, built with CreateActCtxW;
    * ExNtdllSxsNoteModuleLoaded -- ExKernel's LdrLoadDll layer reports each
      module a LoadLibrary call has returned, on the loading thread; ExNtdll
      keeps, for a module that call mapped and that has no resource-2
      manifest, the context active at that moment, as XP's loader does.
---------------------------------------------------------------------------*/
typedef NTSTATUS (WINAPI *EXSXS_PFN_MANIFEST_PROBER)(PVOID DllBase, const WCHAR *FullDllPath,
                                                     PVOID *ActivationContext);
typedef VOID     (WINAPI *EXSXS_PFN_LdrSetDllManifestProber)(EXSXS_PFN_MANIFEST_PROBER Prober);
typedef VOID     (WINAPI *EXSXS_PFN_NoteModuleLoaded)(PVOID DllHandle);

#endif /* EXSXS_H */
