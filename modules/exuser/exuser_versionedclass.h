/*===========================================================================
  exuser_versionedclass.h -- Windows XP's versioned window classes inside
                             ExUser: what exuser_versionedclass.c gives the
                             other ExUser files (CreateWindowEx in
                             exuser_composited.c, the class functions in
                             exuser_dropshadow.c, the dialog functions in
                             exuser_dialogtemplate.c).

  A class name is MAPPED the way Windows XP's user32 maps it
  (ClassNameToVersion): looked up in the window-class section of the calling
  thread's activation contexts -- the active frame's, the process default,
  the system default -- and, when a context names it, replaced by the
  version-specific name the assembly registers it under,
  "<assembly version>!<class>" ("6.0.2600.5512!SysListView32"). A name no
  context names passes unchanged. exuser_versionedclass.c explains why and
  what Windows XP does.
===========================================================================*/
#ifndef EXUSER_VERSIONEDCLASS_H
#define EXUSER_VERSIONEDCLASS_H

#include "excore.h"

/* The longest class name Windows keeps: an atom's name, 255 characters and
   the terminator (Windows XP's ClassNameToVersion works in a buffer of this
   size). */
#define EXUSER_CLASS_NAME_CHARS 256

/* One class name, mapped for one call. Lives on the caller's stack: `name`
   may point into it. */
typedef struct _EXUSER_CLASS_NAME_MAPPING {
    /* What to hand Windows 2000: the caller's own name (a string or an atom,
       in the caller's encoding) or, when a context names the class, the
       version-specific name in `versionedWide` / `versionedAnsi`. */
    LPCVOID name;
    /* TRUE when `name` is the version-specific name. */
    BOOL    isVersioned;
    /* The class name as looked up, without any version (NULL for an
       integer atom or an atom without a name): the caller's own wide string,
       or `unversionedBuffer`. */
    LPCWSTR unversionedName;
    /* The DLL the context names for the class -- the one that registers it
       (Windows XP loads it to register a class not yet registered) -- or
       NULL. Points into the activation context, which the active frame or
       the process holds for the duration of the call. */
    LPCWSTR registeringDll;
    WCHAR   unversionedBuffer[EXUSER_CLASS_NAME_CHARS];
    WCHAR   versionedWide[EXUSER_CLASS_NAME_CHARS];
    CHAR    versionedAnsi[EXUSER_CLASS_NAME_CHARS * 2];   /* a DBCS name may take two bytes a character */
} EXUSER_CLASS_NAME_MAPPING;

/* Map `className` (a string in the caller's encoding -- ANSI when `isAnsi`
   -- or an atom) through the calling thread's activation contexts. FALSE
   when the lookup itself failed, which Windows XP's callers answer by
   failing the call (the thread's last error is the lookup's); TRUE
   otherwise, with `mapping` filled in. */
BOOL ExUserMapClassName(LPCVOID className, BOOL isAnsi, EXUSER_CLASS_NAME_MAPPING *mapping);

/* The version-specific class of a mapping is registered on return, or FALSE:
   when it is not, the DLL the context names for it is loaded so that it
   registers it (RegisterClassNameW when the DLL exports it, else its own
   initialisation), and stays loaded when it did. */
BOOL ExUserEnsureVersionedClassRegistered(const EXUSER_CLASS_NAME_MAPPING *mapping);

/* The atom Windows XP gives back for a class whose name was mapped -- the
   atom of the name WITHOUT its version (win32k's atomNVClassName, which
   RegisterClass(Ex), GetClassInfo(Ex) and GetClassLong / GetClassWord
   (GCW_ATOM) return on Windows XP) -- or `nativeAtom` when the name was not
   mapped (or nothing better is to be had). */
WORD ExUserUnversionedAtom(const EXUSER_CLASS_NAME_MAPPING *mapping, WORD nativeAtom);

/* GetClassLong / GetClassWord(GCW_ATOM) of `window`, whose class Windows
   2000 reports with the atom `nativeAtom`: the plain name's atom when the
   class carries a version-specific name, `nativeAtom` otherwise. */
WORD ExUserWindowClassUnversionedAtom(HANDLE window, WORD nativeAtom);

/* The number of characters of the "<version>!" prefix of a version-specific
   class name, or 0 when `name` (of `length` characters) has none. */
int ExUserVersionPrefixLengthW(const WCHAR *name, int length);
int ExUserVersionPrefixLengthA(const CHAR *name, int length);

/* CreateWindowEx as Windows XP's VerNtUserCreateWindowEx does it: the class
   name mapped, the window created through Windows 2000's routine
   (`nativeCreateWindowEx`, the W or A form), and -- when the context named
   the class's DLL and the class is not registered -- that DLL loaded, its
   RegisterClassNameW called and the creation tried once more. */
typedef HANDLE (WINAPI *EXUSER_PFN_CREATE_WINDOW_EX)(DWORD exStyle, LPCVOID className, LPCVOID windowName,
                                                     DWORD style, int x, int y, int width, int height,
                                                     HANDLE parent, HANDLE menu, HINSTANCE instance,
                                                     LPVOID parameter);
HANDLE ExUserCreateVersionedWindow(EXUSER_PFN_CREATE_WINDOW_EX nativeCreateWindowEx, BOOL isAnsi,
                                   DWORD exStyle, LPCVOID className, LPCVOID windowName, DWORD style,
                                   int x, int y, int width, int height, HANDLE parent, HANDLE menu,
                                   HINSTANCE instance, LPVOID parameter);

/* The class registrations under version-specific names, kept per module so
   that a module unregistering its classes without its activation context
   active -- Windows 2000's loader calls DllMain without the module's
   context, which Windows XP's loader activates around it -- still reaches
   them (exuser_dropshadow.c's UnregisterClass). `instance` NULL means the
   process's executable, as for RegisterClass. */
void ExUserRememberVersionedClass(const EXUSER_CLASS_NAME_MAPPING *mapping, HINSTANCE instance);
void ExUserForgetVersionedClass(const EXUSER_CLASS_NAME_MAPPING *mapping, HINSTANCE instance);
BOOL ExUserFindRememberedVersionedClass(const EXUSER_CLASS_NAME_MAPPING *unmapped, HINSTANCE instance,
                                        BOOL isAnsi, EXUSER_CLASS_NAME_MAPPING *remembered);

/* exuser.c's DllEntry: the lock of the table above. */
void ExUserVersionedClassProcessAttach(void);

#endif /* EXUSER_VERSIONEDCLASS_H */
