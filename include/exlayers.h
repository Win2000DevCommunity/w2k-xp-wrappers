/*===========================================================================
  exlayers.h -- Windows XP's compatibility layers that present a Windows
                version, and Windows XP's own way of reading a layer string
                and the __COMPAT_LAYER environment variable.

  WHAT A LAYER IS (Windows XP)
    Windows XP applies "compatibility layers" -- named bundles of fixes from
    its application database -- to a program. A program's layers are:
      * the layers its environment names in the variable __COMPAT_LAYER, and
      * the layers saved for its full path under
        SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers
        (the Compatibility tab of a program's properties writes them).
    The layers that matter on Windows 2000 are the ones whose fix is a version
    lie: WINXPSP3 makes GetVersion / GetVersionEx / VerifyVersionInfo report
    Windows XP SP3, and so on. ExCompat applies those (modules/excompat).

  HOW WINDOWS XP PASSES LAYERS DOWN A PROCESS TREE
    (reverse-engineered from Windows XP SP3: kernel32.dll, apphelp.dll and
    shimeng.dll, with Microsoft's public symbols)
    * kernel32!CreateProcess asks apphelp!SdbGetMatchingExe for the new
      program's layers with the environment the new process will get -- the
      block the caller passes, or the caller's own environment when it passes
      none -- so a child inherits its parent's __COMPAT_LAYER like any other
      variable. (BaseCheckAppcompatCache bypasses its cache whenever that
      environment holds the variable.)
    * In the new process, the shim engine writes the names of the layers it
      applied back into the process's own __COMPAT_LAYER
      (shimeng!SeiBuildShimRefArray -> SeiSetLayerEnvVar): "<flags><name> ..."
      with a space after every name. So a layer saved for an installer's path
      reaches every program the installer starts. The variable is left alone
      when the value the process inherited starts with '!' (or has '!' as its
      second character): such a value is passed down exactly as given.
    * A program in the system directory, or directly in the Windows directory,
      gets no layers when its environment holds the variable without the '#'
      flag, and it removes the variable from its own environment so its
      children do not inherit it either -- except the system directory's
      cmd.exe, which keeps it for the programs a batch file starts
      (shimeng!SeiLayersCheck, SeiClearLayerEnvVar). The directories are
      SharedUserData's NtSystemRoot plus "\", and plus "\System32\".
    * Even when a program in the system directory does get a layer (the '#'
      flag, or a layer saved for its path), a version lie does not reach it:
      the shim engine hooks no module that lies in the system directory
      (shimeng!PatchNewModules -> SeiHookImports, system modules excluded), so
      the program keeps seeing the real version -- yet it writes the layer
      into its __COMPAT_LAYER all the same, for its children.
    Measured on Windows XP SP3 with test/layerinheritancetest.c and the
    WIN2000 layer: every rule above, the value written back being "Win2000 "
    (the database's spelling, a space after it).

  HOW WINDOWS XP READS A LAYER STRING
    * The flags (shimeng!SeiCheckLayerEnvVarFlags): from the first character
      on, every '!' and '#' until any other character. '!' -- apply only the
      layers, not the program's own database fixes; '#' -- apply the layers
      even to programs in the system or Windows directory.
    * The layers (apphelp!SdbParseLayerString): leading white space (space,
      tab) skipped, then every '!', '#', space and tab; the rest is a list of
      layer names separated by white space, each looked up by name without
      regard to case (SdbFindFirstNamedTag, _wcsicmp). A name the database
      does not know is ignored. At most 260 characters are read
      (SdbGetMatchingExe).

  WHERE EXWRAPPER DIFFERS
    * Only the layers that present a Windows version exist here (the table
      below); any other name in a layer string is ignored, as Windows XP
      ignores a name its database lacks.
    * When a layer string names more than one version layer, the first one
      that names a version is the one applied. (Windows XP applies every
      layer, so two version lies would both hook the version functions; no
      program relies on that.)
    * WIN2000 presents Windows 2000 SP4, the running system's own version, so
      on Windows 2000 it changes nothing. (Windows XP's WIN2000 layer reports
      5.0.2195 with no service pack, which on Windows 2000 SP4 would present
      an older system than the one running.)
    * The value written back spells a layer's name as the table below does
      (all capitals, as the Compatibility tab saves it); Windows XP uses its
      database's spelling. Names are read without regard to case everywhere,
      so the two are the same layer.
    * Windows XP also leaves modules under the Windows directory's WinSxS
      folder unhooked; no program is started from there.
    * "Run as newer NT" (ExSpoof /newer) leaves the choice of a Windows to
      ExSpoof, for the program and for everything it starts. The name NEWERNT
      beside a version layer, "WINXPSP3 NEWERNT", says so: a program that
      inherits it and was made for a newer Windows than the layer's -- its file
      header says for which -- sees that one, and hands that one on. Without
      the name an inherited layer counts whatever the program was made for, as
      on every Windows.
    * Windows Installer's program, the system directory's msiexec.exe, gets
      the layer it inherits, sees its version and passes it on, like a program
      that is no part of Windows: it is started to install the package of the
      program that started it, and the package asks which Windows it is to be
      installed on (modules/exmsi). On Windows XP the question hardly arises:
      no package asks for a newer Windows than the one it is installed on.

  The table and the functions are plain data and arithmetic with no Win32 and
  no C runtime, so the same definitions serve ExCompat.dll, ExSpoof.exe and
  the host test (test/host/exlayers_hosttest.py), which compiles them with the
  build machine's compiler. Wide characters are handled as WCHAR (16-bit)
  values, never as wchar_t, which differs between compilers.
===========================================================================*/
#ifndef EXWRAPPER_EXLAYERS_H
#define EXWRAPPER_EXLAYERS_H

/* The environment variable Windows XP's layers travel in, as WCHARs. */
#define EX_LAYER_VARIABLE_INITIALIZER \
    { '_','_','C','O','M','P','A','T','_','L','A','Y','E','R', 0 }

/* The longest layer string Windows XP reads (apphelp!SdbGetMatchingExe reads
   at most 260 characters; the NUL is the 261st). */
#define EX_LAYER_STRING_CAPACITY   261

/* "Every program the Windows it needs" (WHERE EXWRAPPER DIFFERS). */
#define EX_LAYER_NEWER_NT_NAME     "NEWERNT"

/* The flag characters of a layer string. */
#define EX_LAYER_FLAG_DATABASE_FIXES_OFF  '!'   /* only the layers apply      */
#define EX_LAYER_FLAG_SYSTEM_PROGRAMS     '#'   /* layers reach system programs */

/*
 * One layer whose fix is a version lie, and the Windows it presents.
 * 'canonical' marks the name ExSpoof gives a program for that exact version
 * (the others are accepted spellings of the same version: an earlier
 * ExWrapper, or another Windows, wrote them).
 */
typedef struct {
    const char *name;          /* the layer's name, e.g. "WINXPSP3"           */
    unsigned    major;         /* the version it presents                    */
    unsigned    minor;
    unsigned    build;
    unsigned    servicePack;   /* service pack major (0 = none)              */
    int         canonical;     /* ExSpoof's name for this exact version      */
} EX_VERSION_LAYER;

/*
 * The version layers. Windows XP and its successors name them WINXPSP2,
 * WINXPSP3, WINSRV03SP1, VISTARTM, VISTASP1, VISTASP2, WIN7RTM, WIN8RTM,
 * WIN2000 and NT4SP5; WINXPSP1, WINXP, WINSRV03, WINSRV2003 and VISTA are the
 * further names ExCompat has always accepted from the Layers store, the rest
 * names of ExWrapper's own. Matching is by whole name. Of a Windows the last
 * service pack comes first (ExLayerForProgram), and of two entries that present
 * the same version the canonical one.
 */
static const EX_VERSION_LAYER kExVersionLayers[] = {
    { "WINXPSP3",    5, 1, 2600, 3, 1 },
    { "WINXPSP2",    5, 1, 2600, 2, 1 },
    { "WINXPSP1",    5, 1, 2600, 1, 1 },
    { "WINXP",       5, 1, 2600, 0, 1 },
    { "WINSRV03SP2", 5, 2, 3790, 2, 1 },
    { "WINSRV03SP1", 5, 2, 3790, 1, 1 },
    { "WINSRV03",    5, 2, 3790, 0, 1 },
    { "WINSRV2003",  5, 2, 3790, 0, 0 },
    { "VISTASP2",    6, 0, 6002, 2, 1 },
    { "VISTASP1",    6, 0, 6001, 1, 1 },
    { "VISTARTM",    6, 0, 6000, 0, 1 },
    { "VISTA",       6, 0, 6000, 0, 0 },
    { "WIN7SP1",     6, 1, 7601, 1, 1 },
    { "WIN7RTM",     6, 1, 7600, 0, 1 },
    { "WIN8RTM",     6, 2, 9200, 0, 1 },
    { "WIN81RTM",    6, 3, 9600, 0, 1 },
    { "WIN10",      10, 0, 19045, 0, 1 },
    { "WIN2000",     5, 0, 2195, 4, 1 },
    { "NT4SP5",      4, 0, 1381, 5, 1 },
};
#define EX_VERSION_LAYER_COUNT ((int)(sizeof(kExVersionLayers) / sizeof(kExVersionLayers[0])))

/* What a layer string asks for: its flags, and the version layer it names. */
typedef struct {
    int                     databaseFixesOff;   /* the '!' flag              */
    int                     systemPrograms;     /* the '#' flag              */
    int                     newerNt;            /* NEWERNT is among the names */
    const EX_VERSION_LAYER *versionLayer;       /* NULL: names none          */
} EX_LAYER_REQUEST;

/* White space as Windows XP's layer parser knows it (g_szWhiteSpaceDelimiters). */
static inline int ExLayerIsWhiteSpace(unsigned short character)
{
    return character == ' ' || character == '\t';
}

/* ASCII upper case; every other character unchanged (a layer name is ASCII). */
static inline unsigned short ExLayerUpper(unsigned short character)
{
    return (character >= 'a' && character <= 'z') ? (unsigned short)(character - ('a' - 'A')) : character;
}

/*
 * Whether the `length` characters at `token` are exactly the layer name
 * `name`, compared without regard to case (apphelp's _wcsicmp).
 */
static inline int ExLayerTokenIsName(const unsigned short *token, unsigned long length, const char *name)
{
    unsigned long i;
    for (i = 0; i < length; i++) {
        if (name[i] == 0) return 0;                                   /* name shorter  */
        if (ExLayerUpper(token[i]) != ExLayerUpper((unsigned short)(unsigned char)name[i])) return 0;
    }
    return name[length] == 0;                                         /* same length   */
}

/*
 * Read a layer string as Windows XP does (see the header): its flags as
 * shimeng!SeiCheckLayerEnvVarFlags reads them, and the first of its layer
 * names -- tokenized as apphelp!SdbParseLayerString tokenizes them -- that is
 * a version layer; and whether NEWERNT is one of them. A NULL or empty string
 * asks for nothing.
 */
static inline void ExLayerReadString(const unsigned short *text, EX_LAYER_REQUEST *request)
{
    unsigned long position = 0, start, length;
    int index;

    request->databaseFixesOff = 0;
    request->systemPrograms   = 0;
    request->newerNt          = 0;
    request->versionLayer     = 0;
    if (text == 0) return;

    /* The flags: '!' and '#' from the very first character on. */
    for (position = 0; text[position] == EX_LAYER_FLAG_DATABASE_FIXES_OFF ||
                       text[position] == EX_LAYER_FLAG_SYSTEM_PROGRAMS; position++) {
        if (text[position] == EX_LAYER_FLAG_DATABASE_FIXES_OFF) request->databaseFixesOff = 1;
        else                                                    request->systemPrograms   = 1;
    }

    /* The names: white space, then every flag character and white space, then
       white-space separated names (from the start of the string again). */
    position = 0;
    while (ExLayerIsWhiteSpace(text[position])) position++;
    while (text[position] == EX_LAYER_FLAG_DATABASE_FIXES_OFF ||
           text[position] == EX_LAYER_FLAG_SYSTEM_PROGRAMS || ExLayerIsWhiteSpace(text[position]))
        position++;
    while (text[position] != 0 && position < EX_LAYER_STRING_CAPACITY - 1) {
        start = position;
        while (text[position] != 0 && !ExLayerIsWhiteSpace(text[position]) &&
               position < EX_LAYER_STRING_CAPACITY - 1)
            position++;
        length = position - start;
        if (ExLayerTokenIsName(&text[start], length, EX_LAYER_NEWER_NT_NAME)) request->newerNt = 1;
        for (index = 0; request->versionLayer == 0 && index < EX_VERSION_LAYER_COUNT; index++)
            if (ExLayerTokenIsName(&text[start], length, kExVersionLayers[index].name))
                request->versionLayer = &kExVersionLayers[index];         /* the first version layer */
        while (ExLayerIsWhiteSpace(text[position])) position++;
    }
}

/*
 * The layer ExSpoof names for an exact version, or NULL when no layer
 * presents exactly that version (ExSpoof then gives the version to the
 * program it starts alone).
 */
static inline const EX_VERSION_LAYER *ExLayerForVersion(unsigned major, unsigned minor,
                                                        unsigned build, unsigned servicePack)
{
    int index;
    for (index = 0; index < EX_VERSION_LAYER_COUNT; index++) {
        const EX_VERSION_LAYER *layer = &kExVersionLayers[index];
        if (layer->canonical && layer->major == major && layer->minor == minor &&
            layer->build == build && layer->servicePack == servicePack)
            return layer;
    }
    return 0;
}

/*
 * The layer for a program that inherits `inherited` with NEWERNT and was made
 * for the Windows major.minor, its file header says: the inherited one, or, for
 * a program made for a newer Windows, that Windows with its last service pack
 * (the newest there is, for one that is newer still).
 */
static inline const EX_VERSION_LAYER *ExLayerForProgram(const EX_VERSION_LAYER *inherited,
                                                        unsigned major, unsigned minor)
{
    const EX_VERSION_LAYER *best = inherited;
    int index;
    if (inherited == 0 || major < inherited->major || (major == inherited->major && minor <= inherited->minor))
        return inherited;
    for (index = 0; index < EX_VERSION_LAYER_COUNT; index++) {
        const EX_VERSION_LAYER *layer = &kExVersionLayers[index];
        int isEnough = layer->major > major || (layer->major == major && layer->minor >= minor);
        int bestIsEnough = best->major > major || (best->major == major && best->minor >= minor);
        int isNewer = layer->major > best->major || (layer->major == best->major && layer->minor > best->minor);
        int isOlder = layer->major < best->major || (layer->major == best->major && layer->minor < best->minor);
        /* The oldest that is enough; the newest while none is. */
        if (layer->canonical && (bestIsEnough ? isEnough && isOlder : isNewer)) best = layer;
    }
    return best;
}

/*
 * Windows XP's test of whether a process may rewrite the __COMPAT_LAYER it
 * inherited (shimeng!SeiSetLayerEnvVar): not when the value starts with '!'
 * or has '!' as its second character. `inherited` is NULL when the process
 * has no such variable.
 */
static inline int ExLayerInheritedValueIsKept(const unsigned short *inherited)
{
    if (inherited == 0) return 0;
    if (inherited[0] == EX_LAYER_FLAG_DATABASE_FIXES_OFF) return 1;
    return inherited[0] != 0 && inherited[1] == EX_LAYER_FLAG_DATABASE_FIXES_OFF;
}

/*
 * The value a process that got a layer writes into its own __COMPAT_LAYER
 * (shimeng!SeiBuildShimRefArray): '!' when the inherited value asked for it,
 * '#' likewise, then the applied layer's name followed by a space -- and
 * NEWERNT, when that was inherited. Writes at most `capacity` characters with
 * the NUL; returns the length without it.
 */
static inline unsigned long ExLayerBuildPropagatedValue(const EX_LAYER_REQUEST *inheritedFlags,
                                                        const EX_VERSION_LAYER *applied,
                                                        unsigned short *value, unsigned long capacity)
{
    unsigned long length = 0, i;
    if (capacity == 0) return 0;
    if (inheritedFlags != 0 && inheritedFlags->databaseFixesOff && length + 1 < capacity)
        value[length++] = EX_LAYER_FLAG_DATABASE_FIXES_OFF;
    if (inheritedFlags != 0 && inheritedFlags->systemPrograms && length + 1 < capacity)
        value[length++] = EX_LAYER_FLAG_SYSTEM_PROGRAMS;
    for (i = 0; applied != 0 && applied->name[i] != 0 && length + 1 < capacity; i++)
        value[length++] = (unsigned short)(unsigned char)applied->name[i];
    if (applied != 0 && length + 1 < capacity) value[length++] = ' ';
    if (applied != 0 && inheritedFlags != 0 && inheritedFlags->newerNt &&
        length + sizeof(EX_LAYER_NEWER_NT_NAME) + 1 < capacity) {
        for (i = 0; i < sizeof(EX_LAYER_NEWER_NT_NAME) - 1; i++)
            value[length++] = (unsigned short)(unsigned char)EX_LAYER_NEWER_NT_NAME[i];
        value[length++] = ' ';
    }
    value[length] = 0;
    return length;
}

/*
 * Whether a program's full path lies in `directory` (given with or without
 * its trailing backslash): at any depth below it, or -- `directlyOnly` --
 * directly in it, not in a folder below. Compared without regard to case, as
 * file names are. An unknown (NULL or empty) directory contains nothing.
 */
static inline int ExLayerPathIsInDirectory(const unsigned short *path, const unsigned short *directory,
                                           int directlyOnly)
{
    unsigned long i = 0;
    if (path == 0 || directory == 0 || directory[0] == 0) return 0;
    while (directory[i] != 0 && ExLayerUpper(path[i]) == ExLayerUpper(directory[i])) i++;
    if (directory[i] != 0) return 0;                           /* not under it    */
    if (directory[i - 1] != '\\') {
        if (path[i] != '\\') return 0;                         /* a longer name   */
        i++;
    }
    if (path[i] == 0) return 0;                                /* the folder itself */
    if (!directlyOnly) return 1;
    for (; path[i] != 0; i++) if (path[i] == '\\') return 0;   /* in a folder below */
    return 1;
}

/*
 * Whether a program's full path is the program `name` (lower case) in the
 * system directory itself.
 */
static inline int ExLayerPathIsSystemProgram(const unsigned short *path, const unsigned short *systemDirectory,
                                             const char *name)
{
    unsigned long i = 0, j;
    if (path == 0 || systemDirectory == 0 || systemDirectory[0] == 0) return 0;
    while (systemDirectory[i] != 0 && ExLayerUpper(path[i]) == ExLayerUpper(systemDirectory[i])) i++;
    if (systemDirectory[i] != 0) return 0;
    if (systemDirectory[i - 1] != '\\') {
        if (path[i] != '\\') return 0;
        i++;
    }
    for (j = 0; name[j] != 0; j++)
        if (ExLayerUpper(path[i + j]) != ExLayerUpper((unsigned short)(unsigned char)name[j])) return 0;
    return path[i + j] == 0;
}

/* The command processor: the one system program that keeps an inherited
   __COMPAT_LAYER for the programs it starts, without a layer of its own. */
static inline int ExLayerPathIsCommandProcessor(const unsigned short *path,
                                                const unsigned short *systemDirectory)
{
    return ExLayerPathIsSystemProgram(path, systemDirectory, "cmd.exe");
}

/* Windows Installer's program: a layer reaches it like any setup program
   (WHERE EXWRAPPER DIFFERS). */
static inline int ExLayerPathIsWindowsInstaller(const unsigned short *path,
                                                const unsigned short *systemDirectory)
{
    return ExLayerPathIsSystemProgram(path, systemDirectory, "msiexec.exe");
}

/*
 * What Windows XP does about one process's layers, given its full path, the
 * system and Windows directories, the __COMPAT_LAYER it inherited (NULL: none)
 * and the layer string saved for its path in the Layers store (NULL: none):
 *   applyVersion    the layer's version is presented to the process;
 *   writeVariable   the process writes the propagated value into its own
 *                   __COMPAT_LAYER (ExLayerBuildPropagatedValue);
 *   removeVariable  the process removes its __COMPAT_LAYER;
 *   layer           the version layer applied (NULL when none applies);
 *   mayBeNewer      it is an inherited one with NEWERNT: the program sees what
 *                   ExLayerForProgram makes of it;
 *   inherited       the inherited value's flags (for the propagated value).
 * The layer saved for the path wins over the inherited one (see WHERE
 * EXWRAPPER DIFFERS: the first version layer is applied, and the saved one is
 * the program's own).
 */
typedef struct {
    int                     applyVersion;
    int                     writeVariable;
    int                     removeVariable;
    int                     mayBeNewer;
    const EX_VERSION_LAYER *layer;
    EX_LAYER_REQUEST        inherited;
} EX_LAYER_OUTCOME;

static inline void ExLayerDecide(const unsigned short *imagePath,
                                 const unsigned short *systemDirectory,
                                 const unsigned short *windowsDirectory,
                                 const unsigned short *inheritedValue,
                                 const unsigned short *savedValue,
                                 EX_LAYER_OUTCOME *outcome)
{
    EX_LAYER_REQUEST saved;
    int isWindowsInstaller = ExLayerPathIsWindowsInstaller(imagePath, systemDirectory);
    int inSystemDirectory  = !isWindowsInstaller && ExLayerPathIsInDirectory(imagePath, systemDirectory, 0);
    int directlyInWindows  = !isWindowsInstaller && ExLayerPathIsInDirectory(imagePath, windowsDirectory, 1);

    outcome->applyVersion   = 0;
    outcome->writeVariable  = 0;
    outcome->removeVariable = 0;
    outcome->mayBeNewer     = 0;
    outcome->layer          = 0;
    ExLayerReadString(inheritedValue, &outcome->inherited);

    /* shimeng!SeiLayersCheck: a system program with an inherited variable
       lacking '#' gets no layers, and drops the variable (cmd.exe keeps it). */
    if (inheritedValue != 0 && !outcome->inherited.systemPrograms &&
        (inSystemDirectory || directlyInWindows)) {
        outcome->removeVariable = !ExLayerPathIsCommandProcessor(imagePath, systemDirectory);
        return;
    }

    ExLayerReadString(savedValue, &saved);
    outcome->layer = saved.versionLayer != 0 ? saved.versionLayer : outcome->inherited.versionLayer;
    outcome->mayBeNewer = saved.versionLayer == 0 && outcome->inherited.newerNt;
    if (outcome->layer == 0) {                         /* no version layer applies */
        outcome->mayBeNewer = 0;
        return;
    }

    /* shimeng!PatchNewModules: no module in the system directory is hooked. */
    outcome->applyVersion  = !inSystemDirectory;
    /* shimeng!SeiSetLayerEnvVar: rewritten unless the inherited value is kept. */
    outcome->writeVariable = !ExLayerInheritedValueIsKept(inheritedValue);
}

/*
 * Find the value of __COMPAT_LAYER in an environment block -- a Unicode block
 * (CREATE_UNICODE_ENVIRONMENT) or one in the ANSI code page -- and copy it as
 * WCHARs into `value` (at most `capacity` characters with the NUL). A block
 * is a list of NUL-terminated "NAME=value" entries ended by an empty one;
 * names compare without regard to case, as Windows compares them. An ANSI
 * value's bytes are widened one by one: a layer name is ASCII, which every
 * ANSI code page, single- or double-byte, keeps as itself. At most
 * `limitCharacters` characters of the block are examined. Returns nonzero
 * when the variable is in the block.
 */
static inline int ExLayerFindInEnvironmentBlock(const void *block, int isUnicode,
                                                unsigned long limitCharacters,
                                                unsigned short *value, unsigned long capacity)
{
    static const unsigned short kVariable[] = EX_LAYER_VARIABLE_INITIALIZER;
    const unsigned short *wide = (const unsigned short *)block;
    const unsigned char  *narrow = (const unsigned char *)block;
    unsigned long position = 0;

    if (capacity != 0) value[0] = 0;
    if (block == 0) return 0;
    while (position < limitCharacters) {
        unsigned long entryStart = position, nameLength = 0, valueLength = 0;
        unsigned short first = isUnicode ? wide[position] : narrow[position];
        int matches = 1;
        if (first == 0) return 0;                                /* end of the block */
        while (kVariable[nameLength] != 0) {
            unsigned short c = isUnicode ? wide[position + nameLength] : narrow[position + nameLength];
            if (position + nameLength >= limitCharacters || ExLayerUpper(c) != kVariable[nameLength]) {
                matches = 0;
                break;
            }
            nameLength++;
        }
        if (matches) {
            unsigned short c = isUnicode ? wide[position + nameLength] : narrow[position + nameLength];
            matches = (c == '=');
        }
        if (matches) {
            position += nameLength + 1;
            for (;;) {
                unsigned short c;
                if (position >= limitCharacters) break;
                c = isUnicode ? wide[position] : narrow[position];
                if (c == 0) break;
                if (valueLength + 1 < capacity) value[valueLength++] = c;
                position++;
            }
            if (capacity != 0) value[valueLength] = 0;
            return 1;
        }
        /* Skip this entry. */
        position = entryStart;
        while (position < limitCharacters &&
               (isUnicode ? wide[position] : narrow[position]) != 0)
            position++;
        position++;                                              /* its NUL */
    }
    return 0;
}

/*
 * Remove __COMPAT_LAYER from a Unicode environment block in place -- what
 * Windows XP's shim engine does inside a system program
 * (shimeng!SeiClearLayerEnvVar), done by ExCompat from the parent for a
 * child no AppInit DLL reaches. The entries after it move up and the
 * characters freed at the block's end become NULs, so the block keeps its
 * size and stays well formed. At most `limitCharacters` characters are
 * examined (the block's end must lie within them for it to be changed).
 * Returns nonzero when the variable was removed.
 */
static inline int ExLayerRemoveFromUnicodeBlock(unsigned short *block, unsigned long limitCharacters)
{
    static const unsigned short kVariable[] = EX_LAYER_VARIABLE_INITIALIZER;
    unsigned long position = 0, entryStart = 0, entryEnd = 0, blockEnd = 0, i;
    int found = 0;

    if (block == 0) return 0;
    /* Find the entry, and the block's end (the empty entry's NUL). */
    while (position < limitCharacters) {
        unsigned long start = position, nameLength = 0;
        if (block[position] == 0) { blockEnd = position + 1; break; }
        if (!found) {
            while (kVariable[nameLength] != 0 && position + nameLength < limitCharacters &&
                   ExLayerUpper(block[position + nameLength]) == kVariable[nameLength])
                nameLength++;
            if (kVariable[nameLength] == 0 && position + nameLength < limitCharacters &&
                block[position + nameLength] == '=')
                found = 1, entryStart = start;
        }
        while (position < limitCharacters && block[position] != 0) position++;
        position++;                                              /* the entry's NUL */
        if (found && entryEnd == 0) entryEnd = position;         /* just past it    */
    }
    if (!found || blockEnd == 0) return 0;                       /* absent, or no end seen */

    /* Move what follows the entry up over it, and clear the freed tail. */
    for (i = 0; entryEnd + i < blockEnd; i++) block[entryStart + i] = block[entryEnd + i];
    for (i = entryStart + (blockEnd - entryEnd); i < blockEnd; i++) block[i] = 0;
    return 1;
}

/*
 * Copy a Unicode environment block with __COMPAT_LAYER set to `value`: the
 * other entries as they are, the variable in its place in the alphabet (a
 * block is kept sorted by name, without regard to case, and Windows inserts
 * by that order), an entry it has already left out. Entries of the form
 * "=C:=C:\folder" -- a drive's current folder -- come first and stay first.
 *
 * Writes at most `capacity` characters to `copy` and returns the number the
 * whole block needs, its two closing NULs included: a result above `capacity`
 * says that nothing useful was written. 0 when `block` is no block (NULL, or
 * no end within `limitCharacters`).
 */
static inline unsigned long ExLayerSetInUnicodeBlock(const unsigned short *block, unsigned long limitCharacters,
                                                     const unsigned short *value,
                                                     unsigned short *copy, unsigned long capacity)
{
    static const unsigned short kVariable[] = EX_LAYER_VARIABLE_INITIALIZER;
    unsigned long position = 0, needed = 0, i;
    int written = 0;

    if (block == 0 || value == 0) return 0;
    for (;;) {
        int isEnd, isVariable = 0, comesAfter = 0;

        if (position >= limitCharacters) return 0;                /* no end seen */
        isEnd = block[position] == 0;
        if (!isEnd && block[position] != '=') {
            /* Compare this entry's name with the variable's. */
            for (i = 0; position + i < limitCharacters; i++) {
                unsigned short nameCharacter = ExLayerUpper(block[position + i]);
                if (nameCharacter == '=' || nameCharacter == 0) {
                    isVariable = kVariable[i] == 0;
                    break;                                        /* a shorter name comes before */
                }
                if (nameCharacter != kVariable[i]) {
                    comesAfter = kVariable[i] == 0 || nameCharacter > kVariable[i];
                    break;
                }
            }
        }
        if (!written && (isEnd || comesAfter)) {
            for (i = 0; kVariable[i] != 0; i++, needed++) if (needed < capacity) copy[needed] = kVariable[i];
            if (needed < capacity) copy[needed] = '=';
            needed++;
            for (i = 0; value[i] != 0; i++, needed++) if (needed < capacity) copy[needed] = value[i];
            if (needed < capacity) copy[needed] = 0;
            needed++;
            written = 1;
        }
        if (isEnd) {
            if (needed < capacity) copy[needed] = 0;
            return needed + 1;
        }
        for (; position < limitCharacters; position++) {
            unsigned short character = block[position];
            if (!isVariable) {
                if (needed < capacity) copy[needed] = character;
                needed++;
            }
            if (character == 0) break;
        }
        position++;                                               /* past the entry's NUL */
    }
}

#endif /* EXWRAPPER_EXLAYERS_H */
