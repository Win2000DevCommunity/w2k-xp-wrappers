/*===========================================================================
  exverpresets.h -- the single source of truth for ExWrapper's OS-version
  compatibility presets.

  Two tools map a friendly Windows-version name (what a user picks) to the
  concrete "major.minor.build.servicepack" numbers that ExCompat stores and
  ExSpoof writes into a target's PEB:

      ExCompatCfg.exe   (persistent per-application configuration)
      ExSpoofGui.exe    (the friendly front-end)

  Defining the table here, and including it in both, keeps that mapping in
  exactly one place -- change a preset once and both tools agree. The table is
  plain data plus one tiny inline lookup; it pulls in no CRT and no Win32, so it
  is safe to include in any freestanding ExWrapper build.
===========================================================================*/
#ifndef EXWRAPPER_EXVERPRESETS_H
#define EXWRAPPER_EXVERPRESETS_H

/*
 * One selectable OS-version preset. 'token' is the canonical command-line word
 * ExCompatCfg accepts (e.g. "xpsp3"); 'displayName' is the human label shown in
 * the GUI; the four numbers are the version ExCompat/ExSpoof impersonate.
 */
typedef struct {
    const char *token;        /* canonical CLI token, e.g. "xpsp3"            */
    const char *displayName;  /* human label, e.g. "Windows XP SP3"           */
    unsigned    major;        /* OS major version (5 = 2000/XP/2003, 6 = Vista) */
    unsigned    minor;        /* OS minor version                             */
    unsigned    build;        /* build number                                 */
    unsigned    servicePack;  /* service-pack major                           */
} EX_VER_PRESET;

/*
 * The presets, most-useful first. Windows XP SP3 is the default: it is what the
 * overwhelming majority of XP-era installers and applications expect, and it is
 * the newest version whose behaviour Windows 2000 can fully stand in for.
 * "Windows 2000 (no spoof)" reports the real host version, i.e. compatibility
 * off for that application.
 */
static const EX_VER_PRESET kExVerPresets[] = {
    { "xpsp3", "Windows XP SP3",          5, 1, 2600, 3 },
    { "xpsp2", "Windows XP SP2",          5, 1, 2600, 2 },
    { "xpsp1", "Windows XP SP1",          5, 1, 2600, 1 },
    { "xprtm", "Windows XP (no SP)",      5, 1, 2600, 0 },
    { "2003",  "Windows Server 2003",     5, 2, 3790, 0 },
    { "vista", "Windows Vista",           6, 0, 6000, 0 },
    { "2000",  "Windows 2000 (no spoof)", 5, 0, 2195, 4 },
};

#define EX_VER_PRESET_COUNT    ((int)(sizeof(kExVerPresets) / sizeof(kExVerPresets[0])))
#define EX_VER_PRESET_DEFAULT  0    /* index of "xpsp3", the recommended preset */

/*
 * Find the preset whose numeric version is >= a program's required subsystem
 * version (majorNeed.minorNeed), returning its index, or EX_VER_PRESET_DEFAULT
 * when nothing is a close match. This is the "intelligent" recommendation: a
 * program marked for Windows XP (5.1) maps to the XP SP3 preset, one marked for
 * Server 2003 (5.2) to the 2003 preset, and so on. Presets are scanned so that
 * the lowest version that still satisfies the requirement wins (e.g. 5.1 picks
 * XP, not Vista). Comparison is major-then-minor; the service-pack/build are not
 * part of a program's subsystem-version requirement.
 */
static inline int ExVerRecommendIndex(unsigned majorNeed, unsigned minorNeed)
{
    int  best = EX_VER_PRESET_DEFAULT;
    long bestScore = 0x7fffffff;                 /* smallest sufficient surplus */
    int  i;
    for (i = 0; i < EX_VER_PRESET_COUNT; i++) {
        long have = (long)kExVerPresets[i].major * 100 + (long)kExVerPresets[i].minor;
        long need = (long)majorNeed * 100 + (long)minorNeed;
        if (have >= need && (have - need) < bestScore) {
            bestScore = have - need;
            best = i;
        }
    }
    return best;
}

#endif /* EXWRAPPER_EXVERPRESETS_H */
