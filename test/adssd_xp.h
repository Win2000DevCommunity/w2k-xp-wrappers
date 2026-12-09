/*===========================================================================
  adssd_xp.h -- what Windows XP SP3's own activeds.dll (5.1.2600.5512) gives
  for each case of test/adssdtest.c: the FNV-1a hash of the case's dump.
  Recorded by running ADSSDT.EXE on the Windows XP SP3 reference machine
  (its "ADSSD: CASE <case> hash=<h>" lines, 2026-12-09; the dumps behind
  them are in that run's ADSSDXP.TXT). A case missing here is reported as
  CASE, not judged.
===========================================================================*/
#ifndef ADSSD_XP_H
#define ADSSD_XP_H

typedef struct _ADSSD_XP_HASH {
    const char *caseName;
    DWORD       hash;
} ADSSD_XP_HASH;

static const ADSSD_XP_HASH kAdsSdXpHashes[] = {
    { "tobin-basic",             0xFF57F9F8UL },
    { "tobin-canonical",         0xAEC53E64UL },
    { "tobin-object-aces",       0x30908862UL },
    { "tobin-dacl-defaulted",    0x417B39F3UL },
    { "tobin-no-dacl",           0xA390B9B8UL },
    { "tobin-sacl-defaulted",    0x4FC478FBUL },
    { "tobin-sacl",              0x8654ED48UL },
    { "tobin-revision-2",        0x882CF112UL },
    { "tobin-control-bits",      0x03761A7CUL },
    { "tobin-owner-empty",       0xA390B9B8UL },
    { "tobin-owner-defaulted",   0x65ED4909UL },
    { "tobin-string-sid",        0x961006D7UL },
    { "tobin-unknown-name",      0x54EF3D44UL },
    { "tobin-builtin-dc-group",  0x54EF3D44UL },
    { "tobin-other-domain",      0x54EF3D44UL },
    { "tobin-alarm-ace",         0x27B5C4B1UL },
    { "tobin-ace-type-9",        0xFBF9E209UL },
    { "tobin-object-ace-rev2",   0x27B5C4B1UL },
    { "tobin-empty-list",        0x9C903E58UL },
    { "tobin-not-an-object",     0xB4E2DA07UL },
    { "tobin-machine-account",   0xC816DD9FUL },
    { "toobj-basic",             0x035C8F36UL },
    { "toobj-unknown-sids",      0xDC4576AAUL },
    { "toobj-object-aces",       0xC1BBAE0FUL },
    { "toobj-sacl",              0x9A39EFCBUL },
    { "toobj-null-dacl",         0xE7DDAEEAUL },
    { "toobj-empty-dacl",        0x40F4B4CBUL },
    { "toobj-compound",          0x48C92ADCUL },
    { "toobj-absolute",          0x86705A80UL },
    { "toobj-no-descriptor",     0x48C92ADCUL },
    { "roundtrip",               0x30893361UL },
};

#endif /* ADSSD_XP_H */
