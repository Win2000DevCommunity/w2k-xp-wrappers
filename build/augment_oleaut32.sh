#!/bin/bash
#============================================================================
# augment_oleaut32.sh -- produce the forwarder-augmented oleaut32.dll that lets
# Mypal 78 (and other XP-era Gecko builds) load on Windows 2000.
#
# xul.dll imports oleaut32 ordinal 327 == VarDateFromUdateEx, which Windows 2000
# does not export (ordinal 327 is an empty slot: the exports jump from
# GetVarConversionLocaleSetting at 326 to VarDateFromUdate at 330). Without it
# the Windows 2000 loader cannot bind xul.dll and the process dies at start-up
# with "The ordinal 327 could not be located in OLEAUT32.dll".
#
# We add a single ordinal-only forwarder export at 327 pointing at ExOleaut.dll,
# which implements VarDateFromUdateEx genuinely (see modules/exoleaut/exoleaut.c).
# An ORDINAL-ONLY forwarder leaves oleaut32's export NAME table byte-for-byte
# unchanged, so every by-name import hint compiled into other binaries stays
# valid (the same reasoning as the advapi32/msi augmentations); ordinal 327 is
# simply an empty EAT slot that extend_pe_exports.py fills in place. The
# augmentation is purely additive: oleaut32's original code and all 360 named
# exports are left byte-for-byte intact (only the empty ordinal-327 slot is
# filled and a new .exfwd section is appended), exactly as kernel32/user32/
# advapi32 are augmented for Office.
#
# oleaut32 IS a KnownDLL on Windows 2000, so -- like kernel32/user32/advapi32 --
# it cannot be overridden from an application directory: the loader always maps
# a KnownDLL from the \KnownDlls section, which is built at boot from the copy in
# system32. (An app-local C:\MYPAL\oleaut32.dll is therefore ignored; this was
# confirmed on the image -- the app-local copy did not resolve ordinal 327, only
# the system32 copy + a reboot did.) So the augmented oleaut32 replaces
# C:\WINNT\system32\oleaut32.dll in place and ExOleaut.dll is deployed alongside
# it in system32 (tools/fat_sys32_deploy.py), after which a reboot rebuilds the
# KnownDlls section with ordinal 327 present. The replacement is additive only,
# so every other program keeps oleaut32's original behavior unchanged.
#
# Inputs  (pristine, extracted from the target image):  $IN_OLEAUT
# Outputs (augmented, ready to deploy into system32):   $OUT_OLEAUT
#============================================================================
set -e
cd "$(dirname "$0")"
TOOLS=../tools
IN_OLEAUT="${IN_OLEAUT:-/tmp/claude-0/w2ksys/OLEAUT32.DLL}"
OUT_OLEAUT="${OUT_OLEAUT:-/tmp/claude-0/oleaut32_ext.dll}"

echo "== augmenting oleaut32 (ordinal-only forwarder 327 -> ExOleaut.VarDateFromUdateEx) =="
python3 "$TOOLS/extend_pe_exports.py" "$IN_OLEAUT" "$OUT_OLEAUT" \
    @327=ExOleaut.VarDateFromUdateEx

echo "== done: $OUT_OLEAUT =="
