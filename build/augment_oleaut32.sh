#!/bin/bash
#============================================================================
# augment_oleaut32.sh -- produce the augmented oleaut32.dll on its own (the
# same file tools/augment_sysrepl_office.py puts in the system DLL set).
#
# What the augmentation adds (implemented in ExOleaut.dll, modules/exoleaut/):
#   * Windows XP's OLE Automation additions, as forwarders by name AND at XP's
#     own ordinals (programs import oleaut32 by ordinal as often as by name):
#       - SetOaNoCache, ordinal 327. Firefox-family browsers such as Mypal 78
#         import it by ordinal from xul.dll; on Windows 2000 ordinal 327 is an
#         empty slot, so the loader refused to start them ("The ordinal 327
#         could not be located in OLEAUT32.dll").
#       - the 55 conversion routines of the 64-bit integer VARIANT types
#         VT_I8 / VT_UI8 (VarI8FromStr, VarBstrFromUI8, VarCyMulI8, ...),
#         ordinals 329, 333-349, 360-379, 425-441.
#   * REDIRECTS of the Variant, SafeArray and BSTR routines and DispCallFunc,
#     whose Windows 2000 code refuses VT_I8 / VT_UI8 or that SetOaNoCache
#     governs; each original stays reachable at an ordinal-only alias
#     (1100..1122) that ExOleaut calls.
#
# Earlier releases put VarDateFromUdateEx at ordinal 327. That was wrong:
# VarDateFromUdateEx is ordinal 319, which Windows 2000 already exports, and a
# parameterless SetOaNoCache call bound to a four-parameter routine corrupts the
# caller's stack. See modules/exoleaut/exoleaut.c.
#
# Ordinal-only aliases and new names leave every existing name, ordinal and
# code byte of oleaut32 as they were (tools/extend_pe_exports.py appends a new
# export directory in an .exfwd section).
#
# oleaut32 IS a KnownDLL on Windows 2000, so -- like kernel32/user32/advapi32 --
# it cannot be overridden from an application directory: the loader always maps
# a KnownDLL from the \KnownDlls section, which is built at boot from the copy in
# system32. The augmented oleaut32 therefore replaces system32's copy in place
# (the ExWrapper installer does this with the rest of the system DLL set) and
# ExOleaut.dll is deployed alongside it in system32; a reboot rebuilds the
# KnownDlls section.
#
# Inputs  (pristine, extracted from the target image):  $IN_OLEAUT
# Outputs (augmented, ready to deploy into system32):   $OUT_OLEAUT
#============================================================================
set -e
cd "$(dirname "$0")"
TOOLS=../tools
IN_OLEAUT="${IN_OLEAUT:-/tmp/claude-0/w2ksys/OLEAUT32.DLL}"
OUT_OLEAUT="${OUT_OLEAUT:-/tmp/claude-0/oleaut32_ext.dll}"

echo "== augmenting oleaut32 (Windows XP additions -> ExOleaut) =="
python3 "$TOOLS/augment_sysrepl_office.py" --oleaut32 "$IN_OLEAUT" "$OUT_OLEAUT"

echo "== done: $OUT_OLEAUT =="
