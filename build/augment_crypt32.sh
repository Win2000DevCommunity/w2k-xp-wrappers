#!/bin/bash
#============================================================================
# augment_crypt32.sh -- produce the augmented crypt32.dll on its own (the same
# file tools/augment_sysrepl_office.py puts in the system DLL set).
#
# What the augmentation adds (implemented in ExCrypt.dll, modules/excrypt/):
#   * a REDIRECT of CryptProtectData, whose Windows 2000 code refuses a NULL
#     description (ERROR_INVALID_PARAMETER) where Windows XP's stores an empty
#     one. Office 2010's SharePoint Workspace protects its new account's
#     secrets that way; on Windows 2000 its account wizard ends in "An account
#     could not be created." The original stays reachable at the ordinal-only
#     alias 1100, which ExCrypt calls.
#
# An ordinal-only alias adds no name: every existing name, ordinal and code
# byte of crypt32 stays as it was (tools/extend_pe_exports.py appends a new
# export directory in an .exfwd section).
#
# crypt32 is not a KnownDLL, but it is a protected system file that long-lived
# processes (winlogon, lsass, services) keep loaded: the ExWrapper installer
# replaces system32's copy (and its WFP cache copy) with the rest of the system
# DLL set, the change taking effect at the next restart, and ExWrapper's signed
# catalog makes Windows File Protection accept it. ExCrypt.dll goes to system32
# with the other Ex* modules.
#
# Inputs  (pristine, the Windows 2000 SP4 + Rollup 1 system's own crypt32.dll,
#          5.131.2195.6926):                            $IN_CRYPT32
# Outputs (augmented, ready to deploy into system32):   $OUT_CRYPT32
#============================================================================
set -e
cd "$(dirname "$0")"
TOOLS=../tools
IN_CRYPT32="${IN_CRYPT32:-/tmp/claude-0/w2ksys/CRYPT32.DLL}"
OUT_CRYPT32="${OUT_CRYPT32:-sysrepl_rollup1/CRYPT32.DLL}"

echo "== augmenting crypt32 (Windows XP behaviour -> ExCrypt) =="
python3 "$TOOLS/augment_sysrepl_office.py" --crypt32 "$IN_CRYPT32" "$OUT_CRYPT32"

echo "== done: $OUT_CRYPT32 =="
