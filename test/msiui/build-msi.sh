#!/bin/bash
# build-msi.sh -- builds the three Windows Installer packages MSIUI.EXE installs
# (test/msiuitest.c) from the tables beside this script, with msitools'
# msibuild: MSIUI1.MSI (a product of one registry value), MSIUI2.MSI (the
# same with a ScheduleReboot action, so Windows Installer asks to restart) and
# MSIUI3.MSI (the same with three EXE custom actions -- immediate, deferred,
# and deferred without impersonation -- each writing a marker file into the
# folder its MARKERDIR property names).
# Usage: build-msi.sh <output folder>
set -eu
here=$(cd "$(dirname "$0")" && pwd)
out=$1
for n in 1 2 3; do
    msi="$out/msiui$n.msi"
    rm -f "$msi"
    # Summary information: title, author, template (platform;language), and the
    # package code (a GUID of its own for each package).
    msibuild "$msi" -s "ExWrapper MSI UI Test $n" "ExWrapper" "Intel;1033" "{6E1F4B52-9C1A-4C55-A3C9-2B7E0D5A11A$n}"
    for table in Property Directory Component Registry Feature FeatureComponents Media InstallExecuteSequence \
                 InstallUISequence CustomAction; do
        # CustomAction only where the package has one (MSIUI3)
        if [ -f "$here/pkg$n/$table.idt" ]; then
            msibuild "$msi" -i "$here/pkg$n/$table.idt"
        fi
    done
done
