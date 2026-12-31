#!/usr/bin/env python3
"""
build_packages.py -- the Windows Installer packages PKGVER.EXE installs
(test/packageversiontest.c), with msitools' msibuild.

  PKGXP.MSI   asks for Windows XP the strict way: its launch condition is
              "VersionNT>=501", without "Installed OR", so that even repairing
              and removing it needs the answer
  PKGANY.MSI  is the same package without a launch condition
  PKGNEW.MSI  is a newer version of both: it removes the one that is installed
  PKGRST.MSI  restarts Windows in the middle, before the product is registered
  PKGNT7.MSI  asks for Windows 7 the strict way

and three that are only looked at (what ExSpoofGui says about a package):

  PKGASK.MSI  wants Windows Server 2003 or later, in two conditions, and has two
              more that have nothing to do with the Windows version
  PKGOLD.MSI  wants Windows XP before its Service Pack 2
  PKGX64.MSI  is a package for x64 machines

All of the first kind write down what Windows Installer tells them (the values VersionNT,
WindowsBuild and ServicePackLevel), have one component for Windows XP and later
and one for older Windows (the value Choice; both are transitive, so a repair
decides again), and run custom actions that write down what they see: a DLL in
the package and the program named by the property REPORTER, each as an immediate
action, as a deferred one and as one that runs as the system. The sequence with
the dialogs has the launch condition, too, and two more actions, but no dialogs.
One more action runs when the product is removed.

usage: build_packages.py <custom action DLL> <output folder>
"""
import os
import shutil
import subprocess
import sys
import tempfile

GUID = "{5D0C3A7E-41B6-4F0B-9E57-6B2D1C9F8%s%s%s}"        # package, kind, number
STRICT = "VersionNT>=501"
PACKAGES = {
    "Xp":      {"file": "pkgxp.msi",  "digit": "1", "version": "1.0.0", "condition": STRICT},
    "Any":     {"file": "pkgany.msi", "digit": "2", "version": "1.0.0", "condition": None},
    "New":     {"file": "pkgnew.msi", "digit": "3", "version": "2.0.0", "condition": None, "replaces": ("Xp", "Any")},
    "Restart": {"file": "pkgrst.msi", "digit": "4", "version": "1.0.0", "condition": None, "restarts": True},
    "Seven":   {"file": "pkgnt7.msi", "digit": "8", "version": "1.0.0", "condition": "VersionNT>=601"},
}

# The packages that are only looked at: the summary information's platform and
# the launch conditions.
LOOKED_AT = {
    "pkgask.msi": ("5", "Intel;1033", ("Installed OR (VersionNT>=501)", "VersionNT>501", "PROGRAMTHATISNOTTHERE", "NOT ProgramThatIsNotThere")),
    "pkgold.msi": ("6", "Intel;1033", ("VersionNT=501 AND ServicePackLevel<2",)),
    "pkgx64.msi": ("7", "x64;1033", ("VersionNT64",)),
}

# Custom action types: a DLL in the Binary table, a program named by a property,
# and where and as whom they run.
DLL, PROGRAM = 1, 50
IMMEDIATE, DEFERRED, SYSTEM = 0, 0x400, 0x400 + 0x800
CONTINUE = 0x40                                           # its own result does not matter
NOT_REMOVED = 'NOT (REMOVE="ALL")'


def identity(name, kind, number):
    return GUID % (PACKAGES[name]["digit"], kind, number)


def upgrade_code(name):
    return identity(name, "2", "1")


def tables_of(name, package):
    key = "SOFTWARE\\ExWrapper Package Version Test\\" + name
    replaces = package.get("replaces", ())

    # the custom actions, and where they are in the two sequences
    actions, order = [], []
    for position, (where, how) in enumerate((("Immediate", IMMEDIATE), ("Deferred", DEFERRED), ("System", SYSTEM))):
        first = 1410 if how == IMMEDIATE else 5100
        actions.append(("Dll" + where, DLL + how, "ReportDll", name + "Dll" + where))
        actions.append(("Exe" + where, PROGRAM + how, "REPORTER", "/report %s Exe%s" % (name, where)))
        order.append(("Dll" + where, NOT_REMOVED, first + 2 * position))
        order.append(("Exe" + where, NOT_REMOVED, first + 2 * position + 1))
    for where, condition, sequence in (("Removal", 'REMOVE="ALL"', 1405), ("AfterRestart", "AFTERREBOOT", 1406)):
        actions.append((where, DLL, "ReportDll", name + where))
        order.append((where, condition, sequence))
    actions.append(("Dialogs", DLL, "ReportDll", name + "Dialogs"))
    actions.append(("ExeDialogs", PROGRAM, "REPORTER", "/report %s ExeDialogs" % name))

    execute = [
        ("LaunchConditions", "", 100), ("CostInitialize", "", 800), ("FileCost", "", 900), ("CostFinalize", "", 1000),
        ("InstallValidate", "", 1400), ("InstallInitialize", "", 1500), ("ProcessComponents", "", 1600),
        ("UnpublishFeatures", "", 1800), ("RemoveRegistryValues", "", 2600), ("WriteRegistryValues", "", 5000)] + order + [
        ("RegisterProduct", "", 6100), ("PublishFeatures", "", 6300), ("PublishProduct", "", 6400),
        ("InstallFinalize", "", 6600)]
    if replaces:
        execute += [("FindRelatedProducts", "", 50), ("RemoveExistingProducts", "", 1450)]
    if package.get("restarts"):
        execute += [("InstallExecute", "NOT AFTERREBOOT AND NOT Installed", 5400),
                    ("ForceReboot", "NOT AFTERREBOOT AND NOT Installed", 5401)]
    dialogs = [("LaunchConditions", "", 100), ("CostInitialize", "", 800), ("FileCost", "", 900), ("CostFinalize", "", 1000),
               ("Dialogs", NOT_REMOVED, 1100), ("ExeDialogs", NOT_REMOVED, 1101), ("ExecuteAction", "", 1300)]

    properties = [
        ("ProductCode", identity(name, "0", "1")), ("ProductName", "ExWrapper Package Version Test (%s)" % name),
        ("ProductVersion", package["version"]), ("ProductLanguage", "1033"), ("Manufacturer", "ExWrapper test"),
        ("UpgradeCode", upgrade_code(name)), ("ALLUSERS", "1"), ("ARPSYSTEMCOMPONENT", "1"),
        ("SecureCustomProperties", ";".join(["REPORTER"] + ["OLDER" + old.upper() for old in replaces]))]
    tables = {
        "Property": (("Property", "s72", True), ("Value", "l0", False), properties),
        "Directory": (("Directory", "s72", True), ("Directory_Parent", "S72", False), ("DefaultDir", "l255", False),
                      [("TARGETDIR", "", "SourceDir")]),
        "Component": (("Component", "s72", True), ("ComponentId", "S38", False), ("Directory_", "s72", False),
                      ("Attributes", "i2", False), ("Condition", "S255", False), ("KeyPath", "S72", False), [
                          ("Told", identity(name, "1", "1"), "TARGETDIR", 4, "", "VersionNT"),
                          ("ForXp", identity(name, "1", "2"), "TARGETDIR", 4 + 64, "VersionNT>=501", "ChoiceXp"),
                          ("ForOlder", identity(name, "1", "3"), "TARGETDIR", 4 + 64, "VersionNT<501", "ChoiceOlder")]),
        "Registry": (("Registry", "s72", True), ("Root", "i2", False), ("Key", "l255", False), ("Name", "L255", False),
                     ("Value", "L0", False), ("Component_", "s72", False), [
                         ("VersionNT", 2, key, "VersionNT", "[VersionNT]", "Told"),
                         ("WindowsBuild", 2, key, "WindowsBuild", "[WindowsBuild]", "Told"),
                         ("ServicePackLevel", 2, key, "ServicePackLevel", "[ServicePackLevel]", "Told"),
                         ("ChoiceXp", 2, key, "Choice", "for Windows XP", "ForXp"),
                         ("ChoiceOlder", 2, key, "Choice", "for older Windows", "ForOlder")]),
        "Feature": (("Feature", "s38", True), ("Feature_Parent", "S38", False), ("Title", "L64", False),
                    ("Description", "L255", False), ("Display", "I2", False), ("Level", "i2", False),
                    ("Directory_", "S72", False), ("Attributes", "i2", False),
                    [("Test", "", "Test", "", 0, 1, "TARGETDIR", 0)]),
        "FeatureComponents": (("Feature_", "s38", True), ("Component_", "s72", True),
                              [("Test", "Told"), ("Test", "ForXp"), ("Test", "ForOlder")]),
        "Media": (("DiskId", "i2", True), ("LastSequence", "i2", False), ("DiskPrompt", "L64", False),
                  ("Cabinet", "S255", False), ("VolumeLabel", "S32", False), ("Source", "S72", False),
                  [(1, 0, "", "", "", "")]),
        "CustomAction": (("Action", "s72", True), ("Type", "i2", False), ("Source", "S72", False), ("Target", "S255", False),
                         [(action, kind + CONTINUE, source, target) for action, kind, source, target in actions]),
        "InstallExecuteSequence": (("Action", "s72", True), ("Condition", "S255", False), ("Sequence", "I2", False), execute),
        "InstallUISequence": (("Action", "s72", True), ("Condition", "S255", False), ("Sequence", "I2", False), dialogs),
        "Binary": (("Name", "s72", True), ("Data", "v0", False), [("ReportDll", "ReportDll.ibd")]),
    }
    if package["condition"]:
        tables["LaunchCondition"] = (("Condition", "s255", True), ("Description", "l255", False),
                                     [(package["condition"], "This package is for a newer Windows.")])
    if replaces:
        tables["Upgrade"] = (("UpgradeCode", "s38", True), ("VersionMin", "S20", True), ("VersionMax", "S20", True),
                             ("Language", "S255", True), ("Attributes", "i4", True), ("Remove", "S255", False),
                             ("ActionProperty", "s72", False),
                             [(upgrade_code(old), "", package["version"], "", 0, "", "OLDER" + old.upper()) for old in replaces])
    return tables


def tables_to_look_at(file, digit, conditions):
    return {
        "Property": (("Property", "s72", True), ("Value", "l0", False), [
            ("ProductCode", GUID % (digit, "0", "1")), ("ProductName", "ExWrapper Package Version Test (%s)" % file),
            ("ProductVersion", "1.0.0"), ("ProductLanguage", "1033"), ("Manufacturer", "ExWrapper test")]),
        "LaunchCondition": (("Condition", "s255", True), ("Description", "l255", False),
                            [(condition, "This package is not for this Windows.") for condition in conditions]),
    }


def write_table(path, name, definition):
    """A table in Windows Installer's text archive format."""
    columns, rows = definition[:-1], definition[-1]
    with open(path, "w", encoding="ascii", newline="") as archive:
        archive.write("\t".join(column[0] for column in columns) + "\r\n")
        archive.write("\t".join(column[1] for column in columns) + "\r\n")
        archive.write("\t".join([name] + [column[0] for column in columns if column[2]]) + "\r\n")
        for row in rows:
            archive.write("\t".join(str(value) for value in row) + "\r\n")


def write_package(path, name, platform, package_code, tables, action_dll=None):
    if os.path.exists(path):
        os.remove(path)
    with tempfile.TemporaryDirectory() as folder:
        os.mkdir(os.path.join(folder, "Binary"))
        if action_dll:
            shutil.copyfile(action_dll, os.path.join(folder, "Binary", "ReportDll.ibd"))
        subprocess.check_call(["msibuild", path, "-s", "ExWrapper Package Version Test (%s)" % name, "ExWrapper",
                               platform, package_code])
        for table, definition in tables.items():
            archive = os.path.join(folder, table + ".idt")
            write_table(archive, table, definition)
            # (msibuild looks for Binary/ReportDll.ibd in the current folder.)
            subprocess.check_call(["msibuild", path, "-i", archive], cwd=folder)


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    action_dll, output = (os.path.abspath(argument) for argument in sys.argv[1:])
    for name, package in PACKAGES.items():
        write_package(os.path.join(output, package["file"]), name, "Intel;1033", identity(name, "0", "2"),
                      tables_of(name, package), action_dll)
    for file, (digit, platform, conditions) in LOOKED_AT.items():
        write_package(os.path.join(output, file), file, platform, GUID % (digit, "0", "2"),
                      tables_to_look_at(file, digit, conditions))


if __name__ == "__main__":
    main()
