#!/usr/bin/env python3
"""
augment_sysrepl_office.py -- extend the Rollup-1-based augmented system DLL set
(build/sysrepl_rollup1/) with the forwarders Office 2010's *applications* need,
and bring ole32.dll and shlwapi.dll into the set.

Office 2010's setup and licensing service already run on the set built by
augment_system_dlls.sh / augment_advapi32_union.py / augment_rpcrt4.py. Its
applications import more XP-era entry points by name from the system DLLs; the
Windows 2000 loader refuses to start an image whose import it cannot resolve
("The procedure entry point ... could not be located"), so every one of them
must be exported by the system DLL it is imported from. Each forwarder below
points at the ExWrapper module that implements the API (implementations and
their XP reverse-engineering notes are in modules/). Who needs what, from the
import tables of the Office 2010 Professional Plus binaries:

  kernel32  MSO.DLL (every Office application): GetThreadIOPendingFlag,
              IsProcessInJob
            GFX.DLL (Excel, Word, PowerPoint -- OfficeArt): GetSystemWow64DirectoryW
            PPCORE.DLL (PowerPoint): WTSGetActiveConsoleSessionId
            OLMAPI32.DLL (Outlook): GetDllDirectoryW
            ONMAIN.DLL / ONFILTER.DLL (OneNote), CSI.DLL (the document cache
              MSO.DLL loads): GetVolumePathNamesForVolumeNameW
            OIMG.DLL (Picture Manager): CreateActCtxW, ActivateActCtx,
              DeactivateActCtx, ReleaseActCtx
            IACOM2.DLL (ink): RemoveVectoredExceptionHandler
            FPSRVUTL.DLL: RtlCaptureContext, CreateMemoryResourceNotification,
              QueryMemoryResourceNotification
            MSO.DLL resolves more at run time into a table it calls without
              a NULL test: SetThreadUILanguage (InfoPath jumps to address 0
              without it) and the two memory-resource notifications
  ole32     MSO.DLL, CSI.DLL, FLTLDR.EXE, VPREVIEW.EXE: CoRegisterInitializeSpy,
              CoRevokeInitializeSpy
  advapi32  OUTLOOK.EXE, OLMAPI32.DLL, SOCIALCONNECTOR.DLL: CredReadW, CredWriteW,
              CredDeleteW, CredMarshalCredentialW, CredUnmarshalCredentialW
  shlwapi   OLMAPI32.DLL: SHCreateStreamOnFileEx;  GROOVE.EXE: StrCmpLogicalW
  ws2_32    CSI.DLL: WSANSPIoctl
  rpcrt4    EMSMDB32.DLL (Exchange transport): RpcErrorStartEnumeration and
              the rest of the extended-error enumeration API
  shell32   ONSYNCPC.DLL, LOBICLI.DLL: SHGetFolderPathAndSubDirW
            GROOVEEX.DLL (the SharePoint Workspace shell extension, loaded by
              any process that shows shell icons -- Word included) and
              OUTLOOK.EXE: SHCreateShellItem
            MSOXEV.DLL, ONMAIN.DLL (OneNote): ordinal 743, which is
              SHCreateFileExtractIconW on Windows XP -- imported BY NUMBER,
              so the forwarder is pinned to that ordinal (free in the
              Windows 2000 shell32)

Families are completed where ExWrapper implements the rest (the whole Credential
Manager cluster, the A forms, the rest of ExOle's and ExShlwap's surface), so a
program never finds half of an API set.

Deliberately NOT exported from kernel32: FindActCtxSectionStringW/A. The Visual
C++ 2005/2008 runtimes (msvcr80/msvcr90) decide in their DllMain whether the OS
has Side-by-Side by looking that one name up in kernel32; if it is there, a
runtime loaded from system32 is "loaded incorrectly" and refuses to start
(R6034) -- and system32 is exactly where the Visual C++ redistributables install
the runtimes on Windows 2000. Publishing the name would break every Windows 2000
installation of those runtimes. ExKernel.dll implements and exports both (and
ExWrapper's loader integration honours activation contexts regardless).

Run on the in-tree set; idempotent (a name the DLL already exports is skipped):
    augment_sysrepl_office.py build/sysrepl_rollup1 <pristine ole32.dll> <pristine shlwapi.dll>
ole32.dll / shlwapi.dll must be the Rollup 1 system's own (5.0.2195.7034 /
5.0.3900.7032); they are only used when the set does not contain them yet. Then
rebuild the WFP catalog (build/make_catalog.py), the installer and the package.
"""
import os
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from extend_pe_exports import PE, extend  # noqa: E402

ACTIVATION_CONTEXTS = ("ActivateActCtx", "AddRefActCtx", "CreateActCtxA", "CreateActCtxW",
                       "DeactivateActCtx", "FindActCtxSectionGuid", "GetCurrentActCtx",
                       "QueryActCtxW", "ReleaseActCtx", "ZombifyActCtx")

FORWARDERS = {
    "KERNEL32.DLL": [(name, "ExKernel." + name) for name in ACTIVATION_CONTEXTS + (
        "GetDllDirectoryA", "GetDllDirectoryW", "GetThreadIOPendingFlag", "IsProcessInJob",
        "GetSystemWow64DirectoryA", "GetSystemWow64DirectoryW", "WTSGetActiveConsoleSessionId",
        "RemoveVectoredExceptionHandler", "GetVolumePathNamesForVolumeNameA",
        "GetVolumePathNamesForVolumeNameW", "SetThreadUILanguage",
        "CreateMemoryResourceNotification", "QueryMemoryResourceNotification")] + [
        ("RtlCaptureContext", "NTDLL.RtlCaptureContext")],          # as XP's kernel32 does
    "ADVAPI32.DLL": [(name, "ExAdvapi." + name) for name in (
        "CredWriteW", "CredReadW", "CredEnumerateW", "CredEnumerateA", "CredDeleteW",
        "CredRenameW", "CredRenameA", "CredMarshalCredentialW", "CredMarshalCredentialA",
        "CredUnmarshalCredentialW", "CredUnmarshalCredentialA", "CredIsMarshaledCredentialW",
        "CredIsMarshaledCredentialA")],
    "OLE32.DLL": [(name, "ExOle." + name) for name in (
        "CoRegisterInitializeSpy", "CoRevokeInitializeSpy", "CoGetProcessIdentifier")],
    "SHLWAPI.DLL": [(name, "ExShlwap." + name) for name in (
        "StrCmpCW", "StrCmpCA", "StrCmpICW", "StrCmpICA", "StrChrNW", "StrChrNIW", "StrStrNW",
        "StrStrNIW", "StrCatChainW", "IsCharSpaceW", "IsCharSpaceA", "StrToInt64ExW",
        "StrToInt64ExA", "StrCmpLogicalW", "SHAllocShared", "SHLockShared", "SHUnlockShared",
        "SHFreeShared", "SHLoadIndirectString", "GetAcceptLanguagesW", "GetAcceptLanguagesA",
        "SHRegGetValueW", "SHRegGetValueA", "SHCreateStreamOnFileEx", "StrRetToBSTR",
        "SHCreateThreadRef", "SHReleaseThreadRef")],
    "WS2_32.DLL": [(name, "ExWsock." + name) for name in (
        "WSANSPIoctl", "GetAddrInfoW", "FreeAddrInfoW", "GetNameInfoW")],
    "RPCRT4.DLL": [(name, "ExRpcrt4." + name) for name in (
        "RpcErrorStartEnumeration", "RpcErrorGetNextRecord", "RpcErrorEndEnumeration",
        "RpcErrorSaveErrorInfo", "RpcErrorLoadErrorInfo")],
    "SHELL32.DLL": [(name, "ExShell." + name) for name in (
        "SHGetFolderPathAndSubDirW", "SHGetFolderPathAndSubDirA", "SHCreateShellItem")] + [
        ("SHCreateFileExtractIconW", "ExShell.SHCreateFileExtractIconW", 743)],   # XP's ordinal
}

NEVER_EXPORTED = {"KERNEL32.DLL": ("FindActCtxSectionStringW", "FindActCtxSectionStringA")}


def exported_names(path):
    """Every name in a PE's export name table."""
    pe = PE(open(path, "rb").read())
    data = pe.data
    export_rva, _ = pe.dir_entry(0)
    directory = pe.rva_to_off(export_rva)
    count = int.from_bytes(data[directory + 24:directory + 28], "little")
    names_offset = pe.rva_to_off(int.from_bytes(data[directory + 32:directory + 36], "little"))
    return {pe.cstr_at_rva(int.from_bytes(data[names_offset + 4 * i:names_offset + 4 * i + 4], "little"))
            .decode("latin1") for i in range(count)}


def main(argv):
    if len(argv) != 4:
        sys.stderr.write(__doc__)
        return 2
    sysrepl, pristine_ole32, pristine_shlwapi = argv[1], argv[2], argv[3]
    pristine = {"OLE32.DLL": pristine_ole32, "SHLWAPI.DLL": pristine_shlwapi}
    for dll, additions in FORWARDERS.items():
        target = os.path.join(sysrepl, dll)
        if not os.path.exists(target):
            if dll not in pristine:
                raise SystemExit("%s is not in %s" % (dll, sysrepl))
            shutil.copyfile(pristine[dll], target)
            print("%-13s joins the set (from %s)" % (dll, pristine[dll]))
        present = exported_names(target)
        for name in NEVER_EXPORTED.get(dll, ()):
            if name in present:
                raise SystemExit("%s exports %s, which must stay unexported (see the notes)" % (dll, name))
        # an addition is (name, "Module.Function") or, when programs import it by
        # number, (name, "Module.Function", ordinal)
        missing = [(spec[0], spec[1], spec[2] if len(spec) > 2 else None)
                   for spec in additions if spec[0] not in present]
        if not missing:
            print("%-13s up to date" % dll)
            continue
        handle, temporary = tempfile.mkstemp(suffix=".dll")
        os.close(handle)
        try:
            extend(target, temporary, missing)
            shutil.copymode(target, temporary)          # keep the set's file mode
            shutil.move(temporary, target)
        finally:
            if os.path.exists(temporary):
                os.remove(temporary)
        print("%-13s +%d forwarders: %s" % (dll, len(missing), ", ".join(name for name, _, _ in missing)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
