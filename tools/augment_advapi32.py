#!/usr/bin/env python3
#============================================================================
# augment_advapi32.py -- produce the forwarder-augmented Windows 2000 advapi32.
#
# Windows 2000's advapi32 implements the LSA name-lookup client (LsaLookupNames),
# which the stock Service Control Manager uses to validate a service's StartName
# account. W2K's LSA does not know the XP service accounts LocalService (S-1-5-19)
# / NetworkService (S-1-5-20), so registering a service that runs as one fails
# with ERROR_INVALID_SERVICE_ACCOUNT. ExAdvapi supplies the missing resolution.
#
# A second redirect wraps GetTokenInformation: Windows Installer 4.5's Software
# Restriction Policy (WinSafer) trust check queries the XP-era
# TOKEN_INFORMATION_CLASS TokenSandBoxInert (15), which Windows 2000's
# GetTokenInformation rejects with ERROR_INVALID_PARAMETER -- aborting the SRP check
# so the package is declared "not trusted" and the install is rejected (error 1625
# for a full-UI client, 1603 on the /qn LocalSystem server). The ExAdvapi wrapper
# answers that XP-era class the Windows 2000-correct way (the token is not sandbox-
# inert) and forwards every W2K-supported class to the genuine routine. Both
# redirects use the identical mechanism described below.
#
# This repoints advapi32's exported LsaLookupNames at ExAdvapi.LsaLookupNames (a
# PE export forwarder), so every caller -- including the untouched services.exe --
# transparently reaches the wrapper. The wrapper answers the two service accounts
# itself and forwards all other names to the genuine advapi32 routine, which it
# reaches through a second, ORDINAL-ONLY export alias at a fixed high ordinal.
#
# Why the alias is ordinal-only (no name):
#   advapi32 is imported by system binaries (services.exe among them) that were
#   compiled with a hint -- the export name table index at which each imported
#   name is expected. Publishing a *named* alias re-sorts advapi32's export name
#   table, shifting the index of every name that sorts after it and so making
#   those compiled-in hints stale. The Windows 2000 boot-time loader trusts the
#   hint, and a stale hint mis-resolves the import (observed: the whole advapi32
#   Lsa* block in services.exe resolving into ntdll / netapi32 / rpcrt4). An
#   ordinal-only alias adds no name-table entry at all, leaving every existing
#   name at its original index, so all hints stay valid. The wrapper resolves the
#   alias by its fixed ordinal, which is identical on every W2K language and SP.
#============================================================================
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from extend_pe_exports import extend

# Fixed ordinal for the preserved-original LsaLookupNames alias. Chosen well above
# advapi32's real ordinal range (~566 on W2K SP4) so it never collides, and kept
# constant across languages/service packs so ExAdvapi can resolve it by number.
# Must match EX_ADVAPI_REAL_LSALOOKUPNAMES_ORDINAL in modules/exadvapi/exadvapi_sid.c.
REAL_LSALOOKUPNAMES_ORDINAL = 1000

# Fixed ordinal for the preserved-original GetTokenInformation alias (same scheme
# and rationale as above -- a distinct value, still well above advapi32's real
# ordinal range, kept constant across languages/service packs). Must match
# EX_ADVAPI_REAL_GETTOKENINFO_ORDINAL in modules/exadvapi/exadvapi_token.c.
REAL_GETTOKENINFORMATION_ORDINAL = 1001


def main(argv):
    if len(argv) != 3:
        sys.stderr.write("usage: augment_advapi32.py <pristine advapi32.dll> <out advapi32_ext.dll>\n")
        return 2
    in_path, out_path = argv[1], argv[2]
    # XP-era advapi32 exports ExAdvapi genuinely implements but Windows 2000 does
    # not publish, which XP binaries import by name from the system advapi32:
    #   TraceMessage       WPP software-trace delivery (osppsvc.exe)
    #   SystemFunction036  RtlGenRandom, the CSPRNG buffer fill (OSPP engine)
    # These are added as forwarders here. Adding named exports re-sorts advapi32's
    # export name table, but the TimeDateStamp bump extend() applies invalidates
    # every stale bound-import binding (services.exe included), so the loader
    # re-snaps all advapi32 imports by name -- the same mechanism that lets the
    # augmented kernel32 carry its many added forwarders without disturbing boot.
    nf, nn = extend(
        in_path, out_path,
        additions=[
            ("TraceMessage",      "ExAdvapi.TraceMessage",      None),
            ("SystemFunction036", "ExAdvapi.SystemFunction036", None),
            # Software Restriction Policy ("Safer") level objects: Windows XP
            # additions that Windows 2000's advapi32 does not export. Windows
            # Installer 4.5's trust check resolves these from advapi32 by name
            # (GetProcAddress) and, on the "permitted" path, calls SaferCreateLevel
            # to build a FULLYTRUSTED level. ExAdvapi implements them genuinely
            # (exadvapi_safer.c); forwarding the public names here lets MSI -- and
            # any other XP-era caller -- resolve them from the system advapi32.
            ("SaferCreateLevel",         "ExAdvapi.SaferCreateLevel",         None),
            ("SaferCloseLevel",          "ExAdvapi.SaferCloseLevel",          None),
            ("SaferGetLevelInformation", "ExAdvapi.SaferGetLevelInformation", None),
        ],
        redirects={
            "LsaLookupNames":      "ExAdvapi.LsaLookupNames",
            "GetTokenInformation": "ExAdvapi.GetTokenInformation",
        },
        code_aliases=[
            (None, "LsaLookupNames",      REAL_LSALOOKUPNAMES_ORDINAL),
            (None, "GetTokenInformation", REAL_GETTOKENINFORMATION_ORDINAL),
        ],
    )
    print("wrote %s: %d EAT slots, %d names (name table unchanged); "
          "LsaLookupNames -> ExAdvapi (original kept at ordinal %d), "
          "GetTokenInformation -> ExAdvapi (original kept at ordinal %d)"
          % (out_path, nf, nn, REAL_LSALOOKUPNAMES_ORDINAL, REAL_GETTOKENINFORMATION_ORDINAL))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
