#!/usr/bin/env python3
#============================================================================
# augment_advapi32_union.py -- produce the forwarder/redirect-augmented Windows
# 2000 advapi32.dll that is the UNION of the project's two advapi32 campaigns, so
# one binary serves both Office 2010 and the Mypal browser:
#
#   * Office / service-account redirects + additions (see augment_advapi32.py):
#       LsaLookupNames      -> ExAdvapi (redirect; original kept at ordinal 1000)
#       GetTokenInformation -> ExAdvapi (redirect; original kept at ordinal 1001)
#       TraceMessage, SystemFunction036, SaferCreateLevel / SaferCloseLevel /
#       SaferGetLevelInformation                              (additions)
#   * Mypal credential-store additions:
#       CredReadA, CredWriteA, CredFree, CredDeleteA          (additions)
#
# The redirect + ordinal-only-alias mechanism (which leaves the export NAME table
# unchanged so system binaries' compiled-in import hints stay valid) and the
# TimeDateStamp bump are exactly as in augment_advapi32.py; see that file and
# extend_pe_exports.py for the full rationale. This tool simply folds in the four
# Cred* additions so the shipped advapi32 is the superset both campaigns need.
#
# USAGE: augment_advapi32_union.py <pristine advapi32.dll> <out advapi32.dll>
#============================================================================
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from extend_pe_exports import extend

# Must match the EX_ADVAPI_REAL_*_ORDINAL constants the ExAdvapi wrappers use to
# reach the preserved originals (modules/exadvapi/exadvapi_sid.c / _token.c).
# Constant across every W2K language and service pack.
REAL_LSALOOKUPNAMES_ORDINAL      = 1000
REAL_GETTOKENINFORMATION_ORDINAL = 1001

def main(argv):
    if len(argv) != 3:
        sys.stderr.write("usage: augment_advapi32_union.py <in advapi32.dll> <out advapi32.dll>\n")
        return 2
    in_path, out_path = argv[1], argv[2]
    nf, nn = extend(
        in_path, out_path,
        additions=[
            # Office / service-account additions:
            ("TraceMessage",             "ExAdvapi.TraceMessage",             None),
            ("SystemFunction036",        "ExAdvapi.SystemFunction036",        None),
            ("SaferCreateLevel",         "ExAdvapi.SaferCreateLevel",         None),
            ("SaferCloseLevel",          "ExAdvapi.SaferCloseLevel",          None),
            ("SaferGetLevelInformation", "ExAdvapi.SaferGetLevelInformation", None),
            # Mypal credential-store additions (pinned to the same fixed ordinals
            # the shipped union used, 1002-1005; they are imported by name, so the
            # pin is for byte-faithful reproduction rather than correctness):
            ("CredReadA",                "ExAdvapi.CredReadA",                1002),
            ("CredWriteA",               "ExAdvapi.CredWriteA",               1003),
            ("CredFree",                 "ExAdvapi.CredFree",                 1004),
            ("CredDeleteA",              "ExAdvapi.CredDeleteA",              1005),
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
    print("wrote %s: %d EAT slots, %d names; LsaLookupNames/GetTokenInformation "
          "redirected to ExAdvapi (originals kept at ordinals %d/%d), 9 additions"
          % (out_path, nf, nn, REAL_LSALOOKUPNAMES_ORDINAL, REAL_GETTOKENINFORMATION_ORDINAL))
    return 0

if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
