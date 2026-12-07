#!/usr/bin/env python3
#============================================================================
# augment_msv1_0.py -- produce the forwarder-augmented Windows 2000 msv1_0.dll.
#
# Windows 2000's services.exe starts a non-LocalSystem service by asking lsass
# to log the account on through the MSV1_0 authentication package (it has no
# passwordless-logon code of its own). W2K's MSV1_0 has no entry for the XP
# service accounts LocalService (S-1-5-19) / NetworkService (S-1-5-20), so the
# logon fails with STATUS_NO_SUCH_USER and StartService returns 1069
# (ERROR_SERVICE_LOGON_FAILED). ExW2kSvc supplies the missing logon.
#
# This repoints msv1_0's two LSA entry points at the ExW2kSvc wrappers (PE export
# forwarders), so lsass -- which resolves them with GetProcAddress, and
# GetProcAddress follows forwarders -- transparently reaches the wrappers:
#
#     LsaApInitializePackage -> ExW2kSvc.ExMsvInitializePackage
#     LsaApLogonUserEx2      -> ExW2kSvc.ExMsvLogonUserEx2
#
# The wrappers answer only a passwordless service logon of LocalService /
# NetworkService and forward every other logon to the genuine MSV1_0, which they
# reach through two ORDINAL-ONLY aliases this tool republishes at fixed high
# ordinals (1001 / 1002). Ordinal-only (no name) keeps msv1_0's export name table
# -- and every import hint into it -- byte-for-byte unchanged, exactly as the
# advapi32 LsaLookupNames augmentation does; see tools/extend_pe_exports.py for
# the mechanics (and the TimeDateStamp bump it applies).
#
# msv1_0 is loaded by lsass as an authentication package (LoadLibrary by name +
# GetProcAddress), not through a bound-import table, so the timestamp bump is
# harmless here; it is applied uniformly by extend() regardless.
#============================================================================
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from extend_pe_exports import extend

# Fixed ordinals for the preserved-original entry points. Chosen well above
# msv1_0's real ordinal range so they never collide, and kept constant across
# languages/service packs so the ExW2kSvc wrappers can resolve them by number.
# Must match EX_MSV_ORIG_INIT_ORDINAL / EX_MSV_ORIG_LOGONEX2_ORDINAL in
# modules/exsvcauth/exsvcauth.c.
ORIG_INIT_ORDINAL     = 1001
ORIG_LOGONEX2_ORDINAL = 1002


def main(argv):
    if len(argv) != 3:
        sys.stderr.write("usage: augment_msv1_0.py <pristine msv1_0.dll> <out msv1_0_ext.dll>\n")
        return 2
    in_path, out_path = argv[1], argv[2]
    nf, nn = extend(
        in_path, out_path,
        additions=[],
        redirects={
            "LsaApInitializePackage": "ExW2kSvc.ExMsvInitializePackage",
            "LsaApLogonUserEx2":      "ExW2kSvc.ExMsvLogonUserEx2",
        },
        code_aliases=[
            (None, "LsaApInitializePackage", ORIG_INIT_ORDINAL),
            (None, "LsaApLogonUserEx2",      ORIG_LOGONEX2_ORDINAL),
        ],
    )
    print("wrote %s: %d EAT slots, %d names (name table unchanged), "
          "LsaApInitializePackage/LsaApLogonUserEx2 -> ExW2kSvc, "
          "originals kept at ordinals %d/%d"
          % (out_path, nf, nn, ORIG_INIT_ORDINAL, ORIG_LOGONEX2_ORDINAL))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
