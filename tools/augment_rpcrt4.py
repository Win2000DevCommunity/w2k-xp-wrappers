#!/usr/bin/env python3
#============================================================================
# augment_rpcrt4.py -- produce the forwarder/redirect-augmented Windows 2000
# rpcrt4.dll for the Office 2010 test image.
#
# Two kinds of change, both needed by Office 2010's SPP components
# (osppsvc.exe / osppc.dll / osppobjs.dll):
#
#   1. Forwarders for XP-era entry points Windows 2000's rpcrt4 does NOT export,
#      which those binaries import by name (so they load at all):
#        I_RpcExceptionFilter, I_RpcBindingInqLocalClientPID,
#        RpcServerInqCallAttributesW  -> ExRpcrt4
#      (RpcServerInqCallAttributesW is also genuinely implemented in ExRpcrt4, not
#      merely forwarded: it is the call osppsvc's security callback uses to decide
#      the SPP client's verdict, so it must return real per-call auth attributes.)
#
#   2. Redirects of two entry points Windows 2000 DOES export but handles in a way
#      incompatible with the XP-era SPP binaries. Each exported name is repointed at
#      the matching ExRpcrt4 wrapper, which applies a narrowly scoped fix and calls
#      on to the genuine routine (republished at a fixed, ordinal-only alias):
#        RpcBindingSetAuthInfoExW  (ordinal 1100) -- XP version-2 RPC_SECURITY_QOS
#          downgraded to the version-1 structure W2K understands;
#        RpcServerRegisterIfEx     (ordinal 1102) -- see fix 3 below.
#
# The redirect + ordinal-only alias leaves rpcrt4's export NAME table unchanged,
# preserving the compiled-in import hints of system binaries that import rpcrt4;
# the TimeDateStamp bump extend() applies invalidates stale bound imports so the
# loader re-snaps by name. This mirrors tools/augment_advapi32.py (LsaLookupNames);
# see that file and tools/extend_pe_exports.py for the mechanics.
#============================================================================
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from extend_pe_exports import extend

# Must match EX_RPCRT4_REAL_SETAUTHINFOEX_ORDINAL in modules/exrpcrt4/exrpcrt4.c.
# Chosen well above rpcrt4's real ordinal range and constant across W2K SPs so
# ExRpcrt4 can resolve the preserved original by number.
REAL_SETAUTHINFOEX_ORDINAL = 1100

# One further server-side redirect, required in every build. The ordinal must
# match EX_RPCRT4_REAL_REGISTERIFEX_ORDINAL in modules/exrpcrt4/exrpcrt4.c; the
# wrapper forwards through to the genuine routine kept at the alias ordinal after
# applying a narrowly scoped, osppsvc-only compatibility fix.
#
#   3. RpcServerRegisterIfEx: XP-era local RPC servers (Office 2010's osppsvc) may
#      register an interface that has its own per-connect security callback but is
#      flagged RPC_IF_ALLOW_LOCAL_ONLY without RPC_IF_ALLOW_CALLBACKS_WITH_NO_AUTH.
#      Windows 2000's runtime then refuses the unauthenticated local call before the
#      callback runs. The wrapper adds RPC_IF_ALLOW_CALLBACKS_WITH_NO_AUTH so the
#      service's own callback becomes the access decision, as it is on XP and later.
REAL_REGISTERIFEX_ORDINAL = 1102
#
# NOTE on the SPP port's reachability (why there is no RpcServerUseProtseqEp
# redirect here): osppsvc opens its local ncalrpc SPP endpoint with NO security
# descriptor, and on Windows 2000 such a NULL-descriptor port is stamped with the
# creating token's default DACL -- which, for a stock NetworkService token, excludes
# the local setup/osppc clients, so SLOpen fails with ACCESS_DENIED. The fix is made
# where the port's DACL actually comes from: the NetworkService token ExW2kSvc
# synthesizes carries a default DACL that grants Everyone (see ExsAllocDefaultDacl in
# modules/exsvcauth/exsvcauth.c). Passing an explicit descriptor to
# RpcServerUseProtseqEp instead is not viable on Windows 2000 -- that returns
# RPC_S_DUPLICATE_ENDPOINT and osppsvc fails to start -- so this module does not
# touch RpcServerUseProtseqEp at all.


def main(argv):
    if len(argv) != 3:
        sys.stderr.write("usage: augment_rpcrt4.py <pristine rpcrt4.dll> <out rpcrt4_ext.dll>\n")
        return 2
    in_path, out_path = argv[1], argv[2]
    redirects = {
        "RpcBindingSetAuthInfoExW": "ExRpcrt4.RpcBindingSetAuthInfoExW",
        "RpcServerRegisterIfEx":    "ExRpcrt4.RpcServerRegisterIfEx",
    }
    code_aliases = [
        (None, "RpcBindingSetAuthInfoExW", REAL_SETAUTHINFOEX_ORDINAL),
        (None, "RpcServerRegisterIfEx",    REAL_REGISTERIFEX_ORDINAL),
    ]
    nf, nn = extend(
        in_path, out_path,
        additions=[
            ("I_RpcExceptionFilter",          "ExRpcrt4.I_RpcExceptionFilter",          None),
            ("I_RpcBindingInqLocalClientPID", "ExRpcrt4.I_RpcBindingInqLocalClientPID", None),
            ("RpcServerInqCallAttributesW",   "ExRpcrt4.RpcServerInqCallAttributesW",   None),
        ],
        redirects=redirects,
        code_aliases=code_aliases,
    )
    print("wrote %s: %d EAT slots, %d names, RpcBindingSetAuthInfoExW -> ExRpcrt4, "
          "original kept at ordinal %d" % (out_path, nf, nn, REAL_SETAUTHINFOEX_ORDINAL))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
