# capture_cryptoapi.py -- GDB script (run via: gdb -q -batch -x this)
#
# PURPOSE
#   Confirm, on the live failing install, that OSPPSVC.EXE's XrML license-signature verification
#   fails on Windows 2000 because it asks CryptoAPI for a provider type W2K does not have -- and,
#   in the same run, freeze physical RAM at the proof-of-purchase validator for offline analysis.
#
# THE HYPOTHESIS UNDER TEST (from static analysis of OSPPSVC.EXE, see DEFERRED_LOWLEVEL.md)
#   osppsvc verifies each license's XML-DSIG signature in a routine that maps the license's
#   SignatureMethod URI ("...xmldsig#rsa-sha1", "...xmldsig-more#rsa-sha256", "...#rsa-sha512")
#   to CALG_SHA1 / CALG_SHA_256 / CALG_SHA_512, but FIRST always calls
#       CryptAcquireContextW(&hProv, NULL, NULL, PROV_RSA_AES (24), CRYPT_VERIFYCONTEXT)
#   The "Microsoft Enhanced RSA and AES Cryptographic Provider" (type 24) arrived with XP SP3 /
#   Server 2003; Windows 2000 has no provider of that type, so the call fails, every license
#   signature check fails, the signed pkeyconfig is never trusted, its pkeyConfigData payload is
#   never decoded, and the product-config collection stays empty -> 0xC004F050 -> error 25004.
#
# METHOD
#   1. Catch every OSPPSVC.EXE process start at its entry point (0x01102644). Several W2K system
#      EXEs share the 0x01000000 base, so the process NAME is checked at each hit; if osppsvc
#      restarts during the install, the newest instance is followed.
#   2. Break (filtered to osppsvc's CR3 by GDB) on the CryptoAPI calls the verifier makes, log
#      the provider type / ALG_ID / sizes and the caller, run to the return address, and log the
#      BOOL result and GetLastError.
#   3. At the validator: save physical RAM (osppsvc frozen there) and print a summary.

import sys
sys.path.insert(0, "/home/claude/vm")
from gdbtrace_common import *

OSPPSVC_ENTRY_POINT = 0x01102644          # OSPPSVC.EXE ImageBase 0x01000000 + EntryRVA 0x102644
OSPPSVC_IMAGE_LOW, OSPPSVC_IMAGE_HIGH = 0x01000000, 0x0146e000
RAM_IMAGE_PATH = "/tmp/claude-0/ram_at_validator.bin"
METADATA_PATH  = "/tmp/claude-0/ram_at_validator.meta"

# CryptoAPI entry points in the deployed (augmented) ADVAPI32.DLL, ImageBase 0x7c2d0000.
CRYPTOAPI_FUNCTIONS = {
    0x7c2df311: "CryptAcquireContextW",
    0x7c2e1b78: "CryptCreateHash",
    0x7c2de97e: "CryptImportKey",
    0x7c2deb29: "CryptVerifySignatureA",
    0x7c3052e1: "CryptVerifySignatureW",
}
PROVIDER_TYPE_NAME = {1: "PROV_RSA_FULL", 12: "PROV_RSA_SCHANNEL", 13: "PROV_DSS_DH",
                      24: "PROV_RSA_AES(XPSP3+)"}
ALGORITHM_NAME = {0x8003: "CALG_MD5", 0x8004: "CALG_SHA1", 0x800c: "CALG_SHA_256(XPSP3+)",
                  0x800d: "CALG_SHA_384(XPSP3+)", 0x800e: "CALG_SHA_512(XPSP3+)"}
CRYPT_ERROR_NAME = {0x80090017: "NTE_PROV_TYPE_NOT_DEF", 0x80090008: "NTE_BAD_ALGID",
                    0x80090006: "NTE_BAD_SIGNATURE", 0x80090016: "NTE_BAD_KEYSET",
                    0x80090019: "NTE_KEYSET_NOT_DEF", 0x80090020: "NTE_FAIL",
                    0x8009001d: "NTE_PROVIDER_DLL_FAIL", 0x80090009: "NTE_BAD_FLAGS"}
error_name = lambda code: CRYPT_ERROR_NAME.get(code, "%d (0x%x)" % (code, code))

def caller_description(return_address):
    if OSPPSVC_IMAGE_LOW <= return_address < OSPPSVC_IMAGE_HIGH:
        return "osppsvc.exe+0x%x" % (return_address - OSPPSVC_IMAGE_LOW)
    return caller_region(return_address)

def describe_call(function_name, stack_pointer):
    arg = lambda n: read_u32(stack_pointer + 4 * n)
    if function_name == "CryptAcquireContextW":
        provider_type = arg(4)
        return "provType=%s provider=%s container=%s flags=0x%x" % (
            PROVIDER_TYPE_NAME.get(provider_type, str(provider_type)),
            wide_preview(arg(3), -1), wide_preview(arg(2), -1), arg(5)), ("type", provider_type)
    if function_name == "CryptCreateHash":
        algorithm = arg(2)
        return "Algid=%s" % ALGORITHM_NAME.get(algorithm, "0x%x" % algorithm), ("alg", algorithm)
    if function_name == "CryptImportKey":
        blob = read_bytes(arg(2), 8) or b""
        header = "bType=%d bVersion=%d aiKeyAlg=0x%x" % (
            blob[0], blob[1], int.from_bytes(blob[4:8], "little")) if len(blob) == 8 else "?"
        return "blobLen=%d %s" % (arg(3), header), ("len", arg(3))
    return "sigLen=%d hPubKey=0x%x flags=0x%x" % (arg(3), arg(4), arg(6)), ("sig", arg(3))

gdb.execute("set pagination off")
gdb.execute("set confirm off")
gdb.execute("target remote :1234")
emit("CONNECTED\n")

gdb.Breakpoint("*0x%x" % OSPPSVC_ENTRY_POINT, type=gdb.BP_HARDWARE_BREAKPOINT, internal=True)
gdb.Breakpoint("*0x%x" % POP_VALIDATOR,       type=gdb.BP_HARDWARE_BREAKPOINT, internal=True)
crypto_breakpoints = [gdb.Breakpoint("*0x%x" % address, internal=True) for address in CRYPTOAPI_FUNCTIONS]
for breakpoint in crypto_breakpoints:
    breakpoint.enabled = False                       # armed once osppsvc's CR3 is known
emit("armed OSPPSVC entry 0x%x + validator; waiting for osppsvc to start...\n" % OSPPSVC_ENTRY_POINT)

osppsvc_cr3 = 0
summary = {}                                         # (function, key) -> [calls, failures, {error: n}]
validator_reached = False

for _ in range(300000):
    gdb.execute("continue")
    pc, cr3 = register("pc"), register("cr3")

    if pc == OSPPSVC_ENTRY_POINT:
        image = current_process_image_path()
        if image.upper().endswith("OSPPSVC.EXE"):
            osppsvc_cr3 = cr3
            for breakpoint in crypto_breakpoints:
                breakpoint.condition = "$cr3 == 0x%x" % osppsvc_cr3
                breakpoint.enabled = True
            emit("OSPPSVC started: cr3=0x%x -- CryptoAPI tracing armed\n" % osppsvc_cr3)
        continue

    if pc == POP_VALIDATOR and cr3 == osppsvc_cr3:
        validator_this = register("ecx")
        collection = read_u32(validator_this + 0x48)
        emit("\n>>> PoP VALIDATOR reached: this=0x%x [this+0x48]=0x%x count[this+0x58]=0x%x\n" % (
            validator_this, collection, read_u32(validator_this + 0x58)))
        with open(METADATA_PATH, "w") as metadata:
            metadata.write("osppsvc_cr3=0x%x\nvalidator_this=0x%x\ncollection=0x%x\n" % (
                osppsvc_cr3, validator_this, collection))
        emit("saving physical RAM (guest halted at the validator) -> %s ...\n" % RAM_IMAGE_PATH)
        emit("pmemsave reply: %s\n" % qmp_save_physical_memory(RAM_IMAGE_PATH))
        validator_reached = True
        break

    function_name = CRYPTOAPI_FUNCTIONS.get(pc)
    if function_name is None or cr3 != osppsvc_cr3:
        continue

    stack_pointer  = register("esp")
    return_address = read_u32(stack_pointer)
    arguments, (key_kind, key_value) = describe_call(function_name, stack_pointer)
    run_to_return(return_address, osppsvc_cr3, crypto_breakpoints)
    succeeded  = register("eax") != 0
    last_error = current_last_error()

    entry = summary.setdefault((function_name, key_kind, key_value), [0, 0, {}])
    entry[0] += 1
    if not succeeded:
        entry[1] += 1
        entry[2][last_error] = entry[2].get(last_error, 0) + 1
    emit("%s %-22s -> %-5s err=%-24s caller=%-22s %s\n" % (
        "FAIL" if not succeeded else " ok ", function_name, "TRUE" if succeeded else "FALSE",
        "-" if succeeded else error_name(last_error), caller_description(return_address), arguments))

emit("\n=== CryptoAPI inside OSPPSVC (calls / failures / errors) ===\n")
for (function_name, key_kind, key_value), (calls, failures, errors) in sorted(summary.items()):
    if key_kind == "type":
        key_text = PROVIDER_TYPE_NAME.get(key_value, str(key_value))
    elif key_kind == "alg":
        key_text = ALGORITHM_NAME.get(key_value, "0x%x" % key_value)
    else:
        key_text = "%s=%d" % (key_kind, key_value)
    emit("  %-22s %-26s calls=%-4d failures=%-4d %s\n" % (
        function_name, key_text, calls, failures,
        ", ".join("%s x%d" % (error_name(code), count) for code, count in errors.items())))
emit("validator reached: %s\n" % validator_reached)
try:
    gdb.execute("delete")
    gdb.execute("detach")
except Exception:
    pass
emit("CRYPTOAPI capture complete\n")
gdb.execute("quit")
